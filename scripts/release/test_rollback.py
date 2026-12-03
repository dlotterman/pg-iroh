#!/usr/bin/env python3
"""Historical PG18 artifact rollback fixture; run only in a disposable container.

Inputs are a read-only checkout of the earlier release and a writable evidence directory.
No build, production signature, generic downgrade or release qualification.
"""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[2]
BIN = '/usr/lib/postgresql/18/bin'
EXPECTED = {
    'old': 'd9a7fa376da4bc05684228f99e40fa37e40716133f4a012265a3f648c6a6375d',
    'new': '238f5971960c3ef7affd04b1bb79a7fbed9f33e9f220ac66b729d5ee22b2ced2',
    'incompatible': '86443361aa6b7b451b9c9baced7e306b9724bcf6e95b61d1328792566b7620c4',
    'shim': 'a0b29a4917cf56a31342d19bdbffe140a90de34b4930bd9780ddd9e7c860385b',
}

SQL_INPUTS = {
    'extension/pg_iroh.control': 'f47a2b734bee2827447635ff5ff41c2b52c71da65f5f1fd9999837e85ae5f41b',
    'extension/pg_iroh--0.1.0--0.1.1.sql': '1004ff3a6f28b84161567f3541760b294506299a7e1ad0bda56242c9c1d1eff8',
    'extension/pg_iroh--0.1.0.sql': 'aa4b58af4c1eddc6884b1e7e694e50d349e5ee32273ef35373d82c90f6b3d21e',
    'extension/pg_iroh--0.1.1.sql': 'e8b04dd212ff9ff70b4896f0bf0aa3376701ac9f394ded4cd16bebedee0f1f27',
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(*args):
    return subprocess.check_output([str(a) for a in args], text=True, stderr=subprocess.STDOUT).strip()


def main(inputs, output):
    output.mkdir(parents=True, exist_ok=True)
    helpers = {n: inputs / 'test-results/upgrade41' / (n + '-helper')
               for n in ('old', 'new', 'incompatible')}
    for name, path in {**helpers, 'shim': inputs / 'pg_iroh.so'}.items():
        assert sha(path) == EXPECTED[name], (name, sha(path))
    files = {'lib/pg_iroh.so': (inputs / 'pg_iroh.so').read_bytes(),
             'LICENSE': (inputs / 'LICENSE').read_bytes(),
             'extension/pg_iroh.control': (inputs / 'pg_iroh.control').read_bytes()}
    assert "default_version = '0.1.1'" in files['extension/pg_iroh.control'].decode()
    for path in sorted((inputs / 'sql').glob('pg_iroh--*.sql')):
        files['extension/' + path.name] = path.read_bytes()
    # Exact SQL/control inputs independently compared to historical tree b9e4ef3.
    actual_sql = {n: hashlib.sha256(b).hexdigest() for n, b in files.items()
                  if n.startswith('extension/')}
    assert actual_sql == SQL_INPUTS, actual_sql
    files['sbom.cdx.json'] = json.dumps({'bomFormat': 'CycloneDX', 'specVersion': '1.5',
        'version': 1, 'components': [], 'metadata': {'properties': [
            {'name': 'scope', 'value': 'fixture repackage; not a release dependency inventory'}]}}).encode()
    evidence = {'scope': 'fixture-repackaged historical PG18 inputs, not current release qualification',
                'input_sha256': {n: hashlib.sha256(b).hexdigest() for n, b in files.items()},
                'activations': [], 'sql_downgrade_refusal_checks': 0}
    spec = importlib.util.spec_from_file_location('upgrade', ROOT / 'test/upgrade/check.py')
    upgrade = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(upgrade)
    with tempfile.TemporaryDirectory(prefix='artifact-rollback-') as tmp:
        d = Path(tmp)
        run('openssl', 'genpkey', '-algorithm', 'ED25519', '-out', d / 'fixture.key')
        run('openssl', 'pkey', '-in', d / 'fixture.key', '-pubout', '-out', output / 'fixture.pub')
        artifacts = {}
        for name in ('old', 'new'):
            payload = dict(files)
            payload['bin/pg-iroh'] = helpers[name].read_bytes()
            version = run(helpers[name], '--version')
            payload['provenance.json'] = json.dumps({'schema': 1,
                'validation': 'historical fixture repackage, no new build',
                'source': 'docs/research/lifecycle/helper-upgrades.md and docs/research/lifecycle/helper-upgrade-results/',
                'helper_version': version, 'sql_version': '0.1.1', 'module_version': '0.1.0'}).encode()
            manifest = {'schema': 1, 'pg_major': '18', 'architecture': 'amd64', 'libc': 'glibc',
                        'sql_version': '0.1.1', 'helper_version': version,
                        'files': {n: hashlib.sha256(b).hexdigest() for n, b in payload.items()}}
            raw = (json.dumps(manifest, indent=2, sort_keys=True) + '\n').encode()
            archive, mp, sig = [output / (name + suffix) for suffix in ('.tar.gz', '.manifest.json', '.sig')]
            mp.write_bytes(raw)
            with tarfile.open(archive, 'w:gz') as tar:
                for n, b in sorted({**payload, 'manifest.json': raw}.items()):
                    member = tarfile.TarInfo(n)
                    member.size, member.mode = len(b), (0o755 if n == 'bin/pg-iroh' else 0o644)
                    tar.addfile(member, io.BytesIO(b))
            run('openssl', 'pkeyutl', '-sign', '-inkey', d / 'fixture.key', '-rawin', '-in', mp, '-out', sig)
            artifacts[name] = (archive, mp, sig, manifest)
        def stage(name):
            archive, mp, sig, manifest = artifacts[name]
            dest = d / ('stage-' + str(len(evidence['activations'])))
            verification = run(sys.executable, ROOT / 'scripts/release/artifact.py', 'verify',
                '--archive', archive, '--manifest', mp, '--signature', sig,
                '--public-key', output / 'fixture.pub', '--pg-config', BIN + '/pg_config',
                '--install', '--destdir', dest)
            paths = {}
            for n, expected in manifest['files'].items():
                if '/' not in n:
                    continue
                kind, filename = n.split('/')
                base = {'bin': run(BIN + '/pg_config', '--bindir'),
                        'lib': run(BIN + '/pg_config', '--pkglibdir'),
                        'extension': run(BIN + '/pg_config', '--sharedir') + '/extension'}[kind]
                path = dest / base.lstrip('/') / filename
                assert sha(path) == expected
                paths[n] = path
            evidence['activations'].append({'artifact': name, 'archive_sha256': sha(archive),
                'manifest_sha256': sha(mp), 'verification': verification,
                'installed_payload_hashes_checked': True})
            return paths
        initial = stage('old')
        for n, path in initial.items():
            kind, filename = n.split('/')
            base = {'bin': run(BIN + '/pg_config', '--bindir'),
                    'lib': run(BIN + '/pg_config', '--pkglibdir'),
                    'extension': run(BIN + '/pg_config', '--sharedir') + '/extension'}[kind]
            target = Path(base) / filename
            shutil.copyfile(path, target)
            target.chmod(0o755 if kind == 'bin' else 0o644)
        def activate(source):
            if source == helpers['incompatible']:
                return source  # Existing lifecycle rejection control, not an artifact transition.
            name = next(n for n in ('old', 'new') if source == helpers[n])
            paths = stage(name)
            # Only helper activation is permitted: module and schema bytes must match.
            for n, b in files.items():
                if n.startswith(('lib/', 'extension/')):
                    assert paths[n].read_bytes() == b
            return paths['bin/pg-iroh']
        def schema_check(local, live, worker):
            assert local.query("select extversion from pg_extension where extname='pg_iroh'") == '0.1.1'
            assert local.query('select pg_iroh_version()') == '0.1.0'
            before = sha(live)
            refused = subprocess.run([BIN + '/psql', '-XAtqw', '-h', local.address,
                '-p', str(local.tcp_port), '-U', 'postgres', '-v', 'ON_ERROR_STOP=1',
                '-c', "ALTER EXTENSION pg_iroh UPDATE TO '0.1.0'"], capture_output=True, text=True)
            assert refused.returncode != 0 and 'has no update path' in refused.stderr, refused.stderr
            assert sha(live) == before and Path(f'/proc/{worker}').exists()
            evidence.setdefault('sql_downgrade_refusal', {
                'sql': "ALTER EXTENSION pg_iroh UPDATE TO '0.1.0'",
                'exit_code': refused.returncode, 'stderr': refused.stderr,
                'schema_retained': '0.1.1', 'module_retained': '0.1.0'})
            assert local.query("select extversion from pg_extension where extname='pg_iroh'") == '0.1.1'
            evidence['sql_downgrade_refusal_checks'] += 1
        upgrade.test(helpers['old'], helpers['new'], helpers['incompatible'], output / 'runtime',
                     activate=activate, schema_check=schema_check)
        evidence['status'] = 'passed'
    (output / 'artifact-results.json').write_text(json.dumps(evidence, indent=2) + '\n')
    print(json.dumps(evidence, indent=2))


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Run without Python optimization')
    main(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
