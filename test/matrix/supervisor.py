#!/usr/bin/env python3
"""Bounded supervisor companion using historical or fresh Ubuntu PG prefixes.

Offline, one-job shims only; no PostgreSQL or Rust rebuild in this driver.
See docs/research/supervisor-matrix.md for provenance and qualification limits.
"""
import argparse
import fcntl
import hashlib
import json
import lzma
import os
import shutil
from pathlib import Path
import subprocess
import time

from run import IMAGES


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('retained', type=Path)
    parser.add_argument('output', type=Path, help='new evidence directory; never overwritten')
    parser.add_argument('--previous-results', type=Path,
                        help='directory holding ubuntu/<version>/runtime/result.json from the earlier matrix run; required unless --fresh-inputs')
    parser.add_argument('--fresh-inputs', action='store_true',
                        help='verify new recovery manifest; no historical binary equivalence')
    parser.add_argument('--init', action='store_true',
                        help='require the bundled Python reaping PID1 (no catatonit dependency)')
    args = parser.parse_args()
    if args.fresh_inputs and not args.init:
        parser.error('--fresh-inputs requires --init')
    if not args.fresh_inputs and args.previous_results is None:
        parser.error('historical reuse requires --previous-results (or pass --fresh-inputs --init)')
    retained, out = args.retained.resolve(), args.output.resolve()
    repo = Path(__file__).resolve().parents[2]
    out.mkdir(parents=True, exist_ok=False)
    name = f'pg-iroh-supervisor-{os.getpid()}'
    result = {'baseline': subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
              'image': IMAGES['ubuntu'], 'cells': [], 'status': 'running', 'actions': []}
    result['provenance_mode'] = 'fresh-inputs' if args.fresh_inputs else 'historical-reuse'
    result['init'] = 'python-reaper-pid1'
    result['source_sha256'] = {str(p.relative_to(repo)): digest(p) for p in
        [*sorted((repo/'src').glob('*.c')), *sorted((repo/'src').glob('*.h')), repo/'Makefile', repo/'pg_iroh.control', *sorted((repo/'sql').glob('*.sql')),
         *sorted((repo/'test/package').glob('test_*.py')), repo/'test/package/wait_event_probe.c', Path(__file__).resolve(), Path(__file__).with_name('reaper.py').resolve()]}

    def run(cmd, bound, log, check=True):
        began = time.monotonic()
        with (out/log).open('w') as stream:
            completed = subprocess.run(cmd, stdout=stream, stderr=subprocess.STDOUT, timeout=bound)
        elapsed = time.monotonic()-began
        result['actions'].append({'log':log, 'bound':bound, 'elapsed':elapsed, 'rc':completed.returncode})
        assert elapsed < bound, log
        if check:
            assert completed.returncode == 0, log
        return completed.returncode

    def inside(cmd, bound, log, check=True):
        try:
            return run(['podman', 'exec', name, *cmd], bound, log, check)
        except subprocess.TimeoutExpired:
            run(['podman', 'stop', '--time', '1', name], 20, 'timeout-stop.log', False)
            raise

    shutil.copyfile(Path(__file__).with_name('reaper.py'), out/'reaper.py')
    snapshot = out/'snapshot'
    snapshot.mkdir()
    for directory in ('src', 'sql', 'test'):
        shutil.copytree(repo/directory, snapshot/directory, ignore=shutil.ignore_patterns('__pycache__'))
    for filename in ('Makefile', 'pg_iroh.control'):
        shutil.copyfile(repo/filename, snapshot/filename)
    with open('/tmp/pg-iroh-heavy-build.lock', 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        started = time.monotonic()
        try:
            # Verify retained source provenance against merged evidence, before executing binaries.
            sources = json.loads((Path(__file__).with_name('supervisor-sources.json')).read_text())
            for source in sources:
                assert digest(retained/f"postgresql-{source['version']}.tar.bz2") == source['sha256']
            if args.fresh_inputs:
                manifest = json.loads((retained/'fresh-inputs.json').read_text())
                assert manifest['mode'] == 'fresh-inputs' and manifest['image'] == IMAGES['ubuntu']
                result['input_manifest_sha256'] = digest(retained/'fresh-inputs.json')
                for dep in manifest['dependencies']:
                    assert dep['matches_signed_index'] and digest(retained/dep['path']) == dep['sha256']
                assert {p.name for p in (retained/'ubuntu/debs').glob('*.deb')} == {Path(d['path']).name for d in manifest['dependencies']}
                assert digest(retained/'ubuntu-archive-keyring.gpg') == manifest['keyring_sha256']
                signed_packages = {}
                for index in manifest['indexes']:
                    base = retained/'repository/dists'/index['suite']
                    assert digest(base/'InRelease') == index['release_sha256']
                    assert digest(base/'main/binary-amd64/Packages.xz') == index['packages_sha256']
                    run(['gpgv','--keyring',str(retained/'ubuntu-archive-keyring.gpg'),str(base/'InRelease')],30,index['suite']+'-signature.log')
                    release_hashes = base.joinpath('InRelease').read_text().split('SHA256:\n',1)[1].split('\nSHA512:',1)[0]
                    rel = 'main/binary-amd64/Packages.xz'
                    assert any(line.split() == [index['packages_sha256'], str((base/rel).stat().st_size), rel] for line in release_hashes.splitlines())
                    for stanza in lzma.decompress((base/rel).read_bytes()).decode().split('\n\n'):
                        fields = dict(line.split(': ',1) for line in stanza.splitlines() if ': ' in line and not line.startswith(' '))
                        if 'Filename' in fields:
                            signed_packages[fields['Filename']] = fields
                for dep in manifest['dependencies']:
                    package = signed_packages[dep['filename']]
                    assert package['SHA256'] == dep['sha256']
                    assert package['Package'] == dep['package'] and package['Version'] == dep['version']
            for version in ('19.0', '15.20', '16.16', '17.12', '18.7'):
                prefix = retained/f'ubuntu/{version}/pg'
                inventory = {str(p.relative_to(prefix)):digest(p) for p in sorted(prefix.rglob('*')) if p.is_file()}
                if args.fresh_inputs:
                    assert inventory == manifest['prefixes'][version]
                else:
                    previous = json.loads((args.previous_results/f'ubuntu/{version}/runtime/result.json').read_text())
                    assert digest(prefix/'bin/pg-iroh') == previous['helper_sha256']
                    assert digest(prefix/'lib/postgresql/pg_iroh.so') == previous['shim_sha256']
                result['cells'].append({'version':version, 'retained_files_sha256':inventory,
                                       'status':'pending'})
            run(['podman', 'run', '-d', '--name', name, '--network=none',
                 '-v', f'{retained}:/retained:ro', '-v', f'{repo}:/repo:ro', '-v', f'{out}:/evidence:rw',
                 IMAGES['ubuntu'], 'sh', '-c', 'while ! test -f /run/start-reaper; do sleep .1; done; exec python3 /evidence/reaper.py'], 30, 'container.log')
            inside(['sh','-c','dpkg -i /retained/ubuntu/debs/*.deb'],120,'deps-first.log',False)
            inside(['sh','-c','dpkg -i /retained/ubuntu/debs/python3-minimal_*.deb && dpkg -i /retained/ubuntu/debs/python3_*.deb && useradd -m postgres'],60,'deps.log')
            inside(['sh','-c','touch /run/start-reaper; for i in $(seq 1 50); do test ! -f /run/reaper-ready || exit 0; sleep .1; done; exit 1'],15,'init.log')
            inside(['sh','-c','mkdir /snapshot; cp -a /evidence/snapshot/. /snapshot/'],30,'snapshot.log')
            for cell in result['cells']:
                version = cell['version']
                began = time.monotonic()
                prefix = str(retained/f'ubuntu/{version}/pg') if args.fresh_inputs else f'/matrix/ubuntu/{version}/pg'
                inside(['sh','-c',f'mkdir -p {Path(prefix).parent} /build/{version}; cp -a /retained/ubuntu/{version}/pg {Path(prefix).parent}/; cp -a /snapshot/src /snapshot/sql /snapshot/Makefile /snapshot/pg_iroh.control /build/{version}/; cd /build/{version}; rm -f src/*.o pg_iroh.so; make -j1 PG_CONFIG={prefix}/bin/pg_config with_llvm=no PG_CPPFLAGS="-Werror=implicit-function-declaration -Werror=incompatible-pointer-types" pg_iroh.so; cp pg_iroh.so {prefix}/lib/postgresql/; cp /snapshot/sql/*.sql /snapshot/pg_iroh.control {prefix}/share/postgresql/extension/'],60,f'{version}-build.log')
                inside(['sha256sum', f'{prefix}/lib/postgresql/pg_iroh.so', f'{prefix}/bin/postgres'],10,f'{version}-artifacts.log')
                run(['podman','cp',f'{name}:{prefix}/lib/postgresql/pg_iroh.so',str(out/f'{version}-pg_iroh.so')],15,f'{version}-export-shim.log')
                cell['shim_sha256'] = digest(out/f'{version}-pg_iroh.so')
                cell['postgres_sha256'] = cell['retained_files_sha256']['bin/postgres']
                for suite, bound in [('stats',180),('generation',180),('wait_event',60)]:
                    inside(['env',f'PG_BINDIR={prefix}/bin',f'PG_CONFIG={prefix}/bin/pg_config',
                            f'STATS_LOG=/evidence/{version}-stats-server.log',
                            f'GENERATION_LOG=/evidence/{version}-generation-server.log',
                            f'WAIT_EVENT_LOG=/evidence/{version}-wait-server.log',
                            'python3',f'/snapshot/test/package/test_{suite}.py'],bound,f'{version}-{suite}.log')
                    # Private container PID namespace; require no surviving PostgreSQL or fixture.
                    inside(['python3','-c',
                        "from pathlib import Path; import os; survivors=[(p.name,(p/'cmdline').read_bytes()) for p in Path('/proc').glob('[0-9]*') if p.name!=str(os.getpid()) and (p/'comm').read_text().strip() in ('postgres','fixture','helper')]; assert not survivors,survivors; assert not list(Path('/tmp').glob('pg-iroh-*/data/postmaster.pid')); print('no owned fixture processes or postmaster PID files')"],30,f'{version}-{suite}-cleanup.log')
                cell.update(status='passed',elapsed=time.monotonic()-began,total_bound=600)
                assert cell['elapsed'] < 600
                (out/'result.json').write_text(json.dumps(result,indent=2)+'\n')
            result['status']='passed'
        except BaseException as error:
            result.update(status='failed',error=repr(error))
            raise
        finally:
            run(['podman','rm','-f',name],30,'container-cleanup.log',False)
            absent = run(['podman','container','exists',name],10,'container-absence.log',False)==1
            result.update(container=name,container_absent=absent,elapsed=time.monotonic()-started,total_bound=3300)
            (out/'result.json').write_text(json.dumps(result,indent=2)+'\n')
            assert absent and result['elapsed']<3300


if __name__ == '__main__':
    main()
