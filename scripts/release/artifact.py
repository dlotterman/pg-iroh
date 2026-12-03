#!/usr/bin/env python3
"""Native release build and offline, explicitly trusted Ed25519 verification/install."""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tarfile
import tempfile


def run(*args, **kw):
    return subprocess.check_output(args, text=True, **kw).strip()


MAX_MEMBER = 64 * 1024 * 1024
MAX_TOTAL = 128 * 1024 * 1024
MAX_MEMBERS = 64


class BoundedReader:
    def __init__(self, stream):
        self.stream = stream
        self.remaining = MAX_TOTAL

    def read(self, size):
        data = self.stream.read(min(size, self.remaining + 1))
        self.remaining -= len(data)
        if self.remaining < 0:
            raise ValueError('uncompressed archive exceeds limit')
        return data


def digest(data):
    return hashlib.sha256(data).hexdigest()


def dump(value):
    return (json.dumps(value, indent=2, sort_keys=True) + '\n').encode()


def target():
    arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine())
    if platform.system() != 'Linux' or not arch or platform.libc_ver()[0] != 'glibc':
        raise ValueError('only native Linux glibc amd64/arm64 builds are defined; validation is separate')
    return arch


def pg(config):
    version = run(config, '--version')
    major = re.search(r'PostgreSQL (\d+)', version).group(1)
    return major, version


def check_elf(path, arch, component):
    # Host identity alone does not identify compiler output (e.g. a cross CC
    # selected by PGXS). Inspect before executing the helper or packaging a shim.
    with Path(path).open('rb') as binary:
        header = binary.read(64)
    machine = {'amd64': 62, 'arm64': 183}[arch]  # EM_X86_64 / EM_AARCH64
    kinds = {2, 3} if component == 'helper' else {3}  # executable/PIE vs DSO
    if (len(header) != 64 or header[:7] != b'\x7fELF\x02\x01\x01'
            or int.from_bytes(header[16:18], 'little') not in kinds
            or int.from_bytes(header[18:20], 'little') != machine
            or int.from_bytes(header[20:24], 'little') != 1
            or int.from_bytes(header[52:54], 'little') != 64):
        raise ValueError(f'{component} must be Linux ELF64 little-endian {arch}: {path}')


def build(a):
    root = Path(__file__).resolve().parents[2]
    os.chdir(root)
    arch = target()
    out = Path(a.output).resolve()
    out.mkdir(parents=True, exist_ok=True)
    configs = a.pg_config or ['pg_config']
    majors = [pg(c)[0] for c in configs]
    if len(set(majors)) != len(majors) or not set(majors) <= {'16', '17', '18'}:
        raise ValueError('select unique PG16/17/18 configurations')
    source_inputs = {p: digest((root / p).read_bytes()) for p in run('git', 'ls-files').splitlines() if (root / p).is_file()}
    env = dict(os.environ, CARGO_BUILD_JOBS='1')
    cargo_target = Path(a.target_dir).resolve()
    subprocess.run(['cargo', 'build', '--offline', '--locked', '--release', '--jobs', '1',
                    '--manifest-path', 'transport/Cargo.toml', '--target-dir', str(cargo_target)], env=env, check=True)
    helper = cargo_target / 'release/pg-iroh'
    check_elf(helper, arch, 'helper')
    helper_version = run(str(helper), '--version')
    metadata = json.loads(run('cargo', 'metadata', '--offline', '--locked', '--format-version', '1', '--manifest-path', 'transport/Cargo.toml'))
    # Full resolved graph includes optional/non-host packages; explicitly declared below.
    components = []
    for p in metadata['packages']:
        c = {'type': 'library', 'bom-ref': p['id'], 'name': p['name'], 'version': p['version']}
        if p.get('license'):
            c['licenses'] = [{'expression': p['license']}]
        if (p.get('source') or '').startswith('registry+'):
            c['purl'] = f"pkg:cargo/{p['name']}@{p['version']}"
        components.append(c)
    lock = (root / 'transport/Cargo.lock').read_bytes()
    import tomllib
    checksums = {(p['name'], p['version']): p.get('checksum') for p in tomllib.loads(lock.decode())['package']}
    for c in components:
        checksum = checksums.get((c['name'], c['version']))
        if checksum:
            c['hashes'] = [{'alg': 'SHA-256', 'content': checksum}]
    sbom = {'bomFormat': 'CycloneDX', 'specVersion': '1.5', 'version': 1,
            'metadata': {'properties': [{'name': 'scope', 'value': 'Cargo resolved graph including optional/non-host dependencies; system dynamic libraries recorded separately in provenance'}]},
            'components': components,
            'dependencies': [{'ref': n['id'], 'dependsOn': n['dependencies']} for n in metadata['resolve']['nodes']]}
    version = re.search(r"default_version\s*=\s*'([^']+)'", (root / 'pg_iroh.control').read_text()).group(1)
    source = run('git', 'rev-parse', 'HEAD')
    inputs = {p: digest((root / p).read_bytes()) for p in run('git', 'ls-files').splitlines() if (root / p).is_file()}
    for config in configs:
        major, pg_version = pg(config)
        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp)
            subprocess.run(['make', 'with_llvm=no', f'PG_CONFIG={config}', 'pg_iroh.so', '-B'], check=True)
            check_elf(root / 'pg_iroh.so', arch, 'shim')
            files = {'bin/pg-iroh': helper.read_bytes(), 'lib/pg_iroh.so': (root / 'pg_iroh.so').read_bytes(),
                     'extension/pg_iroh.control': (root / 'pg_iroh.control').read_bytes(), 'LICENSE': (root / 'LICENSE').read_bytes()}
            # Ask Make for the authoritative PGXS DATA list (including future SQL upgrades).
            make_db = run('make', '-pn', f'PG_CONFIG={config}')
            data = re.search(r'^DATA = (.*)$', make_db, re.M).group(1).split()
            for name in data:
                files['extension/' + Path(name).name] = (root / name).read_bytes()
            if any(not (root / p).is_file() or digest((root / p).read_bytes()) != h for p, h in source_inputs.items()):
                raise ValueError('source inputs changed during build')
            files['sbom.cdx.json'] = dump(sbom)
            files['provenance.json'] = dump({'schema': 1, 'source_commit': source, 'source_files_sha256': inputs,
                'dirty': bool(run('git', 'status', '--porcelain')), 'sql_version': version, 'helper_version': helper_version,
                'pg_major': major, 'pg_version': pg_version, 'architecture': arch, 'libc': platform.libc_ver(),
                'rustc': run('rustc', '-Vv'), 'cargo_lock_sha256': digest(lock),
                'compiler': run('cc', '--version').splitlines()[0],
                'helper_dynamic_libraries': re.sub(r'0x[0-9a-f]+', '0xADDR', run('ldd', str(helper))),
                'shim_dynamic_libraries': re.sub(r'0x[0-9a-f]+', '0xADDR', run('ldd', str(root / 'pg_iroh.so'))),
                'build_image': a.build_image, 'validation': 'built only; runtime validation recorded separately'})
            files['manifest.json'] = dump({'schema': 1, 'pg_major': major, 'architecture': arch, 'libc': 'glibc',
                'sql_version': version, 'helper_version': helper_version,
                'files': {n: digest(b) for n, b in files.items()}})
            name = f'pg-iroh-{version}-pg{major}-linux-glibc-{arch}'
            archive = out / (name + '.tar.gz')
            epoch = int(os.environ.get('SOURCE_DATE_EPOCH', run('git', 'show', '-s', '--format=%ct', 'HEAD')))
            with archive.open('wb') as raw_archive, gzip.GzipFile(filename='', mode='wb', fileobj=raw_archive, mtime=epoch) as compressed, tarfile.open(fileobj=compressed, mode='w|') as tar:
                for n, b in sorted(files.items()):
                    info = tarfile.TarInfo(n)
                    info.size = len(b)
                    info.mtime = epoch
                    info.mode = 0o755 if n == 'bin/pg-iroh' else 0o644
                    tar.addfile(info, io.BytesIO(b))
            (out / (name + '.manifest.json')).write_bytes(files['manifest.json'])
            print(archive)


def verify(a):
    for path, limit in [(a.manifest, 1024 * 1024), (a.signature, 1024), (a.public_key, 16384), (a.archive, MAX_TOTAL)]:
        if Path(path).stat().st_size > limit:
            raise ValueError('input exceeds size limit')
    # Verify detached manifest before parsing the untrusted archive or writing files.
    subprocess.run(['openssl', 'pkeyutl', '-verify', '-pubin', '-inkey', a.public_key,
                    '-rawin', '-in', a.manifest, '-sigfile', a.signature], check=True)
    raw = Path(a.manifest).read_bytes()
    manifest = json.loads(raw)
    if manifest['schema'] != 1 or manifest['libc'] != 'glibc' or manifest['architecture'] != target():
        raise ValueError('incompatible artifact target')
    if manifest['pg_major'] != pg(a.pg_config)[0]:
        raise ValueError('PostgreSQL major mismatch')
    expected = manifest['files']
    allowed = {'bin/pg-iroh', 'lib/pg_iroh.so', 'LICENSE', 'sbom.cdx.json', 'provenance.json', 'extension/pg_iroh.control'}
    if not allowed <= set(expected):
        raise ValueError('incomplete artifact')
    if any(n not in allowed and not re.fullmatch(r'extension/pg_iroh--[0-9.]+(?:--[0-9.]+)?\.sql', n) for n in expected):
        raise ValueError('unexpected path')
    if len(expected) + 1 > MAX_MEMBERS:
        raise ValueError('too many manifest members')
    payload = {}
    seen = set()
    total = 0
    with gzip.open(a.archive, 'rb') as compressed:
        bounded = BoundedReader(compressed)
        with tarfile.open(fileobj=bounded, mode='r|') as tar:
            for m in tar:
                if len(seen) >= MAX_MEMBERS or m.name in seen or m.name not in set(expected) | {'manifest.json'}:
                    raise ValueError('archive member mismatch')
                seen.add(m.name)
                total += m.size
                if not m.isfile() or m.size < 0 or m.size > MAX_MEMBER or total > MAX_TOTAL:
                    raise ValueError('invalid member')
                b = tar.extractfile(m).read()
                if m.name == 'manifest.json':
                    if b != raw:
                        raise ValueError('manifest mismatch')
                elif digest(b) != expected[m.name]:
                    raise ValueError('payload digest mismatch: ' + m.name)
                else:
                    payload[m.name] = b
        # Tar stops at its end marker, before gzip necessarily reaches its trailer.
        # Drain through the same bound to validate CRC/truncation and concatenated
        # gzip members before any installation writes.
        while bounded.read(64 * 1024):
            pass
    if seen != set(expected) | {'manifest.json'}:
        raise ValueError('incomplete archive')
    if a.install:
        dirs = {'bin': run(a.pg_config, '--bindir'), 'lib': run(a.pg_config, '--pkglibdir'),
                'extension': run(a.pg_config, '--sharedir') + '/extension'}
        for n, b in payload.items():
            if '/' not in n:
                continue
            kind, name = n.split('/')
            dest = Path(a.destdir + dirs[kind]) / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(b)
            dest.chmod(0o755 if kind == 'bin' else 0o644)
    print('Verified artifact' + (' and installed; restart required' if a.install else ''))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    b = sub.add_parser('build')
    b.add_argument('--pg-config', action='append')
    b.add_argument('--target-dir', required=True)
    b.add_argument('--output', required=True)
    b.add_argument('--build-image', required=True, help='observed builder image identity; not an attestation')
    v = sub.add_parser('verify')
    for name in ['archive', 'manifest', 'signature', 'public-key']:
        v.add_argument('--' + name, required=True)
    v.add_argument('--pg-config', default='pg_config')
    v.add_argument('--install', action='store_true')
    v.add_argument('--destdir', default='')
    args = parser.parse_args()
    (build if args.command == 'build' else verify)(args)
