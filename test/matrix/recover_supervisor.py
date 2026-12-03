#!/usr/bin/env python3
"""Prepare fresh, signed-index Ubuntu inputs; never reconstruct historical binaries.

All network reads use curl with verified TLS. Container execution is offline and holds the
shared heavy lock, including timeout cleanup. Re-running preserves completed
builds and fetches only missing inputs (all existing inputs are rehashed).
"""
import argparse
import fcntl
import hashlib
import json
import lzma
import os
from pathlib import Path
import re
import shutil
import subprocess
import time
from urllib.parse import unquote

from run import IMAGES


def digest(p):
    h = hashlib.sha256()
    with p.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('workspace', type=Path)
    args = parser.parse_args()
    root = args.workspace.resolve()
    root.mkdir(parents=True, exist_ok=True)
    if (root/'preparation.json').exists():
        archive = root/f'preparation-attempt-{time.time_ns()}'
        archive.mkdir()
        for old in [*root.glob('*.log'), *root.glob('*-driver.py'), root/'preparation.json']:
            shutil.move(str(old), str(archive/old.name))
    repo = Path(__file__).resolve().parents[2]
    name = f'pg-iroh-recovery-{os.getpid()}'
    records = {'mode': 'fresh-inputs', 'image': IMAGES['ubuntu'], 'actions': [], 'builds': []}
    shutil.copyfile(Path(__file__), root/'preparation-driver.py')
    records['driver_sha256'] = digest(root/'preparation-driver.py')
    began = time.monotonic()

    def save():
        (root/'preparation.json').write_text(json.dumps(records, indent=2)+'\n')

    def run(cmd, bound, log):
        start = time.monotonic()
        if log != 'container-cleanup.log':
            bound = min(bound, max(.01, 4200-(start-began)))
        with (root/log).open('w') as f:
            r = subprocess.run(cmd, stdout=f, stderr=subprocess.STDOUT, timeout=bound)
        records['actions'].append(dict(log=log, rc=r.returncode, bound=bound, elapsed=time.monotonic()-start))
        save()
        if r.returncode:
            raise RuntimeError(f'{log}: exit {r.returncode}')

    def fetch(url, path, expected=None):
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            cmd = ['curl', '--fail', '--silent', '--show-error', '--location', '--proto', '=https', '--output', str(path), url]
            run(cmd, 180, 'fetch-'+str(path.relative_to(root)).replace('/', '_')+'.log')
        if expected:
            assert digest(path) == expected, path

    def inside(cmd, bound, log):
        run(['podman', 'exec', name, *cmd], bound, log)

    with open('/tmp/pg-iroh-heavy-build.lock', 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            assert shutil.disk_usage(root).free > 8*1024**3
            records['disk_free_before'] = shutil.disk_usage(root).free
            run(['podman','image','inspect', IMAGES['ubuntu']],30,'image.json')
            sources = json.loads((Path(__file__).with_name('supervisor-sources.json')).read_text())
            for s in sources:
                fetch(s['url'], root/f"postgresql-{s['version']}.tar.bz2", s['sha256'])
            run(['podman','run','-d','--name',name,'--network=none','-v',f'{root}:{root}:rw',IMAGES['ubuntu'],'sleep','infinity'],30,'container.log')
            run(['podman','cp',f'{name}:/usr/share/keyrings/ubuntu-archive-keyring.gpg',str(root/'ubuntu-archive-keyring.gpg')],30,'keyring-copy.log')
            indexes = []
            package_index = {}
            for suite in ('noble','noble-updates','noble-security'):
                base = 'https://archive.ubuntu.com/ubuntu'
                release = root/f'repository/dists/{suite}/InRelease'
                fetch(f'{base}/dists/{suite}/InRelease',release)
                run(['gpgv','--keyring',str(root/'ubuntu-archive-keyring.gpg'),str(release)],30,f'{suite}-signature.log')
                body = release.read_text().split('SHA256:\n',1)[1].split('\nSHA512:',1)[0]
                checks = {parts[2]:parts[0] for line in body.splitlines() if len(parts:=line.split())==3 and re.fullmatch('[a-f0-9]{64}',parts[0])}
                rel = 'main/binary-amd64/Packages.xz'
                path = release.parent/rel
                fetch(f'{base}/dists/{suite}/{rel}',path,checks[rel])
                text = lzma.decompress(path.read_bytes()).decode()
                for stanza in text.split('\n\n'):
                    fields = dict(line.split(': ',1) for line in stanza.splitlines() if ': ' in line and not line.startswith(' '))
                    if 'Filename' in fields:
                        package_index[fields['Filename']] = fields
                indexes.append({'suite':suite,'release_sha256':digest(release),'packages_sha256':digest(path)})
            sources_list = root/'sources.list'
            sources_list.write_text(''.join(f'deb [signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] file:{root}/repository {suite} main\n' for suite in ('noble','noble-updates','noble-security')))
            inside(['sh','-c',f'rm /etc/apt/sources.list.d/ubuntu.sources; cp {sources_list} /etc/apt/sources.list; apt-get -o APT::Sandbox::User=root -o Acquire::CompressionTypes::Order::=xz update'],120,'apt-index-validation.log')
            packages = ['gcc','make','libc6-dev','bison','flex','libssl-dev','zlib1g-dev','python3','perl','bzip2']
            inside(['apt-get','--print-uris','--yes','--no-install-recommends','install',*packages],60,'package-uris.log')
            deps = []
            for line in (root/'package-uris.log').read_text().splitlines():
                if not line.startswith("'file:"):
                    continue
                filename = unquote('pool/'+line.split('/pool/',1)[1].split("'",1)[0])
                f = package_index[filename]
                path = root/'ubuntu/debs'/Path(filename).name
                fetch('https://archive.ubuntu.com/ubuntu/'+filename,path,f['SHA256'])
                deps.append({'path':str(path.relative_to(root)), 'sha256':digest(path),'package':f['Package'],'version':f['Version'],'filename':filename,'matches_signed_index':True})
            assert deps
            records.update(indexes=indexes, dependencies=deps)
            # dpkg may need a second pass for Python's pre-dependencies.
            inside(['sh','-c',f'set -eu; dpkg -i {root}/ubuntu/debs/*.deb || true; dpkg -i {root}/ubuntu/debs/python3-minimal_*.deb; dpkg -i {root}/ubuntu/debs/python3_*.deb; dpkg --configure -a; test -z "$(dpkg --audit)"; test -x /usr/bin/gcc; python3 --version'],180,'install-deps.log')
            inside(['dpkg-query','-W'],30,'installed-packages.log')
            inside(['sh','-c','gcc --version; ld --version; make --version; python3 --version'],30,'toolchain.log')
            for s in sources:
                version = s['version']
                work = root/f'ubuntu/{version}'
                work.mkdir(parents=True,exist_ok=True)
                start = time.monotonic()
                # Bounded retries reuse configured objects; no successful prefix is rebuilt.
                script = f'''set -eu
cd {work}
if ! test -f configured; then
 mkdir -p source
 tar --no-same-owner -xjf {root}/postgresql-{version}.tar.bz2 -C source --strip-components=1
 cd source
 ./configure CFLAGS="-O0 -g0" --prefix={work}/pg --without-readline --without-icu --with-ssl=openssl > ../configure.log 2>&1
 touch ../configured
else cd source; fi
if ! test -f ../postgres-complete; then
 make -j1 > ../postgres-build.log 2>&1
 make -j1 install > ../postgres-install.log 2>&1
 touch ../postgres-complete
fi
test "$({work}/pg/bin/pg_config --version)" = "PostgreSQL {version}"
{work}/pg/bin/pg_config --version --configure
'''
                inside(['sh','-c',script],900,f'{version}-prepare.log')
                records['builds'].append({'version':version,'elapsed':time.monotonic()-start,'bound':900})
                save()
                assert time.monotonic()-began < 4200
            manifest = {'mode':'fresh-inputs','image':IMAGES['ubuntu'],'sources':sources,'dependencies':deps,'indexes':indexes,
                        'keyring_sha256':digest(root/'ubuntu-archive-keyring.gpg'),
                        'prefixes':{s['version']:{str(p.relative_to(root/f"ubuntu/{s['version']}/pg")):digest(p) for p in sorted((root/f"ubuntu/{s['version']}/pg").rglob('*')) if p.is_file()} for s in sources}}
            (root/'fresh-inputs.json').write_text(json.dumps(manifest,indent=2)+'\n')
            records['status'] = 'passed'
        except BaseException as e:
            records.update(status='failed',error=repr(e))
            raise
        finally:
            run(['podman','rm','-f','--ignore',name],30,'container-cleanup.log')
            r = subprocess.run(['podman','container','exists',name],timeout=10)
            records.update(container=name,container_absent=r.returncode==1,elapsed=time.monotonic()-began,total_bound=4200)
            save()
            assert records['container_absent'] and records['elapsed'] < 4200

if __name__ == '__main__':
    main()
