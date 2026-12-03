#!/usr/bin/env python3
"""Offline sequential local Podman matrix; requires prepared public source/packages.

See docs/research/version-matrix/README.md for layout and acceptance boundaries.
No image deletion, shared cache writes, network, CI or external resources.
"""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import time

IMAGES = {
 'ubuntu': 'docker.io/library/ubuntu@sha256:261d8cb462e9e7dba34577fd5e443220b1d9cc650157958bbab4523a5c5124e2',
 'alpine': 'docker.io/library/alpine@sha256:0f49f331d9212aff11b932863be4eb01cdf962969aa86dab7d1ee21ac6f5f52b',
}

def main():
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument('platform',choices=IMAGES)
 parser.add_argument('workspace',type=Path)
 parser.add_argument('--versions',nargs='+',choices=('19.0','15.20','16.16','17.12','18.7'),default=['19.0','15.20','16.16','17.12','18.7'])
 parser.add_argument('--resume',action='store_true',help='archive failed logs and reuse an existing installed PG prefix')
 args=parser.parse_args();root=args.workspace.resolve();platform=args.platform
 fixtures=Path(__file__).resolve().parent
 name=f'pg-iroh-matrix124-{platform}-{os.getpid()}'
 output=root/platform;output.mkdir(exist_ok=True)
 results=[]
 def run(cmd,bound,log,check=True):
  t=time.monotonic()
  with log.open('w') as stream:
   r=subprocess.run(cmd,stdout=stream,stderr=subprocess.STDOUT,timeout=bound)
  elapsed=time.monotonic()-t
  if elapsed>=bound:raise TimeoutError(f'{log}: completion bound exceeded')
  if check and r.returncode:raise RuntimeError(f'{log}: exit {r.returncode}')
  return {'rc':r.returncode,'elapsed':elapsed,'bound':bound}
 def inside(cmd,bound,log,check=True):
  try:return run(['podman','exec',name,*cmd],bound,log,check)
  except subprocess.TimeoutExpired:
   # Killing an exec client alone does not guarantee the in-container process
   # stopped. Stop our exact fixture before any subsequent cell can run.
   run(['podman','stop','--time','1',name],20,output/'deadline-stop.log',False)
   raise
 # A single owner holds the lock for the full platform build/runtime fixture.
 with open('/tmp/pg-iroh-heavy-build.lock','w') as lock:
  fcntl.flock(lock,fcntl.LOCK_EX)
  # A queued targeted replay must read completed records after acquiring the
  # lock, rather than overwrite newer cells with a pre-wait snapshot.
  results=json.loads((output/'results.json').read_text()) if args.resume and (output/'results.json').exists() else []
  try:
   run(['podman','run','-d','--name',name,'--network=none','--tmpfs','/run/matrix:rw,mode=1777','-v',f'{root}:/matrix:rw','-v',f'{fixtures}:/fixtures:ro',IMAGES[platform],'sleep','infinity'],30,output/'container.log')
   if platform=='ubuntu':
    inside(['sh','-c','dpkg -i /matrix/ubuntu/debs/*.deb'],120,output/'install-deps-first.log',False)
    inside(['sh','-c','dpkg -i /matrix/ubuntu/debs/python3-minimal_*.deb && dpkg -i /matrix/ubuntu/debs/python3_*.deb'],60,output/'install-deps.log')
   else:
    inside(['sh','-c','apk --no-network --repositories-file /dev/null --repository /matrix/alpine/packages --repository /matrix/alpine/community add build-base bison flex openssl-dev zlib-dev python3 openssl rust cargo perl linux-headers'],120,output/'install-deps.log')
    inside(['sh','-c','CARGO_HOME=/matrix/cargo-musl cargo build --offline --locked --release --jobs 1 --manifest-path /matrix/source/transport/Cargo.toml --target-dir /matrix/target-musl'],1200,output/'helper-build.log')
   for version in args.versions:
    cell=output/version
    if cell.exists() and args.resume:
     archive=cell/('attempt-'+str(time.time_ns()));archive.mkdir()
     for old in list(cell.glob('*.log'))+list(cell.glob('*.json'))+list(cell.glob('*fixture*.py'))+list(cell.glob('*fixture*.sh')):
      shutil.move(str(old),str(archive/old.name))
     if (cell/'runtime').exists():shutil.move(str(cell/'runtime'),str(archive/'runtime'))
    cell.mkdir(exist_ok=args.resume)
    record={'version':version,'platform':platform,'image':IMAGES[platform],'status':'running'};started=time.monotonic();runtime_started=False
    try:
     if shutil.disk_usage(root).free<2*1024**3:raise RuntimeError('less than 2GiB free before build')
     inside(['cp','/fixtures/build-cell.sh',f'/matrix/{platform}/{version}/build-fixture.sh'],10,cell/'snapshot.log')
     inside(['cp','/fixtures/cell.py',f'/matrix/{platform}/{version}/runtime-fixture.py'],10,cell/'runtime-snapshot.log')
     record['fixture_sha256']={f:hashlib.sha256((cell/f).read_bytes()).hexdigest() for f in ('build-fixture.sh','runtime-fixture.py')}
     record['build']=inside(['sh',f'/matrix/{platform}/{version}/build-fixture.sh',version,f'/matrix/{platform}/{version}',platform],900,cell/'build.log')
     runtime_started=True
     record['runtime']=inside(['python3',f'/matrix/{platform}/{version}/runtime-fixture.py',f'/matrix/{platform}/{version}/pg','/run/matrix/runtime'],260,cell/'runtime.log',False)
     evidence=cell/'runtime';evidence.mkdir(exist_ok=True)
     inside(['cat','/run/matrix/runtime/result.json'],10,evidence/'result.json')
     exported=json.loads((evidence/'result.json').read_text())
     for artifact in ('server.log','forward.log'):
      expected=exported['status']=='passed' or (artifact=='server.log' and bool(exported.get('postmaster_identities')))
      inside(['cat',f'/run/matrix/runtime/{artifact}'],10,evidence/artifact,expected)
     if not exported.get('cleanup_confirmed',False):raise RuntimeError('runtime cleanup unconfirmed; stop platform before next cell')
     runtime_started=False
     inside(['rm','-rf','/run/matrix/runtime'],20,cell/'runtime-cleanup.log')
     record['status']='passed' if record['runtime']['rc']==0 and exported['status']=='passed' else 'runtime-failed'
    except Exception as error:
     record.update(status='blocked',error=('cleanup unconfirmed: ' if runtime_started else '')+repr(error))
    record.update(elapsed=time.monotonic()-started,total_bound=1200)
    if record['elapsed']>=1200:record['status']='failed-deadline'
    results=[old for old in results if old['version']!=version]+[record];(output/'results.json').write_text(json.dumps(results,indent=2)+'\n')
    if record['status']=='passed':shutil.rmtree(cell/'source',ignore_errors=True)
    if record.get('error') and 'cleanup unconfirmed' in record['error']:raise RuntimeError(record['error'])
  finally:
   run(['podman','rm','-f',name],30,output/'cleanup.log',False)
   remaining=subprocess.run(['podman','container','exists',name],timeout=10)
   (output/'cleanup.json').write_text(json.dumps({'container':name,'absent':remaining.returncode==1})+'\n')
   if remaining.returncode!=1:raise RuntimeError('owned container cleanup incomplete')

if __name__=='__main__':main()
