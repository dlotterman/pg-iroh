#!/usr/bin/env python3
"""Offline local PG18→19 acceptance. Retained inputs: the PostgreSQL version-matrix workspace.

Writes only a new --output directory. Entire prepare/build/runtime/cleanup owns
heavy-build flock. Container network disabled; jobs=1; no shared prune/cache writes.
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

UBUNTU='docker.io/library/ubuntu@sha256:261d8cb462e9e7dba34577fd5e443220b1d9cc650157958bbab4523a5c5124e2'
COMPILER='sha256:4c2cc528d8cedb2b088db20ec6b9c065567db4af9e805dbf95c665198b0d59e4'

def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def manifest(root):return {str(p.relative_to(root)):sha(p) for p in sorted(root.rglob('*')) if p.is_file()}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inputs',type=Path,required=True,help='prepared version-matrix workspace')
    parser.add_argument('--matrix-summary',type=Path,required=True,help='summary JSON recorded for that matrix: rows with platform, postgresql, source_sha256, helper_sha256, shim_sha256')
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();old=args.inputs.resolve();out=args.output.resolve()
    repo=Path(__file__).resolve().parents[2];fixtures=Path(__file__).resolve().parent
    name=f'pg-iroh-upgrade-{os.getpid()}';compiler=name+'-compiler'
    report={'status':'running','runtime_image':UBUNTU,'compiler_image':COMPILER,'commands':[]}
    def run(cmd,bound,log,check=True):
        t=time.monotonic()
        with (out/log).open('w') as f:r=subprocess.run(list(map(str,cmd)),stdout=f,stderr=subprocess.STDOUT,timeout=bound)
        elapsed=time.monotonic()-t
        report['commands'].append({'cmd':list(map(str,cmd)),'elapsed':elapsed,'bound':bound,'rc':r.returncode,'log':log})
        if elapsed>=bound:raise TimeoutError(log)
        if check and r.returncode:raise RuntimeError(f'{log}: rc={r.returncode}')
        return r.returncode
    def inside(cmd,bound,log,check=True):return run(['podman','exec',name,*cmd],bound,log,check)
    with open('/tmp/pg-iroh-heavy-build.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX);t=time.monotonic()
        out.mkdir() # Never overwrite an earlier attempt or evidence.
        try:
            report['source_commit']=subprocess.check_output(['git','rev-parse','HEAD'],cwd=repo,text=True).strip()
            source_paths=['Makefile','pg_iroh.control','src','sql','transport']
            source={}
            for part in source_paths:
                p=repo/part
                if p.is_file():source[part]=sha(p)
                else:source.update({part+'/'+k:v for k,v in manifest(p).items()})
            report['source_files']=source
            report['fixture_files']=manifest(fixtures)
            summary=json.loads(args.matrix_summary.read_text())
            report['retained_provenance_sha256']=sha(old/'provenance.json')
            report['verified_inputs']={}
            for version in ('18.7','19.0'):
                row=next(r for r in summary['rows'] if r['platform']=='ubuntu' and r['postgresql']==version)
                assert sha(old/f'postgresql-{version}.tar.bz2')==row['source_sha256']
                prefix=old/'ubuntu'/version/'pg'
                assert sha(prefix/'bin/pg-iroh')==row['helper_sha256']
                assert sha(prefix/'lib/postgresql/pg_iroh.so')==row['shim_sha256']
                dest=out/'ubuntu'/version/'pg';shutil.copytree(prefix,dest,symlinks=True)
                original=manifest(prefix);assert manifest(dest)==original
                report['verified_inputs'][version]={'archive_sha256':row['source_sha256'],'prefix_files':original}
            shutil.copytree(old/'ubuntu/debs',out/'debs')
            report['offline_debs']=manifest(out/'debs')
            shutil.copytree(old/'cargo-glibc',out/'cargo-glibc')
            shutil.copytree(old/'target-glibc',out/'target-glibc')
            # Snapshot source used by both builds and prohibit mutation afterward.
            snap=out/'source';snap.mkdir()
            for part in source_paths:
                p=repo/part
                if p.is_file():shutil.copy2(p,snap/part)
                else:shutil.copytree(p,snap/part)
            run(['podman','run','--name',compiler,'--network=none','-v',f'{out}:/matrix:rw','-v',f'{snap}:/source:ro','--entrypoint','sh',COMPILER,'-c','rustc --version --verbose > /matrix/rustc-version.txt; cargo --version > /matrix/cargo-version.txt; sha256sum "$(command -v rustc)" "$(command -v cargo)" > /matrix/rust-tools-sha256.txt; CARGO_HOME=/matrix/cargo-glibc cargo build --offline --locked --release --jobs 1 --manifest-path /source/transport/Cargo.toml --target-dir /matrix/target-glibc'],1200,'helper-build.log')
            run(['podman','run','-d','--name',name,'--network=none','--tmpfs','/run/acceptance:rw,mode=1777','-v',f'{out}:/matrix:rw','-v',f'{snap}:/source:ro','-v',f'{fixtures}:/fixtures:ro',UBUNTU,'sleep','infinity'],30,'container.log')
            inside(['sh','-c','dpkg -i /matrix/debs/*.deb'],120,'deps-first.log',False)
            inside(['sh','-c','dpkg -i /matrix/debs/python3-minimal_*.deb && dpkg -i /matrix/debs/python3_*.deb'],60,'deps.log')
            inside(['sh','/fixtures/build.sh'],120,'build.log')
            rc=inside(['python3','/fixtures/cell.py','/run/acceptance/runtime'],390,'runtime.log',False)
            inside(['cp','-R','/run/acceptance/runtime','/matrix/runtime'],30,'export.log')
            # Do not retain generated TLS/private helper keys or raw cluster verifiers.
            runtime=out/'runtime'
            for p in runtime.glob('*.key'):p.unlink()
            for p in runtime.glob('*key.pem'):p.unlink()
            for n in ('old','new'):
                shutil.rmtree(runtime/n/'data',ignore_errors=True)
            # pg_upgrade logs can contain generated SCRAM verifiers. Keep runtime
            # result, stdout and server logs; omit generated catalog dump scripts.
            for p in runtime.rglob('*.sql'):p.unlink()
            exported=json.loads((runtime/'result.json').read_text())
            assert exported['status']=='passed' and all(exported['cleanup'].values()),exported
            assert rc==0
            for k,v in source.items():assert sha(repo/k)==v,'source changed during execution'
            report['status']='passed'
        except BaseException as error:report.update(status='failed',error=repr(error))
        finally:
            # Remove only our exact named containers, in their respective stores.
            cleanup={}
            for tool,container in [('podman',name),('podman',compiler)]:
                run([tool,'rm','-f',container],30,container+'-cleanup.log',False)
                rc=run([tool,'container','exists',container],10,container+'-absent.log',False)
                cleanup[container]=rc==1
            report['container_cleanup']=cleanup
            if not all(cleanup.values()):report['status']='cleanup-failed'
            report['elapsed']=time.monotonic()-t;report['total_bound']=1800
            if report['elapsed']>=1800:report['status']='failed-deadline'
            (out/'report.json').write_text(json.dumps(report,indent=2)+'\n')
        print(json.dumps({'status':report['status'],'output':str(out),'elapsed':report['elapsed']}))
        return 0 if report['status']=='passed' else 1

if __name__=='__main__':raise SystemExit(main())
