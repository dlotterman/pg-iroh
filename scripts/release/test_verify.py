#!/usr/bin/env python3
"""Adversarial, correctly fixture-signed archives must fail before installation."""
import gzip
import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile

script = str(Path(__file__).with_name('artifact.py').resolve())
with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)
    def cmd(*args):
        subprocess.run(args, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    cmd('openssl', 'genpkey', '-algorithm', 'ED25519', '-out', str(d/'key'))
    cmd('openssl', 'pkey', '-in', str(d/'key'), '-pubout', '-out', str(d/'pub'))
    (d/'pg_config').write_text('#!/bin/sh\ncase $1 in --version) echo PostgreSQL 18.7;; *) echo /release-test;; esac\n')
    (d/'pg_config').chmod(0o755)
    base = dict.fromkeys(['bin/pg-iroh', 'lib/pg_iroh.so', 'LICENSE', 'sbom.cdx.json', 'provenance.json', 'extension/pg_iroh.control'], b'x')
    def case(name, *, pg='18', arch='amd64', mutate=None, large=None, excessive=False, tail=None):
        files = dict(base)
        if large:
            for n in large[0]:
                files[n] = bytes(large[1])
        if excessive:
            files.update({f'extension/pg_iroh--{i}.sql': b'x' for i in range(65)})
        manifest = {'schema':1, 'libc':'glibc', 'architecture':arch, 'pg_major':pg,
                    'files':{n:hashlib.sha256(b).hexdigest() for n,b in files.items()}}
        raw = json.dumps(manifest).encode()
        (d/'manifest').write_bytes(raw)
        cmd('openssl','pkeyutl','-sign','-inkey',str(d/'key'),'-rawin','-in',str(d/'manifest'),'-out',str(d/'sig'))
        entries = list(files.items()) + [('manifest.json',raw)]
        with tarfile.open(d/'archive','w:gz') as tar:
            for i,(n,b) in enumerate(entries):
                info=tarfile.TarInfo(n); info.size=len(b)
                if i==0 and mutate: mutate(info)
                tar.addfile(info,io.BytesIO(b) if info.isfile() else None)
                if name=='duplicate' and i==0: tar.addfile(info,io.BytesIO(b))
        if tail:
            with (d/'archive').open('ab') as out:
                out.write(tail)
        stage = d/'stage'
        install = ['--install', '--destdir', str(stage)]
        result=subprocess.run([sys.executable,script,'verify','--pg-config',str(d/'pg_config'),'--archive',str(d/'archive'),'--manifest',str(d/'manifest'),'--signature',str(d/'sig'),'--public-key',str(d/'pub')] + install,capture_output=True,text=True)
        if name == 'valid':
            assert result.returncode == 0 and 'Verified artifact' in result.stdout, result.stderr
            for name in ['pg-iroh', 'pg_iroh.so']:
                assert (stage/'release-test'/name).read_bytes() == b'x'
            assert (stage/'release-test/extension/pg_iroh.control').read_bytes() == b'x'
            assert (stage/'release-test/pg-iroh').stat().st_mode & 0o777 == 0o755
            assert (stage/'release-test/pg_iroh.so').stat().st_mode & 0o777 == 0o644
            shutil.rmtree(stage)
            print('PASS valid artifact staged install')
            return
        reason = {'wrong PG':'PostgreSQL major mismatch','wrong architecture':'incompatible artifact target','traversal':'archive member mismatch','link':'invalid member','duplicate':'archive member mismatch','excessive count':'too many manifest members','oversized member':'invalid member','excessive total':'invalid member','corrupt gzip tail':'CRC check failed','oversized gzip tail':'uncompressed archive exceeds limit','truncated gzip tail':'end-of-stream marker'}[name]
        assert result.returncode != 0 and reason in result.stderr, (name,result.stderr)
        assert 'Verified artifact' not in result.stdout, name
        assert not stage.exists(), (name, 'installation wrote before rejection')
        print('PASS',name, result.stderr.splitlines()[-1])
    case('valid')
    case('wrong PG',pg='17')
    case('wrong architecture',arch='invalid')
    case('traversal',mutate=lambda i:setattr(i,'name','../escape'))
    def link(i): i.type=tarfile.SYMTYPE; i.linkname='/etc/passwd'; i.size=0
    case('link',mutate=link)
    case('duplicate')
    case('excessive count',excessive=True)
    case('oversized member',large=(['bin/pg-iroh'],64*1024*1024+1))
    case('excessive total',large=(['bin/pg-iroh','lib/pg_iroh.so','LICENSE'],48*1024*1024))

    # tar stops at its end marker; gzip must still validate the remaining stream.
    corrupt = bytearray(gzip.compress(bytes(32768)))
    corrupt[-8] ^= 1
    case('corrupt gzip tail', tail=corrupt)
    case('truncated gzip tail', tail=gzip.compress(bytes(32768))[:-4])
    case('oversized gzip tail', tail=gzip.compress(bytes(128*1024*1024)))
