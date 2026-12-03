#!/usr/bin/env python3
"""Collect only matrix logs/provenance; never copy database files or key material."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import shutil

p=argparse.ArgumentParser(description=__doc__)
p.add_argument('workspace',type=Path);p.add_argument('destination',type=Path)
a=p.parse_args();a.destination.mkdir(parents=True,exist_ok=True)
manifest={}
for platform in ('ubuntu','alpine'):
 source=a.workspace/platform
 if not source.exists():continue
 destination=a.destination/platform;destination.mkdir(exist_ok=True)
 # Explicit allowlist excludes keys, cluster directories, executable caches.
 files=list(source.glob('*.log'))+list(source.glob('*.json'))
 for version in ('19.0','15.20','16.16','17.12','18.7'):
  cell=source/version
  files+=list(cell.glob('attempt-*/*fixture*.py'))+list(cell.glob('attempt-*/*fixture*.sh'))
  files+=list(cell.glob('attempt-*/*.log'))+list(cell.glob('attempt-*/*.json'))+list(cell.glob('attempt-*/runtime/*.log'))+list(cell.glob('attempt-*/runtime/*.json'))+list(cell.glob('*fixture.*'))+list(cell.glob('*fixture*.py'))
  files+=list(cell.glob('*.log'))+list((cell/'runtime').glob('*.log'))+list((cell/'runtime').glob('*.json'))
 for f in files:
  relative=f.relative_to(a.workspace);out=a.destination/relative;out.parent.mkdir(parents=True,exist_ok=True)
  data=f.read_bytes()
  if f.suffix=='.log':
   out=out.with_suffix(out.suffix+'.gz');out.write_bytes(gzip.compress(data,mtime=0))
  else:out.write_bytes(data)
  manifest[str(out.relative_to(a.destination))]=hashlib.sha256(out.read_bytes()).hexdigest()
for name in ('summary.json','sources.json','provenance.json','references.json','resource-snapshot.json','failure-retention-audit.json','final-shim-audit.json','helper-glibc-build.log'):
 source=a.workspace/name
 if source.exists():
  out=a.destination/name
  if source.suffix=='.log':out=out.with_suffix('.log.gz');out.write_bytes(gzip.compress(source.read_bytes(),mtime=0))
  else:shutil.copyfile(source,out)
  manifest[out.name]=hashlib.sha256(out.read_bytes()).hexdigest()
for artifact in a.destination.rglob('*'):
 if artifact.is_file() and artifact.name!='sha256.json':
  manifest[str(artifact.relative_to(a.destination))]=hashlib.sha256(artifact.read_bytes()).hexdigest()
(a.destination/'sha256.json').write_text(json.dumps(manifest,indent=2)+'\n')
