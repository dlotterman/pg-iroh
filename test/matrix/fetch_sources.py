#!/usr/bin/env python3
"""Fetch pinned public PostgreSQL sources with verified TLS and upstream SHA256."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import time

CURL = ['curl', '--fail', '--silent', '--show-error', '--location', '--proto', '=https']

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('workspace', type=Path)
parser.add_argument('--versions', nargs='+', default=['19.0', '15.20', '16.16', '17.12', '18.7'])
args = parser.parse_args()
args.workspace.mkdir(parents=True, exist_ok=True)
records = []
for version in args.versions:
    if not re.fullmatch(r'\d+\.\d+', version):
        parser.error('versions must be explicit major.minor numbers')
    url = f'https://ftp.postgresql.org/pub/source/v{version}/postgresql-{version}.tar.bz2'
    archive = args.workspace / f'postgresql-{version}.tar.bz2'
    checksum = archive.with_suffix(archive.suffix + '.sha256')
    started = time.monotonic()
    subprocess.run([*CURL, '--output', str(checksum), url + '.sha256'], check=True, timeout=60)
    expected = checksum.read_text().split()[0]
    if not re.fullmatch('[0-9a-f]{64}', expected):
        raise RuntimeError('unexpected upstream checksum format')
    subprocess.run([*CURL, '--output', str(archive), url], check=True, timeout=120)
    actual = hashlib.sha256(archive.read_bytes()).hexdigest()
    assert actual == expected
    elapsed = time.monotonic() - started
    assert elapsed < 180
    records.append({'version': version, 'url': url, 'sha256': actual,
                    'upstream_checksum_text': checksum.read_text(), 'elapsed': elapsed, 'bound': 180})
    (args.workspace / 'sources.json').write_text(json.dumps(records, indent=2) + '\n')
