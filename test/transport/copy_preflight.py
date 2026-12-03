#!/usr/bin/env python3
"""Bounded local PostgreSQL health gate before relay timing experiments."""
import json
import os
from pathlib import Path
import subprocess
import time
import uuid

engine = os.environ.get('PODMAN', 'podman')
image = os.environ['PG_IROH_TRANSPORT_IMAGE']
name = 'copy-preflight-' + uuid.uuid4().hex[:10]
record = {'image': image, 'recorded_at_epoch': time.time()}
for source in ['/proc/loadavg', '/proc/meminfo', '/proc/pressure/memory', '/proc/pressure/cpu', '/proc/pressure/io']:
    record[source] = Path(source).read_text()
started = time.monotonic()
try:
    result = subprocess.run([engine, 'run', '-d', '--name', name, '--network=none',
        '-e', 'POSTGRES_HOST_AUTH_METHOD=trust', image], capture_output=True, timeout=120)
    result.check_returncode()
    for command, bound in [(['cat', '/proc/1/comm'], 60), (['pg_isready', '-q', '-U', 'postgres'], 25)]:
        deadline = time.monotonic() + bound
        while True:
            probe = subprocess.run([engine, 'exec', name, *command], capture_output=True, timeout=5)
            if probe.returncode == 0 and (command[0] != 'cat' or probe.stdout == b'postgres\n'):
                break
            if time.monotonic() >= deadline:
                raise RuntimeError('established readiness deadline exceeded')
            time.sleep(0.15)
    record['setup_seconds'] = time.monotonic() - started
    query_started = time.monotonic()
    result = subprocess.run([engine, 'exec', name, 'psql', '-XAtqw', '-U', 'postgres', '-c', 'select 42'],
        capture_output=True, timeout=5)
    record['local_select_seconds'] = time.monotonic() - query_started
    record.update(exit=result.returncode, stdout=result.stdout.decode(), stderr=result.stderr.decode())
    record['healthy'] = result.returncode == 0 and result.stdout.strip() == b'42'
except subprocess.TimeoutExpired as error:
    record['stdout'] = (error.stdout or b'').decode()
    record['stderr'] = (error.stderr or b'').decode()
    record['healthy'] = False
    record['error'] = 'health subprocess deadline exceeded (see separate setup/query bounds)'
except Exception as error:
    record['healthy'] = False
    record['error'] = repr(error)
finally:
    record['elapsed_seconds'] = time.monotonic()-started
    subprocess.run([engine, 'rm', '-f', '-v', '--ignore', name], capture_output=True, timeout=20)
print(json.dumps(record, indent=2))
raise SystemExit(0 if record['healthy'] else 1)
