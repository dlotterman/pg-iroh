#!/usr/bin/env python3
"""Run the native no-loss baseline with an owned, network-disabled container.

Requires a privately built transport/examples/native_request_reply binary.
No relay, loss injection, PostgreSQL or application replay is implemented.
"""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time
import uuid


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--binary', required=True, type=Path)
    p.add_argument('--results', required=True, type=Path)
    a = p.parse_args()
    a.results.mkdir(parents=True, exist_ok=True)
    binary = a.binary.resolve(strict=True)
    name = 'pg-iroh-native-baseline-' + uuid.uuid4().hex[:12]
    evidence = dict(name=name, binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                    impairment=False, relay_tested=False, runtime_bound_seconds=30)
    with open('/tmp/pg-iroh-heavy-build.lock', 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        start = time.monotonic_ns()
        try:
            command = ['podman', 'run', '--name', name, '--network=none',
                       '-v', f'{binary}:/native:ro', '--entrypoint', '/bin/sh',
                       'docker.io/library/rust:1.91.1-slim-bookworm', '-ec',
                       'readlink /proc/self/ns/net; exec /native']
            evidence['command'] = command
            evidence['host_netns'] = os.readlink('/proc/self/ns/net')
            result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=25)
            (a.results / 'baseline.log').write_bytes(result.stdout)
            evidence['exit'] = result.returncode
            evidence['container_netns'] = result.stdout.decode().splitlines()[0]
            assert evidence['container_netns'] != evidence['host_netns']
            assert result.returncode == 0, result.stdout.decode()
            assert b'result baseline=pass requests=3 replay=false impairment=false fresh_relay=not-tested' in result.stdout
        finally:
            # Remove only the uniquely named container belonging to this run.
            removed = subprocess.run(['podman', 'rm', '--force', name], capture_output=True, timeout=5)
            (a.results / 'cleanup.log').write_bytes(removed.stdout + removed.stderr)
            check = subprocess.run(['podman', 'container', 'exists', name], timeout=3)
            evidence['container_absent'] = check.returncode == 1
            evidence['elapsed_seconds_including_cleanup'] = (time.monotonic_ns() - start) / 1e9
            evidence['runtime_bound_met'] = evidence['elapsed_seconds_including_cleanup'] <= 30
            (a.results / 'baseline.json').write_text(json.dumps(evidence, indent=2) + '\n')
        assert evidence['container_absent'] and evidence['runtime_bound_met'], evidence


if __name__ == '__main__':
    main()
