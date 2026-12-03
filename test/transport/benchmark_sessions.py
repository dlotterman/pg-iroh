#!/usr/bin/env python3
"""100 sequential verified TLS/SCRAM psql sessions in disposable Lab fixtures."""
import argparse
import json
import hashlib
import os
from pathlib import Path
import shlex
from test_protocol import Lab

class Benchmark(Lab):
    def fault_tests(self, keys, server, server_log, client, client_log):
        command = shlex.join(self.psql('-c', 'select 1'))
        result = self.inside('sh', '-ec', f'''
            i=0
            while [ "$i" -lt 100 ]; do
                start=$(date +%s%N)
                {command} >/dev/null
                end=$(date +%s%N)
                echo "$((end-start))"
                i=$((i+1))
            done
        ''', timeout=600)
        samples = sorted(int(s) / 1e6 for s in result.stdout.splitlines())
        return {'sessions': len(samples), 'p50_ms': samples[49], 'p99_ms': samples[98],
                'samples_ms_sorted': samples,
                'connection_log_count': client_log.read_text().count('connected peer='),
                'selected_paths': sorted({line.split(' path=', 1)[1] for line in client_log.read_text().splitlines() if line.startswith('connected peer=') and ' path=' in line}),
                'scope': 'psql process start to exit, select 1; verified TLS/SCRAM; excludes podman exec; warm-up protocol checks precede samples'}

if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--binary', required=True)
    p.add_argument('--path', choices=['direct', 'default', 'datum'], required=True)
    p.add_argument('--output', required=True)
    args = p.parse_args()
    os.environ['PG_IROH_TRANSPORT_BINARY'] = str(Path(args.binary).resolve())
    lab = Benchmark('us-east-1' if args.path == 'datum' else None,
                    default_relay=args.path == 'default')
    try:
        result = lab.test()
        result.update(path=args.path, binary=args.binary,
                      binary_sha256=hashlib.sha256(Path(args.binary).read_bytes()).hexdigest())
        Path(args.output).write_text(json.dumps(result, indent=2) + '\n')
        print(json.dumps(result))
    finally:
        lab.cleanup()
