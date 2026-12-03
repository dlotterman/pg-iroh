#!/usr/bin/env python3
"""Bounded measurement of a fresh packaged test fixture; never attaches to services."""
import argparse
import importlib.util
import json
import math
import shlex
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('fixture', ROOT / 'test/package/smoke.py')
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)

# Read identity before and after resources to reject PID reuse during a scrape.
PROC = r'''for p in /proc/[0-9]*; do
 [ "$(readlink "$p/exe" 2>/dev/null)" = /usr/lib/postgresql/18/bin/pg-iroh ] || continue
 cmd=$(tr '\000' ' ' < "$p/cmdline")
 case "$cmd" in *supervised-v3*) role=server;; *' forward '*) role=client;; *) continue;; esac
 [ "$role" = "$wanted" ] || continue
 before=$(cat "$p/stat") || exit 1
 rss=$(awk '/^VmRSS:/ {print $2}' "$p/status")
 fd=$(ls -1 "$p/fd" | wc -l)
 after=$(cat "$p/stat") || exit 1
 # stat comm for this executable has no spaces; field 22 is starttime.
 start=$(echo "$before" | awk '{print $22}')
 [ "$start" = "$(echo "$after" | awk '{print $22}')" ] || exit 1
 [ -n "$rss" ] && [ "$fd" -gt 0 ] || exit 1
 printf '%s %s %s %s %s\n' "$role" "${p##*/}" "$start" "$rss" "$fd"
done'''


def percentile(values, q):
    return values[max(0, math.ceil(len(values) * q) - 1)]


def measure(args, inside, sql, evidence):
    out = args.output
    stop = threading.Event()
    failures = []
    began = time.monotonic()
    conn = ('host=demo.local hostaddr=127.0.0.1 port=15432 dbname=postgres user=postgres '
            'sslmode=verify-full sslrootcert=/run/demo/cert.pem channel_binding=require connect_timeout=5')
    # Password is inherited from the private fixture via its SQL closure, never written.
    # Local socket sets a temporary pgbench role password-free by supplying a pgpass
    # file inside this disposable container from its POSTGRES_PASSWORD environment.
    inside('sh', '-ec', 'umask 077; printf "demo.local:15432:postgres:postgres:%s\\n" "$POSTGRES_PASSWORD" > /run/demo/pgpass')
    evidence['helper_sha256'] = inside('sha256sum', fixture.BIN).stdout.decode().split()[0]
    evidence['helper_version'] = inside(fixture.BIN, '--version').stdout.decode().strip()
    command = ['env', 'PGPASSFILE=/run/demo/pgpass', 'pgbench', '-n', '-c', str(args.clients), '-j', '1', '-R', str(args.rate)]
    inside('sh', '-ec', 'printf "SELECT 1;\\n" > /run/demo/soak.sql')
    def sampler():
        with (out / 'resources.jsonl').open('w') as stream:
            while not stop.is_set():
                try:
                    rows = inside('sh', '-ec', 'wanted=client\n' + PROC + '\nsu postgres -s /bin/sh -c ' + shlex.quote('wanted=server\n' + PROC)).stdout.decode().splitlines()
                    samples = []
                    for row in rows:
                        role, pid, generation, rss, fd = row.split()
                        samples.append(dict(role=role, pid=int(pid), start_ticks=int(generation), rss_kib=int(rss), fd=int(fd)))
                    if sorted(s['role'] for s in samples) != ['client', 'server']:
                        raise RuntimeError('missing or ambiguous helper process measurements')
                    stream.write(json.dumps(dict(elapsed_s=time.monotonic()-began, helpers=samples))+'\n')
                    stream.flush()
                except Exception as error:
                    failures.append(str(error))
                    return
                stop.wait(args.sample_seconds)
    worker = threading.Thread(target=sampler)
    worker.start()
    try:
        with (out / 'traffic.jsonl').open('w') as traffic:
            remaining = args.duration
            batch = 0
            while remaining:
                seconds = min(args.window, remaining)
                prefix = f'/run/demo/soak-{batch}'
                # Raw per-transaction logs retain successful latencies and failed attempts.
                result = inside(*command, '-T', str(seconds), '-l', '--log-prefix', prefix,
                                '-f', '/run/demo/soak.sql', conn, check=False)
                (out / f'pgbench-{batch}.txt').write_bytes(result.stdout + result.stderr)
                raw = inside('sh', '-ec', 'cat "$1".*', 'sh', prefix).stdout.decode()
                (out / f'pgbench-{batch}.log').write_text(raw)
                latencies = []
                errors = 0
                for line in raw.splitlines():
                    fields = line.split()
                    if len(fields) < 6:
                        raise RuntimeError('malformed pgbench transaction measurement')
                    if fields[2] == 'failed':
                        errors += 1
                    else:
                        latencies.append(float(fields[2])/1000)
                if result.returncode or not latencies:
                    raise RuntimeError('pgbench failed or completed latency measurements missing')
                latencies.sort()
                row = dict(elapsed_s=time.monotonic()-began, window_requested_s=seconds,
                           completed=len(latencies), errors=errors,
                           latency_ms={str(q): percentile(latencies, q/100) for q in (50, 95, 99)})
                traffic.write(json.dumps(row)+'\n')
                traffic.flush()
                if failures:
                    raise RuntimeError('; '.join(failures))
                remaining -= seconds
                batch += 1
    finally:
        stop.set()
        worker.join()
    if failures or not (out / 'resources.jsonl').stat().st_size:
        raise RuntimeError('resource measurements missing: ' + '; '.join(failures))
    evidence['soak'] = dict(duration_requested_s=args.duration, elapsed_s=time.monotonic()-began,
                            clients=args.clients, rate=args.rate, output=str(out.resolve()), workload='SELECT 1',
                            process_identity='exe + role + PID + /proc starttime ticks',
                            percentile='nearest rank, completed transactions, per window')
    (out / 'metadata.json').write_text(json.dumps(evidence, indent=2)+'\n')


def main():
    if not __debug__:
        raise SystemExit('Run without python -O: fixture checks require assertions')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--disposable-image', required=True, help='explicit existing packaged test image; no build/pull')
    parser.add_argument('--duration', type=int, required=True)
    parser.add_argument('--window', type=int, default=30)
    parser.add_argument('--sample-seconds', type=float, default=5)
    parser.add_argument('--rate', type=int, default=100, help='target transactions/second across all clients')
    parser.add_argument('--clients', type=int, default=2)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--direct', action='store_true', required=True, help='offline direct path only in this measurement slice')
    args = parser.parse_args()
    if min(args.duration, args.window, args.clients, args.sample_seconds, args.rate) <= 0 or not math.isfinite(args.sample_seconds) or args.window > 30:
        parser.error('positive values required; window must be <=30 seconds (fixture exec deadline)')
    fixture.IMAGE = args.disposable_image
    args.output.mkdir(parents=True, exist_ok=False)
    fixture.RESULT = args.output / 'fixture.json'
    fixture.run_case('direct', lambda inside, sql, evidence: measure(args, inside, sql, evidence))


if __name__ == '__main__':
    main()
