#!/usr/bin/env python3
"""Fail-closed cgroup-v2 helper launcher, NOT a memory acceptance result.

Default is a read-only capability probe. Runtime needs an already delegated
parent with memory enabled; this program never enables a parent controller.
It launches one verified native helper, never PostgreSQL or a container runtime.
"""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
import uuid

MAX_BYTES = 128 * 1024 * 1024
SOURCE = 'a95a2dad7cfd52c1f036ce28abbc403534d30624'
BINARY_SHA256 = '22b74863e52c097c161d4264dbe7652d774d1a5ee01d3db91d088dffef74c2f6'


def read(path):
    try:
        return path.read_text().strip()
    except OSError as error:
        return {'error': str(error)}


def probe(parent):
    parent = parent.resolve()
    fields = {name: read(parent / name) for name in (
        'cgroup.controllers', 'cgroup.subtree_control', 'cgroup.procs',
        'memory.max', 'memory.swap.max', 'memory.events')}
    # A regular directory with matching filenames must not pass as a cgroup.
    mounts = Path('/proc/self/mountinfo').read_text().splitlines()
    cgroup_mount = any(' - cgroup2 ' in line and
                       (str(parent) == line.split()[4] or
                        str(parent).startswith(line.split()[4].rstrip('/') + '/'))
                       for line in mounts)
    reasons = []
    if not cgroup_mount:
        reasons.append('parent is not on a cgroup-v2 mount')
    if not os.access(parent, os.W_OK):
        reasons.append('parent directory is not writable by this user')
    if 'memory' not in str(fields['cgroup.subtree_control']).split():
        reasons.append('memory controller is not enabled for children; no parent mutation attempted')
    return dict(parent=str(parent), uid=os.getuid(), self_cgroup=read(Path('/proc/self/cgroup')),
                fields=fields, ready=not reasons, blockers=reasons)


def counters(path):
    return {key: int(value) for key, value in
            (line.split() for line in path.read_text().splitlines())}


def run(args, result):
    binary = Path(args.helper[0]).resolve()
    if len(args.helper) < 2 or args.helper[1] not in ('serve', 'forward'):
        raise ValueError('only a native standalone serve/forward helper is permitted')
    if hashlib.sha256(binary.read_bytes()).hexdigest() != BINARY_SHA256:
        raise ValueError('helper hash differs from pinned helper')
    root = Path(__file__).resolve().parents[2]
    subprocess.run(['git', 'diff', '--exit-code', SOURCE, '--', 'transport'],
                   cwd=root, check=True, timeout=10)
    baseline_path = Path(args.baseline)
    baseline = json.loads(baseline_path.read_text())
    peak = baseline['memory_peak_bytes']
    if baseline['binary_sha256'] != BINARY_SHA256 or type(peak) is not int or peak <= 0:
        raise ValueError('baseline requires measured positive memory_peak_bytes and matching binary_sha256')
    # Headroom is fixed in advance, never reduced to force an OOM result.
    ceiling = max(32 * 1024 * 1024, ((peak * 5 + 3) // 4 + 4095) // 4096 * 4096)
    if ceiling > MAX_BYTES:
        raise ValueError('measured baseline exceeds the 128 MiB test ceiling; abort')
    result.update(binary_sha256=BINARY_SHA256, baseline=baseline,
                  baseline_sha256=hashlib.sha256(baseline_path.read_bytes()).hexdigest(),
                  ceiling_bytes=ceiling, helper_command=[str(binary), *args.helper[1:]])
    scope = args.parent.resolve() / ('pg-iroh-memory-' + uuid.uuid4().hex)
    child = None
    started = time.monotonic()
    def interrupted(signum, frame):
        raise RuntimeError(f'launcher interrupted by signal {signum}')
    old_handlers = {sig: signal.signal(sig, interrupted) for sig in (signal.SIGTERM, signal.SIGINT)}
    scope.mkdir()  # Only a new owned child, never an existing group.
    try:
        if not (scope / 'cgroup.kill').exists():
            raise RuntimeError('cgroup.kill unavailable; bounded owned-group cleanup required')
        (scope / 'memory.max').write_text(str(ceiling))
        (scope / 'memory.swap.max').write_text('0')
        if (scope / 'memory.max').read_text().strip() != str(ceiling) or (scope / 'memory.swap.max').read_text().strip() != '0':
            raise RuntimeError('ceiling readback failed')
        before = counters(scope / 'memory.events')
        result.update(scope=str(scope), events_before=before, enforcement_readback={
            name: read(scope / name) for name in ('memory.max', 'memory.swap.max')})
        def enter():
            # No helper instruction runs until membership succeeds. A failed
            # pre-exec raises in Popen instead of falling back outside the limit.
            (scope / 'cgroup.procs').write_text(str(os.getpid()))
        with Path(args.log).open('xb') as log:
            child = subprocess.Popen([str(binary), *args.helper[1:]], preexec_fn=enter,
                                     stdout=log, stderr=subprocess.STDOUT,
                                     start_new_session=True)
            result['helper_pid'] = child.pid
            result['parent_cgroup_during_helper'] = read(Path('/proc/self/cgroup'))
            # Workload orchestration is external and MUST obey the acceptance
            # runbook. The launcher supplies a 90s absolute helper lifetime.
            try:
                result['helper_exit'] = child.wait(timeout=90)
            except subprocess.TimeoutExpired:
                result['stopped_by_launcher_deadline'] = True
    finally:
        # Kill only the unique group created above, including owned descendants.
        if (scope / 'cgroup.kill').exists():
            (scope / 'cgroup.kill').write_text('1')
        if child is not None:
            child.wait(timeout=5)
        end = time.monotonic() + 10
        while (scope / 'cgroup.procs').read_text().strip() and time.monotonic() < end:
            time.sleep(0.05)
        if (scope / 'cgroup.procs').read_text().strip():
            raise RuntimeError('owned group cleanup deadline exceeded')
        result['events_after'] = counters(scope / 'memory.events')
        result['memory_peak_bytes'] = read(scope / 'memory.peak')
        result['elapsed_seconds_including_cleanup'] = time.monotonic() - started
        if 'events_before' in result:
            result['events_delta'] = {k: v - result['events_before'].get(k, 0)
                                      for k, v in result['events_after'].items()}
        scope.rmdir()
        result['scope_removed'] = True
        for sig, handler in old_handlers.items():
            signal.signal(sig, handler)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--parent', type=Path, default=Path('/sys/fs/cgroup'))
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--baseline', help='Measured small-load cgroup peak JSON; never a guess')
    parser.add_argument('--log', help='New helper log path (exclusive create)')
    parser.add_argument('--run', action='store_true', help='Launch exactly one helper only if the gate passes')
    parser.add_argument('helper', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if args.helper[:1] == ['--']:
        args.helper = args.helper[1:]
    result = dict(capability=probe(args.parent), runtime_attempted=False,
                  acceptance='NOT RUN', source_baseline=SOURCE)
    status = 77
    try:
        if args.run and result['capability']['ready']:
            if not args.baseline or not args.log or not args.helper:
                raise ValueError('--run requires --baseline, --log, and -- /absolute/helper serve|forward ...')
            # Nonblocking lock: never wait indefinitely or run alongside builds.
            with open('/tmp/pg-iroh-heavy-build.lock', 'a') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                result['runtime_attempted'] = True
                run(args, result)
                status = 0
        elif args.run:
            result['runtime_refused'] = True
    except Exception as error:
        result['error'] = f'{type(error).__name__}: {error}'
        status = 1
    finally:
        args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2))
    return status


if __name__ == '__main__':
    sys.exit(main())
