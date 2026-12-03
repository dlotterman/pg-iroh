#!/usr/bin/env python3
"""Owned namespace native loss runner and independent namespace watchdog."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import uuid


def command(args, **kw):
    try:
        return subprocess.run(args, check=True, capture_output=True, timeout=30 if args[:3] == ['podman', 'rm', '--force'] else 8, **kw)
    except subprocess.CalledProcessError as error:
        sys.stderr.buffer.write(error.stdout + error.stderr)
        raise


def watchdog(root, expected, host):
    root = Path(root)
    events = []
    def event(kind, **fields):
        events.append(dict(event=kind, monotonic_ns=time.monotonic_ns(), **fields))
        (root / 'watchdog.json').write_text(json.dumps(events, indent=2) + '\n')
    actual = os.readlink('/proc/self/ns/net')
    assert actual == expected and actual != host
    rule = ['OUTPUT', '-d', '127.0.0.1/32', '-p', 'udp', '--dport', '7432',
            '-j', 'DROP']
    def ipt(*args):
        return command(['/usr/sbin/iptables', '-w', '1', *args]).stdout.decode()
    event('namespace', actual=actual, host=host, uid=os.getuid(), rule=rule)
    # Prove write capability before starting native endpoints.
    ipt('-I', *rule)
    ipt('-D', *rule)
    event('capability_pass')
    (root / 'watchdog-ready').touch()
    limit = time.monotonic() + 45
    while not (root / 'native-ready').exists():
        assert time.monotonic() < limit, 'native setup deadline'
        time.sleep(.02)
    start = time.monotonic_ns()
    event('insert_start')
    installed = False
    try:
        ipt('-I', *rule)
        installed = True
        event('insert_complete')
        (root / 'drop-ready').write_text(str(time.monotonic_ns()))
        # Removal starts at 32s, leaving 3s within the 35s insertion-to-removal budget.
        while time.monotonic_ns() < start + 31_000_000_000:
            time.sleep(.02)
        event('counters', output=ipt('-nvxL', 'OUTPUT'))
        while time.monotonic_ns() < start + 32_000_000_000:
            time.sleep(.02)
    finally:
        if installed:
            ipt('-D', *rule)
            end = time.monotonic_ns()
            probe = subprocess.run(['/usr/sbin/iptables', '-C', *rule], capture_output=True, timeout=2)
            event('remove_complete', elapsed_seconds=(end-start)/1e9,
                  bound_met=end-start <= 35_000_000_000, exact_rule_absent=probe.returncode == 1,
                  chains=ipt('-nvxL', 'OUTPUT'))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--binary', type=Path)
    p.add_argument('--results', type=Path)
    p.add_argument('--watchdog', nargs=3)
    a = p.parse_args()
    if a.watchdog:
        return watchdog(*a.watchdog)
    root = a.results.resolve()
    root.mkdir(parents=True, exist_ok=False)
    binary = a.binary.resolve(strict=True)
    script = Path(__file__).resolve()
    name = 'pg-iroh-native-loss-' + uuid.uuid4().hex[:12]
    evidence = dict(name=name, host_netns=os.readlink('/proc/self/ns/net'),
                    binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                    runtime_bound_seconds=110, impairment_bound_seconds=35)
    def waitfile(filename, seconds, process=None):
        deadline = time.monotonic()+seconds
        while not (root / filename).exists():
            assert time.monotonic() < deadline, filename + ' deadline'
            assert process is None or process.poll() is None, filename + ' process exited'
            time.sleep(.05)
    with open('/tmp/pg-iroh-heavy-build.lock', 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        start = time.monotonic_ns()
        proc = guard = None
        try:
            hosts = []
            for line in Path('/etc/hosts').read_text().splitlines():
                fields = line.split()
                if len(fields)>1 and fields[1]=='relay.example.test':
                    hosts = ['--add-host', 'relay.example.test:'+fields[0]]
            image = 'docker.io/library/rust:1.91.1-slim-bookworm'
            command(['podman', 'run', '-d', '--name', name, '--network=slirp4netns', *hosts,
                     '-v', f'{binary}:/native:ro', '-v', f'{root}:/evidence',
                     '--entrypoint', '/bin/sh', image, '-c', 'sleep 100'])
            inspect = json.loads(command(['podman', 'inspect', name]).stdout)[0]
            evidence['image_id'] = inspect['Image']
            pid = str(inspect['State']['Pid'])
            netns = os.readlink('/proc/'+pid+'/ns/net')
            assert netns != evidence['host_netns']
            evidence.update(container_pid=pid, container_netns=netns)
            with (root/'watchdog.log').open('wb') as log:
                guard = subprocess.Popen(['podman', 'unshare', 'nsenter', '-t', pid, '-n',
                    sys.executable, str(script), '--watchdog', str(root), netns, evidence['host_netns']],
                    stdout=log, stderr=subprocess.STDOUT)
            waitfile('watchdog-ready', 10, guard)
            with (root/'native.log').open('wb') as out, (root/'trace.log').open('wb') as trace:
                proc = subprocess.Popen(['podman', 'exec', name, '/native', '--loss'], stdout=out, stderr=trace)
                waitfile('drop-ready', 45, proc)
                proc.wait(timeout=38)
                guard.wait(timeout=8)
            evidence.update(native_exit=proc.returncode, watchdog_exit=guard.returncode)
            assert proc.returncode == guard.returncode == 0
            events = json.loads((root/'watchdog.json').read_text())
            removal = events[-1]
            assert removal['event']=='remove_complete' and removal['bound_met'] and removal['exact_rule_absent']
            counters = next(e['output'] for e in events if e['event'] == 'counters')
            dropped = [line.split() for line in counters.splitlines() if 'DROP' in line and 'dpt:7432' in line]
            assert len(dropped) == 1 and int(dropped[0][0]) > 0, counters
            evidence['dropped_packets'] = int(dropped[0][0])
            evidence['impairment_bound_met'] = True
            log = (root/'native.log').read_text()
            evidence['fresh_relay_reply'] = 'fresh_reply ' in log
            evidence['original_reply_exact'] = any('original_result ' in x and 'exact=true' in x for x in log.splitlines())
            evidence['observation_complete'] = 'observation_end ' in log
        except BaseException as error:
            evidence['error'] = repr(error)
            raise
        finally:
            # Never kill the namespace watchdog before its rule removal opportunity.
            if guard is not None and guard.poll() is None:
                try:
                    guard.wait(timeout=40)
                except subprocess.TimeoutExpired:
                    evidence['watchdog_wait_failed'] = True
            if proc is not None and proc.poll() is None:
                proc.kill()
                proc.wait(timeout=3)
            removed = command(['podman', 'rm', '--force', name])
            (root/'cleanup.log').write_bytes(removed.stdout+removed.stderr)
            evidence['container_absent'] = subprocess.run(['podman', 'container', 'exists', name]).returncode == 1
            evidence['elapsed_including_cleanup_seconds'] = (time.monotonic_ns()-start)/1e9
            evidence['runtime_bound_met'] = evidence['elapsed_including_cleanup_seconds'] <= 110
            (root/'result.json').write_text(json.dumps(evidence, indent=2)+'\n')
        assert evidence['container_absent'] and evidence['runtime_bound_met']


if __name__ == '__main__':
    main()
