#!/usr/bin/env python3
"""Forwarder EMFILE regression; native verified TLS/SCRAM, disposable offline lab.

Adapted from test_fd_exhaustion.py; historical evidence is
read-only. Supply the tested helper and its explicit SHA-256; no implicit build.
"""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time
import traceback

import test_protocol as protocol

LIMIT = 32
IMAGE = 'sha256:b797151bbb4d745067c2b5ab07262d9e3a29965efe9d80ea22d8477fdfd5f6a6'


class RecoveryLab(protocol.Lab):
    def __init__(self):
        super().__init__(None)
        old = self.logs
        self.name = self.name.replace('pg-iroh-transport-', 'pg-iroh-fd-recovery-')
        self.logs = old.with_name(self.name)
        old.rename(self.logs)

    def helper_options(self):
        return ('--relay-urls', 'direct', '--max-connections', '64',
                '--max-pending-handshakes', '16', '--max-connections-per-peer', '64',
                '--max-streams', '64', '--max-streams-per-peer', '64',
                '--setup-timeout-ms', '2000', '--idle-timeout-ms', '20000',
                '--drain-timeout-ms', '2000', '--relay-timeout-ms', '2000',
                '--keepalive-interval-ms', '1000')

    def start(self, label, *args):
        if label != 'client':
            return super().start(label, *args)
        args = self.configured_args(args)
        path = self.logs / 'client.log'
        with path.open('wb') as out:
            child = subprocess.Popen([protocol.PODMAN, 'exec', self.name, 'sh', '-ec',
                'echo $$ > /tmp/client.pid; ulimit -n 32; exec "$@"', label, *args],
                stdout=out, stderr=subprocess.STDOUT)
        self.children.append(child)
        return child, path

    def snapshot(self):
        pid = self.inside('cat', '/tmp/client.pid').stdout.decode().strip()
        limits = self.inside('cat', f'/proc/{pid}/limits').stdout.decode()
        assert re.search(r'Max open files\s+32\s+32\s+files', limits), limits
        fds = self.inside('ls', '-1', f'/proc/{pid}/fd').stdout.splitlines()
        return dict(pid=int(pid), fd_count=len(fds), limits=limits)

    def session(self, label):
        path = self.logs / (label + '.log')
        with path.open('wb') as out:
            child = subprocess.Popen([protocol.PODMAN, 'exec', '-i', self.name, *self.psql()],
                stdin=subprocess.PIPE, stdout=out, stderr=subprocess.STDOUT)
        self.children.append(child)
        return child, path

    def query(self, session, sql, seconds=10):
        child, path = session
        before = len(path.read_bytes())
        child.stdin.write((sql + ';\n').encode())
        child.stdin.flush()
        self.wait_for(lambda: len(path.read_bytes()) > before or child.poll() is not None,
                      seconds=seconds)
        return path.read_text()[before:].strip()

    def close(self, session):
        child, _ = session
        if not child.stdin.closed:
            child.stdin.close()
        child.wait(timeout=8)

    def pressure(self, phase, client, client_log):
        sessions = []
        attempts = []
        start = time.monotonic()
        baseline = self.snapshot()
        for n in range(40):
            before = self.snapshot()
            session = self.session(f'{phase}-{n}')
            sessions.append(session)
            started = time.monotonic()
            text = self.query(session, 'select pg_backend_pid(), inet_client_addr(), ssl '
                              'from pg_stat_ssl where pid=pg_backend_pid()')
            elapsed = time.monotonic() - started
            success = text.endswith('|127.0.0.2|t') and session[0].poll() is None
            attempts.append(dict(before=before, output=text, success=success, elapsed_seconds=elapsed))
            assert elapsed <= 10, attempts[-1]
            if not success:
                self.close(session)
                break
        else:
            raise AssertionError('bounded workload did not reach EMFILE')
        assert sessions[0][0].poll() is None
        assert client.poll() is None
        self.wait_for(lambda: 'os error 24' in client_log.read_text(), client, seconds=3)
        assert 'client_overload' not in client_log.read_text()
        at_failure = self.snapshot()
        assert at_failure['pid'] == baseline['pid']
        assert at_failure['fd_count'] == LIMIT, at_failure
        return sessions, dict(baseline=baseline, attempts=attempts, at_failure=at_failure,
                              elapsed_seconds=time.monotonic() - start)

    def fault_tests(self, keys, server, server_log, client, client_log):
        record = {}
        try:
            sessions, record['recovery_pressure'] = self.pressure('recover', client, client_log)
            survivor = sessions[0]
            original_pid = int(survivor[1].read_text().split('|')[0])
            # Query a tunneled backend during exhaustion, not the independent admin.
            assert self.query(survivor, 'select pg_backend_pid(), 41') == f'{original_pid}|41'
            before = client_log.read_text().count('client_accept_retry')
            time.sleep(6)
            log = client_log.read_text()
            assert log.count('client_accept_retry') - before <= 2, log
            assert client.poll() is None
            for session in sessions[1:]:
                self.close(session)
            self.wait_for(lambda: self.sql("select count(*) from pg_stat_activity where client_addr='127.0.0.2'") == '1', seconds=15)
            assert self.query(survivor, 'select pg_backend_pid(), 43') == f'{original_pid}|43'
            fresh = self.inside(*self.psql('-c', 'select 42, inet_client_addr(), ssl '
                               'from pg_stat_ssl where pid=pg_backend_pid()'), timeout=10)
            assert fresh.stdout.strip() == b'42|127.0.0.2|t'
            self.wait_for(lambda: 'client_accept_recovered' in client_log.read_text(), client)
            summary = re.findall(r'client_accept_recovered failures=(\d+)', client_log.read_text())
            episodes = [int(value) for value in summary]
            failures = sum(episodes)
            elapsed = record['recovery_pressure']['elapsed_seconds'] + 6
            assert 5 <= failures <= 6 + int(elapsed) + 3, (failures, elapsed)
            after = self.snapshot()
            assert after['pid'] == record['recovery_pressure']['baseline']['pid']
            record.update(surviving_backend_pid=original_pid, same_backend_during_pressure=f'{original_pid}|41',
                          same_backend_after_release=f'{original_pid}|43', fresh_sql=fresh.stdout.decode().strip(),
                          after_recovery=after, recovery_failures=failures, recovery_episodes=episodes, helper_restart=False)
            self.close(survivor)
            self.wait_for(lambda: self.sql("select count(*) from pg_stat_activity where client_addr='127.0.0.2'") == '0')
            # A new outage after recovery must reset first-error logging/backoff.
            old_count = client_log.read_text().count('client_accept_retry')
            shutdown_sessions, record['shutdown_pressure'] = self.pressure('shutdown', client, client_log)
            assert client_log.read_text().count('client_accept_retry') > old_count
            last = client_log.read_text().count('client_accept_retry')
            self.wait_for(lambda: client_log.read_text().count('client_accept_retry') > last, client, seconds=6)
            started = time.monotonic()
            self.signal('client', 'TERM')
            code = client.wait(timeout=3)
            elapsed = time.monotonic() - started
            assert code in (-15, 143), code
            record['sigterm_during_backoff'] = dict(exit=code, seconds=elapsed,
                claim='bounded process termination only; existing signal behavior')
            for session in shutdown_sessions:
                self.close(session)
            return record
        finally:
            (self.logs / 'fd-recovery-result.json').write_text(json.dumps(record, indent=2) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', required=True, type=Path)
    parser.add_argument('--binary-sha256', required=True)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--lock-held', action='store_true', help='caller holds whole build/runtime flock')
    args = parser.parse_args()
    assert __debug__, 'assertions must be enabled'
    assert hashlib.sha256(args.binary.read_bytes()).hexdigest() == args.binary_sha256
    protocol.PODMAN = 'podman'
    os.environ.update(PG_IROH_TRANSPORT_BINARY=str(args.binary.resolve()), PG_IROH_TRANSPORT_IMAGE=IMAGE)
    root = Path(__file__).resolve().parents[2]
    fixture = RecoveryLab()
    print(fixture.logs, flush=True)
    lock = None
    if not args.lock_held:
        lock = open('/tmp/pg-iroh-heavy-build.lock', 'w')
        fcntl.flock(lock, fcntl.LOCK_EX)
    try:
        result = fixture.test()
        args.output.write_text(json.dumps(dict(
            checkout_commit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
            binary_sha256=args.binary_sha256, image=IMAGE, raw_logs=str(fixture.logs.relative_to(root)),
            source_hashes={str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest() for p in
                           (Path(__file__).resolve(), root/'test/transport/test_protocol.py',
                            *[root / path for path in subprocess.check_output(
                                ['git', 'ls-files', 'transport'], text=True).splitlines()])},
            result=result), indent=2) + '\n')
    except Exception:
        (fixture.logs / 'failure.txt').write_text(traceback.format_exc())
        raise
    finally:
        fixture.cleanup()
        if lock:
            lock.close()
    print(args.output, flush=True)


if __name__ == '__main__':
    main()
