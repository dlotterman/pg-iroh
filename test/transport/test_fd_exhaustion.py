#!/usr/bin/env python3
"""Real per-helper EMFILE characterization; disposable offline labs only."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time
import traceback

from test_protocol import Lab, BIN, UDP
SOURCE = '4f74419876c2ace3bf53cbf6c3894461a4bb7b64'
BINARY_SHA256 = '6d629f786e8a3224be6621c8e00decdb2f9ed2b23c84011a68d9fd538daca48f'
IMAGE = 'sha256:b797151bbb4d745067c2b5ab07262d9e3a29965efe9d80ea22d8477fdfd5f6a6'

LIMIT = 32
MAX_SESSIONS = 40
ATTEMPT_SECONDS = 10


class FdLab(Lab):
    def __init__(self, target):
        super().__init__(None)
        self.target = target
        old_logs = self.logs
        self.name = self.name.replace('pg-iroh-transport-', 'pg-iroh-fd-')
        self.logs = old_logs.with_name(self.name)
        old_logs.rename(self.logs)

    def helper_options(self):
        return ('--relay-urls', 'direct', '--max-connections', '64',
                '--max-pending-handshakes', '16', '--max-connections-per-peer', '64',
                '--max-streams', '64', '--max-streams-per-peer', '64',
                '--setup-timeout-ms', '2000', '--idle-timeout-ms', '20000',
                '--drain-timeout-ms', '2000', '--relay-timeout-ms', '2000',
                '--keepalive-interval-ms', '1000')

    def start(self, label, *args):
        if label == self.target or label == self.target + '-restarted':
            # Only this new shell and its exec'd helper inherit the lower limit.
            # configured_args must run before BIN is nested in the wrapper.
            args = self.configured_args(args)
            return self.start_limited(label, args)
        return super().start(label, *args)

    def start_limited(self, label, args):
        # Lab.start would append helper flags a second time; pass BIN via $@.
        import test_protocol
        logfile = self.logs / (label + '.log')
        with logfile.open('wb') as out:
            process = subprocess.Popen([test_protocol.PODMAN, 'exec', self.name,
                'sh', '-ec', 'echo $$ > "$1"; shift; ulimit -n 32; exec "$@"',
                label, '/tmp/' + label + '.pid', *args], stdout=out, stderr=subprocess.STDOUT)
        self.children.append(process)
        return process, logfile

    def snapshot(self, label):
        pid = self.inside('cat', '/tmp/' + label + '.pid').stdout.decode().strip()
        limits = self.inside('cat', '/proc/' + pid + '/limits', check=False)
        if limits.returncode:
            return dict(pid=int(pid), exited=True)
        fds = self.inside('ls', '-1', '/proc/' + pid + '/fd').stdout.splitlines()
        return dict(pid=int(pid), fd_count=len(fds), limits=limits.stdout.decode())

    def fault_tests(self, keys, server, server_log, client, client_log):
        import test_protocol
        direct = subprocess.Popen([test_protocol.PODMAN, 'exec', '-i', self.name,
            'psql', '-XAtqw', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres'],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.children.append(direct)
        def direct_query(sql):
            import select
            direct.stdin.write(sql + ';\n')
            direct.stdin.flush()
            assert select.select([direct.stdout], [], [], 5)[0], 'direct query deadline'
            return direct.stdout.readline().strip()
        direct_pid = direct_query('select pg_backend_pid()')
        sessions = []
        target, target_log = (server, server_log) if self.target == 'server' else (client, client_log)
        result = dict(target=self.target, limit=LIMIT, max_sessions=MAX_SESSIONS,
                      attempt_deadline_seconds=ATTEMPT_SECONDS, direct_pid=int(direct_pid),
                      baseline=self.snapshot(self.target), attempts=[])
        (self.logs / 'fd-result.json').write_text(json.dumps(result, indent=2) + '\n')
        try:
            for n in range(MAX_SESSIONS):
                before = self.snapshot(self.target)
                label = 'fd-session-' + str(n)
                # Native interactive psql stays idle with its TLS socket open.
                path = self.logs / (label + '.log')
                with path.open('wb') as out:
                    p = subprocess.Popen([test_protocol.PODMAN, 'exec', '-i', self.name,
                        *self.psql()], stdin=subprocess.PIPE, stdout=out, stderr=subprocess.STDOUT)
                self.children.append(p)
                sessions.append(p)
                started = time.monotonic()
                p.stdin.write(b'select pg_backend_pid(), inet_client_addr(), ssl from pg_stat_ssl where pid=pg_backend_pid();\n')
                p.stdin.flush()
                deadline = started + ATTEMPT_SECONDS
                while not path.read_text().strip() and p.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.05)
                elapsed = time.monotonic() - started
                text = path.read_text().strip()
                success = text.endswith('|127.0.0.2|t') and p.poll() is None
                result['attempts'].append(dict(index=n, before=before, elapsed_seconds=elapsed,
                                                success=success, output=text, exit=p.poll()))
                assert elapsed <= ATTEMPT_SECONDS, result['attempts'][-1]
                assert direct_query('select pg_backend_pid()') == direct_pid
                if not success:
                    p.stdin.close()
                    p.wait(timeout=5)
                    break
            else:
                raise AssertionError('bounded workload did not exhaust descriptors')
            self.wait_for(lambda: 'os error 24' in target_log.read_text(), seconds=3)
            assert 'overload' not in target_log.read_text(), target_log.read_text()
            result.update(exhaustion_log=target_log.read_text(), at_failure=self.snapshot(self.target),
                          successful_sessions=sum(x['success'] for x in result['attempts']),
                          direct_survived_exhaustion=True)
            # Close only our idle SQL clients and observe backend release.
            for p in sessions:
                if not p.stdin.closed:
                    p.stdin.close()
                p.wait(timeout=8)
            self.wait_for(lambda: self.sql("select count(*) from pg_stat_activity where client_addr='127.0.0.2'") == '0', seconds=15)
            result['after_release'] = self.snapshot(self.target)
            # Record a bounded fresh attempt before deciding whether to restart.
            fresh = self.inside(*self.psql('-c', 'select 42'), check=False, timeout=10)
            result['without_restart'] = dict(exit=fresh.returncode, stdout=fresh.stdout.decode(), stderr=fresh.stderr.decode())
            if fresh.returncode:
                assert target.poll() is not None, 'live helper failed recovery; investigate before widening scope'
                result['restart_required'] = True
                if self.target == 'client':
                    target, recovery_log = self.start('client-restarted', BIN, 'forward', '/tmp/allowed.key',
                        '127.0.0.1:6432', keys['server'], UDP)
                    ready = 'client_ready'
                else:
                    target, recovery_log = self.start('server-restarted', BIN, 'serve', '/tmp/server.key', UDP,
                        keys['allowed'], '127.0.0.1:5432', '127.0.0.2')
                    ready = 'server_ready'
                self.wait_for(lambda: ready in recovery_log.read_text(), target)
            else:
                result['restart_required'] = False
            recovery = self.inside(*self.psql('-c', 'select 42, inet_client_addr(), ssl from pg_stat_ssl where pid=pg_backend_pid()'), timeout=10)
            assert recovery.stdout.strip() == b'42|127.0.0.2|t'
            assert direct_query('select pg_backend_pid()') == direct_pid
            assert direct_query('select 43') == '43'
            result.update(recovery_sql=recovery.stdout.decode().strip(), direct_survived_recovery=True,
                          final_tunnel_backends=int(self.sql("select count(*) from pg_stat_activity where client_addr='127.0.0.2'")))
            assert result['final_tunnel_backends'] == 0
            return result
        finally:
            (self.logs / 'fd-result.json').write_text(json.dumps(result, indent=2) + '\n')
            direct.stdin.close()
            direct.wait(timeout=5)


def main():
    if not __debug__:
        raise SystemExit('Python assertions must be enabled')
    root = Path(__file__).resolve().parents[2]
    binary = Path('/tmp/pg-iroh-live-relay39-target/debug/pg-iroh')
    assert hashlib.sha256(binary.read_bytes()).hexdigest() == BINARY_SHA256
    subprocess.run(['git', 'diff', '--exit-code', SOURCE, '--', 'transport'], cwd=root, check=True)
    os.environ.update(PG_IROH_TRANSPORT_BINARY=str(binary), PG_IROH_TRANSPORT_IMAGE=IMAGE)
    import test_protocol
    test_protocol.PODMAN = 'podman'
    records = []
    with open('/tmp/pg-iroh-heavy-build.lock', 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        for target in ('server', 'client'):
            fixture = FdLab(target)
            print(target, fixture.logs, flush=True)
            try:
                result = fixture.test()
                result['raw_logs'] = str(fixture.logs.relative_to(root))
                records.append(result)
            except Exception:
                (fixture.logs / 'failure.txt').write_text(traceback.format_exc())
                raise
            finally:
                fixture.cleanup()
    record = dict(source_commit=SOURCE, checkout_commit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
                  binary_sha256=BINARY_SHA256, image=IMAGE,
                  source_hashes={str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest() for p in
                    (Path(__file__).resolve(), root/'test/transport/test_protocol.py')}, cases=records)
    output = Path(os.environ.get('PG_IROH_FD_RESULTS', '/tmp/pg-iroh-fd-exhaustion.json'))
    output.write_text(json.dumps(record, indent=2) + '\n')
    print(output, flush=True)


if __name__ == '__main__':
    main()
