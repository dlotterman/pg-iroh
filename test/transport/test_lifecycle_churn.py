#!/usr/bin/env python3
"""Bounded direct SQL lifecycle churn, retaining a stateful peer throughout.

No builds, public relay traffic or host pressure. Supply an immutable helper and
hash. The whole fixture takes the shared build/runtime lock; only its uniquely
named unpublished container is removed. Exact permit/registry checks live in the
companion Rust tests; /proc snapshots here measure OS FDs/RSS, not Tokio tasks.
"""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import secrets
import signal
import shlex
import subprocess
import time
import traceback

import test_protocol as protocol

IMAGE = 'sha256:b797151bbb4d745067c2b5ab07262d9e3a29965efe9d80ea22d8477fdfd5f6a6'
ROUNDS = 12
BOUND = 5


class Session:
    def __init__(self, lab, label, port=None, shell=False):
        self.lab = lab
        self.shell = shell
        self.log = lab.logs / (label + '.stdout')
        self.err = lab.logs / (label + '.stderr')
        args = ['sh', '-e'] if shell else lab.psql(port=port) if port else ['psql', '-XAtqw', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres']
        with self.log.open('wb') as out, self.err.open('wb') as err:
            self.p = subprocess.Popen([protocol.PODMAN, 'exec', '-i', lab.name, *args],
                                      stdin=subprocess.PIPE, stdout=out, stderr=err)
        lab.children.append(self.p)

    def query(self, sql, seconds=BOUND):
        began = time.monotonic()
        marker = 'done_' + secrets.token_hex(12)
        offset = self.log.stat().st_size
        suffix = f"printf '%s\\n' {marker}\n" if self.shell else '\\echo ' + marker + '\n'
        self.p.stdin.write((sql + ';\n' + suffix).encode())
        self.p.stdin.flush()
        while True:
            text = self.log.read_text()[offset:]
            elapsed = time.monotonic() - began
            if elapsed >= seconds:
                raise TimeoutError(f'SQL exceeded {seconds}s: {self.log}')
            if marker + '\n' in text:
                return text.split(marker + '\n')[0].strip()
            if self.p.poll() is not None:
                raise AssertionError(f'SQL disconnected: {self.err.read_text()}')
            time.sleep(.01)

    def close(self):
        if not self.p.stdin.closed:
            try:
                self.p.stdin.close()
            except BrokenPipeError:
                pass
        self.p.wait(timeout=BOUND)


class ChurnLab(protocol.Lab):
    def __init__(self, binary):
        super().__init__(None)
        self.binary = binary
        old = self.logs
        self.name = self.name.replace('pg-iroh-transport-', 'pg-iroh-churn116-')
        self.logs = old.with_name(self.name)
        old.rename(self.logs)
        self.sessions = []
        self.result = {'rounds': [], 'bounds': {'rounds': ROUNDS, 'query_and_cleanup_seconds': BOUND,
                                              'whole_fixture_seconds': 600, 'fd_slack': 2}}

    def run(self, *args, **kwargs):
        kwargs.setdefault('timeout', 10)
        return super().run(*args, **kwargs)

    def helper_options(self):
        return ('--relay-urls', 'direct', '--max-connections', '2',
                '--max-pending-handshakes', '2', '--max-connections-per-peer', '1',
                '--max-streams', '2', '--max-streams-per-peer', '1',
                '--setup-timeout-ms', '2000', '--idle-timeout-ms', '20000',
                '--drain-timeout-ms', '2000', '--relay-timeout-ms', '2000',
                '--keepalive-interval-ms', '1000')

    def configured_args(self, args):
        if protocol.BIN in args and args[args.index(protocol.BIN)+1] in ('serve-file', 'forward'):
            return (*args, *self.helper_options())
        return args

    def wait(self, condition, seconds=BOUND):
        started = time.monotonic()
        while True:
            result = condition()
            elapsed = time.monotonic() - started
            if elapsed >= seconds:
                raise TimeoutError(f'condition exceeded {seconds}s')
            if result:
                return elapsed
            time.sleep(.02)

    def session(self, label, port=None, shell=False):
        item = Session(self, label, port, shell=shell)
        self.sessions.append(item)
        return item

    def write_policy(self, text):
        self.inside('sh', '-ec', 'cat > /tmp/peers.next; chmod 644 /tmp/peers.next; mv /tmp/peers.next /tmp/peers', input=text.encode())

    def publish(self, text, success=True):
        pattern = 'policy_reload ' + ('success' if success else 'failed')
        before = self.server_log.read_text().count(pattern)
        started = time.monotonic()
        self.control.query("printf '%s' " + shlex.quote(text) +
                           ' > /tmp/peers.next; chmod 644 /tmp/peers.next; '
                           'mv /tmp/peers.next /tmp/peers; kill -HUP "$(cat /tmp/server.pid)"')
        self.wait(lambda: self.server_log.read_text().count(pattern) == before + 1,
                  seconds=max(.001, BOUND - (time.monotonic()-started)))
        assert time.monotonic()-started < BOUND

    def snapshot(self):
        raw = self.inside('sh', '-ec', '''for label in server a b; do
pid=$(cat /tmp/$label.pid)
printf '%s %s ' "$label" "$pid"
find /proc/$pid/fd -mindepth 1 -maxdepth 1 | wc -l
awk '/^VmRSS:/ {print $2}' /proc/$pid/status
awk '{print $22}' /proc/$pid/stat
done''').stdout.decode().splitlines()
        return {raw[i].split()[0]: {'pid': int(raw[i].split()[1]), 'fds': int(raw[i].split()[2]),
                                    'rss_kib': int(raw[i+1]), 'start_ticks': int(raw[i+2])}
                for i in range(0, len(raw), 3)}

    def setup(self):
        self.run(protocol.PODMAN, 'run', '-d', '--name', self.name, '--network=none',
                 '-v', f'{self.binary}:{protocol.BIN}:ro', '-e', 'LANG=C',
                 '-e', f'POSTGRES_PASSWORD={protocol.PASSWORD}',
                 '-e', 'POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256', IMAGE,
                 'sh', '-ec', '''mkdir -p /tmp/transport
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 2 -subj /CN=iroh-test.local -addext subjectAltName=IP:127.0.0.1 -keyout /tmp/transport/key.pem -out /tmp/transport/cert.pem
chown postgres:postgres /tmp/transport/key.pem; chmod 600 /tmp/transport/key.pem
exec docker-entrypoint.sh postgres -c listen_addresses=127.0.0.1 -c ssl=on -c ssl_cert_file=/tmp/transport/cert.pem -c ssl_key_file=/tmp/transport/key.pem -c client_connection_check_interval=200ms''')
        self.wait_for(lambda: self.inside('cat', '/proc/1/comm', check=False).stdout == b'postgres\n', seconds=60)
        self.wait_for(lambda: self.inside('pg_isready', '-q', '-U', 'postgres', check=False).returncode == 0)
        self.keys = {p: self.inside(protocol.BIN, 'keygen', f'/tmp/{p}.key').stdout.decode().strip() for p in ('server', 'a', 'b')}
        self.inside('sh', '-ec', 'cat > "$PGDATA/pg_hba.conf"', input=b'local all all trust\nhostssl all all 127.0.0.0/8 scram-sha-256\nhost all all 0.0.0.0/0 reject\n')
        self.sql('select pg_reload_conf()')
        self.only_b = f"{self.keys['b']} 127.0.0.4\n"
        self.write_policy(self.only_b)
        self.server, self.server_log = self.start('server', protocol.BIN, 'serve-file', '/tmp/server.key', protocol.UDP, '/tmp/peers', '127.0.0.1:5432', '127.0.0.9')
        self.wait(lambda: 'server_ready' in self.server_log.read_text())
        for label, port in [('a', '6432'), ('b', '6435')]:
            child, log = self.start(label, protocol.BIN, 'forward', f'/tmp/{label}.key', f'127.0.0.1:{port}', self.keys['server'], protocol.UDP)
            self.wait(lambda: 'client_ready' in log.read_text())
        self.control = self.session('control', shell=True)
        assert self.control.query('echo control-ready') == 'control-ready'
        self.admin = self.session('admin')
        self.admin.query('CREATE TABLE churn_marker(n int); SET statement_timeout=2000')
        self.b = self.session('survivor-b', '6435')
        self.b.query('CREATE TEMP TABLE retained(n int); INSERT INTO retained VALUES(41); BEGIN; INSERT INTO retained VALUES(42)')
        self.identity_sql = "SELECT pg_backend_pid(),backend_start,txid_current(),(SELECT sum(n) FROM retained),inet_client_addr(),ssl FROM pg_stat_activity JOIN pg_stat_ssl USING(pid) WHERE pid=pg_backend_pid()"
        self.b_identity = self.b.query(self.identity_sql)
        assert self.b_identity.endswith('|83|127.0.0.4|t'), self.b_identity
        self.result['survivor_identity'] = self.b_identity
        self.result['postgres_version'] = self.admin.query('SHOW server_version')

    def a_count(self):
        return self.admin.query("SELECT count(*) FROM pg_stat_activity WHERE client_addr IN ('127.0.0.2','127.0.0.3')")

    def churn(self):
        self.setup()
        # Warm one complete A lifecycle before fixing the OS-resource baseline.
        policy = lambda ip: self.only_b + f"{self.keys['a']} {ip}\n"
        self.publish(policy('127.0.0.2'))
        warm = self.session('warm-a', '6432')
        assert warm.query('SELECT 42') == '42'
        warm.close()
        self.publish(self.only_b)
        self.wait(lambda: self.a_count() == '0')
        baseline = self.snapshot()
        self.result['baseline'] = baseline
        for cycle in range(ROUNDS):
            record = {'cycle': cycle, 'mode': 'remove-readd' if cycle % 2 == 0 else 'source-remap'}
            self.result['rounds'].append(record)
            self.publish(policy('127.0.0.2'))
            # SQL authentication failure exercises a completed tunnel setup with
            # backend rejection, distinct from the Rust streamless deadline case.
            bad = self.inside(*self.psql('-c', 'SELECT 1', password='incorrect-fixture-password'), check=False, timeout=BOUND)
            assert bad.returncode != 0 and b'password authentication failed' in bad.stderr
            self.wait(lambda: self.a_count() == '0')
            a = self.session(f'a-{cycle}', '6432')
            old_pid = int(a.query(f'BEGIN; INSERT INTO churn_marker VALUES({cycle}); SELECT pg_backend_pid()'))
            assert a.query('SELECT inet_client_addr(),ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()') == '127.0.0.2|t'
            if cycle % 3 == 0:
                self.publish('malformed endpoint\n', success=False)
                assert a.query('SELECT pg_backend_pid()') == str(old_pid)
                assert self.b.query(self.identity_sql) == self.b_identity
                record['invalid_replacement_retained'] = True
            began = time.monotonic()
            if cycle % 2 == 0:
                self.publish(self.only_b)
                # Re-add before waiting for SQL/process cleanup: old authorization
                # must remain invalid despite the now-valid same peer identity.
                self.publish(policy('127.0.0.2'))
                target = '127.0.0.2'
            else:
                target = '127.0.0.3'
                self.publish(policy(target))
            self.wait(lambda: self.admin.query(f'SELECT count(*) FROM pg_stat_activity WHERE pid={old_pid}') == '0',
                      seconds=max(.001, BOUND-(time.monotonic()-began)))
            record['retirement_seconds'] = time.monotonic()-began
            assert record['retirement_seconds'] < BOUND
            try:
                a.query('SELECT 1')
            except (AssertionError, BrokenPipeError):
                pass
            else:
                raise AssertionError('old SQL session survived policy invalidation')
            a.close()
            assert self.admin.query('SELECT count(*) FROM churn_marker') == '0'
            fresh = self.session(f'fresh-{cycle}', '6432')
            result = fresh.query('SELECT pg_backend_pid(),inet_client_addr(),ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()')
            new_pid = int(result.split('|')[0])
            assert new_pid != old_pid and result.endswith(f'|{target}|t'), result
            record.update(old_backend=old_pid, new_backend=new_pid, new_source=target)
            fresh.close()
            self.publish(self.only_b)
            self.wait(lambda: self.a_count() == '0')
            assert self.b.query(self.identity_sql) == self.b_identity
            snap = self.snapshot()
            for label, values in snap.items():
                assert values['pid'] == baseline[label]['pid'] and values['start_ticks'] == baseline[label]['start_ticks']
                assert values['fds'] <= baseline[label]['fds']+2, (cycle, baseline, snap)
            record['quiescent_resources'] = snap
            print(json.dumps(record), flush=True)
        self.b.query('COMMIT')
        assert self.b.query('SELECT sum(n) FROM retained') == '83'
        self.b.close()
        self.wait(lambda: self.admin.query("SELECT count(*) FROM pg_stat_activity WHERE client_addr IN ('127.0.0.2','127.0.0.3','127.0.0.4')") == '0')
        self.result['final_marker_count'] = self.admin.query('SELECT count(*) FROM churn_marker')
        assert self.result['final_marker_count'] == '0'
        self.result['survivor_committed'] = True
        self.admin.close()
        self.control.close()
        self.result['passed'] = True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--sha256', required=True)
    args = parser.parse_args()
    assert __debug__, 'requires assertions'
    assert hashlib.sha256(args.binary.read_bytes()).hexdigest() == args.sha256
    protocol.PODMAN = 'podman'
    with open('/tmp/pg-iroh-heavy-build.lock', 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        whole_started = time.monotonic()
        lab = ChurnLab(args.binary.resolve())
        print(lab.logs, flush=True)
        lab.result.update(binary_sha256=args.sha256, image=IMAGE,
                          fixture_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                          base_fixture_sha256=hashlib.sha256(Path(protocol.__file__).read_bytes()).hexdigest())
        def expired(_signum, _frame):
            raise TimeoutError("whole fixture exceeded 590s; 10s reserved for cleanup")
        signal.signal(signal.SIGALRM, expired)
        signal.alarm(590)
        try:
            lab.churn()
        except BaseException:
            (lab.logs/'failure.txt').write_text(traceback.format_exc())
            raise
        finally:
            signal.alarm(0)
            (lab.logs/'result.json').write_text(json.dumps(lab.result, indent=2)+'\n')
            lab.cleanup()
            # Do not infer successful cleanup from merely requesting rm.
            gone = subprocess.run([protocol.PODMAN, 'container', 'exists', lab.name], timeout=BOUND)
            assert gone.returncode == 1
            whole_seconds = time.monotonic() - whole_started
            assert whole_seconds < 600, 'whole fixture including cleanup exceeded 600s'
            (lab.logs/'cleanup.json').write_text(json.dumps({'container_absent': True, 'whole_seconds': whole_seconds})+'\n')


if __name__ == '__main__':
    main()
