#!/usr/bin/env python3
"""Live two-relay acceptance; existing binary, fixture-only selective egress loss."""
if not __debug__:
    raise SystemExit('This acceptance harness requires assertions; do not use python -O.')

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import time
from urllib.parse import urlsplit

from test_faults import Client
from test_protocol import Lab, BIN, PODMAN, PASSWORD, UDP

AUTO_BOUND = 60
OPERATOR_BOUND = 35


class FailoverLab(Lab):
    def __init__(self, args):
        super().__init__('us-west-1')
        self.binary = args.binary.resolve()
        self.relay = ','.join(args.relays)
        self.relays = args.relays
        self.image = args.image
        self.evidence = dict(source=args.binary_source, checkout=args.checkout,
            binary_sha256=hashlib.sha256(self.binary.read_bytes()).hexdigest(),
            relay_map=self.relays, automatic_bound_seconds=AUTO_BOUND,
            operator_bound_seconds=OPERATOR_BOUND, raw_logs=str(self.logs),
            outcome='incomplete', sql_replay=False, automatic_fresh_hint_available=False)

    def control(self, block=None):
        code = "import socket,sys; s=socket.socket(socket.AF_UNIX); s.settimeout(3); s.connect('/tmp/route.sock'); s.sendall(sys.argv[1].encode()+b'\\n'); print(s.recv(65536).decode())"
        return json.loads(self.inside('python3', '-c', code, json.dumps({'block': block})).stdout)

    def proxy_env(self):
        return ['env', *[x+'=http://127.0.0.1:6544' for x in
            ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy')],
            'NO_PROXY=', 'no_proxy=']

    def server(self, label):
        proc, log = self.start(label, *self.proxy_env(), BIN, 'serve', '/tmp/server.key',
            UDP, self.keys['allowed'], '127.0.0.1:5432', '127.0.0.2')
        self.wait_for(lambda: 'server_ready ' in log.read_text(), proc, seconds=25)
        ready = next(x for x in log.read_text().splitlines() if x.startswith('server_ready '))
        assert 'endpoint='+self.keys['server']+' ' in ready
        home = re.search(r' relay=(\S+)', ready)[1]
        assert home in self.relays
        return proc, log, home

    def forward(self, label, home, port):
        proc, log = self.start(label, BIN, 'forward', '/tmp/allowed.key',
            f'127.0.0.1:{port}', self.keys['server'], UDP, '--remote-relay', home)
        self.wait_for(lambda: 'client_ready ' in log.read_text(), proc, seconds=25)
        return proc, log

    def fresh_sql(self, port):
        return self.inside(*self.psql('-c', 'select inet_client_addr(), ssl from pg_stat_ssl where pid=pg_backend_pid()', port=str(port)), check=False)

    def setup(self):
        network = ['--network=slirp4netns']
        for line in Path('/etc/hosts').read_text().splitlines():
            fields = line.split()
            if len(fields) >= 2 and fields[1] == 'relay.example.test':
                network += ['--add-host', 'relay.example.test:'+fields[0]]
        self.run(PODMAN, 'run', '-d', '--name', self.name, *network,
            '-v', f'{self.binary}:{BIN}:ro', '-e', f'POSTGRES_PASSWORD={PASSWORD}',
            '-e', 'POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256', self.image,
            'sh', '-ec', '''
                mkdir -p -m 755 /tmp/transport
                openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 2 -subj /CN=iroh-test.local -addext subjectAltName=IP:127.0.0.1 -keyout /tmp/transport/key.pem -out /tmp/transport/cert.pem
                chown postgres:postgres /tmp/transport/key.pem
                chmod 600 /tmp/transport/key.pem
                exec docker-entrypoint.sh postgres -c listen_addresses=127.0.0.1 -c ssl=on -c ssl_cert_file=/tmp/transport/cert.pem -c ssl_key_file=/tmp/transport/key.pem -c client_connection_check_interval=200ms -c log_statement=all -c log_connections=receipt,authentication,authorization
            ''')
        self.evidence['image_id'] = self.run(PODMAN, 'inspect', '--format', '{{.Image}}', self.name).stdout.decode().strip()
        self.wait_for(lambda: self.inside('pg_isready', '-q', '-U', 'postgres', check=False).returncode == 0, seconds=60)
        self.keys = {role: self.inside(BIN, 'keygen', '/tmp/'+role+'.key').stdout.decode().strip() for role in ('server', 'allowed')}
        self.evidence['endpoint_id'] = self.keys['server']
        self.inside('sh', '-ec', 'cat > "$PGDATA/pg_hba.conf"', input=b'local all all trust\nhostssl all all 127.0.0.2/32 scram-sha-256\nhost all all 127.0.0.2/32 reject\nhost all all 127.0.0.0/8 trust\n')
        self.sql('select pg_reload_conf()')
        self.sql('create table failover_ops (token text); create sequence failover_attempt')
        gate_source = Path(__file__).with_name('relay_route_gate.py')
        self.run(PODMAN, 'cp', str(gate_source), self.name+':/tmp/route.py')
        upstream = urlsplit(os.environ['HTTP_PROXY'])
        assert upstream.scheme == 'http' and not upstream.username and not upstream.password
        allow = []
        for relay in self.relays:
            parsed = urlsplit(relay)
            assert parsed.scheme == 'https' and parsed.path == '/' and not parsed.username and not parsed.query and not parsed.fragment
            allow += ['--allow', f'{parsed.hostname}:{parsed.port or 443}']
        gate, log = self.start('route', 'python3', '/tmp/route.py', '--port', '6544',
            '--control', '/tmp/route.sock', '--upstream-host', upstream.hostname,
            '--upstream-port', str(upstream.port or 80), *allow)
        self.wait_for(lambda: '"ready"' in log.read_text(), gate)

    def experiment(self):
        self.setup()
        server, server_log, home = self.server('server')
        self.evidence['initial_home'] = home
        forward, forward_log = self.forward('client', home, 6432)
        baseline = self.fresh_sql(6432)
        assert baseline.returncode == 0 and baseline.stdout.strip() == b'127.0.0.2|t', baseline
        assert 'path=relay:'+home in forward_log.read_text(), forward_log.read_text()
        self.evidence['baseline_selected_paths'] = [x for x in forward_log.read_text().splitlines() if x.startswith('connected ')]
        tx = Client(self, 'active', 6432)
        try:
            tx.query("begin; select nextval('failover_attempt'); insert into failover_ops values ('active')")
            assert self.sql(f'select state from pg_stat_activity where pid={tx.pid}') == 'idle in transaction'
            parsed_home = urlsplit(home)
            target = f'{parsed_home.hostname}:{parsed_home.port or 443}'
            outage = self.control(target)
            self.evidence['outage'] = outage
            start = outage['ns'] / 1e9
            deadline = start + AUTO_BOUND
            tx.send('select 8675309', 'AFTER_LOSS')  # exactly once, no COMMIT
            # Observe current session and old startup hint for the entire declared interval.
            observations = []
            first_failure = None
            while time.monotonic() < deadline:
                result = self.fresh_sql(6432)
                if tx.proc.poll() is not None and first_failure is None:
                    first_failure = time.monotonic()-start
                observations.append(dict(seconds=time.monotonic()-start, exit=result.returncode,
                    stdout=result.stdout.decode(), stderr=result.stderr.decode()))
                time.sleep(min(2, max(0, deadline-time.monotonic())))
            self.evidence['automatic'] = dict(observations=observations,
                stale_hint_successes_within_bound=sum(x['exit'] == 0 and x['seconds'] <= AUTO_BOUND for x in observations),
                active_failure_observed_seconds=first_failure,
                active_query_delivered='AFTER_LOSS' in tx.path.read_text(),
                active_output=tx.path.read_text(), active_process_exit=tx.proc.poll(),
                backend_remaining=self.sql(f'select count(*) from pg_stat_activity where pid={tx.pid}'),
                rows=self.sql('select count(*) from failover_ops'),
                attempts=self.sql('select last_value from failover_attempt'),
                elapsed_seconds=time.monotonic()-start)
            self.evidence['automatic']['fresh_hint_limitation'] = 'Only startup endpoint_online/server_ready is published; no trusted live changed-home hint API.'
            # Freeze automatic result on disk before operator action.
            self.evidence['automatic_snapshot_ns'] = time.monotonic_ns()
            self.save()
            print('Automatic result preserved; beginning explicit restart + fresh startup hint', flush=True)
            self.evidence['operator_action_ns'] = time.monotonic_ns()
            tx.close()
            self.signal('client', 'TERM')
            forward.wait(timeout=10)
            self.signal('server', 'TERM')
            server.wait(timeout=10)
            operator_start = time.monotonic()
            server2, log2, home2 = self.server('server-restarted')
            self.evidence['operator_fresh_home'] = home2
            assert home2 != home, (home, home2)
            forward2, client2 = self.forward('client-fresh', home2, 6435)
            result = self.fresh_sql(6435)
            elapsed = time.monotonic()-operator_start
            self.evidence['operator'] = dict(elapsed_seconds=elapsed, exit=result.returncode,
                stdout=result.stdout.decode(), stderr=result.stderr.decode(),
                selected_paths=[x for x in client2.read_text().splitlines() if x.startswith('connected ')])
            assert elapsed <= OPERATOR_BOUND
            assert result.returncode == 0 and result.stdout.strip() == b'127.0.0.2|t'
            assert 'path=relay:'+home2 in client2.read_text()
            assert self.sql('select count(*) from failover_ops') == '0'
            assert self.sql('select last_value from failover_attempt') == '1'
            pglogs = self.run(PODMAN, 'logs', self.name)
            text = (pglogs.stdout+pglogs.stderr).decode()
            self.evidence['sql_log_counts'] = dict(
                insert_statements=sum('statement: insert into failover_ops values' in line for line in text.splitlines()),
                commit_statements=sum('statement: COMMIT' in line for line in text.splitlines()))
            assert self.evidence['sql_log_counts'] == dict(insert_statements=1, commit_statements=0)
            assert any(x.get('event') == 'rejected' for x in map(json.loads, (self.logs/'route.log').read_text().splitlines()))
            self.evidence['outcome'] = 'automatic acceptance incomplete; explicit restart with fresh trusted hint succeeded'
        finally:
            tx.close()

    def save(self):
        (self.logs/'results.json').write_text(json.dumps(self.evidence, indent=2)+'\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--binary-source', required=True)
    parser.add_argument('--checkout', required=True)
    parser.add_argument('--image', default='localhost/pg-iroh-57-tools:2589ffa')
    parser.add_argument('--relays', nargs=2, default=[f'https://iroh-relay.{region}.datumconnect.net/' for region in ('us-west-1', 'us-east-1')])
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit('assertions required')
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda signum, _: signal.default_int_handler(signum, None))
    lab = FailoverLab(args)
    print('Raw logs: '+str(lab.logs), flush=True)
    try:
        lab.experiment()
    except BaseException as error:
        lab.evidence['error'] = repr(error)
        raise
    finally:
        try:
            logs = lab.run(PODMAN, 'logs', lab.name, check=False)
            (lab.logs/'postgres.log').write_bytes(logs.stdout+logs.stderr)
            text = (logs.stdout+logs.stderr).decode()
            lab.evidence['sql_log_counts'] = dict(
                insert_statements=sum('statement: insert into failover_ops values' in line for line in text.splitlines()),
                commit_statements=sum('statement: COMMIT' in line for line in text.splitlines()))
            lab.save()
        finally:
            lab.cleanup()
