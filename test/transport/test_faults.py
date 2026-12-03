#!/usr/bin/env python3
"""Deterministic failure boundaries; serial, disposable test namespace only."""
import argparse
import hashlib
import json
import os
import signal
from pathlib import Path
import subprocess
import sys
import time
import uuid
from urllib.parse import urlsplit

from test_protocol import Lab, BIN, UDP, PODMAN, TRANSPORT

sys.path.insert(0, str(TRANSPORT.parent))
from test_lifecycle import Session


class Client:
    def __init__(self, lab, name, port):
        self.lab, self.name = lab, name
        self.path = lab.logs / (name + '.sql.log')
        self.output = self.path.open('wb')
        self.proc = subprocess.Popen([PODMAN, 'exec', '-i', lab.name,
            *lab.psql(port=str(port))], stdin=subprocess.PIPE,
            stdout=self.output, stderr=subprocess.STDOUT)
        lab.children.append(self.proc)
        self.counter = 0
        self.query("set application_name='" + name + "'; set log_statement='all'")
        self.pid = self.query('select pg_backend_pid()').strip().splitlines()[-1]

    def send(self, sql, marker):
        ns = time.monotonic_ns()
        self.proc.stdin.write((sql + ';\n\\echo ' + marker + '\n').encode())
        self.proc.stdin.flush()
        return ns

    def query(self, sql):
        self.counter += 1
        marker = f'barrier_{self.name}_{self.counter}'
        before = len(self.path.read_bytes())
        self.send(sql, marker)
        self.lab.wait_for(lambda: marker in self.path.read_text(), self.proc, seconds=15)
        return self.path.read_text()[before:].split(marker)[0].strip()

    def failed(self, timeout=35):
        self.proc.stdin.close()
        code = self.proc.wait(timeout=timeout)
        assert code in (1, 2), self.path.read_text()
        return dict(exit=code, output=self.path.read_text())

    def close(self):
        if self.proc.poll() is None:
            try:
                self.proc.stdin.close()
                self.proc.wait(timeout=5)
            except (BrokenPipeError, subprocess.TimeoutExpired):
                self.proc.kill()
                self.proc.wait(timeout=5)
        self.output.close()


class FaultLab(Lab):
    def control(self, label, command):
        code = "import socket,sys; s=socket.socket(socket.AF_UNIX); s.settimeout(3); s.connect(sys.argv[1]); s.sendall(sys.argv[2].encode()); print(s.recv(65536).decode())"
        return json.loads(self.inside('python3', '-c', code,
                          '/tmp/'+label+'.sock', command).stdout)

    def gate(self, label, port, host, upstream):
        process, log = self.start(label, 'python3', '/tmp/fault_gate.py',
            '--port', str(port), '--upstream-host', host,
            '--upstream-port', str(upstream), '--control', '/tmp/'+label+'.sock')
        self.wait_for(lambda: '"ready"' in log.read_text(), process)
        return process, log

    def fault_tests(self, keys, server, server_log, client, client_log):
        self.run(PODMAN, 'cp', str(TRANSPORT/'fault_gate.py'), self.name+':/tmp/fault_gate.py')
        self.sql('create table fault_ops (token text); create sequence fault_attempt')
        direct = Session(self.name)
        clients = []
        evidence = dict(raw_logs=str(self.logs), cases={}, base_commit='5f2216c863ac1ad52241ddf0bbf26edc88e778ab')
        def alive():
            assert direct.query('select pg_backend_pid()') == direct.pid
        def gone(pid):
            self.wait_for(lambda: self.sql(f'select count(*) from pg_stat_activity where pid={int(pid)}') == '0', seconds=45)
        def begin(name, port):
            tx = Client(self, name, port)
            clients.append(tx)
            assert tx.query('select inet_client_addr(), ssl from pg_stat_ssl where pid=pg_backend_pid()') == '127.0.0.2|t'
            tx.query(f"begin; select nextval('fault_attempt'); insert into fault_ops values ('{name}')")
            assert self.sql(f"select state from pg_stat_activity where pid={int(tx.pid)}") == 'idle in transaction'
            return tx
        try:
            self.gate('response', 6543, '127.0.0.1', 6432)
            for committed in (False, True):
                name = ('committed_unacknowledged' if committed else 'before_commit') + '_' + uuid.uuid4().hex
                self.control('response', 'restore')
                dials_before = server_log.read_text().count('backend_dial ')
                tx = begin(name, 6543)
                assert self.sql(f"select count(*) from fault_ops where token='{name}'") == '0'
                start = time.monotonic_ns()
                hold = send = status = None
                if committed:
                    hold = self.control('response', 'hold')
                    assert hold['held']
                    initial = [x for x in hold['snapshot'] if not x['closed']]
                    assert len(initial) == 1
                    send = tx.send('COMMIT', 'COMMIT_SUCCESS_OBSERVED')
                    assert hold['ns'] < send
                    self.wait_for(lambda: self.sql(f"select count(*) from fault_ops where token='{name}'") == '1', seconds=15)
                    def held_reply():
                        s = self.control('response', 'status')
                        x = s['snapshot'][-1]
                        return s if x['received'][1] > x['delivered'][1] else None
                    status = self.wait_for(held_reply, seconds=10)
                    x = status['snapshot'][-1]
                    assert x['delivered'][1] == initial[0]['delivered'][1]
                    assert 0 < x['queued'][1] <= 65536
                    assert 'COMMIT_SUCCESS_OBSERVED' not in tx.path.read_text()
                sever = self.control('response', 'sever')
                if not committed:
                    tx.send('select 1', 'AFTER_SEVER')
                failure = tx.failed()
                client_failure_ns = time.monotonic_ns()
                assert 'COMMIT_SUCCESS_OBSERVED' not in failure['output']
                gone(tx.pid)
                backend_gone_ns = time.monotonic_ns()
                alive()
                self.control('response', 'restore')
                fresh = self.inside(*self.psql('-c', f"select count(*) from fault_ops where token='{name}'"))
                assert fresh.stdout.strip() == (b'1' if committed else b'0')
                assert self.sql('select last_value from fault_attempt') == ('2' if committed else '1')
                dials = server_log.read_text().count('backend_dial ') - dials_before
                assert dials == 2, dials
                evidence['cases'][name] = dict(backend_dials=dials, hold=hold, commit_send_ns=send, held_reply=status,
                    sever=sever, client=failure, client_failure_seconds=(client_failure_ns-sever['ns'])/1e9,
                    backend_release_seconds=(backend_gone_ns-sever['ns'])/1e9, elapsed_seconds=(time.monotonic_ns()-start)/1e9,
                    backend_pid=tx.pid, direct_pid=direct.pid, rows=int(fresh.stdout), attempts=int(self.sql('select last_value from fault_attempt')))
            if self.relay:
                # Reuse the key only after its original endpoint has stopped.
                # Concurrent registrations of one identity can confound relay loss.
                self.signal('client', 'TERM')
                client.wait(timeout=10)
                evidence['original_forwarder_stopped_before_identity_reuse'] = True
                evidence['relay'] = self.relay_faults(keys, direct, begin, gone, alive)
            expected = 'relay:'+self.relay if self.relay else 'ip:'+UDP
            paths = [line.split(' path=',1)[1] for line in client_log.read_text().splitlines() if line.startswith('connected ')]
            assert paths and set(paths) == {expected}, paths
            evidence['deadlines_seconds'] = dict(gate_control=3, client_query_barrier=15, commit_visible=15, held_reply=10, transaction_client_exit=35, relay_client_exit=40, backend_gone=45, restored_authentication=35)
            evidence.update(path=expected, selected_paths=len(paths),
                relay_mode='default' if self.default_relay else 'custom' if self.relay else 'direct',
                default_map=sorted(self.default_map), advertised_homes=self.home_relays,
                client_connection_check_interval=self.sql('show client_connection_check_interval'),
                idle_in_transaction_session_timeout=self.sql('show idle_in_transaction_session_timeout'),
                image=self.run(PODMAN,'inspect','--format','{{.Image}}',self.name).stdout.decode().strip(),
                binary_sha256=self.inside('sha256sum',BIN).stdout.decode().split()[0])
            pglogs = self.run(PODMAN,'logs',self.name)
            (self.logs/'postgres.log').write_bytes(pglogs.stdout+pglogs.stderr)
            logs_text = (pglogs.stdout+pglogs.stderr).decode()
            for name, case in evidence['cases'].items():
                inserts = [line for line in logs_text.splitlines() if "statement: insert into fault_ops values ('"+name+"');" in line]
                commits = [line for line in logs_text.splitlines() if '['+case['backend_pid']+'] LOG:  statement: COMMIT;' in line]
                assert len(inserts) == 1
                assert len(commits) == (1 if case['commit_send_ns'] is not None else 0)
                case.update(insert_statements=inserts, commit_statements=commits)
            sources = {name: TRANSPORT / name for name in ('fault_gate.py', 'test_faults.py', 'test_protocol.py')}
            sources['transport/src/main.rs'] = TRANSPORT.parent.parent / 'transport/src/main.rs'
            evidence['source_sha256'] = {name: hashlib.sha256(path.read_bytes()).hexdigest()
                                         for name, path in sources.items()}
            return evidence
        finally:
            for tx in clients:
                tx.close()
            direct.close()

    def relay_faults(self, keys, direct, begin, gone, alive):
        upstream = urlsplit(os.environ['HTTP_PROXY'])
        assert upstream.scheme == 'http' and not upstream.username and not upstream.password
        gate, log = self.gate('egress', 6544, upstream.hostname, upstream.port or 80)
        env = ['env']
        for key in ('HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','http_proxy','https_proxy','all_proxy'):
            env.append(key+'=http://127.0.0.1:6544')
        env += ['NO_PROXY=', 'no_proxy=']
        forward, forward_log = self.start('gated-relay', *env, BIN, 'forward', '/tmp/allowed.key',
            '127.0.0.1:6435', keys['server'], UDP)
        self.wait_for(lambda: 'client_ready' in forward_log.read_text(), forward, gate, seconds=35)
        cases = {}
        for mode in ('idle', 'copy'):
            name = 'relay_'+mode+'_'+uuid.uuid4().hex
            tx = begin(name, 6435)
            progress = None
            if mode == 'copy':
                # Cross PostgreSQL's multi-insert byte batch and libpq buffering.
                # Require observed progress; do not infer delivery from stdin writes.
                payload = (b'x'*128+b'\n')*1024
                tx.proc.stdin.write(b'copy fault_ops from stdin;\n'+payload)
                tx.proc.stdin.flush()
                progress = self.wait_for(lambda: value if (value := self.sql(f"select bytes_processed || ':' || tuples_processed from pg_stat_progress_copy where pid={int(tx.pid)} and tuples_processed > 0")) else None, seconds=10)
                self.wait_for(lambda: self.sql(f"select state || ':' || wait_event || ':' || query from pg_stat_activity where pid={int(tx.pid)}").startswith('active:ClientRead:copy fault_ops'), seconds=10)
            expected = 'path=relay:'+self.relay
            assert expected in forward_log.read_text()
            headers = [json.loads(line) for line in log.read_text().splitlines() if '"proxy_header"' in line]
            target = urlsplit(self.home_relays[keys['server']] if self.default_relay else self.relay)
            authority = f'{target.hostname}:{target.port or 443}'
            assert any(x['side']==0 and x['first_line'].startswith('CONNECT '+authority+' ') for x in headers), headers
            assert any(x['side']==1 and '200' in x['first_line'] for x in headers), headers
            before = self.control('egress','status')
            assert any(not x['closed'] and min(x['delivered']) > 0 for x in before['snapshot'])
            activity = self.sql(f"select state || ':' || wait_event || ':' || query from pg_stat_activity where pid={int(tx.pid)}")
            if mode == 'idle':
                assert activity.startswith('idle in transaction:ClientRead:'), activity
            else:
                assert activity.startswith('active:ClientRead:copy fault_ops'), activity
            connected_before = forward_log.read_text().count('connected peer=')
            close_before = forward_log.read_text().count('client connection ended:')
            rejected_before = log.read_text().count('rejected_during_outage')
            outage = self.control('egress','outage')
            assert outage['outage'] and all(x['closed'] for x in outage['snapshot'])
            start = outage['ns']/1e9
            # Idle psql waits for stdin; provoke a read on the broken session.
            if mode == 'idle':
                tx.send('select 1', 'OUTAGE_SUCCESS')
            else:
                tx.proc.stdin.write(b'\\.\nselect 1;\n')
                tx.proc.stdin.flush()
            failure = tx.failed(timeout=40)
            client_failure_seconds = time.monotonic()-start
            gone(tx.pid)
            backend_release_seconds = time.monotonic()-start
            alive()
            assert self.sql(f"select count(*) from fault_ops where token='{name}'") == '0'
            self.wait_for(lambda: log.read_text().count('rejected_during_outage') > rejected_before, forward, gate, seconds=15)
            close_reasons = [line for line in forward_log.read_text().splitlines() if line.startswith('client connection ended:')][close_before:]
            assert any('timed out' in line for line in close_reasons)
            failure_seconds = time.monotonic()-start
            restored = self.control('egress','restore')
            self.wait_for(lambda: self.inside(*self.psql('-c','select 1',port='6435'),check=False).returncode==0, forward,gate,seconds=35)
            assert forward_log.read_text().count('connected peer=') > connected_before
            assert expected in forward_log.read_text()
            cases[mode] = dict(copy_progress=progress, copy_payload_bytes=len(payload) if mode == 'copy' else 0,
                activity_at_outage=activity, before=before,outage=outage,restore=restored,client=failure,
                client_failure_seconds=client_failure_seconds, backend_release_seconds=backend_release_seconds,
                close_reasons=close_reasons, failure_seconds=failure_seconds, recovery_total_seconds=time.monotonic()-start,backend_pid=tx.pid,direct_pid=direct.pid,
                rollback=True,fresh_verified_tls_scram=True)
        assert self.sql('select count(*) from fault_ops') == '1'
        assert self.sql('select last_value from fault_attempt') == '4'
        cases['forward_log'] = str(forward_log)
        cases['gate_log'] = str(log)
        return cases


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('assertions required')
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda signum, _: signal.default_int_handler(signum, None))
    p = argparse.ArgumentParser(description=__doc__)
    relay_args = p.add_mutually_exclusive_group()
    relay_args.add_argument('--default-relay', action='store_true')
    relay_args.add_argument('--datum-relay', choices=['us-west-1'])
    args = p.parse_args()
    os.environ.setdefault('PG_IROH_TRANSPORT_IMAGE', 'localhost/pg-iroh-faults:pg18')
    lab = FaultLab(args.datum_relay, default_relay=args.default_relay)
    print('Raw logs: '+str(lab.logs), flush=True)
    try:
        result = lab.test()
        (lab.logs/'results.json').write_text(json.dumps(result,indent=2)+'\n')
        print(json.dumps(result,indent=2))
    finally:
        lab.cleanup()
