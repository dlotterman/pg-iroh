#!/usr/bin/env python3
"""Bounded native psql CancelRequest admission characterization (offline only).

Reuse the TLS/SCRAM protocol fixture; no PostgreSQL packet construction or TLS
inspection. Exit success means the expected characterization was reproduced,
not that cancellation has reserved capacity.
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time

from test_protocol import Lab, BIN

SOURCE = '4f74419876c2ace3bf53cbf6c3894461a4bb7b64'
BINARY_SHA256 = '6d629f786e8a3224be6621c8e00decdb2f9ed2b23c84011a68d9fd538daca48f'
IMAGE = 'sha256:b797151bbb4d745067c2b5ab07262d9e3a29965efe9d80ea22d8477fdfd5f6a6'
CASES = ('spare', 'local_full', 'global_stream_full', 'peer_credit_full')


class Saturation(Lab):
    def __init__(self, case):
        super().__init__(None)
        self.case = case

    def configured_args(self, args):
        if BIN not in args or args[args.index(BIN) + 1] not in ('serve', 'forward'):
            return args
        server = args[args.index(BIN) + 1] == 'serve'
        local = 2 if self.case == 'local_full' and not server else 8
        streams = 2 if self.case == 'global_stream_full' and server else 8
        peer = 2 if self.case == 'peer_credit_full' and server else 8
        return (*args, '--relay-urls', 'direct', '--max-connections', str(local),
                '--max-pending-handshakes', '8', '--max-connections-per-peer', '8',
                '--max-streams', str(streams), '--max-streams-per-peer', str(peer),
                '--setup-timeout-ms', '2000', '--idle-timeout-ms', '20000',
                '--drain-timeout-ms', '2000', '--relay-timeout-ms', '2000',
                '--keepalive-interval-ms', '1000')

    def active(self, marker):
        return self.sql("select pid from pg_stat_activity where state='active' "
                        f"and query like '/* {marker} */%' and wait_event='PgSleep'")

    def fault_tests(self, keys, server, server_log, client, client_log):
        def dials():
            return [line for line in server_log.read_text().splitlines()
                    if line.startswith('backend_dial peer=' + keys['allowed'] + ' ')]

        # Both ordinary sessions are held at observable pg_stat_activity barriers.
        unrelated, unrelated_log = self.start('unrelated', *self.psql(
            '-v', 'VERBOSITY=verbose', '-c', '/* unrelated */ select pg_sleep(60)'))
        unrelated_pid = self.wait_for(lambda: self.active('unrelated'), unrelated)
        target, target_log = self.start('target', *self.psql(
            '-v', 'VERBOSITY=verbose', '-c', "set statement_timeout='8s'", '-c',
            '/* saturation target */ select pg_sleep(60)'))
        target_pid = self.wait_for(lambda: self.active('saturation target'), target)
        baseline = len(dials())
        started = time.monotonic()
        self.signal('target', 'INT')  # psql/libpq's own native cancel connection
        # Bound the native attempt independently of PostgreSQL's cleanup timeout.
        deadline = started + 3
        while target.poll() is None and time.monotonic() < deadline:
            time.sleep(0.05)
        completed = target.poll() is not None
        observed = time.monotonic()
        within = completed and observed <= deadline
        at_deadline = self.active('saturation target') == target_pid
        extra_at_deadline = len(dials()) - baseline
        unrelated_survived = self.active('unrelated') == unrelated_pid and unrelated.poll() is None
        target.wait(timeout=12)
        elapsed = time.monotonic() - started
        text = target_log.read_text()
        states = re.findall(r'ERROR:\s+([0-9A-Z]{5}):', text)
        user_cancel = 'canceling statement due to user request' in text
        timeout = 'canceling statement due to statement timeout' in text
        result = dict(case=self.case, target_pid=int(target_pid), unrelated_pid=int(unrelated_pid),
                      cancel_deadline_seconds=3, statement_timeout_guard_seconds=8,
                      completed_within_cancel_deadline=within,
                      completion_observed_seconds=round(observed - started, 6) if completed else None,
                      deadline_observation_seconds=round(observed - started, 6),
                      target_active_at_deadline=at_deadline,
                      native_user_cancellation=user_cancel, statement_timeout_observed=timeout,
                      target_sqlstates=states, target_message=text.strip(), target_exit=target.returncode,
                      elapsed_seconds=round(elapsed, 3), extra_backend_dials_at_deadline=extra_at_deadline,
                      extra_backend_dials_until_target_exit=len(dials()) - baseline,
                      unrelated_session_survived=unrelated_survived)
        assert unrelated_survived, result
        assert states == ['57014'], result
        if self.case == 'spare':
            assert within and user_cancel and not timeout and extra_at_deadline == 1, result
        else:
            assert not within and at_deadline and not user_cancel and timeout, result
            assert extra_at_deadline == 0, result
        # Release the other session through the independent local observer. This
        # cleanup cancel is deliberately excluded from native cancel evidence.
        assert self.sql(f'select pg_cancel_backend({unrelated_pid})') == 't'
        unrelated.wait(timeout=5)
        self.wait_for(lambda: self.sql("select count(*) from pg_stat_activity "
                                     "where client_addr='127.0.0.2'") == '0')
        result['all_tunnel_backends_released_before_recovery'] = True
        assert self.inside(*self.psql('-c', 'select 42')).stdout.strip() == b'42'
        recovered, recovered_log = self.start('recovered-cancel', *self.psql(
            '-v', 'VERBOSITY=verbose', '-c', '/* recovered */ select pg_sleep(60)'))
        self.wait_for(lambda: self.active('recovered'), recovered)
        recovery_baseline = len(dials())
        self.signal('recovered-cancel', 'INT')
        recovered.wait(timeout=5)
        recovered_text = recovered_log.read_text()
        assert '57014' in recovered_text and 'canceling statement due to user request' in recovered_text
        assert len(dials()) - recovery_baseline == 1
        self.wait_for(lambda: self.sql("select count(*) from pg_stat_activity "
                                     "where client_addr='127.0.0.2'") == '0')
        result.update(recovery_normal_sql=42, recovery_native_cancel=True,
                      recovery_extra_backend_dials=1, final_tunnel_backends=0,
                      local_max_connections=2 if self.case == 'local_full' else 8,
                      server_global_streams=2 if self.case == 'global_stream_full' else 8,
                      server_peer_streams_and_quic_credit=2 if self.case == 'peer_credit_full' else 8)
        (self.logs / 'case-result.json').write_text(json.dumps(result, indent=2) + '\n')
        return result


def main():
    if not __debug__:
        raise SystemExit('run this fixture without Python optimization')
    root = Path(__file__).resolve().parents[2]
    binary = Path(os.environ.get('PG_IROH_TRANSPORT_BINARY', '/tmp/pg-iroh-live-relay39-target/debug/pg-iroh'))
    assert hashlib.sha256(binary.read_bytes()).hexdigest() == BINARY_SHA256
    subprocess.run(['git', 'diff', '--exit-code', SOURCE, 'HEAD', '--', 'transport'], cwd=root, check=True)
    os.environ['PG_IROH_TRANSPORT_BINARY'] = str(binary)
    os.environ['PG_IROH_TRANSPORT_IMAGE'] = IMAGE
    os.environ['PODMAN'] = 'podman'
    # test_protocol resolves PODMAN on import, so explicitly select it here too.
    import test_protocol
    test_protocol.PODMAN = 'podman'
    records = []
    with open('/tmp/pg-iroh-heavy-build.lock', 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        for case in CASES:
            fixture = Saturation(case)
            print(f'{case}: {fixture.logs}', flush=True)
            try:
                result = fixture.test()
                result['raw_logs'] = str(fixture.logs.relative_to(root))
                records.append(result)
            finally:
                fixture.cleanup()
    record = dict(source_commit=SOURCE, checkout_commit=subprocess.check_output(
        ['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip(), binary_sha256=BINARY_SHA256,
        fixture_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        protocol_fixture_sha256=hashlib.sha256((root / 'test/transport/test_protocol.py').read_bytes()).hexdigest(),
        image=IMAGE, transport='explicit direct, network=none',
        authentication='native psql, PostgreSQL 18 TLS verify-full, SCRAM channel_binding=require',
        reserved_cancel_capacity=False, issue_5_closed=False, cases=records)
    output = Path(os.environ.get('PG_IROH_CANCEL_RESULTS', '/tmp/pg-iroh-cancel-saturation.json'))
    output.write_text(json.dumps(record, indent=2) + '\n')
    print(output, flush=True)


if __name__ == '__main__':
    main()
