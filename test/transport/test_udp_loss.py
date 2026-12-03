#!/usr/bin/env python3
"""Bounded, owned-namespace UDP blackhole experiment; no SQL replay.

Run with flock /tmp/pg-iroh-heavy-build.lock held across build/run/cleanup.
Requires the existing fault-tools image and a privately built helper.
This is helper-to-helper SQL evidence, not the historical Python/FreeBSD pair.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import signal
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lifecycle'))

from test_faults import Client
from test_protocol import BIN, PODMAN
from test_relay_failover import FailoverLab


class UdpLossLab(FailoverLab):
    def __init__(self, args):
        super().__init__(args)
        self.idle_ms = args.idle_ms
        self.blocked = False
        self.timeline = []
        self.evidence.update(predeclared_impairment_bound_seconds=35, observation_bound_seconds=35, idle_ms=self.idle_ms,
            mode='helper-to-helper', historical_pair_reproduced=False,
            configured_endpoint_settings=dict(setup_ms=10000, idle_ms=self.idle_ms,
                drain_ms=10000, relay_ms=20000, keepalive_ms=1000),
            negotiated_remote_idle='not exposed by helper', sql_replay=False)

    def event(self, kind, **fields):
        item = dict(monotonic_ns=time.monotonic_ns(), event=kind, **fields)
        self.timeline.append(item)
        with (self.logs / 'timeline.jsonl').open('a') as f:
            f.write(json.dumps(item) + '\n')
        return item

    def helper_options(self):
        options = list(super().helper_options())
        options[options.index('--relay-urls') + 1] = 'mixed:' + self.relay
        options[options.index('--idle-timeout-ms') + 1] = str(self.idle_ms)
        return tuple(options)

    def firewall(self, *args):
        # Enter ONLY the netns of this uniquely named container. Refuse host netns.
        pid = self.inside('sh', '-c', 'echo ready').returncode  # require container alive
        assert pid == 0
        pid = self.run(PODMAN, 'inspect', '--format', '{{.State.Pid}}', self.name).stdout.decode().strip()
        target = os.readlink('/proc/' + pid + '/ns/net')
        assert target != os.readlink('/proc/self/ns/net'), 'refuse host network namespace'
        self.event('namespace', container=self.name, pid=pid, network=target)
        return self.run(PODMAN, 'unshare', 'nsenter', '-t', pid, '-n',
                        '/usr/sbin/iptables', *args).stdout.decode()

    def drop(self, enabled):
        rule = ['OUTPUT', '-d', '127.0.0.1/32', '-p', 'udp', '--dport', '7432',
                '-j', 'DROP']
        result = self.firewall('-I' if enabled else '-D', *rule)
        self.blocked = enabled
        return self.event('drop' if enabled else 'restore', output=result)

    def experiment(self):
        active = None
        fresh = None
        output = None
        try:
            self.setup()
            self.event('namespace_preflight', chains=self.firewall('-nvL', 'OUTPUT'))
            self.drop(True)
            self.drop(False)
            self.event('write_capability_preflight_complete')
            server, server_log, home = self.server('server')
            forward, forward_log = self.forward('client', home, 6432)
            self.evidence['server_process'] = server.pid
            self.evidence['client_process'] = forward.pid
            self.evidence['container_helper_pids'] = self.inside('sh', '-c', 'cat /tmp/server.pid; echo; cat /tmp/client.pid; echo').stdout.decode()
            active = Client(self, 'udp_active', 6432)
            active.query("begin; create temp table survival_marker(value text); insert into survival_marker values ('no-replay')")
            marker = active.query("select pg_backend_pid(), txid_current(), value from survival_marker")
            self.evidence['backend_transaction_marker'] = marker
            self.wait_for(lambda: 'path=direct' in forward_log.read_text(), server, forward, seconds=15)
            self.event('direct_confirmed', backend_pid=active.pid,
                paths=[x for x in forward_log.read_text().splitlines() if x.startswith(('connected ', 'path_sample '))])
            # Confirm both endpoints' effective config before any impairment.
            for label, log in [('server', server_log), ('client', forward_log)]:
                config = [x for x in log.read_text().splitlines() if x.startswith('effective_config ')]
                assert config and f'idle_timeout_ms={self.idle_ms} ' in config[-1], log.read_text()
                self.evidence[label + '_effective_config'] = config
            path_offset = len(forward_log.read_text())
            start = self.drop(True)['monotonic_ns']
            deadline = start / 1e9 + 35
            # One query at a time, sent once; on error never reconnect/replay this transaction.
            query = 'select pg_backend_pid(), txid_current(), value from survival_marker'
            pending = None
            completed = 0
            last_result_ns = None
            failed = False
            next_query = time.monotonic()
            fresh_forward, fresh_log = self.forward('fresh-client', home, 6433)
            output = (self.logs / 'fresh-under-drop.log').open('wb')
            fresh = subprocess.Popen([PODMAN, 'exec', self.name, *self.psql('-c',
                'select pg_backend_pid(), inet_client_addr(), ssl from pg_stat_ssl where pid=pg_backend_pid()', port='6433')],
                stdout=output, stderr=subprocess.STDOUT)
            self.children.append(fresh)
            self.event('fresh_start', process=fresh.pid, independent_helper=fresh_forward.pid)
            while time.monotonic() < deadline:
                if fresh.poll() is not None and 'fresh_exit' not in self.evidence:
                    self.evidence['fresh_exit'] = fresh.returncode
                    self.evidence['fresh_exit_ns'] = self.event('fresh_exit', code=fresh.returncode)['monotonic_ns']
                if active.proc.poll() is not None and not failed:
                    failed = True
                    self.event('active_exit', code=active.proc.returncode, output=active.path.read_text())
                if not failed and pending is None and time.monotonic() >= next_query:
                    pending = 'udp_query_' + str(completed)
                    before = len(active.path.read_text())
                    sent = active.send(query, pending)
                    self.event('query_sent', marker=pending, sent_ns=sent)
                if pending and pending in active.path.read_text()[before:]:
                    result = active.path.read_text()[before:].split(pending)[0].strip()
                    assert result == marker, (result, marker)
                    completed += 1
                    last_result_ns = self.event('query_result', marker=pending, result=result)['monotonic_ns']
                    pending = None
                    next_query = time.monotonic() + 1
                self.event('paths', server=[x for x in server_log.read_text().splitlines() if x.startswith('path_sample ')][-2:],
                           client=[x for x in forward_log.read_text().splitlines() if x.startswith('path_sample ')][-2:])
                time.sleep(.5)
            self.evidence['drop_counters'] = self.firewall('-nvxL', 'OUTPUT')
            self.event('drop_counters', output=self.evidence['drop_counters'])
            rule_counts = [line.split()[:2] for line in self.evidence['drop_counters'].splitlines() if 'DROP' in line and 'dpt:7432' in line]
            assert rule_counts and int(rule_counts[0][0]) > 0, self.evidence['drop_counters']
            self.evidence['active_queries_under_drop'] = completed
            self.evidence['active_pending_at_bound'] = pending
            self.evidence['active_exit_at_bound'] = active.proc.poll()
            self.evidence['selected_relay_observed'] = 'path=relay' in forward_log.read_text()[path_offset:]
            self.evidence['same_backend_progress'] = completed > 0
            self.evidence['last_result_ns'] = last_result_ns
            self.evidence['same_backend_survived_bound'] = (not failed and pending is None and last_result_ns is not None and time.monotonic_ns() - last_result_ns < 2_000_000_000)
            # Independent read only probe; this is never a replay of active's work.
            restored = self.drop(False)
            self.evidence['drop_to_restore_command_completion_seconds'] = (restored['monotonic_ns'] - start) / 1e9
            self.evidence['predeclared_bound_met'] = self.evidence['drop_to_restore_command_completion_seconds'] <= 35
            self.evidence['restored_chains'] = self.firewall('-nvL', 'OUTPUT')
            if fresh.poll() is None:
                fresh.kill()
            fresh.wait(timeout=5)
            self.evidence['fresh_exit'] = fresh.returncode
            output.close()
            self.evidence['fresh_output'] = (self.logs / 'fresh-under-drop.log').read_text()
            if self.evidence['fresh_exit'] == 0:
                fresh_pid = self.evidence['fresh_output'].strip().split('|')[0]
                assert fresh_pid != active.pid, 'fresh query reused original backend'
                self.evidence['fresh_backend_pid'] = fresh_pid
            self.evidence['fresh_sql_while_blocked'] = (self.evidence.get('fresh_exit_ns', 0) > start and self.evidence['fresh_exit'] == 0 and '|127.0.0.2|t' in self.evidence['fresh_output'])
            self.evidence['outcome'] = 'observed'
        finally:
            if self.blocked:
                self.drop(False)
            if active is not None:
                active.close()  # close without COMMIT; no ambiguous write replay
            if fresh is not None and fresh.poll() is None:
                fresh.kill()
                fresh.wait(timeout=5)
            if output is not None:
                output.close()


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Assertions required')
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--binary', required=True, type=Path)
    p.add_argument('--source', required=True, dest='binary_source')
    p.add_argument('--image', default='localhost/pg-iroh-default-faults:pg18')
    p.add_argument('--relay', default='https://iroh-relay.us-east-1.datumconnect.net/')
    p.add_argument('--idle-ms', type=int, choices=(10000, 30000), default=10000)
    a = p.parse_args()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda signum, _: signal.default_int_handler(signum, None))
    a.relays = [a.relay]
    a.checkout = subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip()
    lab = UdpLossLab(a)
    print(lab.logs, flush=True)
    try:
        lab.experiment()
    except BaseException as error:
        lab.evidence['error'] = repr(error)
        raise
    finally:
        logs = lab.run(PODMAN, 'logs', lab.name, check=False)
        (lab.logs / 'postgres.log').write_bytes(logs.stdout + logs.stderr)
        lab.cleanup()
        lab.evidence['container_removed'] = lab.run(PODMAN, 'container', 'exists', lab.name, check=False).returncode == 1
        (lab.logs / 'udp-loss-result.json').write_text(json.dumps(lab.evidence, indent=2) + '\n')
