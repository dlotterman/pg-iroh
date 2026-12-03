#!/usr/bin/env python3
"""Root-only, disposable PG18 helper replacement acceptance; no shared cluster.

Pass OLD NEW INCOMPATIBLE OUTPUT paths. Requires installed current C/SQL module.
The two compatible helpers must have distinct --version output and binary hashes.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shlex
import shutil
import signal
import socket
import subprocess
import tempfile
import time

BIN = '/usr/lib/postgresql/18/bin'


def run(*args):
    return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT, timeout=30).strip()


def wait(fn, seconds=15):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        value = fn()
        if value:
            return value
        time.sleep(.05)
    raise AssertionError('deadline expired')


def port(kind=socket.SOCK_STREAM):
    with socket.socket(type=kind) as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class Session:
    def __init__(self, address, tcp_port):
        self.address, self.tcp_port = address, tcp_port
        self.process = subprocess.Popen(
            [f'{BIN}/psql', '-XAtqw', '-h', address, '-p', str(tcp_port),
             '-U', 'postgres', '-d', 'postgres', '-v', 'ON_ERROR_STOP=1'],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, bufsize=1, env={**os.environ, 'PGCONNECT_TIMEOUT': '3'})
        self.pid = self.query('select pg_backend_pid()')

    def query(self, sql):
        self.process.stdin.write(sql + ';\n')
        self.process.stdin.flush()
        assert select.select([self.process.stdout], [], [], 5)[0], 'SQL query timed out'
        row = self.process.stdout.readline().strip()
        assert row, 'SQL session disconnected'
        return row

    def close(self):
        if self.process.poll() is None:
            self.process.terminate()
        self.process.communicate(timeout=5)


def test(old, new, incompatible, output, *, activate=None, schema_check=None):
    output.mkdir(parents=True, exist_ok=True)
    versions = {name: run(str(path), '--version') for name, path in [('old', old), ('new', new)]}
    assert versions['old'] != versions['new'] and sha(old) != sha(new)
    assert all('launch=supervised-v3 alpn=pg-iroh/1' in v for v in versions.values())
    result = {'tested_at_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
              'versions': versions, 'sha256': {name: sha(p) for name, p in
                  [('old', old), ('new', new), ('incompatible', incompatible)]}, 'generations': []}
    with tempfile.TemporaryDirectory(prefix='pg-iroh-upgrade41-') as tmp:
        root = Path(tmp)
        run('chown', 'postgres:postgres', tmp)
        def pg(*args):
            return run('su', 'postgres', '-c', shlex.join(args))
        pg(f'{BIN}/initdb', '-D', f'{tmp}/data', '-A', 'trust', '--no-locale')
        live = root / 'helper'
        def replace(source):
            # Same-directory rename, never overwrite an executing inode.
            stage = root / 'helper.next'
            if activate:
                source = activate(source)
            shutil.copyfile(source, stage)
            stage.chmod(0o755)
            os.replace(stage, live)
        replace(old)
        with (root / 'data/pg_hba.conf').open('a') as hba:
            hba.write('host all all 127.0.0.2/32 trust\n')
        server_id = pg(str(live), 'keygen', f'{tmp}/server.key')
        client_id = run(str(new), 'keygen', f'{tmp}/client.key')
        (root / 'peers').write_text(client_id + '\n')
        tcp, udp, forward_port = port(), port(socket.SOCK_DGRAM), port()
        with (root / 'data/postgresql.conf').open('a') as conf:
            conf.write(f"""
listen_addresses = '127.0.0.1'
port = {tcp}
unix_socket_directories = '{tmp}'
shared_preload_libraries = 'pg_iroh'
pg_iroh.enabled = on
pg_iroh.helper_path = '{live}'
pg_iroh.key_file = '{tmp}/server.key'
pg_iroh.peer_policy_file = '{tmp}/peers'
pg_iroh.udp_address = '127.0.0.1:{udp}'
pg_iroh.backend_address = '127.0.0.1:{tcp}'
pg_iroh.backend_source = '127.0.0.2'
pg_iroh.relay_urls = 'direct'
""")
        log = root / 'postgres.log'
        local = tunnel = forward = None
        def logs():
            return log.read_text() if log.exists() else ''
        def events(name):
            return re.findall(r'event=' + name + r' generation=(\d+) pid=(\d+)', logs())
        try:
            pg(f'{BIN}/pg_ctl', '-D', f'{tmp}/data', '-l', str(log), 'start')
            postmaster = (root / 'data/postmaster.pid').read_text().splitlines()[0]
            postmaster_start = Path(f'/proc/{postmaster}/stat').read_text().split(') ')[1].split()[19]
            worker = wait(lambda: re.findall(r'pg_iroh started pid=(\d+)', logs()))[-1]
            run(f'{BIN}/psql', '-h', tmp, '-p', str(tcp), '-U', 'postgres', '-c', 'CREATE EXTENSION pg_iroh')
            local = Session(tmp, tcp)
            local.query('create table durable_survivor(v int); insert into durable_survivor values(73); select v from durable_survivor')
            assert local.query("create temp table survivor(v int); insert into survivor values(41); select v from survivor") == '41'
            def stable():
                assert (root / 'data/postmaster.pid').read_text().splitlines()[0] == postmaster
                assert Path(f'/proc/{postmaster}/stat').read_text().split(') ')[1].split()[19] == postmaster_start
                assert local.query('select pg_backend_pid()') == local.pid
                assert local.query('select v from survivor') == '41'
                assert Path(f'/proc/{worker}').exists()
                assert local.query('select sum(v) from durable_survivor') == '73'
                if schema_check:
                    schema_check(local, live, worker)
            def ready_generation(expected):
                gen, child = wait(lambda: events('endpoint_ready'))[-1]
                observed = pg(f'/proc/{child}/exe', '--version')
                assert observed == versions[expected]
                assert pg('sha256sum', f'/proc/{child}/exe').split()[0] == result['sha256'][expected]
                assert local.query('select pg_iroh_ready()') == 't'
                row = {'generation': int(gen), 'helper_pid': int(child), 'running_version': observed,
                       'running_sha256': pg('sha256sum', f'/proc/{child}/exe').split()[0]}
                result['generations'].append(row)
                stable()
                return gen, child
            gen, child = ready_generation('old')
            with (root / 'forward.log').open('w') as stream:
                forward = subprocess.Popen([str(new), 'forward', f'{tmp}/client.key',
                    f'127.0.0.1:{forward_port}', server_id, f'127.0.0.1:{udp}',
                    '--relay-urls', 'direct'],
                    stdout=stream, stderr=subprocess.STDOUT)
            wait(lambda: 'client_ready' in (root / 'forward.log').read_text())
            tunnel = Session('127.0.0.1', forward_port)
            assert tunnel.query('select 41') == '41'
            def restart(source, disconnected):
                old_events = len(events('child_forked'))
                running = events('endpoint_ready')[-1][1]
                before = pg('sha256sum', f'/proc/{running}/exe').split()[0] if disconnected else None
                replace(source)
                if disconnected:
                    assert sha(live) == sha(source) != before
                    assert pg('sha256sum', f'/proc/{running}/exe').split()[0] == before
                    stable()
                restarted_at = time.monotonic()
                os.kill(int(worker), signal.SIGINT)
                wait(lambda: len(events('child_forked')) > old_events)
                if disconnected:
                    try:
                        disconnected.query('select 42')
                    except (AssertionError, BrokenPipeError):
                        pass
                    else:
                        raise AssertionError('old tunnel survived helper restart')
                    wait(lambda: disconnected.process.poll() is not None, seconds=30)
                    result.setdefault("tunnel_disconnect_seconds", []).append(round(time.monotonic() - restarted_at, 3))
                    assert disconnected.process.returncode != 0
                stable()
            assert tunnel.query('begin; insert into durable_survivor values(900); select 900') == '900'
            restart(new, tunnel)
            wait(lambda: events('endpoint_ready')[-1][0] != gen)
            gen2, child2 = ready_generation('new')
            assert child != child2
            ready_line = [line for line in logs().splitlines() if 'server_ready ' in line][-1]
            assert f"version={versions['new'].split()[1]} launch=supervised-v3 alpn=pg-iroh/1" in ready_line
            result['new_server_ready'] = ready_line
            tunnel.close()
            tunnel = Session('127.0.0.1', forward_port)
            assert tunnel.query('select 42') == '42'
            result['upgrade_old_tunnel_disconnected_new_tunnel_sql'] = True
            # Exercise rollback with an active tunnel as well as failed-start recovery.
            assert tunnel.query('begin; insert into durable_survivor values(901); select 901') == '901'
            restart(old, tunnel)
            wait(lambda: events('endpoint_ready')[-1][0] != gen2)
            rollback_gen, _ = ready_generation('old')
            tunnel.close()
            tunnel = Session('127.0.0.1', forward_port)
            assert tunnel.query('select sum(v) from durable_survivor') == '73'
            result['compatible_rollback_old_tunnel_disconnected_no_replay'] = True
            restart(incompatible, tunnel)
            wait(lambda: 'exit_code=1 ready_cleared=true' in logs())
            assert local.query('select pg_iroh_ready()') == 'f'
            assert events('endpoint_ready')[-1][0] == rollback_gen
            assert 'supervised-v2' in logs(), 'legacy launch rejection diagnostic missing'
            rejected = subprocess.run([f'{BIN}/psql', '-XAtqw', '-h', '127.0.0.1',
                '-p', str(forward_port), '-U', 'postgres', '-c', 'select 43'],
                capture_output=True, text=True, timeout=8,
                env={**os.environ, 'PGCONNECT_TIMEOUT': '3'})
            assert rejected.returncode != 0
            result['incompatible_not_ready_new_tunnel_rejected'] = True
            stable()
            tunnel.close()
            tunnel = None
            restart(old, None)
            wait(lambda: events('endpoint_ready')[-1][0] != rollback_gen)
            ready_generation('old')
            tunnel = Session('127.0.0.1', forward_port)
            assert tunnel.query('select 44') == '44'
            stable()
            result.update(postmaster_pid=int(postmaster), worker_pid=int(worker),
                          local_backend_pid=int(local.pid), local_temp_table_survived=True,
                          rollback_fresh_tunnel_sql=True, committed_data_survived=True,
                          uncommitted_upgrade_and_rollback_inserts_absent=True,
                          postmaster_start_ticks=postmaster_start, status='passed',
                          postgres_version=local.query('select version()'))
        finally:
            for session in (tunnel, local):
                if session:
                    session.close()
            if forward:
                forward.terminate()
                forward.wait(timeout=5)
            try:
                pg(f'{BIN}/pg_ctl', '-D', f'{tmp}/data', '-m', 'fast', 'stop')
            finally:
                (output / 'postgres.log').write_text(logs())
                if (root / 'forward.log').exists():
                    shutil.copyfile(root / 'forward.log', output / 'forward.log')
    (output / 'results.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Run without Python optimization; assertions are acceptance checks')
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('old', 'new', 'incompatible', 'output'):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    test(args.old.resolve(), args.new.resolve(), args.incompatible.resolve(), args.output.resolve())
