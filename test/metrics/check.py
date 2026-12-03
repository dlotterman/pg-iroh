#!/usr/bin/env python3
"""Installed PG18 local SQL observer; scoped fixture proxy loss only.

Run as root after package install: python3 test/metrics/check.py direct|default|URL
METRICS_UPSTREAM_PROXY selects the existing opaque CONNECT proxy for online modes.
No tunnel traffic during relay observations. No shared relay/firewall changes.
"""
import contextlib
import json
import os
from pathlib import Path
import re
import select
import signal
import shlex
import struct
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlparse

BIN = '/usr/lib/postgresql/18/bin'
HELPER = f'{BIN}/pg-iroh'
MODE = sys.argv[1] if len(sys.argv) > 1 else 'direct'
CUT = threading.Event()
STOP = threading.Event()


def run(*args, **kwargs):
    return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT, timeout=45, **kwargs).strip()


def wait(fn, seconds=45):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        value = fn()
        if value:
            return value
        time.sleep(.1)
    raise AssertionError('deadline expired')


def port(kind=socket.SOCK_STREAM):
    with socket.socket(type=kind) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


class Forward(socketserver.BaseRequestHandler):
    def handle(self):
        # Byte-transparent CONNECT proxy hop. Blackhole reads in both directions,
        # including new CONNECT requests, without closing established TCP sockets.
        upstream = urlparse(os.environ['METRICS_UPSTREAM_PROXY'])
        try:
            with socket.create_connection((upstream.hostname, upstream.port or 80), timeout=5) as other:
                socks = [self.request, other]
                while not STOP.is_set():
                    ready, _, _ = select.select(socks, [], [], .1)
                    for src in ready:
                        data = src.recv(65536)
                        if not data:
                            return
                        if not CUT.is_set():
                            (other if src is self.request else self.request).sendall(data)
        except OSError:
            return


class Proxy(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


FAIL_BACKEND = threading.Event()


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        if FAIL_BACKEND.is_set():
            self.request.recv(1024)
            self.request.sendall(b"x" * 101)
            self.request.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            return
        while data := self.request.recv(65536):
            self.request.sendall(data)


with tempfile.TemporaryDirectory(prefix='pg-iroh-sql-live-') as tmp, contextlib.ExitStack() as stack:
    root = Path(tmp)
    run('chown', 'postgres:postgres', tmp)
    env = os.environ.copy()
    if MODE != 'direct':
        proxy = stack.enter_context(Proxy(('127.0.0.1', 0), Forward))
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        stack.callback(proxy.shutdown)
        for key in ['HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy']:
            env[key] = f'http://127.0.0.1:{proxy.server_address[1]}'
        env['NO_PROXY'] = env['no_proxy'] = '127.0.0.1,localhost'

    def pg(command):
        return run('su', 'postgres', '-c', command, env=env)

    def sql(query):
        return run(f'{BIN}/psql', '-XAtw', '-h', tmp, '-U', 'postgres', '-d', 'postgres', '-v', 'ON_ERROR_STOP=1', '-c', query)

    def stats():
        return json.loads(sql('SELECT row_to_json(s) FROM pg_iroh_stats() s'))

    pg(f'{BIN}/initdb -D {tmp}/data -A trust --no-locale')
    server_id = pg(f'{HELPER} keygen {tmp}/key')
    client_id = run(HELPER, 'keygen', f'{tmp}/client')
    run(HELPER, 'keygen', f'{tmp}/denied')
    (root/'peers').write_text(client_id+'\n')
    (root/'peers').chmod(0o600)
    run('chown', 'postgres:postgres', str(root/'peers'))
    backend = stack.enter_context(Proxy(('127.0.0.1', 0), Echo))
    threading.Thread(target=backend.serve_forever, daemon=True).start()
    stack.callback(backend.shutdown)
    udp = port(socket.SOCK_DGRAM)
    with (root/'data/postgresql.conf').open('a') as f:
        f.write(f"""
listen_addresses = ''
unix_socket_directories = '{tmp}'
shared_preload_libraries = 'pg_iroh'
pg_iroh.enabled = on
pg_iroh.helper_path = '{HELPER}'
pg_iroh.key_file = '{tmp}/key'
pg_iroh.peer_policy_file = '{tmp}/peers'
pg_iroh.udp_address = '127.0.0.1:{udp}'
pg_iroh.backend_address = '127.0.0.1:{backend.server_address[1]}'
pg_iroh.relay_urls = '{MODE}'
""")
    result = {'mode': MODE, 'observer': 'local Unix socket SQL', 'tunnel_connections_during_relay_observation': 0, 'poll_seconds': .1}
    processes = []
    try:
        pg(f'{BIN}/pg_ctl -D {tmp}/data -l {tmp}/log start')
        sql('CREATE EXTENSION pg_iroh')
        before = wait(lambda: s if (s := stats())['available'] and s['endpoint_open'] and (MODE == 'direct' or s['relay_connected_relays']) else None)
        result['before'] = before
        assert before['relay_required'] == (MODE != 'direct')
        assert before['connections_accepted'] == before['setup_count'] == before['bytes_to_backend'] == before['bytes_to_peer'] == 0
        if MODE == 'direct':
            assert before['relay_home_relays'] == before['relay_connected_relays'] == 0 and before['relay_observation_known']
        else:
            time.sleep(2)
            cut = time.monotonic(); CUT.set()
            loss = wait(lambda: s if (s := stats())['available'] and not s['relay_connected_relays'] else None, 40)
            result['cut_to_first_loss_sql_seconds'] = round(time.monotonic()-cut, 3)
            result['loss'] = loss
            result['loss_within_30_seconds'] = result['cut_to_first_loss_sql_seconds'] <= 30
            assert loss['generation'] == before['generation'] and loss['endpoint_open']
            restore = time.monotonic(); CUT.clear()
            result['recovered'] = wait(lambda: s if (s := stats())['available'] and s['relay_connected_relays'] else None, 60)
            result['restore_to_first_recovery_sql_seconds'] = round(time.monotonic()-restore, 3)
        if MODE == 'direct':
            # Real success and denial after the zero-traffic observation.
            def forward(key):
                tcp = port()
                output = root/f'{key}.log'
                stream = stack.enter_context(output.open('w'))
                process = subprocess.Popen([HELPER, 'forward', str(root/key), f'127.0.0.1:{tcp}', server_id, f'127.0.0.1:{udp}', '--relay-urls', 'direct'], stdout=stream, stderr=subprocess.STDOUT)
                processes.append(process)
                wait(lambda: 'client_ready' in output.read_text())
                return tcp

            tcp = forward('client')
            payload = bytes(range(251))*67
            with socket.create_connection(('127.0.0.1', tcp), timeout=5) as conn:
                conn.sendall(payload)
                conn.shutdown(socket.SHUT_WR)
                reply = b''
                while chunk := conn.recv(65536):
                    reply += chunk
                assert reply == payload
            success = wait(lambda: s if (s := stats())['available'] and s['bytes_to_backend'] == len(payload) and s['bytes_to_peer'] == len(payload) else None)
            assert success['connections_accepted'] == success['setup_count'] == 1
            assert all(x <= 1 for x in success['setup_bucket_counts'])
            tcp = forward('denied')
            with socket.create_connection(('127.0.0.1', tcp), timeout=5) as conn:
                conn.sendall(b'denied')
                try: conn.recv(1)
                except ConnectionResetError: pass
            denied = wait(lambda: s if (s := stats())['available'] and s['connections_rejected'][0] == 1 else None)
            assert denied['setup_count'] == 1 and denied['bytes_to_backend'] == len(payload)
            result['successful_transfer'] = success
            result['denied_transfer'] = denied
            FAIL_BACKEND.set()
            tcp = forward('client')
            with socket.create_connection(('127.0.0.1', tcp), timeout=5) as conn:
                try:
                    conn.sendall(b'x' * (4*1024*1024))
                    conn.shutdown(socket.SHUT_WR)
                    while conn.recv(65536): pass
                except (OSError, TimeoutError): pass
            failed = wait(lambda: s if (s := stats())['available'] and s['setup_count'] == 2 and s['bytes_to_backend'] > len(payload) else None)
            assert failed['bytes_to_backend'] <= len(payload) + 4*1024*1024
            assert all(x <= failed['setup_count'] for x in failed['setup_bucket_counts'])
            result['reset_backend_partial_transfer'] = failed
            FAIL_BACKEND.clear()
        child = int(re.findall(r'event=child_forked generation=\d+ pid=(\d+)', (root/'log').read_text())[-1])
        os.kill(child, signal.SIGSTOP)
        try:
            s = wait(lambda: s if (s := stats())['stale'] else None)
            assert not s['available'] and s['generation'] == before['generation']
            result['stopped_helper_stale'] = True
        finally:
            os.kill(child, signal.SIGCONT)
        wait(lambda: stats()['available'])
        os.kill(child, signal.SIGKILL)
        wait(lambda: stats()['generation'] is None)
        replacement = wait(lambda: s if (s := stats())['available'] and s['generation'] != before['generation'] else None)
        assert replacement['connections_accepted'] == replacement['setup_count'] == replacement['bytes_to_backend'] == replacement['bytes_to_peer'] == 0
        result['replacement'] = replacement
        removed = subprocess.run([HELPER, 'forward', str(root/'client'), '127.0.0.1:1', server_id, '127.0.0.1:1', '--metrics-listen', '127.0.0.1:9108'], text=True, capture_output=True, timeout=5)
        assert removed.returncode != 0 and 'unknown option --metrics-listen' in removed.stderr
        result['removed_cli_rejected'] = True
        assert 'metrics_listening' not in (root/'log').read_text()
        # The helper owns only UDP and its inherited local status socket: no TCP listener.
        current = int(re.findall(r'event=child_forked generation=\d+ pid=(\d+)', (root/'log').read_text())[-1])
        inspect = f"from pathlib import Path; import json; print(json.dumps([str(p.readlink()) for p in Path('/proc/{current}/fd').iterdir()]))"
        targets = json.loads(pg('python3 -c ' + shlex.quote(inspect)))
        owned = {target[8:-1] for target in targets if target.startswith('socket:[')}
        for table in ['tcp', 'tcp6']:
            for line in Path(f'/proc/{current}/net/{table}').read_text().splitlines()[1:]:
                fields = line.split()
                assert not (fields[3] == '0A' and fields[9] in owned), line
        result['no_helper_tcp_listener'] = True
        result['passed'] = MODE == 'direct' or result['loss_within_30_seconds']
    except Exception as error:
        result['passed'] = False
        result['error'] = repr(error)
        print((root/'log').read_text(), file=sys.stderr)
        raise
    finally:
        STOP.set(); CUT.clear()
        for process in processes:
            process.terminate(); process.wait(timeout=5)
        subprocess.run(['su', 'postgres', '-c', f'{BIN}/pg_ctl -D {tmp}/data -m immediate stop'], capture_output=True)
        print(json.dumps(result, indent=2), flush=True)
    assert result['passed'], 'original 30-second measured relay loss criterion exceeded'
