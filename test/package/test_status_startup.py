#!/usr/bin/env python3
"""Optional online startup acceptance; STATUS_RELAY selects direct/default/URL.

Run as root in the package tools image after installing the current package.
"""
import os
import socket
from pathlib import Path
import re
import signal
import shlex
import subprocess
import tempfile
import time

BIN = '/usr/lib/postgresql/18/bin'
mode = os.environ.get('STATUS_RELAY', 'direct')
def run(*args):
    return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT, timeout=45)


def wait(fn):
    end = time.monotonic() + 40
    while time.monotonic() < end:
        if fn():
            return
        time.sleep(.1)
    raise AssertionError('startup deadline')


with tempfile.TemporaryDirectory(prefix='pg-iroh-status-') as tmp:
    root = Path(tmp)
    run('chown', 'postgres:postgres', tmp)

    def pg(cmd):
        return run('su', 'postgres', '-c', cmd)

    pg(f'{BIN}/initdb -D {tmp}/data -A trust --no-locale')
    pg(f'{BIN}/pg-iroh keygen {tmp}/key')
    (root / 'peers').touch(mode=0o600)
    run('chown', 'postgres:postgres', str(root / 'peers'))
    with (root / 'data/postgresql.conf').open('a') as f:
        f.write(f"""
listen_addresses = ''
unix_socket_directories = '{tmp}'
shared_preload_libraries = 'pg_iroh'
pg_iroh.enabled = on
pg_iroh.helper_path = '{BIN}/pg-iroh'
pg_iroh.key_file = '{tmp}/key'
pg_iroh.peer_policy_file = '{tmp}/peers'
pg_iroh.udp_address = '127.0.0.1:0'
pg_iroh.relay_urls = '{mode}'
""")
    log = root / 'log'

    def dead(pid):
        try:
            return Path(f'/proc/{pid}/stat').read_text().split()[2] == 'Z'
        except FileNotFoundError:
            return True

    try:
        pg(f'{BIN}/pg_ctl -D {tmp}/data -l {tmp}/log start')
        run(f'{BIN}/psql', '-h', tmp, '-U', 'postgres', '-v', 'ON_ERROR_STOP=1', '-c', 'CREATE EXTENSION pg_iroh')
        wait(lambda: 'event=endpoint_ready' in log.read_text())
        assert run(f'{BIN}/psql', '-h', tmp, '-U', 'postgres', '-Atc', 'SELECT public.pg_iroh_ready()').strip() == 't'
        wait(lambda: run(f'{BIN}/psql', '-h', tmp, '-U', 'postgres', '-Atc', 'SELECT available FROM pg_iroh_stats()').strip() == 't')
        assert 'metrics_listening' not in log.read_text()
        text = log.read_text()
        for event in ['child_forked', 'helper_entered', 'endpoint_ready']:
            assert len(re.findall('event=' + event + ' ', text)) == 1, text
        if mode == 'direct':
            assert 'relay=none' in text
        else:
            assert 'endpoint_online' in text
        assert run(f'{BIN}/psql', '-h', tmp, '-U', 'postgres', '-Atc', 'select 1').strip() == '1'
        child = re.findall(r'event=child_forked generation=1 pid=(\d+)', text)[0]
        if mode == 'direct':
            # Exercise both supported invocations without the optional channel.
            argv = Path(f'/proc/{child}/cmdline').read_bytes().rstrip(b'\0').decode().split('\0')
            index = argv.index('--status-fd')
            del argv[index:index + 2]
            for launch in ['supervised-v3', 'serve-file']:
                argv[1] = launch
                output = root / (launch + '.log')
                with output.open('w') as stream:
                    process = subprocess.Popen(['su', 'postgres', '-c', 'exec ' + shlex.join(argv)],
                                               stdout=stream, stderr=subprocess.STDOUT, start_new_session=True)
                    try:
                        wait(lambda: 'server_ready' in output.read_text())
                        assert process.poll() is None
                    finally:
                        os.killpg(process.pid, signal.SIGTERM)
                        try:
                            process.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            os.killpg(process.pid, signal.SIGKILL)
                            process.wait()
        run(f'{BIN}/psql', '-h', tmp, '-U', 'postgres', '-Atc', 'select pg_reload_conf()')
        wait(lambda: 'policy_reload success' in log.read_text())
        worker = re.findall(r'pg_iroh started pid=(\d+)', text)[-1]
        ready_count = log.read_text().count('event=endpoint_ready ')
        os.kill(int(worker), signal.SIGKILL)
        wait(lambda: dead(child))
        wait(lambda: log.read_text().count('event=endpoint_ready ') > ready_count)
        assert run(f'{BIN}/psql', '-h', tmp, '-U', 'postgres', '-Atc', 'SELECT public.pg_iroh_ready()').strip() == 't'
        # Read the fresh helper PID after PostgreSQL crash recovery.
        child = re.findall(r'event=child_forked generation=1 pid=(\d+)', log.read_text())[-1]
        pg(f'{BIN}/pg_ctl -D {tmp}/data -m fast stop')
        assert f'helper reaped on shutdown pid={child}' in log.read_text()
        assert not Path(f'/proc/{child}').exists()
        print(f'{mode}: startup, registration, lifecycle, reload, SQL readiness before/after recovery, parent-death, per-PID shutdown passed')
    finally:
        subprocess.run(['su', 'postgres', '-c', f'{BIN}/pg_ctl -D {tmp}/data -m immediate stop'],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        print(log.read_text() if log.exists() else '')
