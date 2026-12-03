#!/usr/bin/env python3
"""Inspect a SHMEM-only supervisor's PGPROC wait without adding a DB connection."""
import os
from pathlib import Path
import re
import signal
import subprocess
import tempfile
import time


def run(*args):
    return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT, timeout=15).strip()


def wait(fn):
    end = time.monotonic()+5
    while time.monotonic() < end:
        value = fn()
        if time.monotonic() >= end:
            break
        if value:
            return value
        time.sleep(.02)
    raise AssertionError('wait-event observation deadline')


config = os.environ.get('PG_CONFIG', 'pg_config')
binpath = Path(run(config, '--bindir'))
major = int(re.search(r'PostgreSQL (\d+)', run(config, '--version'))[1])
expected = 'PgIrohSupervisorMain' if major >= 17 else 'Extension'
with tempfile.TemporaryDirectory(prefix='pg-iroh-wait-') as tmp:
    root = Path(tmp)
    run('chown', 'postgres:postgres', tmp)
    def pg(command):
        return run('su', 'postgres', '-c', command)
    def sql(query):
        return run(str(binpath/'psql'), '-XAtw', '-h', tmp, '-U', 'postgres',
                   '-d', 'postgres', '-v', 'ON_ERROR_STOP=1', '-c', query)
    run('cc', '-shared', '-fPIC', '-Wall', '-Wextra',
        '-I'+run(config, '--includedir-server'), '-I'+run(config, '--includedir'),
        str(Path(__file__).with_name('wait_event_probe.c')), '-o', str(root/'probe.so'))
    pg(f'{binpath}/initdb -D {tmp}/data -A trust --no-locale')
    (root/'key').touch(mode=0o600)
    run('chown', 'postgres:postgres', str(root/'key'))
    helper = root/'helper'
    helper.write_text('''#!/usr/bin/python3
import socket,time
s=socket.socket(fileno=3)
s.send(b'S'); s.send(b'R')
while True: time.sleep(1)
''')
    helper.chmod(0o755)
    with (root/'data/postgresql.conf').open('a') as f:
        f.write(f"""
listen_addresses = ''
unix_socket_directories = '{tmp}'
shared_preload_libraries = 'pg_iroh'
pg_iroh.enabled = on
pg_iroh.helper_path = '{helper}'
pg_iroh.key_file = '{tmp}/key'
pg_iroh.peer_policy_file = '{tmp}/missing'
pg_iroh.relay_urls = 'direct'
""")
    identities = {}
    def own(pid, parent=None):
        fields = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
        if parent is not None:
            assert int(fields[1]) == parent
        identities[pid] = int(fields[19])
    def signal_owned(pid, sig):
        fields = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
        assert int(fields[19]) == identities[pid]
        os.kill(pid, sig)
    try:
        pg(f'{binpath}/pg_ctl -D {tmp}/data -l {tmp}/log start')
        sql(f"CREATE FUNCTION test_worker_wait(integer) RETURNS text AS '{tmp}/probe.so', 'test_worker_wait' LANGUAGE C STRICT")
        def logs(): return (root/'log').read_text()
        worker = int(wait(lambda: re.search(r'pg_iroh started pid=(\d+)', logs()))[1])
        own(worker)
        wait(lambda: 'event=endpoint_ready' in logs())
        assert sql(f'SELECT count(*) FROM pg_stat_activity WHERE pid={worker}') == '0'
        assert wait(lambda: sql(f'SELECT test_worker_wait({worker})') == expected)
        if major >= 17:
            assert sql("SELECT count(*) FROM pg_wait_events WHERE type='Extension' AND name='PgIrohSupervisorMain'") == '1'
        child = int(re.findall(r'event=child_forked generation=\d+ pid=(\d+)', logs())[-1])
        own(child, worker)
        signal_owned(child, signal.SIGKILL)
        wait(lambda: 'retry in 1 seconds' in logs())
        assert wait(lambda: sql(f'SELECT test_worker_wait({worker})') == expected)
        wait(lambda: len(re.findall('event=endpoint_ready', logs())) == 2)
        replacement = int(re.findall(r'event=child_forked generation=\d+ pid=(\d+)', logs())[-1])
        own(replacement, worker)
        signal_owned(worker, signal.SIGTERM)
        wait(lambda: not Path(f'/proc/{child}').exists() and not Path(f'/proc/{replacement}').exists() and not Path(f'/proc/{worker}').exists())
        assert sql(f'SELECT test_worker_wait({worker}) IS NULL') == 't'
        print(f'PG{major}: live and retry wait={expected}; no database attachment; replacement and shutdown passed')
    finally:
        subprocess.run(['su','postgres','-c',f'{binpath}/pg_ctl -D {tmp}/data -m immediate stop'],capture_output=True,timeout=15)
        if os.environ.get('WAIT_EVENT_LOG'):
            Path(os.environ['WAIT_EVENT_LOG']).write_text((root/'log').read_text())
