#!/usr/bin/env python3
"""Isolated installed-PG18 binary IPC/schema/freshness/permissions acceptance."""
import json
import os
from pathlib import Path
import re
import select
import signal
import subprocess
import tempfile
import time

BIN = os.environ.get('PG_BINDIR', '/usr/lib/postgresql/18/bin')


def run(*args):
    return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT, timeout=30).strip()


def wait(fn, seconds=12):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        value = fn()
        if time.monotonic() >= end:
            break
        if value:
            return value
        time.sleep(.05)
    raise AssertionError('deadline expired')


with tempfile.TemporaryDirectory(prefix='pg-iroh-stats-') as tmp:
    root = Path(tmp)
    run('chown', 'postgres:postgres', tmp)

    def pg(command):
        return run('su', 'postgres', '-c', command)

    pg(f'{BIN}/initdb -D {tmp}/data -A trust --no-locale')
    (root / 'key').touch(mode=0o600)
    run('chown', 'postgres:postgres', str(root / 'key'))
    helper = root / 'fixture'
    helper.write_text('''#!/usr/bin/python3
import json, socket, struct, time
from pathlib import Path
root = Path(__file__).parent
s = socket.socket(fileno=3)
s.send(b'S')
while not (root/'go').exists(): time.sleep(.01)
s.send(b'R')
sequence = 0
while True:
    mode = (root/'mode').read_text()
    sequence += 1
    f = [sequence, int(time.monotonic()*1000), 1, 0, 1, 0, 0, 0, 0,
         18446744073709551615, 1, 2, 3, 4, 17003, 29011,
         1, 2, 2, 2, 2, 2, 3, 3, 3, 3, 4,
         struct.unpack('<Q', struct.pack('<d', 121.255))[0]]
    header = b'PGIS0001'
    if mode == 'version': header = b'PGIS0002'
    if mode == 'old': f[1] -= 4000
    if mode == 'future': f[1] += 10000
    if mode == 'sequence': f[0] = 1
    if mode == 'boolean': f[2] = 2
    if mode == 'relay': f[6] = 1
    if mode == 'buckets': f[17] = 0
    if mode == 'count': f[26] = 0
    if mode == 'nan': f[27] = 0x7ff8000000000000
    if mode == 'infinity': f[27] = 0x7ff0000000000000
    if mode == 'negative': f[27] = 0xbff0000000000000
    packet = header + struct.pack('<28Q', *f)
    if mode == 'short': packet = packet[:-1]
    if mode == 'long': packet += b'x'*1000
    if mode != 'pause':
        try: s.send(packet, socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL)
        except OSError: pass
    time.sleep(.1)
''')
    helper.chmod(0o755)
    (root / 'mode').write_text('normal')
    with (root / 'data/postgresql.conf').open('a') as f:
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
    session = None

    def sql(query, user='postgres'):
        return run(f'{BIN}/psql', '-XAtw', '-h', tmp, '-U', user, '-d', 'postgres', '-v', 'ON_ERROR_STOP=1', '-c', query)

    def stats():
        return json.loads(sql('SELECT row_to_json(s) FROM monitor.pg_iroh_stats() s'))

    identities = {}
    def own(pid, parent=None):
        fields = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
        if parent is not None:
            assert int(fields[1]) == parent
        identity = int(fields[19])
        assert identities.setdefault(pid, identity) == identity
        return pid
    def signal_owned(pid, sig):
        own(pid)
        os.kill(pid, sig)
    def worker():
        return own(int(re.findall(r'pg_iroh started pid=(\d+)', (root/'log').read_text())[-1]))

    def restart():
        prior = stats().get('generation')
        (root/'mode').write_text('normal')
        signal_owned(worker(), signal.SIGINT)
        return wait(lambda: s if (s := stats())['available'] and s['generation'] != prior else None)

    try:
        pg(f'{BIN}/pg_ctl -D {tmp}/data -l {tmp}/log start')
        sql("CREATE SCHEMA monitor; CREATE EXTENSION pg_iroh SCHEMA monitor VERSION '0.1.1'; ALTER EXTENSION pg_iroh UPDATE TO '0.1.3'; CREATE ROLE stats_reader LOGIN; GRANT USAGE ON SCHEMA monitor TO stats_reader")
        assert sql("SELECT extversion FROM pg_extension WHERE extname='pg_iroh'") == '0.1.3'
        denied = subprocess.run([f'{BIN}/psql', '-XAtw', '-h', tmp, '-U', 'stats_reader', '-d', 'postgres', '-c', 'SELECT * FROM monitor.pg_iroh_stats()'], capture_output=True)
        assert denied.returncode != 0 and b'permission denied for function' in denied.stderr
        sql('GRANT EXECUTE ON FUNCTION monitor.pg_iroh_stats() TO stats_reader')
        s = stats()
        assert not s['available'] and not s['stale'] and s['connections_accepted'] is None and s['generation'] is None
        sql('CREATE SCHEMA moved; ALTER EXTENSION pg_iroh SET SCHEMA moved; SELECT * FROM moved.pg_iroh_stats(); ALTER EXTENSION pg_iroh SET SCHEMA monitor')
        assert sql("SELECT count(*) FROM pg_settings WHERE name='pg_iroh.metrics_listen'") == '0'
        session = subprocess.Popen([f'{BIN}/psql', '-XAtqw', '-h', tmp, '-U', 'stats_reader', '-d', 'postgres', '-v', 'ON_ERROR_STOP=1'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
        session.stdin.write('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; PREPARE sample AS SELECT row_to_json(s) FROM monitor.pg_iroh_stats() s;\n')
        session.stdin.flush()

        def prepared():
            session.stdin.write('EXECUTE sample;\n')
            session.stdin.flush()
            assert select.select([session.stdout], [], [], 5)[0]
            return json.loads(session.stdout.readline())

        assert prepared()['available'] is False
        (root/'go').touch()
        s = wait(lambda: s if (s := prepared())['available'] else None)
        assert s['connections_accepted'] == 18446744073709551615
        assert s['connections_rejected'] == [1, 2, 3, 4]
        assert s['bytes_to_backend'] == 17003 and s['bytes_to_peer'] == 29011
        assert s['setup_bucket_counts'] == [1, 2, 2, 2, 2, 2, 3, 3, 3, 3]
        assert s['setup_count'] == 4 and s['setup_sum_seconds'] == 121.255
        generation = s['generation']
        (root/'mode').write_text('pause')
        s = wait(lambda: s if (s := prepared())['stale'] else None)
        assert not s['available'] and s['generation'] == generation
        (root/'mode').write_text('normal')
        wait(lambda: prepared()['available'])
        signal_owned(worker(), signal.SIGSTOP)
        try:
            assert wait(lambda: prepared()['stale'])
        finally:
            signal_owned(worker(), signal.SIGCONT)
        wait(lambda: stats()['available'])
        restart()
        for mode in ['short', 'long', 'version', 'old', 'future', 'sequence', 'boolean', 'relay', 'buckets', 'count', 'nan', 'infinity', 'negative']:
            (root/'mode').write_text(mode)
            s = wait(lambda: s if (s := prepared())['generation'] is None else None)
            assert not s['available'] and not s['stale'] and s['connections_accepted'] is None
            assert sql('SELECT monitor.pg_iroh_ready()') == 'f'
            restart()
        # Death invalidates the generation before replacement; paused fixture starts with no sample.
        (root/'go').unlink()
        child = int(re.findall(r'event=child_forked generation=\d+ pid=(\d+)', (root/'log').read_text())[-1])
        own(child, worker())
        signal_owned(child, signal.SIGKILL)
        wait(lambda: prepared()['generation'] is None)
        assert stats()['connections_accepted'] is None
        (root/'go').touch()
        wait(lambda: stats()['available'])
        signal_owned(worker(), signal.SIGTERM)
        wait(lambda: prepared()['generation'] is None)
        session.stdin.write('ROLLBACK;\n'); session.stdin.flush()
        session.terminate(); session.wait(timeout=5); session = None
        pg(f'{BIN}/pg_ctl -D {tmp}/data -m fast stop')
        (root/'go').unlink()
        pg(f'{BIN}/pg_ctl -D {tmp}/data -l {tmp}/log start')
        assert stats()['generation'] is None
        print('stats: upgrade/relocation/minimal grants, exact unsigned/histogram, long transaction, freshness/stopped worker, 13 malformed/delayed/replay cases, child/worker/cluster reset passed')
    finally:
        if session:
            session.terminate(); session.wait(timeout=5)
        subprocess.run(['su', 'postgres', '-c', f'{BIN}/pg_ctl -D {tmp}/data -m immediate stop'], capture_output=True)
        if os.environ.get('STATS_LOG'):
            Path(os.environ['STATS_LOG']).write_text((root/'log').read_text())
        if os.environ.get('STATS_DEBUG'):
            print((root/'log').read_text())
