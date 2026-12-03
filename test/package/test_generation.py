#!/usr/bin/env python3
"""Bounded installed-PG18 generation ordering; synthetic status producer, no Iroh."""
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
START = time.monotonic()
TOTAL = START + 180
RECORDS = []


def run(*args):
    return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT,
                                   timeout=max(.01, min(15, TOTAL-time.monotonic()))).strip()


def wait(fn, seconds=5):
    deadline = min(TOTAL, time.monotonic()+seconds)
    while time.monotonic() < deadline:
        value = fn()
        if time.monotonic() >= deadline:
            break
        if value:
            return value
        time.sleep(.01)
    raise AssertionError('completion deadline exceeded')


def proc(pid):
    path = Path(f'/proc/{pid}/stat')
    if not path.exists():
        return None
    fields = path.read_text().rsplit(')', 1)[1].split()
    return {'state': fields[0], 'start_ticks': int(fields[19])}


with tempfile.TemporaryDirectory(prefix='pg-iroh-generation-') as tmp:
    root = Path(tmp)
    run('chown', 'postgres:postgres', tmp)
    def pg(command):
        return run('su', 'postgres', '-c', command)
    def sql(query):
        return run(f'{BIN}/psql', '-XAtw', '-h', tmp, '-U', 'postgres', '-d',
                   'postgres', '-v', 'ON_ERROR_STOP=1', '-c', query)
    pg(f'{BIN}/initdb -D {tmp}/data -A trust --no-locale')
    (root/'key').touch(mode=0o600)
    run('chown', 'postgres:postgres', str(root/'key'))
    fixture = root/'fixture'
    fixture.write_text('''#!/usr/bin/python3
import json, os, socket, struct, time
from pathlib import Path
root = Path(__file__).parent
pid = os.getpid()
s = socket.socket(fileno=3)
s.send(b'S')
command = root/f'command-{pid}'
while not command.exists(): time.sleep(.005)
seq, marker = json.loads(command.read_text())
f = [0]*28
f[:5] = [seq, int(time.monotonic()*1000), 1, 0, 1]
f[9] = marker
s.send(b'R', socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL)
s.send(b'PGIS0001'+struct.pack('<28Q', *f), socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL)
ack = root/f'ack-{pid}'
staged = root/f'ack-{pid}.tmp'
staged.write_text(json.dumps({'pid':pid, 'sequence':seq, 'marker':marker, 'sample_ms':f[1]}))
staged.rename(ack)
while True: time.sleep(1)
''')
    fixture.chmod(0o755)
    with (root/'data/postgresql.conf').open('a') as f:
        f.write(f"""
listen_addresses = ''
unix_socket_directories = '{tmp}'
shared_preload_libraries = 'pg_iroh'
pg_iroh.enabled = on
pg_iroh.helper_path = '{fixture}'
pg_iroh.key_file = '{tmp}/key'
pg_iroh.peer_policy_file = '{tmp}/missing'
pg_iroh.relay_urls = 'direct'
""")
    session = None
    supervisor = None
    paused = False
    snapshots = []
    identities = {}
    def own(pid):
        identity = proc(pid)
        assert identity is not None
        fields = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
        if pid != supervisor:
            assert int(fields[1]) == supervisor, 'helper parent mismatch'
        identities[pid] = identity['start_ticks']
        return pid
    def kill_owned(pid, sig):
        assert proc(pid)['start_ticks'] == identities[pid], 'process identity changed'
        os.kill(pid, sig)
    def logs():
        return (root/'log').read_text()
    def child_after(previous):
        matches = re.findall(r'event=helper_entered generation=(\d+) pid=(\d+)', logs())
        if matches and int(matches[-1][1]) != previous:
            return tuple(map(int, matches[-1]))
        return None
    def send(pid, sequence, marker):
        staged = root/f'command-{pid}.tmp'
        staged.write_text(json.dumps([sequence, marker]))
        staged.rename(root/f'command-{pid}')
        wait(lambda: (root/f'ack-{pid}').exists())
        return json.loads((root/f'ack-{pid}').read_text())
    def sample():
        deadline = min(TOTAL, time.monotonic()+5)
        session.stdin.write(b'EXECUTE sample;\n'); session.stdin.flush()
        data = b''
        while not data.endswith(b'\n'):
            left = deadline-time.monotonic()
            assert left > 0 and select.select([session.stdout], [], [], left)[0], 'SQL deadline'
            chunk = os.read(session.stdout.fileno(), 65536)
            assert chunk, 'SQL session exited'
            data += chunk
        assert time.monotonic() < deadline, 'late SQL completion'
        result = json.loads(data)
        snapshots.append(result)
        assert result['connections_accepted'] != 999999, 'dead generation published'
        return result
    def empty():
        s = sample()
        assert not s['ready'] and not s['available'] and not s['stale'], s
        assert s['generation'] is None and s['connections_accepted'] is None, s
        return s
    try:
        pg(f'{BIN}/pg_ctl -D {tmp}/data -l {tmp}/log start')
        sql('CREATE EXTENSION pg_iroh; CREATE ROLE generation_reader LOGIN; '
            'GRANT EXECUTE ON FUNCTION pg_iroh_stats(), pg_iroh_ready() TO generation_reader')
        supervisor = int(re.findall(r'pg_iroh started pid=(\d+)', logs())[-1])
        own(supervisor)
        identity = proc(supervisor)['start_ticks']
        _, current = wait(lambda: child_after(None))
        own(current)
        session = subprocess.Popen([f'{BIN}/psql', '-XAtqw', '-h', tmp, '-U',
            'generation_reader', '-d', 'postgres', '-v', 'ON_ERROR_STOP=1'],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        session.stdin.write(b'BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; '
            b'PREPARE sample AS SELECT row_to_json(t) FROM '
            b'(SELECT pg_backend_pid() AS backend_pid, pg_iroh_ready() AS ready, '
            b's.* FROM pg_iroh_stats() s) t;\n'); session.stdin.flush()
        empty()
        send(current, 100, 10)
        initial = wait(lambda: s if (s := sample())['available'] else None)
        assert initial['ready'] and initial['connections_accepted'] == 10
        backend = initial['backend_pid']
        generations = {initial['generation']}
        fds = len(list(Path(f'/proc/{supervisor}/fd').iterdir()))
        for cycle in range(8):
            began = time.monotonic()
            old = current
            kill_owned(supervisor, signal.SIGINT)
            _, doomed = wait(lambda: child_after(old))
            own(doomed)
            wait(lambda: proc(old) is None)
            empty()
            kill_owned(supervisor, signal.SIGSTOP); paused = True
            wait(lambda: proc(supervisor)['state'] == 'T')
            ack = send(doomed, 100, 999999)
            kill_owned(doomed, signal.SIGKILL)
            wait(lambda: proc(doomed)['state'] == 'Z')
            age_ms = int(time.monotonic()*1000)-ack['sample_ms']
            assert age_ms < 1000, 'queued-frame freshness precondition not met'
            kill_owned(supervisor, signal.SIGCONT); paused = False
            # Sample on every replacement poll: no transient poisoned SQL state.
            def replacement():
                empty()
                return child_after(doomed)
            _, current = wait(replacement)
            own(current)
            wait(lambda: proc(doomed) is None)
            assert not re.search(rf'event=endpoint_ready generation=\d+ pid={doomed}\b', logs())
            assert not re.search(rf'event=status_unavailable generation=\d+ pid={doomed}\b', logs()), 'valid packet was rejected instead of discarded'
            send(current, 1, 20+cycle)
            s = wait(lambda: s if (s := sample())['available'] else None)
            assert s['ready'] and s['connections_accepted'] == 20+cycle, s
            assert s['generation'] not in generations
            generations.add(s['generation'])
            assert s['backend_pid'] == backend
            assert proc(supervisor)['start_ticks'] == identity
            assert len(list(Path(f'/proc/{supervisor}/fd').iterdir())) == fds
            RECORDS.append({'cycle':cycle, 'old_pid':old, 'dead_pid':doomed,
                'replacement_pid':current, 'queued_ack':ack, 'queued_age_ms':age_ms,
                'generation':s['generation'], 'worker_fds':fds,
                'elapsed_seconds':time.monotonic()-began})
        kill_owned(supervisor, signal.SIGTERM)
        wait(lambda: sample()['generation'] is None)
        empty()
        wait(lambda: proc(current) is None and proc(supervisor) is None)
        assert sample()['backend_pid'] == backend
        assert all(proc(pid) is None for pid in identities), identities
        assert 'helper reaped on shutdown' in logs()
        session.stdin.write(b'ROLLBACK;\n\\q\n'); session.stdin.flush()
        assert session.wait(timeout=5) == 0
        session = None
        pg(f'{BIN}/pg_ctl -D {tmp}/data -m fast stop')
        assert time.monotonic() < TOTAL
        print(json.dumps({'passed':True, 'cycles':RECORDS, 'snapshots':snapshots,
            'worker_pid':supervisor, 'worker_start_ticks':identity, 'sql_backend':backend,
            'identities':identities, 'all_owned_reaped':all(proc(pid) is None for pid in identities),
            'elapsed_seconds':time.monotonic()-START}, sort_keys=True))
    finally:
        if paused and supervisor and proc(supervisor):
            kill_owned(supervisor, signal.SIGCONT)
        if session:
            session.terminate(); session.wait(timeout=5)
        subprocess.run(['su', 'postgres', '-c', f'{BIN}/pg_ctl -D {tmp}/data -m immediate stop'],
                       capture_output=True, timeout=15)
        if os.environ.get('GENERATION_LOG'):
            Path(os.environ['GENERATION_LOG']).write_text(logs())
