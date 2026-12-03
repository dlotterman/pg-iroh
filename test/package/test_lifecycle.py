#!/usr/bin/env python3
"""Run as root in the package test image, against installed PG18/helper."""
import os
from pathlib import Path
import re
import select
import signal
import subprocess
import tempfile
import time

BIN = '/usr/lib/postgresql/18/bin'


def run(*args):
    return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT, timeout=45)


def wait(fn, seconds=10):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = fn()
        if value:
            return value
        time.sleep(.05)
    raise AssertionError('deadline expired')


with tempfile.TemporaryDirectory(prefix='pg-iroh-lifecycle-') as tmp:
    root = Path(tmp)
    run('chown', 'postgres:postgres', tmp)

    def pg(command):
        return run('su', 'postgres', '-c', command)

    pg(f'{BIN}/initdb -D {tmp}/data -A trust --no-locale')
    (root / 'key').touch(mode=0o600)
    run('chown', 'postgres:postgres', str(root / 'key'))
    helper = root / 'fixture'
    helper.write_text('''#!/usr/bin/python3
import os, socket, time
from pathlib import Path
root = Path(__file__).parent
s = socket.socket(fileno=3)
for name in os.listdir('/proc/self/fd'):
    if int(name) > 3:
        try: target = os.readlink('/proc/self/fd/' + name)
        except FileNotFoundError: continue
        raise AssertionError('inherited descriptor: ' + target)
(root / 'descriptors_closed').touch()
# A marker after bounded sends proves the writer progresses with no reader.
s.send(b'S', socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL)
mode = (root / 'mode').read_text()
if mode == 'empty':
    s.send(b'')
if mode == 'flood':
    for _ in range(100000):
        try: s.send(b'S', socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL)
        except OSError: pass
    (root / 'flood_done').touch()
while not (root / 'ready').exists(): time.sleep(.01)
try: s.send(b'R', socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL)
except OSError: pass
(root / 'sent').touch()
while True: time.sleep(1)
''')
    helper.chmod(0o755)
    conf = root / 'data/postgresql.conf'
    with conf.open('a') as f:
        f.write(f"""
listen_addresses = ''
unix_socket_directories = '{tmp}'
shared_preload_libraries = 'pg_iroh'
pg_iroh.enabled = on
pg_iroh.helper_path = '{helper}'
pg_iroh.key_file = '{tmp}/key'
pg_iroh.peer_policy_file = '{tmp}/missing-policy'
pg_iroh.udp_address = '127.0.0.1:0'
pg_iroh.relay_urls = 'direct'
""")
    (root / 'mode').write_text('delay')
    log = root / 'log'

    def logs():
        return log.read_text() if log.exists() else ''

    def events(name):
        return re.findall(r'event=' + name + r' generation=(\d+) pid=(\d+)', logs())

    def sql():
        assert run(f'{BIN}/psql', '-h', tmp, '-U', 'postgres', '-Atc', 'select 1').strip() == '1'

    def signal_pid(pid, sig):
        os.kill(int(pid), sig)

    session = None

    def probe():
        command = f'PGCONNECT_TIMEOUT=2 PGOPTIONS="-c statement_timeout=2000" {BIN}/psql -XAtw -h {tmp} -U readiness_monitor -d postgres -v ON_ERROR_STOP=1 -c "SELECT monitor.pg_iroh_ready()"'
        return subprocess.run(['timeout', '5s', 'sh', '-c', f'value=$( {command} ) && test "$value" = t'], capture_output=True).returncode

    def ready(expected):
        # Reuse one prepared statement inside a read-only transaction across generations.
        session.stdin.write('EXECUTE readiness;\n')
        session.stdin.flush()
        assert select.select([session.stdout], [], [], 5)[0], 'prepared query deadline'
        assert session.stdout.readline().strip() == expected
        code = probe()
        assert (code == 0) == (expected == 't')
        print(f'prepared_ready={expected} shell_probe_exit={code}')

    worker = None
    try:
        pg(f'{BIN}/pg_ctl -D {tmp}/data -l {tmp}/log start')
        run(f'{BIN}/psql', '-h', tmp, '-U', 'postgres', '-v', 'ON_ERROR_STOP=1', '-c',
            "CREATE SCHEMA monitor; CREATE EXTENSION pg_iroh WITH SCHEMA monitor VERSION '0.1.0'; ALTER EXTENSION pg_iroh UPDATE; CREATE ROLE readiness_monitor LOGIN; GRANT USAGE ON SCHEMA monitor TO readiness_monitor; GRANT EXECUTE ON FUNCTION monitor.pg_iroh_ready() TO readiness_monitor;")
        assert run(f'{BIN}/psql', '-h', tmp, '-U', 'postgres', '-Atc', 'SELECT monitor.pg_iroh_version()').strip() == '0.1.0'
        assert run(f'{BIN}/psql', '-h', tmp, '-U', 'postgres', '-Atc',
                   "SELECT extversion FROM pg_extension WHERE extname='pg_iroh'").strip() == '0.1.2'
        assert run(f'{BIN}/psql', '-h', tmp, '-U', 'postgres', '-Atc',
                   "SELECT EXISTS (SELECT 1 FROM pg_proc p, LATERAL aclexplode(p.proacl) a WHERE p.oid='monitor.pg_iroh_ready()'::regprocedure AND a.grantee=0 AND a.privilege_type='EXECUTE')").strip() == 'f'
        run(f'{BIN}/psql', '-h', tmp, '-U', 'postgres', '-v', 'ON_ERROR_STOP=1', '-c',
            'CREATE SCHEMA moved; ALTER EXTENSION pg_iroh SET SCHEMA moved; SELECT moved.pg_iroh_ready(); ALTER EXTENSION pg_iroh SET SCHEMA monitor;')
        session = subprocess.Popen([f'{BIN}/psql', '-XAtq', '-h', tmp, '-U', 'readiness_monitor', '-d', 'postgres', '-v', 'ON_ERROR_STOP=1'],
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
        session.stdin.write('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; PREPARE readiness AS SELECT monitor.pg_iroh_ready();\n')
        session.stdin.flush()
        gen, child = wait(lambda: events('child_forked'))[-1]
        worker = wait(lambda: re.findall(r'pg_iroh started pid=(\d+)', logs()))[-1]
        wait(lambda: events('helper_entered'))
        assert (root / 'descriptors_closed').exists()
        initial_fds = len(list(Path(f'/proc/{worker}/fd').iterdir()))
        time.sleep(.4)
        assert not events('endpoint_ready')
        sql()
        ready('f')
        (root / 'ready').touch()
        wait(lambda: events('endpoint_ready'))
        ready('t')
        # Death clears readiness before a replacement becomes ready.
        (root / 'ready').unlink()
        (root / 'sent').unlink()
        signal_pid(child, signal.SIGKILL)
        wait(lambda: 'retry in 1 seconds' in logs())
        ready('f')  # backoff, before B has forked
        wait(lambda: len(events('child_forked')) == 2)
        gen2, child2 = events('child_forked')[-1]
        wait(lambda: (gen2, child2) in events('helper_entered'))
        assert (gen2, child2) not in events('endpoint_ready')
        ready('f')
        # Queue readiness while the supervisor is stopped, then kill the child.
        signal_pid(worker, signal.SIGSTOP)
        (root / 'ready').touch()
        wait(lambda: (root / 'sent').exists())
        (root / 'ready').unlink()
        signal_pid(child2, signal.SIGKILL)
        # Wait until the child is actually a zombie, so waitpid must win over
        # queued readiness when the supervisor next runs.
        wait(lambda: Path(f'/proc/{child2}/stat').read_text().split()[2] == 'Z')
        sql()
        signal_pid(worker, signal.SIGCONT)
        wait(lambda: len(events('child_forked')) == 3)
        gen3, child3 = events('child_forked')[-1]
        wait(lambda: (gen3, child3) in events('helper_entered'))
        assert (gen2, child2) not in events('endpoint_ready')
        assert (gen3, child3) not in events('endpoint_ready')
        ready('f')
        assert len(list(Path(f'/proc/{worker}/fd').iterdir())) == initial_fds
        assert logs().count('signal=9 core_dumped=false ready_cleared=true') == 2
        # A becomes ready again, then explicit restart must clear it for B.
        (root / 'ready').touch()
        wait(lambda: (gen3, child3) in events('endpoint_ready'))
        ready('t')
        (root / 'ready').unlink()
        # Empty datagrams are never ready and disable the channel once.
        (root / 'mode').write_text('empty')
        signal_pid(worker, signal.SIGINT)
        wait(lambda: len(events('child_forked')) == 4)
        gen4, child4 = events('child_forked')[-1]
        wait(lambda: (gen4, child4) in events('status_unavailable'))
        assert (gen4, child4) not in events('endpoint_ready')
        assert f'event=status_unavailable generation={gen4} pid={child4} received_bytes=0 expected_status=S/R/PGIS0001' in logs()
        sql()
        ready('f')
        # Restart with the reader stopped immediately after fork. The fixture
        # saturates the socket yet completes its finite send loop.
        (root / 'mode').write_text('flood')
        signal_pid(worker, signal.SIGINT)
        wait(lambda: len(events('child_forked')) == 5)
        signal_pid(worker, signal.SIGSTOP)
        wait(lambda: (root / 'flood_done').exists())
        sql()
        signal_pid(worker, signal.SIGCONT)
        wait(lambda: events('status_unavailable')[-1] == events('child_forked')[-1])
        # Cluster shutdown/restart cannot retain A's true snapshot.
        (root / 'mode').write_text('delay')
        signal_pid(worker, signal.SIGINT)
        wait(lambda: len(events('child_forked')) == 6)
        (root / 'ready').touch()
        wait(lambda: events('endpoint_ready')[-1] == events('child_forked')[-1])
        ready('t')
        (root / 'ready').unlink()
        session.stdin.close()
        session.wait(timeout=5)
        session = None
        pg(f'{BIN}/pg_ctl -D {tmp}/data -m fast stop')
        code = probe()
        assert code != 0
        print(f'cluster_stopped connection_failure shell_probe_exit={code}')
        pg(f'{BIN}/pg_ctl -D {tmp}/data -l {tmp}/log start')
        assert probe() != 0
        assert run(f'{BIN}/psql', '-h', tmp, '-U', 'postgres', '-Atc', 'SELECT monitor.pg_iroh_ready()').strip() == 'f'
        # Supervisor death triggers PostgreSQL crash recovery and fresh shmem.
        worker = re.findall(r'pg_iroh started pid=(\d+)', logs())[-1]
        previous_ready = len(events('endpoint_ready'))
        (root / 'ready').touch()
        wait(lambda: len(events('endpoint_ready')) > previous_ready)
        assert probe() == 0
        (root / 'ready').unlink()
        old_worker = worker
        signal_pid(worker, signal.SIGKILL)
        wait(lambda: re.findall(r'pg_iroh started pid=(\d+)', logs())[-1] != old_worker)
        worker = re.findall(r'pg_iroh started pid=(\d+)', logs())[-1]
        assert probe() != 0
        assert run(f'{BIN}/psql', '-h', tmp, '-U', 'postgres', '-Atc', 'SELECT monitor.pg_iroh_ready()').strip() == 'f'
        previous_ready = len(events('endpoint_ready'))
        (root / 'ready').touch()
        wait(lambda: len(events('endpoint_ready')) > previous_ready)
        assert probe() == 0
        (root / 'ready').unlink()
        signal_pid(worker, signal.SIGTERM)
        wait(lambda: not Path(f'/proc/{worker}').exists())
        assert probe() != 0
        assert run(f'{BIN}/psql', '-h', tmp, '-U', 'postgres', '-Atc', 'SELECT monitor.pg_iroh_ready()').strip() == 'f'
        print('SQL readiness: prepared transitions, death/backoff, minimal login, upgrade in monitor schema, false/connection failure nonzero, cluster restart false passed')
        # The real binary entered via exec, then failed before endpoint setup.
        with conf.open('a') as f:
            f.write(f"\npg_iroh.helper_path = '{BIN}/pg-iroh'\n")
        pg(f'{BIN}/pg_ctl -D {tmp}/data -m fast stop')
        print(logs())
        log.write_text('')
        pg(f'{BIN}/pg_ctl -D {tmp}/data -l {tmp}/log start')
        wait(lambda: events('helper_entered'))
        wait(lambda: 'exit_code=1 ready_cleared=true' in logs())
        assert not events('endpoint_ready')
        sql()
        assert not events('helper_startup_unconfirmed')
        # A matching --version banner does not prove support for launch argv.
        # Reproduce the same-launch-name / missing --status-fd failure.
        helper.write_text('''#!/usr/bin/python3
import sys
if sys.argv[1:] == ['--version']:
    print('pg-iroh 0.1.0 launch=supervised-v3 alpn=pg-iroh/1')
else:
    print('Error: unknown option --status-fd', file=sys.stderr)
    sys.exit(1)
''')
        assert run(str(helper), '--version').strip() == 'pg-iroh 0.1.0 launch=supervised-v3 alpn=pg-iroh/1'
        with conf.open('a') as f:
            f.write(f"\npg_iroh.helper_path = '{helper}'\n")
        pg(f'{BIN}/pg_ctl -D {tmp}/data -m fast stop')
        print(logs())
        log.write_text('')
        pg(f'{BIN}/pg_ctl -D {tmp}/data -l {tmp}/log start')
        wait(lambda: events('helper_startup_unconfirmed'))
        gen_bad, pid_bad = events('helper_startup_unconfirmed')[0]
        assert (gen_bad, pid_bad) in events('child_forked')
        assert f'event=helper_exit generation={gen_bad} pid={pid_bad} exit_code=1 ready_cleared=true' in logs()
        assert 'Error: unknown option --status-fd' in logs()
        assert 'expected_launch=supervised-v3 expected_status=S/R/PGIS0001' in logs()
        assert not events('helper_entered')
        assert not events('endpoint_ready')
        assert probe() != 0
        sql()
        # stat/access succeed but the interpreter is absent: fork succeeds,
        # exec fails, and no startup or ready evidence may be invented.
        helper.write_text('#!/nonexistent/pg-iroh-interpreter\n')
        with conf.open('a') as f:
            f.write(f"\npg_iroh.helper_path = '{helper}'\n")
        pg(f'{BIN}/pg_ctl -D {tmp}/data -m fast stop')
        print(logs())
        log.write_text('')
        pg(f'{BIN}/pg_ctl -D {tmp}/data -l {tmp}/log start')
        wait(lambda: 'exit_code=127 ready_cleared=true' in logs())
        assert events('child_forked')
        wait(lambda: events('helper_startup_unconfirmed'))
        assert not events('helper_entered')
        assert not events('endpoint_ready')
        sql()
        print('lifecycle: delayed ready, death/restart, queued stale ready, empty status, backpressure, startup failure, exec failure passed')
    finally:
        if session:
            session.terminate()
            session.wait(timeout=5)
        if worker:
            try: signal_pid(worker, signal.SIGCONT)
            except ProcessLookupError: pass
        try: pg(f'{BIN}/pg_ctl -D {tmp}/data -m fast stop')
        finally: print(logs())
