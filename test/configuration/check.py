#!/usr/bin/env python3
"""Focused PG18 checks; run as root with current .so and helper installed."""
import os
import pathlib
import pwd
import subprocess
import tempfile
import time


def run(*args, ok=True):
    p = subprocess.run(args, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if ok and p.returncode:
        raise AssertionError(p.stdout)
    return p


root = pathlib.Path(tempfile.mkdtemp(prefix='guc62-'))
owner = pwd.getpwnam('postgres')
os.chown(root, owner.pw_uid, owner.pw_gid)
data = root / 'data'
log = root / 'log'

def pg(*args, ok=True):
    return run('su', 'postgres', '-c', ' '.join(args), ok=ok)


def sql(query, ok=True):
    return run('psql', '-h', str(root), '-U', 'postgres', '-XAt', '-v', 'ON_ERROR_STOP=1', '-c', query, ok=ok)


try:
    pg('initdb', '-D', str(data), '-A trust --no-locale')
    config = data / 'postgresql.conf'
    with config.open('a') as f:
        f.write(f"\nlisten_addresses=''\nunix_socket_directories='{root}'\nshared_preload_libraries='pg_iroh'\npg_iroh.enbaled=on\n")
    pg('pg_ctl', '-D', str(data), '-l', str(log), 'start')
    assert 'reserved prefix' in log.read_text()
    assert sql("SHOW pg_iroh.enabled").stdout.strip() == 'off'
    assert sql("SELECT count(*) FROM pg_stat_activity WHERE backend_type='pg_iroh'").stdout.strip() == '0'
    for setting in ('helper_path', 'key_file', 'peer_policy_file'):
        for value in ('', '/nonexistent/path'):
            sql(f"ALTER SYSTEM SET pg_iroh.{setting}='{value}'")
        p = sql(f"ALTER SYSTEM SET pg_iroh.{setting}='relative/path'", ok=False)
        assert p.returncode and 'absolute path' in p.stdout, p.stdout
    for setting in ('udp_address', 'backend_address'):
        for value in ('127.0.0.1:0', '127.255.255.255:65535', '127.0.0.1:00000'):
            sql(f"ALTER SYSTEM SET pg_iroh.{setting}='{value}'")
        if setting == 'udp_address':
            # Only UDP configuration gains public binds; helper mode still gates them.
            for value in ('0.0.0.0:0', '128.0.0.1:1'):
                sql(f"ALTER SYSTEM SET pg_iroh.{setting}='{value}'")
        else:
            for value in ('0.0.0.0:0', '128.0.0.1:1'):
                p = sql(f"ALTER SYSTEM SET pg_iroh.{setting}='{value}'", ok=False)
                assert p.returncode and 'IPv4 loopback' in p.stdout, p.stdout
        for value in ('localhost:5432', '::1:5432', '127.01.0.1:1', '127.0.0.1:-1', '127.0.0.1:65536', '127.0.0.1:', '127.0.0.1:1x'):
            p = sql(f"ALTER SYSTEM SET pg_iroh.{setting}='{value}'", ok=False)
            detail = 'IPv4 address' if setting == 'udp_address' else 'IPv4 loopback'
            assert p.returncode and detail in p.stdout, p.stdout
    for value in ('127.0.0.0', '127.0.0.2', '127.255.255.255'):
        sql(f"ALTER SYSTEM SET pg_iroh.backend_source='{value}'")
    for value in ('127.0.0.1', '0.0.0.0', '127.00.0.2', 'localhost', '127.0.0.2:0'):
        p = sql(f"ALTER SYSTEM SET pg_iroh.backend_source='{value}'", ok=False)
        assert p.returncode and 'dedicated' in p.stdout, p.stdout
    p = sql("ALTER SYSTEM SET pg_iroh.enbaled=on", ok=False)
    assert p.returncode and ('reserved prefix' in p.stdout or 'unrecognized configuration parameter' in p.stdout), p.stdout
    sql('ALTER SYSTEM RESET ALL')
    pg('pg_ctl', '-D', str(data), '-m fast stop')
    helper = '/usr/lib/postgresql/18/bin/pg-iroh'
    pg(helper, 'keygen', str(root / 'key'))
    policy = root / 'policy'
    policy.touch(mode=0o600)
    os.chown(policy, owner.pw_uid, owner.pw_gid)
    with config.open('a') as f:
        f.write(f"\npg_iroh.enabled=on\npg_iroh.helper_path='{helper}'\npg_iroh.key_file='{root}/key'\npg_iroh.peer_policy_file='{policy}'\npg_iroh.udp_address='127.0.0.1:0'\npg_iroh.relay_urls=direct\n")
        for key, value in dict(stream_receive_window='1048576', receive_window='2097152', send_window='3145728', setup_timeout_ms='2s', idle_timeout_ms='1min', drain_timeout_ms='4321ms', relay_timeout_ms='21s', keepalive_interval_ms='777ms').items():
            f.write(f"pg_iroh.{key}='{value}'\n")
    pg('pg_ctl', '-D', str(data), '-l', str(log), 'start')
    for _ in range(100):
        if 'server_ready' in log.read_text():
            break
        time.sleep(.1)
    assert 'server_ready' in log.read_text(), log.read_text()
    for key, value in dict(setup_timeout_ms=2000, idle_timeout_ms=60000, drain_timeout_ms=4321, relay_timeout_ms=21000, keepalive_interval_ms=777).items():
        assert sql(f"SELECT setting || ':' || unit || ':' || context FROM pg_settings WHERE name='pg_iroh.{key}'").stdout.strip() == f'{value}:ms:postmaster'
        assert f' {key}={value} ' in log.read_text() or f' {key}={value}\n' in log.read_text()
    for key, value in dict(stream_receive_window=1048576, receive_window=2097152, send_window=3145728).items():
        assert sql(f"SHOW pg_iroh.{key}").stdout.strip() == str(value)
        assert f'{key}={value}' in log.read_text(), log.read_text()
        for invalid in ('4095', '16777217'):
            p = sql(f"ALTER SYSTEM SET pg_iroh.{key}='{invalid}'", ok=False)
            assert p.returncode and 'outside the valid range' in p.stdout
    assert sql('SHOW pg_iroh.idle_timeout_ms').stdout.strip() == '1min'
    p = sql("ALTER SYSTEM SET pg_iroh.setup_timeout_ms='121s'", ok=False)
    assert p.returncode and 'outside the valid range' in p.stdout
    p = sql("ALTER SYSTEM SET pg_iroh.setup_timeout_ms='banana'", ok=False)
    assert p.returncode
    # Individually valid windows can be incoherent together; reject before helper startup.
    sql("ALTER SYSTEM SET pg_iroh.stream_receive_window='3145728'")
    pg('pg_ctl', '-D', str(data), '-m fast stop')
    offset = len(log.read_text())
    pg('pg_ctl', '-D', str(data), '-l', str(log), 'start')
    for _ in range(100):
        if 'stream_receive_window must not exceed receive_window' in log.read_text()[offset:]:
            break
        time.sleep(.1)
    assert 'stream_receive_window must not exceed receive_window' in log.read_text()[offset:]
    assert 'server_ready' not in log.read_text()[offset:]
    sql('CREATE EXTENSION pg_iroh')
    assert sql('SELECT pg_iroh_ready(), available FROM pg_iroh_stats()').stdout.strip() == 'f|f'
    print('PASS PG18: defaults, reserved prefix, paths, distinct UDP/backend address bounds, explicit units, real helper propagation and incoherent-window no-sample startup rejection')
    print(log.read_text())
finally:
    pg('pg_ctl', '-D', str(data), '-m immediate stop', ok=False)
    import shutil
    shutil.rmtree(root)
