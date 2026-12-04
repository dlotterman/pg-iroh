#!/usr/bin/env python3
"""Installed-package direct smoke inside the disposable CI job; no container engine.

Requires root, the postgres user, OpenSSL and the package installed by check.sh.
Never run against an existing cluster. Output contains logs/results, never keys.
"""
from contextlib import contextmanager, suppress
import argparse
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import socket
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / 'test-results/package-direct'
SHUTDOWN_NOTICE_SECONDS = 3
BIN = Path(os.environ.get('PG_BINDIR', '/usr/lib/postgresql/18/bin'))


def run(*args, input=None, env=None, check=True, timeout=20):
    p = subprocess.run(args, input=input, env=env, text=True, capture_output=True,
                       timeout=timeout)
    if check and p.returncode:
        raise RuntimeError(f'{Path(args[0]).name} failed ({p.returncode}): {p.stderr}')
    return p


def wait(fn, seconds=15):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        value = fn()
        if value and time.monotonic() < end:
            return value
        time.sleep(.1)
    raise RuntimeError('direct smoke deadline expired')


def port(kind):
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


@contextmanager
def open_psql(command, env):
    with subprocess.Popen(command, env=env, stdin=subprocess.PIPE,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, text=True) as client:
        try:
            yield client
        finally:
            if client.poll() is None:
                client.kill()
            # Popen's exit closes stdin; a probe left buffered after the
            # backend vanished must not turn a passing run into a failure.
            with suppress(BrokenPipeError):
                client.stdin.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--idle-ms', type=int, help='override QUIC idle timeout on both endpoints')
    parser.add_argument('--drain-ms', type=int, help='override stream drain timeout on both endpoints')
    args = parser.parse_args()
    settings = {name: value for name, value in (
        ('idle_timeout_ms', args.idle_ms), ('drain_timeout_ms', args.drain_ms)
    ) if value is not None}
    forward_options = []
    for name, value in settings.items():
        forward_options.extend(['--' + name.replace('_', '-'), str(value)])
    if os.geteuid() != 0:
        raise RuntimeError('run only as root inside a disposable CI/container environment')
    OUT.mkdir(parents=True, exist_ok=True)
    result = {'status': 'running', 'mode': 'direct', 'container_engine_used': False}
    password = secrets.token_urlsafe(24)
    helper = BIN / 'pg-iroh'
    forward = None
    with tempfile.TemporaryDirectory(prefix='pg-iroh-direct-') as tmp:
        root = Path(tmp)
        data = root / 'data'
        log = root / 'postgres.log'
        flog = root / 'forward.log'
        pgport, udpport, localport = port(socket.SOCK_STREAM), port(socket.SOCK_DGRAM), port(socket.SOCK_STREAM)

        while localport == pgport:
            localport = port(socket.SOCK_STREAM)

        def pg(*args, **kwargs):
            return run('su', 'postgres', '-c', shlex.join([str(x) for x in args]), **kwargs)

        def psql_command(tunnel=False, wrong_host=False):
            conn = (f'host={"wrong.invalid" if wrong_host else "smoke.local"} hostaddr=127.0.0.1 '
                    f'port={localport} sslmode=verify-full sslrootcert={root}/ca.pem '
                    'channel_binding=require connect_timeout=3') if tunnel else f'host={tmp} port={pgport}'
            return [str(BIN / 'psql'), '-XAtw', '-v', 'ON_ERROR_STOP=1',
                    conn + ' dbname=postgres user=postgres']

        def sql(query, tunnel=False, wrong_password=False, wrong_host=False, check=True):
            env = dict(os.environ, PGPASSWORD='incorrect' if wrong_password else password,
                       PGOPTIONS='-c statement_timeout=5000')
            return run(*psql_command(tunnel, wrong_host), input=query + '\n',
                       env=env, check=check, timeout=10)

        def stop_during_copy():
            command = psql_command(tunnel=True)
            env = dict(os.environ, PGPASSWORD=password)
            # Keep stdin open on both clients until PostgreSQL has stopped.
            with open_psql(command, dict(env, PGAPPNAME='smoke_idle')) as idle, \
                 open_psql(command, dict(env, PGAPPNAME='smoke_copy')) as copying:
                copying.stdin.write('BEGIN;\nINSERT INTO smoke_value VALUES (99);\n'
                                    'COPY smoke_value FROM STDIN;\n100\n')
                copying.stdin.flush()
                wait(lambda: sql("""
                    SELECT EXISTS (SELECT FROM pg_stat_activity
                                   WHERE application_name = 'smoke_idle' AND state = 'idle')
                       AND EXISTS (SELECT FROM pg_stat_progress_copy p
                                   JOIN pg_stat_activity a USING (pid)
                                   WHERE a.application_name = 'smoke_copy'
                                     AND p.relid = 'smoke_value'::regclass)
                """).stdout.strip() == 't')
                pg(BIN / 'pg_ctl', '-D', data, '-w', '-t', '15', '-m', 'fast', 'stop')
                # psql can still be reading stdin after its backend has exited.
                # Finish COPY and probe the idle session to surface each disconnect.
                stopped = time.monotonic()
                for client, probe in ((copying, '\\.\nCOMMIT;\n'), (idle, 'SELECT 1;\n')):
                    try:
                        client.stdin.write(probe)
                        client.stdin.close()
                    except BrokenPipeError:
                        pass
                exit_times = {}
                clients = {'copy': copying, 'idle': idle}
                while len(exit_times) < len(clients):
                    for name, client in clients.items():
                        if name not in exit_times and client.poll() is not None:
                            assert client.returncode != 0, f'{name} session survived shutdown'
                            exit_times[name] = round(time.monotonic() - stopped, 3)
                    if len(exit_times) == len(clients):
                        break
                    if time.monotonic() - stopped >= 60:
                        raise RuntimeError(f'client exit deadline expired; observed {exit_times}')
                    time.sleep(.01)
                result['client_exit_seconds_by_session'] = exit_times
                result['client_exit_after_stop_seconds'] = max(exit_times.values())
                # The helper closes its endpoint on SIGTERM, so clients must not
                # wait for the QUIC idle timeout (10 s by default) to notice.
                assert max(exit_times.values()) < SHUTDOWN_NOTICE_SECONDS, \
                    f'clients noticed shutdown only after {exit_times}; expected under {SHUTDOWN_NOTICE_SECONDS} s'

        def start():
            before = log.read_text().count('server_ready') if log.exists() else 0
            pg(BIN / 'pg_ctl', '-D', data, '-l', log, '-w', '-t', '15', 'start')
            wait(lambda: log.read_text().count('server_ready') > before)

        try:
            run('chown', 'postgres:postgres', tmp)
            pg(BIN / 'initdb', '-D', data, '-A', 'trust', '--no-locale')
            # A CA-issued leaf also works for clients that reject a CA as server cert.
            run('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                '-subj', '/CN=Smoke CA', '-keyout', str(root / 'ca.key'), '-out', str(root / 'ca.pem'))
            run('openssl', 'req', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=smoke.local',
                '-keyout', str(root / 'server.key'), '-out', str(root / 'server.csr'))
            (root / 'leaf.ext').write_text('subjectAltName=DNS:smoke.local\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n')
            run('openssl', 'x509', '-req', '-in', str(root / 'server.csr'), '-CA', str(root / 'ca.pem'),
                '-CAkey', str(root / 'ca.key'), '-CAcreateserial', '-days', '1',
                '-extfile', str(root / 'leaf.ext'), '-out', str(root / 'server.pem'))
            server = pg(helper, 'keygen', root / 'endpoint.key').stdout.strip()
            client = run(str(helper), 'keygen', str(root / 'client.key')).stdout.strip()
            (root / 'peers').write_text(client + '\n')
            for name in ('server.key', 'peers'):
                (root / name).chmod(0o600)
                run('chown', 'postgres:postgres', str(root / name))
            with (data / 'postgresql.conf').open('a') as f:
                f.write(f"""
listen_addresses = '127.0.0.1'
port = {pgport}
unix_socket_directories = '{tmp}'
ssl = on
ssl_cert_file = '{tmp}/server.pem'
ssl_key_file = '{tmp}/server.key'
password_encryption = 'scram-sha-256'
shared_preload_libraries = 'pg_iroh'
pg_iroh.enabled = on
pg_iroh.helper_path = '{helper}'
pg_iroh.key_file = '{tmp}/endpoint.key'
pg_iroh.peer_policy_file = '{tmp}/peers'
pg_iroh.udp_address = '127.0.0.1:{udpport}'
pg_iroh.backend_address = '127.0.0.1:{pgport}'
pg_iroh.backend_source = '127.0.0.2'
pg_iroh.relay_urls = 'direct'
""")
                for name, value in settings.items():
                    f.write(f'pg_iroh.{name} = {value}\n')
            result['timeout_overrides_ms'] = settings
            (data / 'pg_hba.conf').write_text('local all all trust\nhostssl all all 127.0.0.2/32 scram-sha-256\nhost all all 0.0.0.0/0 reject\nhost all all ::/0 reject\n')
            start()
            sql(f"ALTER ROLE postgres PASSWORD '{password}';")
            with flog.open('w') as stream:
                forward = subprocess.Popen([str(helper), 'forward', str(root / 'client.key'),
                    f'127.0.0.1:{localport}', server, f'127.0.0.1:{udpport}', '--relay-urls', 'direct', *forward_options],
                    stdout=stream, stderr=subprocess.STDOUT)
            wait(lambda: 'client_ready' in flog.read_text())
            assert sql('SELECT 42', tunnel=True).stdout.strip() == '42'
            assert sql("SELECT host(inet_client_addr()) || '|' || ssl::text FROM pg_stat_ssl WHERE pid=pg_backend_pid()", tunnel=True).stdout.strip() == '127.0.0.2|true'
            bad = sql('SELECT 1', tunnel=True, wrong_password=True, check=False)
            assert bad.returncode and 'password authentication failed' in bad.stderr
            bad = sql('SELECT 1', tunnel=True, wrong_host=True, check=False)
            assert bad.returncode and 'does not match host name' in bad.stderr
            sql('CREATE EXTENSION pg_iroh;', tunnel=True)
            expected = re.search(r"default_version\s*=\s*'([^']+)'", (ROOT / 'pg_iroh.control').read_text())[1]
            assert sql("SELECT extversion FROM pg_extension WHERE extname='pg_iroh'", tunnel=True).stdout.strip() == expected
            wait(lambda: sql('SELECT pg_iroh_ready()').stdout.strip() == 't')
            sql('CREATE TABLE smoke_value AS SELECT 42 AS n;', tunnel=True)
            sql('DROP EXTENSION pg_iroh;', tunnel=True)
            assert sql('SELECT n FROM smoke_value', tunnel=True).stdout.strip() == '42'
            assert f'path=ip:127.0.0.1:{udpport}' in flog.read_text()
            result.update(sql_version=expected, verified_tls=True, scram_channel_binding=True,
                          wrong_password_rejected=True, wrong_hostname_rejected=True,
                          drop_preserves_tunnel=True)
            # New forwarder after cluster restart, with the same key and stored data.
            stop_during_copy()
            forward.terminate()
            forward.wait(timeout=5)
            start()
            with flog.open('a') as stream:
                forward = subprocess.Popen([str(helper), 'forward', str(root / 'client.key'),
                    f'127.0.0.1:{localport}', server, f'127.0.0.1:{udpport}', '--relay-urls', 'direct', *forward_options],
                    stdout=stream, stderr=subprocess.STDOUT)
            wait(lambda: flog.read_text().count('client_ready') == 2)
            assert sql('SELECT n FROM smoke_value', tunnel=True).stdout.strip() == '42'
            result.update(restart_preserves_data=True, interrupted_copy_rolled_back=True,
                          idle_session_disconnected=True, status='passed')
        except BaseException:
            result['status'] = 'failed'
            raise
        finally:
            try:
                if forward is not None and forward.poll() is None:
                    forward.kill()
                    forward.wait(timeout=5)
                if (data / 'postmaster.pid').exists():
                    pg(BIN / 'pg_ctl', '-D', data, '-w', '-t', '15', '-m', 'fast', 'stop')
                assert not (data / 'postmaster.pid').exists()
                if log.exists():
                    history = log.read_text()
                    assert history.count('helper reaped on shutdown') >= history.count('server_ready')
                result['cleanup'] = True
            except BaseException:
                result.update(status='failed', cleanup=False)
                raise
            finally:
                for source in (log, flog):
                    if source.exists():
                        (OUT / source.name).write_text(source.read_text().replace(password, '[redacted]'))
                (OUT / 'results.json').write_text(json.dumps(result, indent=2) + '\n')
    print('Installed direct smoke: TLS/SCRAM, SQL, negatives, DROP, restart and cleanup passed')


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Assertions must be enabled')
    main()
