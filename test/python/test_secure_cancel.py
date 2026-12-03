#!/usr/bin/env python3
"""Offline, spare-capacity native cancel_safe TLS acceptance (no builds).

Requires the pinned lab image/helper and existing psycopg 3.3.9 wheel directory.
PG_IROH_TEST_WHEELS=/tmp/iroh-wheel python3 test/python/test_secure_cancel.py
All runtime and teardown hold the shared heavy-build lock. No shared image writes.
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess as sp
import sys
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'test/transport'))
from test_cancel_saturation import BINARY_SHA256, IMAGE, SOURCE

PODMAN = os.environ.get('PODMAN', 'podman')
BINARY = Path(os.environ.get('PG_IROH_TRANSPORT_BINARY',
                             '/tmp/pg-iroh-live-relay39-target/debug/pg-iroh'))
WHEELS = Path(os.environ.get('PG_IROH_TEST_WHEELS', '/tmp/iroh-wheel')).resolve()


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    if not __debug__:
        raise SystemExit('assertions must be enabled')
    assert sha(BINARY) == BINARY_SHA256
    sp.run(['git', 'diff', '--exit-code', SOURCE, 'HEAD', '--', 'transport'], cwd=ROOT, check=True)
    # Also reject uncommitted transport edits before attributing the executable.
    sp.run(['git', 'diff', '--exit-code', 'HEAD', '--', 'transport'], cwd=ROOT, check=True)
    logs = Path(os.environ.get('PG_IROH_SECURE_CANCEL_LOGS',
                               f'/tmp/pg-iroh-secure-cancel-{uuid.uuid4().hex[:10]}')).resolve()
    logs.mkdir(parents=True, exist_ok=False)
    owned = []
    children = []

    def run(*args, **kw):
        result = sp.run(args, text=True, capture_output=True, timeout=kw.pop('timeout', 60), **kw)
        if result.returncode:
            raise RuntimeError(f'{args[:4]}: {result.stdout}\n{result.stderr}')
        return result

    def inside(name, *args, **kw):
        return run(PODMAN, 'exec', name, *args, **kw)

    def wait_for(predicate, seconds=30):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if predicate():
                return
            time.sleep(.1)
        raise TimeoutError(f'fixture readiness timed out: {logs}')

    with open('/tmp/pg-iroh-heavy-build.lock', 'a') as lock:
        print(f'waiting for runtime lock; evidence {logs}', flush=True)
        fcntl.flock(lock, fcntl.LOCK_EX)
        print('runtime lock acquired', flush=True)
        with tempfile.TemporaryDirectory(prefix='pg-iroh-secure-cancel-') as directory:
            proof = Path(directory)
            proof.chmod(0o755)
            server = 'secure-cancel-' + uuid.uuid4().hex[:10]
            client = server + '-python'
            try:
                # One key, two issuers, two SANs. Only the certificate changes on
                # reload; original TLS stays intact. Private artifacts are temporary.
                run('openssl', 'genrsa', '-out', str(proof / 'server.key'), '2048')
                for issuer in ('trusted', 'untrusted'):
                    run('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                        '-subj', f'/CN=isolated-{issuer}-CA', '-keyout', str(proof / f'{issuer}.key'),
                        '-out', str(proof / f'ca-{issuer}.pem'))
                for label, issuer, hostname in [('good', 'trusted', 'secure-cancel.local'),
                                                ('wrong-host', 'trusted', 'wrong.invalid'),
                                                ('untrusted', 'untrusted', 'secure-cancel.local')]:
                    run('openssl', 'req', '-new', '-key', str(proof / 'server.key'),
                        '-subj', f'/CN={hostname}', '-out', str(proof / f'{label}.csr'))
                    (proof / 'extensions').write_text(f'subjectAltName=DNS:{hostname}\nextendedKeyUsage=serverAuth\n')
                    run('openssl', 'x509', '-req', '-in', str(proof / f'{label}.csr'),
                        '-CA', str(proof / f'ca-{issuer}.pem'), '-CAkey', str(proof / f'{issuer}.key'),
                        '-CAcreateserial', '-days', '1', '-extfile', str(proof / 'extensions'),
                        '-out', str(proof / f'{label}.pem'))
                shutil.copyfile(proof / 'ca-trusted.pem', proof / 'root.pem')
                shutil.copyfile(proof / 'good.pem', proof / 'current.pem')
                # Issuer secrets are unnecessary in either runtime container.
                for issuer in ('trusted', 'untrusted'):
                    (proof / f'{issuer}.key').unlink()
                run(PODMAN, 'run', '-d', '--name', server, '--network=none',
                    '-v', f'{proof}:/proof:rw', '-v', f'{BINARY}:/helper:ro',
                    '-e', 'POSTGRES_PASSWORD=disposable-lab-only',
                    '-e', 'POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256',
                    IMAGE, 'sh', '-ec', '''
cp /proof/server.key /tmp/server-tls.key
chown postgres:postgres /tmp/server-tls.key
chmod 600 /tmp/server-tls.key
exec docker-entrypoint.sh postgres -c listen_addresses=127.0.0.1 -c ssl=on \
-c ssl_cert_file=/proof/current.pem -c ssl_key_file=/tmp/server-tls.key \
-c log_connections=receipt,authentication,authorization
''')
                owned.append(server)
                wait_for(lambda: inside(server, 'cat', '/proc/1/comm').stdout == 'postgres\n')
                wait_for(lambda: sp.run([PODMAN, 'exec', server, 'pg_isready', '-q'],
                                        capture_output=True, timeout=5).returncode == 0)
                hba = ('local all all trust\nhostssl all all 127.0.0.2/32 scram-sha-256\n'
                       'host all all 127.0.0.2/32 reject\nhost all all 127.0.0.1/32 trust\n')
                run(PODMAN, 'exec', '-i', server, 'sh', '-ec', 'cat > "$PGDATA/pg_hba.conf"', input=hba)
                inside(server, 'psql', '-U', 'postgres', '-c', 'select pg_reload_conf()')
                (logs / 'postgres-setup.txt').write_text(hba + inside(
                    server, 'psql', '-U', 'postgres', '-Atc', 'select version(); show ssl; '
                    "select rolpassword like 'SCRAM-SHA-256$%' from pg_authid where rolname='postgres'").stdout)
                keys = {role: inside(server, '/helper', 'keygen', f'/tmp/{role}.key').stdout.strip()
                        for role in ('server', 'client')}
                options = ['--relay-urls', 'direct', '--max-connections', '8',
                           '--max-streams', '8', '--max-streams-per-peer', '8',
                           '--idle-timeout-ms', '60000']
                for label, args in [('server', ['serve', '/tmp/server.key', '127.0.0.1:7432',
                                                keys['client'], '127.0.0.1:5432', '127.0.0.2']),
                                    ('forwarder', ['forward', '/tmp/client.key', '127.0.0.1:6432',
                                                   keys['server'], '127.0.0.1:7432'])]:
                    with (logs / f'{label}.log').open('w') as output:
                        process = sp.Popen([PODMAN, 'exec', server, '/helper', *args, *options],
                                           stdout=output, stderr=sp.STDOUT)
                    children.append(process)
                    ready = 'server_ready' if label == 'server' else 'client_ready'
                    wait_for(lambda: ready in (logs / f'{label}.log').read_text())
                runtime = []
                for source, destination in [('/usr', '/usr'), ('/lib', '/lib'), ('/lib64', '/lib64'),
                                            (str(WHEELS), '/wheels'),
                                            (str(Path(__file__).parent), '/example')]:
                    runtime += ['-v', f'{source}:{destination}:ro']
                run(PODMAN, 'run', '-d', '--name', client, '--network=container:' + server,
                    *runtime, '-v', f'{proof}:/proof:rw', '-e', 'PYTHONPATH=/wheels',
                    '--entrypoint', '/bin/sleep', IMAGE, 'infinity')
                owned.append(client)
                result = sp.run([PODMAN, 'exec', client, '/usr/bin/python3',
                                 '/example/secure_cancel_probe.py'], text=True, capture_output=True, timeout=90)
                (logs / 'probe.stdout').write_text(result.stdout)
                (logs / 'probe.stderr').write_text(result.stderr)
                assert result.returncode == 0, result.stderr
                record = json.loads(result.stdout)
                record.update(helper_sha256=BINARY_SHA256, helper_source=SOURCE,
                              checkout_commit=run('git', 'rev-parse', 'HEAD').stdout.strip(),
                              image=IMAGE, image_inspect=json.loads(run(PODMAN, 'image', 'inspect', IMAGE).stdout)[0]['Id'],
                              fixture_sha256=sha(Path(__file__)),
                              probe_sha256=sha(Path(__file__).with_name('secure_cancel_probe.py')),
                              topology='network=none; direct loopback Iroh; spare capacity 8',
                              native_api='Connection.cancel_safe -> PGconn.cancel_conn -> CancelConn.start/poll',
                              libpq17='not installed; not exercised', reserved_capacity=False,
                              original_sql='verify-full, channel_binding=require, SCRAM source 127.0.0.2',
                              certificates={p.name: sha(p) for p in proof.glob('*.pem')},
                              authentication_observer='independent fixture-only localhost trust SQL',
                              cancelled_credentials_recorded=False)
                (logs / 'results.json').write_text(json.dumps(record, indent=2) + '\n')
            finally:
                if server in owned:
                    result = sp.run([PODMAN, 'logs', server], text=True, capture_output=True, timeout=15)
                    (logs / 'postgres.log').write_text(result.stdout + result.stderr)
                for name in reversed(owned):
                    run(PODMAN, 'rm', '-fv', name)
                for process in children:
                    try:
                        process.wait(timeout=5)
                    except sp.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
    print(logs, flush=True)


if __name__ == '__main__':
    main()
