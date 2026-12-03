"""Isolated direct + production-relay SQL, bindings, notifications and cancellation.

PG_IROH_TEST_HELPER=/absolute/helper PG_IROH_TEST_WHEELS=/absolute/packages \
    python3 test/python/test_cancel.py
No downloads/builds. Logs: PG_IROH_TEST_LOGS (default /tmp/python-interop-logs).
"""
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess as sp
import tempfile
import time

if not __debug__:
    raise SystemExit('Run without Python optimization; checks require assertions')

fixtures = pathlib.Path(__file__).resolve().parent
root = fixtures.parents[1] / 'docs/examples/python'
logs = pathlib.Path(os.environ.get('PG_IROH_TEST_LOGS', '/tmp/python-interop-logs'))
logs.mkdir(parents=True, exist_ok=True)
podman = os.environ.get('PODMAN', 'podman')
image = os.environ.get('PG_IROH_TEST_IMAGE', 'docker.io/library/postgres:18-bookworm')


def run(*cmd, **kw):
    return sp.run(cmd, check=True, text=True, capture_output=True, timeout=90, **kw)


def wait_for(check):
    for _ in range(200):
        if check():
            return
        time.sleep(.2)
    raise RuntimeError('fixture readiness timeout')


for mode in os.environ.get('PG_IROH_TEST_MODES', 'direct relay').split():
    if mode not in ('direct', 'relay'):
        raise ValueError('PG_IROH_TEST_MODES accepts direct and/or relay')
    name = f'python-interop-{mode}-{os.getpid()}'
    owned = []
    with tempfile.TemporaryDirectory(prefix=name) as directory:
        d = pathlib.Path(directory)
        shutil.copy2(os.environ['PG_IROH_TEST_HELPER'], d / 'helper')
        server_id = run(str(d / 'helper'), 'keygen', str(d / 'server.key')).stdout.strip()
        client_id = run(str(d / 'helper'), 'keygen', str(d / 'client.key')).stdout.strip()
        proxy_ip = run('getent', 'ahostsv4', 'relay.example.test').stdout.split()[0]
        mounts = ['-v', f'{d}:/proof:ro', '-v', f'{root}:/example:ro', '-v', f'{fixtures}:/fixtures:ro']
        network = ['--network=slirp4netns', '--add-host', f'relay.example.test:{proxy_ip}']
        try:
            run(podman, 'run', '-d', '--name', name, *network, *mounts,
                '-e', 'POSTGRES_PASSWORD=disposable-python-smoke',
                '-e', 'POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256', image,
                'sh', '-ec', '''mkdir -p /tmp/tls
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=python-test.local -addext subjectAltName=DNS:python-test.local -keyout /tmp/tls/key.pem -out /tmp/tls/cert.pem
chown postgres:postgres /tmp/tls/key.pem
chmod 600 /tmp/tls/key.pem
exec docker-entrypoint.sh postgres -c listen_addresses=127.0.0.1 -c ssl=on -c ssl_cert_file=/tmp/tls/cert.pem -c ssl_key_file=/tmp/tls/key.pem -c log_connections=receipt,authentication,authorization''')
            owned.append(name)
            wait_for(lambda: sp.run([podman, 'exec', name, 'sh', '-ec',
                     'test "$(cat /proc/1/comm)" = postgres && pg_isready -q'],
                     capture_output=True, timeout=5).returncode == 0)
            hba = 'local all all trust\nhostssl all all 127.0.0.2/32 scram-sha-256\nhost all all 0.0.0.0/0 reject\nhost all all ::0/0 reject\n'
            run(podman, 'exec', '-i', name, 'sh', '-ec', 'cat > "$PGDATA/pg_hba.conf"', input=hba)
            run(podman, 'exec', name, 'psql', '-U', 'postgres', '-c', 'select pg_reload_conf()')
            run(podman, 'cp', name + ':/tmp/tls/cert.pem', str(d / 'cert.pem'))
            run(podman, 'exec', name, 'sh', '-ec',
                f'/proof/helper serve /proof/server.key 127.0.0.1:27433 {client_id} 127.0.0.1:5432 127.0.0.2 --relay-urls {"default" if mode == "relay" else "direct"} > /tmp/helper.log 2>&1 &')
            def ready():
                return 'server_ready' in run(podman, 'exec', name, 'cat', '/tmp/helper.log').stdout
            wait_for(ready)
            server_log = run(podman, 'exec', name, 'cat', '/tmp/helper.log').stdout
            target = ['--server-address', '127.0.0.1:27433']
            if mode == 'relay':
                home = re.search(r'server_ready .*?relay=(https://\S+)', server_log).group(1)
                target = ['--server-relay', home]
            client = name + '-client'
            client_network = ['--network=container:' + name] if mode == 'direct' else network.copy()
            if mode == 'relay':
                for i, region in enumerate(['aps1-1', 'euc1-1', 'use1-1', 'usw1-1'], 2):
                    client_network += ['--add-host', f'{region}.relay.n0.iroh.link:127.0.0.{i}']
            runtime = []
            for src, dst in [('/usr', '/usr'), ('/lib', '/lib'), ('/lib64', '/lib64'),
                             (os.environ['PG_IROH_TEST_WHEELS'], '/wheels')]:
                runtime += ['-v', f'{src}:{dst}:ro']
            run(podman, 'run', '-d', '--name', client, *client_network, *mounts, *runtime,
                '-e', 'PYTHONPATH=/wheels:/example', '-e', 'PGPASSWORD=disposable-python-smoke',
                '-e', 'PG_IROH_CONNINFO=host=python-test.local dbname=postgres user=postgres sslmode=verify-full sslrootcert=/proof/cert.pem channel_binding=require connect_timeout=10',
                '--stop-signal=SIGKILL', '--entrypoint', '/bin/sleep', image, 'infinity')
            owned.append(client)
            (logs / f'{mode}-fixture.json').write_text(json.dumps(dict(
                server_id=server_id, client_id=client_id, target=target, image=image,
                image_id=json.loads(run(podman, 'image', 'inspect', image).stdout)[0]['Id'],
                helper_sha256=hashlib.sha256((d / 'helper').read_bytes()).hexdigest(),
                helper_source=os.environ.get('PG_IROH_TEST_HELPER_SOURCE', 'unknown; do not infer current-main provenance'),
                server_netns=run(podman, 'exec', name, 'readlink', '/proc/self/ns/net').stdout.strip(),
                client_netns=run(podman, 'exec', client, 'readlink', '/proc/self/ns/net').stdout.strip()), indent=2))
            versions = run(podman, 'exec', client, '/usr/bin/python3', '-c',
                'import importlib.metadata as m, json, sys; from psycopg import pq; '
                'print(json.dumps(dict(python=sys.version, packages={p:m.version(p) for p in '
                '["iroh","psycopg","psycopg-binary"]}, libpq=pq.version(), implementation=pq.__impl__)))').stdout
            (logs / f'{mode}-versions.json').write_text(versions)
            (logs / f'{mode}-database.txt').write_text(run(podman, 'exec', name, 'psql',
                '-U', 'postgres', '-Atc', 'select version(); show server_encoding;').stdout + hba)
            if mode == 'relay':
                run(podman, 'exec', client, 'sh', '-ec',
                    '/usr/bin/python3 /fixtures/relay_proxy_fixture.py > /tmp/shim.log 2>&1 &')
                wait_for(lambda: 'shim_ready' in run(podman, 'exec', client, 'cat', '/tmp/shim.log').stdout)
            payload = "quotes ' ; -- and Unicode 雪"
            for label, extra in [('params', ['--sql', 'select %s::text, %s::int, %s::text, %s::text',
                                   '--params', json.dumps([payload, 43, None, ''])]),
                                 ('notify', ['--notify', payload]),
                                 ('normal', ['--sql', 'select ssl, version from pg_stat_ssl where pid=pg_backend_pid()']),
                                 ('cancel', ['--sql', 'select pg_sleep(30)', '--cancel-after', '1'])]:
                p = sp.run([podman, 'exec', client, '/usr/bin/python3', '/example/query.py',
                        '--key-file', '/proof/client.key', '--server-id', server_id,
                        *target, '--timeout', '60', *extra], text=True, capture_output=True, timeout=75)
                (logs / f'{mode}-{label}.log').write_text(p.stdout + p.stderr)
                print(mode, label, p.stdout, p.stderr, flush=True)
                assert p.returncode == 0, p.stderr
                paths = [json.loads(line) for line in p.stderr.splitlines() if line.startswith('{')]
                connected = [path for path in paths if path['phase'] == 'connected']
                assert len(connected) == (2 if label in ('cancel', 'notify') else 1), paths
                assert paths and all(path['server_id'] == server_id and
                    path['is_relay'] == (mode == 'relay') and path['is_ip'] == (mode == 'direct')
                    and path['selected_path'] == target[1] for path in paths), paths
                if label == 'normal':
                    assert "(True, 'TLSv1.3')" in p.stdout
                elif label == 'params':
                    assert p.stdout.strip() == repr((payload, 43, None, '')), p.stdout
                elif label == 'notify':
                    result = json.loads(p.stdout)
                    assert result['notification_payload'] == payload and result['listener_reuse']
                    assert result['sender_pid'] != result['listener_pid']
                else:
                    assert 'cancel_sqlstate=57014' in p.stdout
                    assert re.search(r'connection_reuse=\(1,\) backend_pid=\d+', p.stdout)
            server_log = run(podman, 'exec', name, 'cat', '/tmp/helper.log').stdout
            opens = re.findall(r'backend_open .*?connection=(\d+) local=(\S+)', server_log)
            assert len(opens) == 6, server_log
            # IDs may be recycled after close; require distinct concurrent sessions.
            assert opens[1][0] != opens[2][0] and opens[4][0] != opens[5][0], server_log
            assert len({item[1] for item in opens}) == 6, server_log
            if os.environ.get('PG_IROH_TEST_STREAM_RESET') == '1':
                p = sp.run([podman, 'exec', client, '/usr/bin/python3',
                            '/fixtures/test_stream_reset.py', '--key-file', '/proof/client.key',
                            '--server-id', server_id, *target],
                           text=True, capture_output=True, timeout=75)
                (logs / f'{mode}-stream-reset.log').write_text(p.stdout + p.stderr)
                assert p.returncode == 0, p.stdout + p.stderr
                result = json.loads(p.stdout)
                assert result['reset_and_stop'] and result['reset_rollback']
                assert result['sibling_commit'] and result['sibling_graceful_fin']
                assert not result['reset_stream_fin']
                paths = [json.loads(line) for line in p.stderr.splitlines() if line.startswith('{')]
                assert len(paths) == 2 and all(path['server_id'] == server_id and
                    path['is_relay'] == (mode == 'relay') and path['selected_path'] == target[1]
                    for path in paths), paths
                updated = run(podman, 'exec', name, 'cat', '/tmp/helper.log').stdout
                reset_opens = re.findall(r'backend_open .*?connection=(\d+) local=(\S+)', updated)[6:]
                assert len(reset_opens) == 2 and reset_opens[0][0] == reset_opens[1][0], updated
                assert reset_opens[0][1] != reset_opens[1][1], updated
            # Each rejection still traverses the pinned tunnel where applicable.
            for label, setting, expected in [
                    ('password', 'PGPASSWORD=wrong-password', 'password authentication failed'),
                    ('hostname', 'PG_IROH_CONNINFO=host=wrong.local dbname=postgres user=postgres sslmode=verify-full sslrootcert=/proof/cert.pem channel_binding=require connect_timeout=5', 'does not match host name'),
                    ('tls', 'PG_IROH_CONNINFO=host=python-test.local sslmode=disable channel_binding=require sslrootcert=/proof/cert.pem', 'sslmode=verify-full'),
                    ('binding', 'PG_IROH_CONNINFO=host=python-test.local sslmode=verify-full channel_binding=prefer sslrootcert=/proof/cert.pem', 'channel_binding=require')]:
                p = sp.run([podman, 'exec', '-e', setting, client, '/usr/bin/python3',
                            '/example/query.py', '--key-file', '/proof/client.key',
                            '--server-id', server_id, *target, '--timeout', '30'],
                           text=True, capture_output=True, timeout=40)
                (logs / f'{mode}-negative-{label}.log').write_text(p.stdout + p.stderr)
                assert p.returncode != 0 and expected in p.stderr, p.stderr
            if mode == 'relay' and os.environ.get('PG_IROH_TEST_APP') == '1':
                before_app = run(podman, 'exec', name, 'cat', '/tmp/helper.log').stdout
                before_app_opens = len(re.findall(r'backend_open ', before_app))
                app_cmd = [podman, 'exec', '-e', 'IROH_KEY_FILE=/proof/client.key',
                           '-e', 'IROH_SERVER_ID=' + server_id,
                           '-e', 'IROH_SERVER_RELAY=' + target[1], client,
                           '/usr/bin/python3', '/example/app.py']
                p = sp.run(app_cmd, text=True, capture_output=True, timeout=45)
                (logs / 'relay-app.log').write_text(p.stdout + p.stderr)
                assert p.returncode == 0, p.stdout + p.stderr
                assert p.stdout.strip() == "('Hello over Iroh', 'postgres')", p.stdout
                # The shipped application must also preserve database TLS/auth.
                for label, setting, expected in [
                        ('password', 'PGPASSWORD=wrong-password', 'password authentication failed'),
                        ('hostname', 'PG_IROH_CONNINFO=host=wrong.local dbname=postgres user=postgres sslrootcert=/proof/cert.pem connect_timeout=5', 'does not match host name'),
                        ('relay', 'IROH_SERVER_RELAY=https://example.invalid/', 'outside the standard public relay map')]:
                    command = app_cmd[:2] + ['-e', setting] + app_cmd[2:]
                    # Put an override after the original relay variable.
                    if label == 'relay':
                        command = app_cmd.copy()
                        command[command.index('IROH_SERVER_RELAY=' + target[1])] = setting
                    p = sp.run(command, text=True, capture_output=True, timeout=45)
                    (logs / ('relay-app-negative-' + label + '.log')).write_text(p.stdout + p.stderr)
                    assert p.returncode != 0 and expected in p.stderr, p.stdout + p.stderr
                # Every app socket reaches the same relay-only server topology.
                app_server_log = run(podman, 'exec', name, 'cat', '/tmp/helper.log').stdout
                app_opens = re.findall(r'backend_open .*?connection=(\d+) local=(\S+)', app_server_log)
                assert len(app_opens) == before_app_opens + 3, app_server_log
            print(mode, server_log, flush=True)
        finally:
            for container in reversed(owned):
                if container == name:
                    p = run(podman, 'logs', container)
                    (logs / f'{mode}-postgres.log').write_text(p.stdout + p.stderr)
                for source, suffix in [('/tmp/helper.log', 'server'), ('/tmp/shim.log', 'shim')]:
                    p = sp.run([podman, 'exec', container, 'cat', source], text=True, capture_output=True, timeout=10)
                    if p.returncode == 0:
                        (logs / f'{mode}-{suffix}.log').write_text(p.stdout)
                run(podman, 'rm', '-fv', container)
