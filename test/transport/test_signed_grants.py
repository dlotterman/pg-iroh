#!/usr/bin/env python3
"""Signed grant TLS/SCRAM and crossed-role acceptance; isolated disposable fixture."""
import subprocess
import tempfile
import time
import struct
import argparse
import importlib.util
import json
import secrets
import sys
from pathlib import Path

if not __debug__:
    raise RuntimeError('assertions must be enabled')
ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('package_demo', ROOT / 'test/package/smoke.py')
d = importlib.util.module_from_spec(spec)
spec.loader.exec_module(d)


def test(mode):
    name = 'pg-iroh-signed-grants-' + secrets.token_hex(6)
    password = secrets.token_urlsafe(24)
    evidence = {'status': 'running', 'mode': mode, 'image': d.IMAGE, 'cases': []}
    def inside(*args, **kwargs):
        return d.run('exec', '-i', name, *args, **kwargs)
    def write(path, text):
        inside('sh', '-ec', 'cat > "$1"; chmod 644 "$1"', 'write', path, input=text.encode())
    def sql(query, peer=None, role='postgres', db='postgres', check=True):
        conn = 'user=postgres dbname=postgres' if peer is None else (
            f'host=demo.local hostaddr=127.0.0.1 port={ports[peer]} user={role} dbname={db} '
            'sslmode=verify-full sslrootcert=/run/peers/cert.pem channel_binding=require connect_timeout=3')
        return inside('env', 'PGPASSWORD=' + password, 'psql', '-XAt', '-v', 'ON_ERROR_STOP=1', conn, '-c', query, check=check)
    def start(label, *args):
        d.run('exec', '--detach', name, 'sh', '-ec',
              'echo $$ > /run/peers/"$1".pid; label=$1; shift; exec "$@" > /run/peers/"$label".log 2>&1',
              'start', label, *args)
    def stop(label):
        pid = inside('cat', f'/run/peers/{label}.pid').stdout.decode().strip()
        assert pid.isdigit(), 'invalid helper PID'
        inside('sh', '-ec', 'kill "$1"', 'stop', pid)
        d.wait(lambda: inside('test', '-e', f'/proc/{pid}', check=False).returncode == 1)
    def log(label):
        return inside('cat', f'/run/peers/{label}.log', check=False).stdout.decode()
    relay = 'default' if mode == 'default' else d.RELAY if mode == 'datum' else 'direct'
    options = ['--relay-urls', relay, '--max-connections', '64',
               '--max-pending-handshakes', '16', '--max-connections-per-peer', '8',
               '--max-streams', '64', '--max-streams-per-peer', '8',
               '--setup-timeout-ms', '10000', '--idle-timeout-ms', '10000',
               '--drain-timeout-ms', '10000', '--relay-timeout-ms', '20000',
               '--keepalive-interval-ms', '1000',
               '--stream-receive-window', '262144', '--receive-window', '262144',
               '--send-window', '262144']
    ports = {'a': 15432, 'b': 15434, 'compat': 15435, 'unknown': 15436}
    try:
        evidence['helper_sha256'] = __import__('hashlib').sha256(args.binary.read_bytes()).hexdigest()
        evidence['image_id'] = d.run('image', 'inspect', '--format', '{{.Id}}', d.IMAGE).stdout.decode().strip()
        d.run('run', '-d', '--name', name, *d.network('direct' if mode == 'direct' else 'relay'),
              '--tmpfs', '/var/lib/postgresql', '-e', 'POSTGRES_PASSWORD=' + password,
              d.IMAGE, 'sh', '-ec', '''mkdir -p /run/peers
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 2 -subj /CN=demo.local -addext subjectAltName=DNS:demo.local -keyout /run/peers/key.pem -out /run/peers/cert.pem
chown postgres:postgres /run/peers/key.pem; chmod 600 /run/peers/key.pem
exec docker-entrypoint.sh postgres -c listen_addresses=127.0.0.1 -c ssl=on -c ssl_cert_file=/run/peers/cert.pem -c ssl_key_file=/run/peers/key.pem''')
        d.wait(lambda: inside('sh', '-ec', 'test "$(cat /proc/1/comm)" = postgres && pg_isready -q -U postgres', check=False).returncode == 0)
        d.run('cp', str(args.binary), name + ':' + d.BIN)
        d.run('cp', str(args.binary.resolve()), name + ':' + d.BIN)
        keys = {peer: inside(d.BIN, 'keygen', f'/run/peers/{peer}.key').stdout.decode().strip()
                for peer in ('server', *ports)}
        # Reuse the reviewed SQL role template, independently for each class.
        for peer in ('a', 'b'):
            sql(f'CREATE ROLE owner_{peer} NOLOGIN')
            sql(f'CREATE DATABASE db_{peer} OWNER owner_{peer}')
            inside('psql', '-X', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', f'db_{peer}', '-c',
                   f'SET ROLE owner_{peer}; CREATE SCHEMA app; CREATE TABLE app.items(id int); INSERT INTO app.items VALUES(1)')
            inside('psql', '-X', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', 'postgres',
                   '-v', f'db=db_{peer}', '-v', f'owner=owner_{peer}', '-v', f'agent=agent_{peer}',
                   '-v', f'reader=read_{peer}', '-v', 'schema=app', '-v', 'table=items',
                   input=template.read_bytes())
            # Password delivered over stdin, never retained in evidence.
            sql(f"SET password_encryption='scram-sha-256'; ALTER ROLE agent_{peer} PASSWORD '{password}'")
        hba = ('local all all trust\n'
               'hostssl db_a agent_a 127.0.1.17/32 scram-sha-256\n'
               'hostssl db_b agent_b 127.0.1.18/32 scram-sha-256\n'
               'hostssl db_a agent_a 127.0.0.2/32 scram-sha-256\n'
               'host all all 127.0.1.17/32 reject\nhost all all 127.0.1.18/32 reject\n'
               'host all all 127.0.0.2/32 reject\nhost all all 127.0.0.0/8 trust\n')
        inside('sh', '-ec', 'cat > "$PGDATA/pg_hba.conf"', input=hba.encode())
        sql('SELECT pg_reload_conf()')
        # Fixture-only seed; this is not an issuer provisioning interface.
        with tempfile.TemporaryDirectory() as tmp:
            key = Path(tmp) / 'issuer.der'
            key.write_bytes(bytes.fromhex('302e020100300506032b657004220420') + bytes([7]) * 32)
            public = subprocess.check_output(['openssl', 'pkey', '-inform', 'DER', '-in', str(key), '-pubout', '-outform', 'DER'])[-32:]
            policy_text = f"issuer {public.hex()}\nscope {'01'*16} 127.0.1.17\nscope {'02'*16} 127.0.1.18\n{keys['compat']}\n"
            for peer, scope in [('a', 1), ('b', 2), ('unknown', 1)]:
                now = int(time.time())
                payload = (b'PGIG0001' + public + bytes.fromhex(keys['server']) + bytes.fromhex(keys[peer])
                           + bytes([scope])*16 + struct.pack('>QQ', now-1, now+600) + bytes([scope])*16)
                message = Path(tmp) / 'message'
                message.write_bytes(b'pg-iroh grant\0' + payload)
                sig = subprocess.check_output(['openssl', 'pkeyutl', '-sign', '-rawin', '-inkey', str(key), '-keyform', 'DER', '-in', str(message)])
                token = payload + sig
                if peer == 'unknown': token = token[:-1] + bytes([token[-1] ^ 1])
                inside('sh', '-ec', 'cat > "$1"; chmod 600 "$1"', 'token', f'/run/peers/{peer}.grant', input=token)
        write('/run/peers/policy', policy_text)
        server_args = [d.BIN, 'supervised-v3', '/run/peers/server.key', '127.0.0.1:15433',
                       '/run/peers/policy', '127.0.0.1:5432', '127.0.0.2', *options]
        start('server', *server_args)
        d.wait(lambda: 'server_ready' in log('server'))
        forward_options = options[:]
        if mode == 'default':
            home = log('server').split('server_ready endpoint=')[-1].split(' relay=')[1].split()[0]
            members = {line.split(' url=', 1)[1] for line in log('server').splitlines() if line.startswith('configured_relay mode=Default url=')}
            assert home in members, (home, members)
            forward_options += ['--remote-relay', home]
        for peer, port in ports.items():
            if peer == 'unknown':
                continue  # Start the invalid client against the fresh negative-test server.
            start(peer, d.BIN, 'forward', f'/run/peers/{peer}.key', f'127.0.0.1:{port}',
                  keys['server'], '127.0.0.1:15433', *forward_options, *([] if peer == 'compat' else ['--grant-file', f'/run/peers/{peer}.grant']))
            d.wait(lambda: 'client_ready' in log(peer))
        for peer, addr in [('a', '127.0.1.17'), ('b', '127.0.1.18'), ('compat', '127.0.0.2')]:
            role_peer = 'a' if peer == 'compat' else peer
            result = sql("SELECT host(inet_client_addr()) || '|' || host(client_addr) FROM pg_stat_activity WHERE pid=pg_backend_pid()",
                         peer, f'agent_{role_peer}', f'db_{role_peer}').stdout.decode().strip()
            assert result == f'{addr}|{addr}', result
            assert sql('SELECT count(*) FROM app.items', peer, f'agent_{role_peer}', f'db_{role_peer}').stdout.strip() == b'1'
            assert sql('INSERT INTO app.items VALUES(2)', peer, f'agent_{role_peer}', f'db_{role_peer}', check=False).returncode
            evidence['cases'].append(peer + '_attribution_read_write_denial')
        assert sql("PREPARE scoped(int) AS SELECT $1 + 1; EXECUTE scoped(41)", 'a', 'agent_a', 'db_a').stdout.strip().endswith(b'42')
        evidence['cases'].append('parameterized_scoped_query_tls_scram')
        assert sql('PREPARE grant_probe(int) AS SELECT $1 + count(*)::int FROM app.items; EXECUTE grant_probe(41)', 'a', 'agent_a', 'db_a').stdout.decode().strip().endswith('42')
        evidence['cases'].append('parameterized_scoped_query_verify_full_scram')
        for peer, other in [('a', 'b'), ('b', 'a')]:
            for role, db in [(f'agent_{other}', f'db_{other}'), (f'agent_{peer}', f'db_{other}'), (f'agent_{other}', f'db_{peer}')]:
                result = sql('SELECT 1', peer, role, db, check=False)
                assert result.returncode and b'pg_hba.conf rejects connection' in result.stderr, result.stderr
            evidence['cases'].append(peer + '_crossed_role_database_hba_reject')
        for peer in ('a', 'b', 'compat'):
            paths = [line.split(' path=', 1)[1] for line in log(peer).splitlines() if line.startswith('connected ')]
            expected = 'ip:' if mode == 'direct' else 'relay:' + d.RELAY if mode == 'datum' else 'relay:'
            assert paths and all(path.startswith(expected) for path in paths), paths
            if mode == 'default':
                assert set(paths) <= {'relay:' + member for member in members}, paths
            evidence.setdefault('paths', {})[peer] = paths
        # Stream endings share a sampled log bucket. A fresh server makes this
        # rejection observable without relying on timing relative to prior SQL.
        stop('server')
        start('server', *server_args)
        d.wait(lambda: 'server_ready' in log('server'))
        negative_options = options[:]
        if mode == 'default':
            negative_home = log('server').split('server_ready endpoint=')[-1].split(' relay=')[1].split()[0]
            negative_members = {line.split(' url=', 1)[1] for line in log('server').splitlines() if line.startswith('configured_relay mode=Default url=')}
            assert negative_home in negative_members, (negative_home, negative_members)
            negative_options += ['--remote-relay', negative_home]
        start('unknown', d.BIN, 'forward', '/run/peers/unknown.key', f"127.0.0.1:{ports['unknown']}",
              keys['server'], '127.0.0.1:15433', *negative_options,
              '--grant-file', '/run/peers/unknown.grant')
        d.wait(lambda: 'client_ready' in log('unknown'))
        before = log('server').count('backend_dial ')
        assert sql('SELECT 1', 'unknown', 'agent_a', 'db_a', check=False).returncode
        d.wait(lambda: 'grant rejected' in log('server'))
        assert log('server').count('backend_dial ') == before
        evidence['cases'].append('unknown_before_backend_dial')
        negative_paths = [line.split(' path=', 1)[1] for line in log('unknown').splitlines() if line.startswith('connected ')]
        negative_expected = 'ip:' if mode == 'direct' else 'relay:' + d.RELAY if mode == 'datum' else 'relay:'
        assert negative_paths and all(path.startswith(negative_expected) for path in negative_paths), negative_paths
        if mode == 'default':
            assert set(negative_paths) <= {'relay:' + member for member in negative_members}, negative_paths
            evidence['negative_server_home'] = negative_home
        evidence['negative_paths'] = negative_paths
        evidence['status'] = 'passed'
    except BaseException:
        evidence['status'] = 'failed'
        raise
    finally:
        d.run('rm', '-f', '--ignore', name)
        assert d.run('container', 'exists', name, check=False).returncode == 1
        evidence['cleanup_verified'] = True
        print(json.dumps(evidence, indent=2), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--mode', choices=['direct', 'default', 'datum'], default='direct')
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--template', type=Path, required=True, help='reviewed agent-role-template.sql')
    args = parser.parse_args()
    template = args.template
    d.BIN = "/tmp/pg-iroh"
    test(args.mode)
