#!/usr/bin/env python3
"""Bounded disposable physical HA acceptance. Requires an exact-source installed image.

PODMAN=podman PG_IROH_HA_IMAGE=sha256:... python3 test/ha/physical.py
Holds the project heavy lock for the complete fixture; never builds or pulls.
Output is public evidence only: no private keys, passwords, or raw PGDATA.
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import struct
import subprocess
import tempfile
import time
import traceback

ROOT = Path(__file__).resolve().parents[2]
BIN = '/usr/lib/postgresql/18/bin/pg-iroh'
PODMAN = os.environ.get('PODMAN', 'podman')
IMAGE = os.environ['PG_IROH_HA_IMAGE']
NAME = 'physical99-' + secrets.token_hex(6)
OUT = Path(os.environ.get('PG_IROH_HA_OUT', '/tmp')) / NAME
OUT.mkdir(parents=True)
(OUT / 'fixture.py').write_bytes(Path(__file__).read_bytes())
if not __debug__:
    raise SystemExit('Assertions must be enabled')
LOCK = open('/tmp/pg-iroh-heavy-build.lock', 'a')
print(f'Waiting for heavy lock; evidence: {OUT}', flush=True)
fcntl.flock(LOCK, fcntl.LOCK_EX)
PASSWORD = secrets.token_urlsafe(24)
OLD_PASSWORD = secrets.token_urlsafe(24)
REPORT = {'status': 'running', 'container': NAME, 'timeline': [], 'barriers': [], 'attribution': []}
PORTS = {'a': 5432, 'b': 5433}
UDP = {'a': 7432, 'b': 7433}


def event(action, **fields):
    REPORT['timeline'].append({'unix': time.time(), 'action': action, **fields})
    print(action + ' ' + json.dumps(fields), flush=True)


def run(*args, input=None, check=True, timeout=45):
    result = subprocess.run([PODMAN, *args], input=input, capture_output=True, timeout=timeout)
    if check and result.returncode:
        # Arguments can contain generated credentials: do not retain them.
        raise RuntimeError(result.stderr.decode(errors='replace'))
    return result


def inside(*args, **kwargs):
    return run('exec', '-i', NAME, *args, **kwargs)


def shell(text, **kwargs):
    return inside('sh', '-ec', text, **kwargs)


def write(path, data, mode='644'):
    inside('sh', '-ec', 'cat > "$1"; chmod "$2" "$1"', 'write', path, mode,
           input=data.encode() if isinstance(data, str) else data)


def read(path):
    return inside('cat', path, check=False).stdout.decode(errors='replace')


def wait(fn, seconds=30):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = fn()
        if value:
            return value
        time.sleep(.2)
    raise RuntimeError('Fixture condition exceeded bounded deadline')


def admin(node, query):
    return inside('psql', '-XAtw', '-v', 'ON_ERROR_STOP=1', '-h', '/tmp', '-p', str(PORTS[node]),
                  '-U', 'postgres', '-d', 'postgres', '-c', query).stdout.decode().strip()


def sql(query, *, password=None, port=6432, host='db.example', user='app'):
    return inside('env', 'PGPASSWORD=' + (PASSWORD if password is None else password),
                  'psql', '-XAtw', '-v', 'ON_ERROR_STOP=1',
                  f'host={host} hostaddr=127.0.0.1 port={port} user={user} dbname=postgres '
                  'sslmode=verify-full sslrootcert=/run/ha/ca channel_binding=require connect_timeout=3',
                  '-c', query, check=False)


def start(label, *args):
    run('exec', '--detach', NAME, 'sh', '-ec',
        'label=$1; shift; echo $$ > /run/ha/"$label".pid; exec "$@" > /run/ha/"$label".log 2>&1',
        'start', label, *args)
    wait(lambda: 'client_ready' in read('/run/ha/' + label + '.log') if label != 'https'
         else inside('test', '-f', '/run/ha/https.pid', check=False).returncode == 0)


def stop(label):
    pid = read('/run/ha/' + label + '.pid').strip()
    assert pid.isdigit()
    inside('sh', '-ec', 'kill -TERM "$1"', 'stop', pid)
    wait(lambda: inside('test', '-e', '/proc/' + pid, check=False).returncode == 1)


def helpers(node):
    # Exact executable and supervised argv, and the worker's parent postmaster.
    return inside('gosu', 'postgres', 'sh', '-ec', '''for p in /proc/[0-9]*; do
[ "$(readlink "$p/exe" 2>/dev/null)" = /usr/lib/postgresql/18/bin/pg-iroh ] || continue
cmd=$(tr '\\000' ' ' < "$p/cmdline")
case "$cmd" in *"supervised-v3 /run/ha/''' + node + '''.key "*)
worker=$(awk '/^PPid:/ {print $2}' "$p/status")
postmaster=$(awk '/^PPid:/ {print $2}' /proc/$worker/status)
echo "${p##*/}|$worker|$postmaster|$cmd";; esac
done''').stdout.decode().strip()


def workers(node):
    postmaster = read('/tmp/' + node + '/postmaster.pid').splitlines()[0]
    assert postmaster.isdigit()
    return inside('gosu', 'postgres', 'sh', '-ec', r"""for p in /proc/[0-9]*; do
parent=$(awk '/^PPid:/ {print $2}' "$p/status" 2>/dev/null) || continue
[ "$parent" = "$1" ] || continue
cmd=$(tr '\000' ' ' < "$p/cmdline" 2>/dev/null) || continue
case "$cmd" in *pg_iroh*) echo "${p##*/}";; esac
done""", 'workers', postmaster).stdout.decode().strip()


def config(node):
    # This entire file, HBA, TLS and endpoint/policy material are NON-WAL provisioning.
    write('/run/ha/' + node + '.conf', f"""data_directory='/tmp/{node}'
hba_file='/run/ha/hba'
ident_file='/run/ha/ident'
port={PORTS[node]}
listen_addresses='127.0.0.1'
unix_socket_directories='/tmp'
cluster_name='{node}'
ssl=on
ssl_cert_file='/run/ha/cert'
ssl_key_file='/run/ha/tls.key'
wal_level=replica
max_wal_senders=4
hot_standby=on
client_connection_check_interval='100ms'
shared_preload_libraries='pg_iroh'
pg_iroh.enabled=on
pg_iroh.helper_path='{BIN}'
pg_iroh.key_file='/run/ha/{node}.key'
pg_iroh.peer_policy_file='/run/ha/policy'
pg_iroh.udp_address='127.0.0.1:{UDP[node]}'
pg_iroh.backend_address='127.0.0.1:{PORTS[node]}'
pg_iroh.backend_source='127.0.0.2'
pg_iroh.relay_urls='direct'
""")


def pg_start(node):
    # Keep the postmaster as Podman's monitored exec child. pg_ctl's daemonization
    # would orphan it to this container's sleep PID1, which cannot reap zombies.
    run('exec', '--detach', NAME, 'sh', '-ec',
        'exec gosu postgres postgres -D "$1" -c config_file="$2" >> "$3" 2>&1',
        'postmaster', '/tmp/' + node, '/run/ha/' + node + '.conf', '/run/ha/' + node + '.log')
    wait(lambda: inside('pg_isready', '-q', '-h', '/tmp', '-p', str(PORTS[node]), '-U', 'postgres', check=False).returncode == 0)
    event('postmaster_started', node=node)


def fence(node):
    identity = helpers(node)
    assert identity
    helper, worker, postmaster, _ = identity.split('|', 3)
    assert read('/tmp/' + node + '/postmaster.pid').splitlines()[0] == postmaster
    event('fence_begin', node=node, helper_pid=helper, worker_pid=worker, postmaster_pid=postmaster)
    inside('gosu', 'postgres', 'pg_ctl', '-D', '/tmp/' + node, '-m', 'fast', '-w', '-t', '25', 'stop')
    for pid in (helper, worker, postmaster):
        wait(lambda: inside('test', '-e', '/proc/' + pid, check=False).returncode == 1)
    assert not helpers(node)
    assert inside('pg_isready', '-h', '127.0.0.1', '-p', str(PORTS[node]), check=False).returncode != 0
    event('fenced_and_reaped', node=node)


def clone(source, target):
    # Deliberately discard only this fixture's stale former primary, then basebackup.
    assert target in ('a', 'b') and not helpers(target)
    shell(f'rm -rf /tmp/{target}; mkdir -m 700 /tmp/{target}; chown postgres:postgres /tmp/{target}')
    inside('gosu', 'postgres', 'pg_basebackup', '-h', '/tmp', '-p', str(PORTS[source]),
           '-U', 'postgres', '-D', '/tmp/' + target, '-R', '-X', 'stream', '-c', 'fast')
    event('physical_basebackup_complete', source=source, target=target)
    pg_start(target)
    assert admin(target, 'select pg_is_in_recovery()') == 't'
    assert admin(target, 'select pg_iroh_ready()') == 'f'
    assert not helpers(target), 'RecoveryFinished helper must be absent on standby'
    assert not workers(target), 'Supervisor must also be absent while standby'
    assert 'server_ready' not in read('/run/ha/' + target + '.log').split('database system is ready to accept read-only connections')[-1]
    event('standby_helper_absent', node=target)


def barrier(source, standby):
    flush = admin(source, 'select pg_current_wal_flush_lsn()')
    replay = wait(lambda: admin(standby, f"select pg_last_wal_replay_lsn() where pg_last_wal_replay_lsn() >= '{flush}'::pg_lsn"))
    assert admin(source, "select count(*) from pg_stat_replication where state='streaming'") == '1'
    row = {'source': source, 'standby': standby, 'flush_lsn': flush, 'replay_lsn': replay, 'unix': time.time()}
    REPORT['barriers'].append(row)
    event('wal_replay_barrier', **row)


def promote(node):
    assert admin(node, 'select pg_is_in_recovery()') == 't'
    inside('gosu', 'postgres', 'pg_ctl', '-D', '/tmp/' + node, '-w', '-t', '25', 'promote')
    wait(lambda: admin(node, 'select pg_iroh_ready()') == 't')
    identity = wait(lambda: helpers(node))
    assert 'server_ready endpoint=' + IDS[node] in read('/run/ha/' + node + '.log')
    assert workers(node) == identity.split('|')[1], 'Helper must descend from the registered supervisor'
    event('promoted_helper_ready', node=node, process_identity=identity)


def publish(node, generation):
    now = int(time.time())
    payload = f'pg-iroh-service-v1\ndb.example\n{IDS["signer"]}\n{generation}\n{now}\n{now}\n{now+300}\n1\n{IDS[node]}\n{now}\n{now+300}\n127.0.0.1:{UDP[node]}\n'
    write('/run/ha/payload', payload)
    signed = inside(BIN, 'manifest-sign', '/run/ha/signer.key', '/run/ha/payload').stdout
    (OUT / f'manifest-{generation}').write_bytes(signed)
    write('/run/ha/pub/manifest.tmp', signed)
    inside('mv', '/run/ha/pub/manifest.tmp', '/run/ha/pub/manifest')
    event('published_primary', node=node, generation=generation)


def attribute(node, label, port=6432, source='127.0.0.2', client='client'):
    # Establish a valid native SQL stream long enough for the 1Hz path observer.
    # The subsequent attributed stream must still have a preceding exact-connection sample.
    warm = sql('select pg_sleep(2)', port=port)
    assert warm.returncode == 0, warm.stderr.decode()
    query = "select ssl,pg_is_in_recovery(),current_setting('cluster_name'),pg_backend_pid(),inet_client_port(),inet_server_port(),host(inet_client_addr()) from pg_stat_ssl where pid=pg_backend_pid(); select value from app.allowed"
    r = sql(query, port=port)
    (OUT / (label + '.sql')).write_bytes(r.stdout + r.stderr)
    assert r.returncode == 0, r.stderr.decode()
    lines = r.stdout.decode().splitlines()
    fields = lines[0].split('|')
    assert fields[:3] == ['t', 'f', node] and fields[5:] == [str(PORTS[node]), source], fields
    assert lines[1:] == ['replicated'], lines
    backend, local_port = map(int, fields[3:5])
    # Stable connection IDs are process-local; isolate the most recent worker start.
    loglines = read('/run/ha/' + node + '.log').rsplit('pg_iroh started pid=', 1)[-1].splitlines()
    opened = [(i, re.search(r' connection=(\S+) ', line).group(1)) for i, line in enumerate(loglines)
              if line.startswith('backend_open ') and f'local={source}:{local_port} remote=127.0.0.1:{PORTS[node]}' in line]
    assert len(opened) == 1, opened
    index, connection = opened[0]
    samples = [line for line in loglines[:index] if line.startswith(f'path_sample connection={connection} ') and ' path=direct ' in line]
    assert samples, 'No exact server connection direct path sample before SQL backend open'
    assert f'connected peer={IDS[node]} ' in read('/run/ha/' + client + '.log')
    assert f'path=ip:127.0.0.1:{UDP[node]}' in read('/run/ha/' + client + '.log')
    REPORT['attribution'].append({'label': label, 'node': node, 'endpoint': IDS[node], 'backend_pid': backend,
                                  'backend_client_port': local_port, 'server_connection': connection,
                                  'backend_port': PORTS[node], 'source': source, 'path': 'direct'})


def negatives(node):
    for label, kwargs, query, expected in [
        ('old-password', {'password': OLD_PASSWORD}, 'select 1', b'password authentication failed'),
        ('revoked-permission', {}, 'select * from app.revoked', b'permission denied'),
        ('revoked-role', {'user': 'removed'}, 'select 1', b'password authentication failed'),
        ('wrong-host', {'host': 'wrong.example'}, 'select 1', b'does not match host name')]:
        r = sql(query, **kwargs)
        assert r.returncode and expected in r.stderr, (label, r.stderr)
        (OUT / (node + '-' + label + '.stderr')).write_bytes(r.stderr)
    event('credential_privilege_hostname_negatives_passed', node=node)


def raw(node, label, grant):
    peer = 'grant-' + grant.split('.')[0]
    start(label, BIN, 'forward', '/run/ha/' + peer + '.key', '127.0.0.1:6433', IDS[node],
          f'127.0.0.1:{UDP[node]}', '--relay-urls', 'direct', '--grant-file', '/run/ha/' + grant)


try:
    source_files = subprocess.check_output(['git', 'ls-files', 'Makefile', 'pg_iroh.control', 'src', 'sql', 'transport'], cwd=ROOT, text=True).splitlines()
    (OUT / 'source-sha256.json').write_text(json.dumps({p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest() for p in source_files}, indent=2) + '\n')
    REPORT.update(source_head=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
                  source_status=subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT, text=True),
                  image=IMAGE, image_id=run('image', 'inspect', IMAGE, '--format', '{{.Id}}').stdout.decode().strip())
    assert IMAGE.startswith('sha256:'), 'Use immutable parent-provided image ID, never a mutable tag'
    run('run', '-d', '--name', NAME, '--network=none', '--tmpfs', '/var/lib/postgresql', '--entrypoint', 'sleep', IMAGE, 'infinity')
    shell('mkdir -p /run/ha/pub /run/ha/state /tmp/a; chmod 700 /run/ha/state; touch /run/ha/ident; chown postgres:postgres /tmp/a /run/ha; gosu postgres initdb -D /tmp/a --auth-local=trust --auth-host=scram-sha-256 >/dev/null')
    REPORT['artifacts'] = inside('sha256sum', BIN, '/usr/lib/postgresql/18/lib/pg_iroh.so').stdout.decode()
    expected = {'helper': os.environ.get('PG_IROH_HA_HELPER_SHA256'), 'module': os.environ.get('PG_IROH_HA_MODULE_SHA256')}
    actual = [line.split()[0] for line in REPORT['artifacts'].splitlines()]
    for index, name in enumerate(('helper', 'module')):
        if expected[name]:
            assert actual[index] == expected[name], 'Installed artifact differs from supplied provenance: ' + name
    REPORT['postgres_version'] = inside('postgres', '--version').stdout.decode().strip()
    REPORT['helper_version'] = inside(BIN, '--version').stdout.decode().strip()
    IDS = {label: inside(BIN, 'keygen', '/run/ha/' + label + '.key').stdout.decode().strip()
           for label in ('a', 'b', 'client', 'signer', 'grant-a', 'grant-b')}
    inside('chown', 'postgres:postgres', '/run/ha/a.key', '/run/ha/b.key')
    assert IDS['a'] != IDS['b']
    REPORT['endpoint_ids'] = IDS
    shell('''openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=ha-fixture-root -keyout /run/ha/ca.key -out /run/ha/ca
openssl req -newkey rsa:2048 -nodes -subj /CN=db.example -keyout /run/ha/tls.key -out /run/ha/csr
printf 'subjectAltName=DNS:db.example,DNS:localhost\\nbasicConstraints=CA:FALSE\\nextendedKeyUsage=serverAuth\\n' > /run/ha/ext
openssl x509 -req -in /run/ha/csr -CA /run/ha/ca -CAkey /run/ha/ca.key -CAcreateserial -days 1 -extfile /run/ha/ext -out /run/ha/cert
chown postgres:postgres /run/ha/tls.key; chmod 600 /run/ha/tls.key''')
    # Offline fixture issuer uses OpenSSL Ed25519, not a client SDK. Seed never persisted in evidence.
    with tempfile.TemporaryDirectory() as tmp:
        key = Path(tmp) / 'issuer.der'
        key.write_bytes(bytes.fromhex('302e020100300506032b657004220420') + secrets.token_bytes(32))
        public = subprocess.check_output(['openssl', 'pkey', '-inform', 'DER', '-in', str(key), '-pubout', '-outform', 'DER'])[-32:]
        write('/run/ha/policy', f'{IDS["client"]}\nissuer {public.hex()}\nscope {"01"*16} 127.0.1.17\n')
        for node in ('a', 'b'):
            now = int(time.time())
            payload = (b'PGIG0001' + public + bytes.fromhex(IDS[node]) + bytes.fromhex(IDS['grant-' + node])
                       + bytes([1])*16 + struct.pack('>QQ', now-1, now+600) + secrets.token_bytes(16))
            message = Path(tmp) / 'message'
            message.write_bytes(b'pg-iroh grant\0' + payload)
            signature = subprocess.check_output(['openssl', 'pkeyutl', '-sign', '-rawin', '-inkey', str(key), '-keyform', 'DER', '-in', str(message)])
            write('/run/ha/' + node + '.grant', payload + signature, '600')
    REPORT['grant_artifacts'] = {node: {'audience': IDS[node], 'peer': IDS['grant-' + node], 'sha256': inside('sha256sum', '/run/ha/' + node + '.grant').stdout.decode().split()[0]} for node in ('a', 'b')}
    write('/run/ha/hba', 'local all all trust\nlocal replication postgres trust\nhostssl all app 127.0.0.2/32 scram-sha-256\nhostssl all removed 127.0.0.2/32 scram-sha-256\nhostssl all app 127.0.1.17/32 scram-sha-256\nhost all all 0.0.0.0/0 reject\n')
    for node in ('a', 'b'):
        config(node)
    pg_start('a')
    wait(lambda: admin('a', 'select 1') == '1')
    admin('a', "CREATE EXTENSION pg_iroh; CREATE ROLE app LOGIN; CREATE ROLE removed LOGIN; CREATE SCHEMA app; CREATE TABLE app.allowed(value text); INSERT INTO app.allowed VALUES ('replicated'); CREATE TABLE app.revoked(value text); CREATE TABLE app.transactions(id text primary key); GRANT USAGE ON SCHEMA app TO app; GRANT SELECT ON app.allowed,app.revoked TO app; GRANT INSERT ON app.transactions TO app")
    admin('a', f"SET password_encryption='scram-sha-256'; ALTER ROLE app PASSWORD '{OLD_PASSWORD}'; ALTER ROLE removed PASSWORD '{PASSWORD}'")
    wait(lambda: admin('a', 'select pg_iroh_ready()') == 't')
    clone('a', 'b')
    # Apply changes AFTER standby exists, so the replay barrier proves catalog propagation.
    admin('a', f"ALTER ROLE app PASSWORD '{PASSWORD}'; REVOKE SELECT ON app.revoked FROM app; DROP ROLE removed")
    assert admin('a', "select rolpassword like 'SCRAM-SHA-256$%' from pg_authid where rolname='app'") == 't'
    barrier('a', 'b')
    bootstrap = f'pg-iroh-bootstrap-v1\ndb.example\n{IDS["signer"]}\n1\ndb.example\nhttps://localhost:8443/manifest\n'
    write('/run/ha/bootstrap', bootstrap)
    REPORT['bootstrap_sha256'] = hashlib.sha256(bootstrap.encode()).hexdigest()
    inside(BIN, 'discovery-init', '/run/ha/bootstrap', '/run/ha/state/state')
    start('https', 'sh', '-ec', 'cd /run/ha/pub; exec openssl s_server -quiet -accept 8443 -cert /run/ha/cert -key /run/ha/tls.key -WWW')
    publish('a', 1)
    reject = inside(BIN, 'forward-service', '/missing-key', '127.0.0.1:6434', '/missing-bootstrap', '/missing-state', '--grant-file', '/missing-grant', check=False)
    assert reject.returncode and b'--grant-file is not supported by forward-service' in reject.stderr
    (OUT / 'discovery-grant-rejected.stderr').write_bytes(reject.stderr)
    start('client', 'env', 'NO_PROXY=localhost,127.0.0.1', 'SSL_CERT_FILE=/run/ha/ca', BIN,
          'forward-service', '/run/ha/client.key', '127.0.0.1:6432', '/run/ha/bootstrap', '/run/ha/state/state', '--relay-urls', 'direct')
    attribute('a', 'initial-a')
    negatives('a')
    # An open transaction never sends COMMIT. Connection loss must roll it back, without replay.
    run('exec', '--detach', NAME, 'sh', '-ec',
        'echo $$ > /run/ha/retained.pid; set +e; env PGPASSWORD="$1" psql -XAtw -v ON_ERROR_STOP=1 "$2" -c "$3" > /run/ha/retained.log 2>&1; echo $? > /run/ha/retained.exit',
        'retained', PASSWORD,
        'host=db.example hostaddr=127.0.0.1 port=6432 user=app dbname=postgres sslmode=verify-full sslrootcert=/run/ha/ca channel_binding=require connect_timeout=3 application_name=ha_retained',
        "BEGIN; INSERT INTO app.transactions VALUES ('never-committed'); SELECT pg_sleep(120); COMMIT")
    retained = wait(lambda: admin('a', "select pid||'|'||client_port from pg_stat_activity where application_name='ha_retained' and wait_event='PgSleep'"))
    event('retained_transaction_open', node='a', backend=retained)
    # A deferred trigger blocks *inside COMMIT*. The client loses that acknowledgement.
    admin('a', "CREATE TABLE app.commit_probe(id int primary key); GRANT INSERT ON app.commit_probe TO app; CREATE FUNCTION public.ha_commit_pause() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(120); RETURN NEW; END $$; CREATE CONSTRAINT TRIGGER ha_commit_pause AFTER INSERT ON app.commit_probe DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.ha_commit_pause()")
    run('exec', '--detach', NAME, 'sh', '-ec',
        'echo $$ > /run/ha/commit-probe.pid; set +e; env PGPASSWORD="$1" psql -XAtw -v ON_ERROR_STOP=1 "$2" -c "$3" > /run/ha/commit-probe.log 2>&1; echo $? > /run/ha/commit-probe.exit',
        'commit-probe', PASSWORD,
        'host=db.example hostaddr=127.0.0.1 port=6432 user=app dbname=postgres sslmode=verify-full sslrootcert=/run/ha/ca channel_binding=require connect_timeout=3 application_name=ha_commit_probe',
        'BEGIN; INSERT INTO app.commit_probe VALUES(99); COMMIT')
    commit_backend = wait(lambda: admin('a', "select pid||'|'||client_port from pg_stat_activity where application_name='ha_commit_probe' and wait_event='PgSleep'"))
    event('commit_in_flight_deferred_trigger', node='a', backend=commit_backend)
    barrier('a', 'b')
    fence('a')
    wait(lambda: inside('test', '-e', '/proc/' + read('/run/ha/retained.pid').strip(), check=False).returncode == 1)
    retained_log = read('/run/ha/retained.log')
    assert any(text in retained_log for text in ('server closed the connection', 'SSL SYSCALL error', 'connection to server was lost')), retained_log
    for label in ('retained', 'commit-probe'):
        status = wait(lambda: read('/run/ha/' + label + '.exit').strip())
        assert status == '2', (label, status)
        (OUT / (label + '.exit')).write_text(status + '\n')
    event('commit_acknowledgement_lost', client_outcome='ambiguous; no retry')
    promote('b')
    observed = admin('b', 'select count(*) from app.commit_probe where id=99')
    assert observed == '0'
    event('independent_promoted_primary_commit_observation', node='b', rows=observed,
          qualification='Absent on authoritative B; client loss alone never establishes COMMIT outcome')
    publish('b', 2)
    time.sleep(31)  # Documented discovery refresh interval, not lock polling.
    attribute('b', 'promoted-b')
    negatives('b')
    assert admin('b', "select count(*) from app.transactions where id='never-committed'") == '0'
    event('uncommitted_transaction_absent_no_replay', node='b')
    # Independent grant checks use distinct peer keys, separate from discovery.
    # Stop discovery anyway so raw SQL is the only application traffic during zero-dial checks.
    stop('client')
    before = read('/run/ha/b.log').count('backend_open ')
    raw('b', 'wrong-audience', 'a.grant')
    bad = sql('select 1', port=6433)
    assert bad.returncode
    after = read('/run/ha/b.log').count('backend_open ')
    assert after == before
    event('wrong_grant_audience_rejected_zero_backend_dials', target='b', audience='a', before=before, after=after)
    (OUT / 'wrong-audience.stderr').write_bytes(bad.stderr)
    stop('wrong-audience')
    raw('b', 'fresh-b-audience', 'b.grant')
    attribute('b', 'grant-b', port=6433, source='127.0.1.17', client='fresh-b-audience')
    stop('fresh-b-audience')
    # A direct pin to stopped A must also fail independently of service discovery.
    start('old-pin', BIN, 'forward', '/run/ha/client.key', '127.0.0.1:6433', IDS['a'], '127.0.0.1:7432', '--relay-urls', 'direct')
    old = sql('select 1', port=6433)
    assert old.returncode
    (OUT / 'old-pin.stderr').write_bytes(old.stderr)
    stop('old-pin')
    admin('b', "INSERT INTO app.allowed VALUES ('written-on-b'); DELETE FROM app.allowed WHERE value='replicated'; UPDATE app.allowed SET value='replicated' WHERE value='written-on-b'; CREATE TABLE app.failback_marker(id int); INSERT INTO app.failback_marker VALUES(99)")
    clone('b', 'a')
    barrier('b', 'a')
    assert admin('a', 'select id from app.failback_marker') == '99'
    assert admin('a', "select rolpassword like 'SCRAM-SHA-256$%' from pg_authid where rolname='app'") == 't'
    fence('b')
    promote('a')
    publish('a', 3)
    start('client-back', 'env', 'NO_PROXY=localhost,127.0.0.1', 'SSL_CERT_FILE=/run/ha/ca', BIN,
          'forward-service', '/run/ha/client.key', '127.0.0.1:6432', '/run/ha/bootstrap', '/run/ha/state/state', '--relay-urls', 'direct')
    attribute('a', 'resynchronized-failback-a', client='client-back')
    negatives('a')
    assert admin('a', 'select id from app.failback_marker') == '99'
    assert read('/run/ha/bootstrap') == bootstrap
    REPORT.update(status='passed', tls='verify-full', channel_binding='require', discovery_authorization='static peer policy',
                  grants='separate raw-pin exact-audience check', no_transaction_replay=True,
                  interrupted_commit='Native client lost COMMIT acknowledgement during deferred trigger; ambiguous to client, no retry. Independent observer on promoted B found marker absent.',
                  limitations=['single-host clean external stop, not partition/STONITH or production HA',
                               'asynchronous WAL can lose unreplicated credential/revocation updates',
                               'logical replication does not synchronize roles/config',
                               'direct loopback path only; no public-relay HA claim'])
except BaseException:
    REPORT['status'] = 'failed'
    REPORT['failure'] = traceback.format_exc().replace(PASSWORD, '<redacted>').replace(OLD_PASSWORD, '<redacted>')
    raise
finally:
    for label in ('a', 'b', 'client', 'client-back', 'wrong-audience', 'fresh-b-audience', 'old-pin', 'retained', 'commit-probe', 'https'):
        data = read('/run/ha/' + label + '.log') if run('container', 'exists', NAME, check=False).returncode == 0 else ''
        if data:
            (OUT / (label + '.log')).write_text(data.replace(PASSWORD, '<redacted>').replace(OLD_PASSWORD, '<redacted>'))
    if run('container', 'exists', NAME, check=False).returncode == 0:
        for name in ('hba', 'ident', 'a.conf', 'b.conf', 'policy', 'bootstrap', 'ca', 'cert'):
            (OUT / name).write_text(read('/run/ha/' + name))
    cleanup = run('rm', '-f', '--volumes', '--ignore', NAME, check=False)
    REPORT['cleanup_removed_container'] = cleanup.returncode == 0 and run('container', 'exists', NAME, check=False).returncode == 1
    REPORT['finished_unix'] = time.time()
    REPORT['fixture_sha256'] = hashlib.sha256((OUT / 'fixture.py').read_bytes()).hexdigest()
    (OUT / 'result.json').write_text(json.dumps(REPORT, indent=2) + '\n')
    hashes = {str(p.relative_to(OUT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(OUT.iterdir()) if p.is_file()}
    (OUT / 'sha256.json').write_text(json.dumps(hashes, indent=2) + '\n')
    print(OUT, flush=True)
