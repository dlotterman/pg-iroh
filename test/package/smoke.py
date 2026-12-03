#!/usr/bin/env python3
"""Internal disposable packaged PostgreSQL smoke fixture."""
import argparse
from datetime import datetime, timezone
import json
import os
import re
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / 'test-results/package'
STATE = OUTPUT / 'state.json'
RESULT = OUTPUT / 'results.json'
PODMAN = os.environ.get('PODMAN', 'podman')
IMAGE = os.environ.get('PG_IROH_TEST_IMAGE', 'localhost/pg-iroh-test:pg18')
BIN = '/usr/lib/postgresql/18/bin/pg-iroh'
RELAY = 'https://iroh-relay.us-west-1.datumconnect.net/'


def run(*args, input=None, check=True):
    try:
        p = subprocess.run([PODMAN, *args], input=input, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=45)
    except subprocess.TimeoutExpired:
        raise RuntimeError('Podman action exceeded its 45-second deadline') from None
    if check and p.returncode:
        # Never print arguments: runtime environment includes a fresh test password.
        raise RuntimeError(p.stderr.decode(errors='replace'))
    return p


def network(mode, build=False):
    args = ['--network=host' if build else '--network=none' if mode == 'direct' else '--network=slirp4netns']
    if mode != 'direct' or build:
        for line in Path('/etc/hosts').read_text().splitlines():
            f = line.split()
            if len(f) > 1 and 'relay.example.test' in f[1:]:
                args += ['--add-host', f'relay.example.test:{f[0]}']
                break
    return args


def build():
    OUTPUT.mkdir(parents=True, exist_ok=True)
    jobs = os.environ.get('PG_IROH_BUILD_JOBS', '2')
    if jobs not in ('1', '2'):
        raise RuntimeError('PG_IROH_BUILD_JOBS must be 1 or 2')
    # An allowlist keeps Git, historical results and all runtime secrets out.
    with tempfile.TemporaryDirectory(prefix='pg-iroh-build-') as tmp:
        dest = Path(tmp)
        for name in ('Makefile', 'pg_iroh.control', 'src', 'sql', 'transport/Cargo.toml', 'transport/Cargo.lock', 'transport/src', 'transport/vendor'):
            source = ROOT / name
            if not source.exists():
                raise RuntimeError(f'Missing package source: {name}')
            if source.is_dir():
                shutil.copytree(source, dest / name, ignore=shutil.ignore_patterns('target', '*.o', '*.so', '*.bc', '.git'))
            else:
                (dest / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source, dest / name)
        shutil.copy2(ROOT / 'test/package/runtime.Containerfile', dest / 'Containerfile')
        print(f'Building package with make and DESTDIR install (Cargo jobs={jobs})…', flush=True)
        # Stream build output without buffering minutes of compiler diagnostics.
        subprocess.run([PODMAN, 'build', *network('relay', build=True), '--build-arg', f'CARGO_JOBS={jobs}', '-t', IMAGE, str(dest)], check=True, timeout=1800)


def cleanup():
    if STATE.exists():
        state = json.loads(STATE.read_text())
        # Fail visibly if removal fails, preserving the recovery state.
        run('rm', '-f', '--ignore', state['container'])
        exists = run('volume', 'exists', state['volume'], check=False)
        if exists.returncode == 0:
            run('volume', 'rm', state['volume'])
        elif exists.returncode != 1:
            raise RuntimeError(exists.stderr.decode(errors='replace'))
        STATE.unlink()
        print('Removed disposable container and data volume.')


def wait(fn, seconds=90):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = fn()
        if value:
            return value
        time.sleep(.5)
    raise RuntimeError('Timed out waiting for demo service; see test-results/package/results.json')


def declared_sql_version(control=ROOT / 'pg_iroh.control'):
    versions = re.findall(r"^\s*default_version\s*=\s*'([^']+)'\s*(?:#.*)?$", control.read_text(), re.MULTILINE)
    if len(versions) != 1:
        raise RuntimeError('pg_iroh.control must declare exactly one SQL default_version')
    return versions[0]


def source_commit():
    # The trusted dispatcher supplies the archived commit when .git is absent.
    commit = os.environ.get('PG_IROH_SOURCE_COMMIT')
    if commit is not None:
        if not re.fullmatch(r'[0-9a-f]{40}', commit):
            raise RuntimeError('PG_IROH_SOURCE_COMMIT must be a full commit SHA')
        return commit
    return subprocess.check_output(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'], text=True).strip()


def run_case(mode, measurement=None):
    OUTPUT.mkdir(parents=True, exist_ok=True)
    expected_sql_version = declared_sql_version()
    if STATE.exists():
        raise RuntimeError('A previous fixture has cleanup state; run python3 test/package/smoke.py cleanup first')
    name = 'pg-iroh-test-' + secrets.token_hex(5)
    volume = name + '-data'
    password = secrets.token_urlsafe(24)
    evidence = {'started_at_utc': datetime.now(timezone.utc).isoformat(), 'status': 'running', 'mode': mode, 'image': IMAGE, 'historical_evidence_used': False,
                'source_commit': source_commit()}
    evidence['image_id'] = run('image', 'inspect', '--format', '{{.Id}}', IMAGE).stdout.decode().strip()
    def inside(*args, **kwargs):
        return run('exec', '-i', name, *args, **kwargs)
    def sql(query, tunnel=False, good_password=True, check=True):
        conn = ('host=demo.local hostaddr=127.0.0.1 port=15432 dbname=postgres user=postgres '
                'sslmode=verify-full sslrootcert=/run/demo/cert.pem channel_binding=require connect_timeout=5') if tunnel else 'dbname=postgres user=postgres'
        return inside('env', 'PGPASSWORD=' + (password if good_password else 'incorrect-fixture-password'),
                      'psql', '-X', '-v', 'ON_ERROR_STOP=1', '-At', conn, '-c', query, check=check)
    def logs():
        return run('logs', name, check=False).stderr.decode(errors='replace') + run('logs', name, check=False).stdout.decode(errors='replace')
    def start_forward(server):
        helper_args = ['--relay-urls', 'default' if mode == 'default' else RELAY if mode == 'relay' else 'direct']
        if mode == 'default':
            current = logs().splitlines()
            homes = [line.rsplit(' relay=', 1)[1].split()[0] for line in current if line.startswith('server_ready endpoint=' + server + ' ') and ' relay=' in line]
            members = {line.rsplit(' url=', 1)[1] for line in current if line.startswith('configured_relay mode=Default url=')}
            assert homes and homes[-1] in members, 'Missing advertised home in default relay map'
            evidence.setdefault('advertised_home_relays', []).append(homes[-1])
            evidence['default_relay_map'] = sorted(members)
            helper_args += ['--remote-relay', homes[-1]]
        run('exec', '--detach', name, 'sh', '-ec', 'exec "$@" > /run/demo/forward.log 2>&1', 'sh', BIN,
               'forward', '/run/demo/client.key', '127.0.0.1:15432', server, '127.0.0.1:15433', *helper_args)
        wait(lambda: inside('cat', '/run/demo/forward.log', check=False).stdout.find(b'client_ready') >= 0)
    def helper_identity():
        # Read the actual executable and parent of the server helper, not the forwarder.
        script = '''for p in /proc/[0-9]*; do
          [ "$(readlink "$p/exe" 2>/dev/null)" = /usr/lib/postgresql/18/bin/pg-iroh ] || continue
          tr '\\000' ' ' < "$p/cmdline" | grep -q supervised-v3 || continue
          echo "helper_pid=${p##*/}"; cat "$p/status" | grep -E '^(Name|PPid|Uid):'
          parent=$(awk '/^PPid:/ {print $2}' "$p/status")
          echo "parent_exe=$(readlink /proc/$parent/exe)"
          tr '\\000' ' ' < /proc/$parent/cmdline; echo
        done'''
        identity = run('exec', '--user', 'postgres', name, 'sh', '-ec', script).stdout.decode().strip()
        return identity if 'helper_pid=' in identity and 'parent_exe=/usr/lib/postgresql/18/bin/postgres' in identity else ''
    try:
        STATE.write_text(json.dumps({'container': name, 'volume': volume}))
        run('volume', 'create', volume)
        args = ['run', '-d', '--name', name, *network(mode), '-v', f'{volume}:/var/lib/postgresql',
                '-e', 'POSTGRES_PASSWORD=' + password, '-e', 'POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256']
        args += [IMAGE, 'sh', '-ec', '''
          mkdir -p -m 755 /run/demo
          openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 2 -subj /CN=demo.local \
            -addext subjectAltName=DNS:demo.local -keyout /run/demo/tls.key -out /run/demo/cert.pem
          chown postgres:postgres /run/demo/tls.key; chmod 600 /run/demo/tls.key
          exec docker-entrypoint.sh postgres -c listen_addresses=127.0.0.1 -c ssl=on \
            -c ssl_cert_file=/run/demo/cert.pem -c ssl_key_file=/run/demo/tls.key \
            -c log_connections=receipt,authentication,authorization
        ''']
        run(*args)
        wait(lambda: inside('sh', '-ec', 'test "$(cat /proc/1/comm)" = postgres && pg_isready -q -U postgres', check=False).returncode == 0)
        identities = {}
        for role in ('server', 'client'):
            identities[role] = inside(BIN, 'keygen', f'/run/demo/{role}.key').stdout.decode().strip()
        inside('chown', 'postgres:postgres', '/run/demo/server.key')
        inside('sh', '-ec', 'cat > /run/demo/peers; chmod 644 /run/demo/peers', input=(identities['client'] + '\n').encode())
        inside('sh', '-ec', 'cat > "$PGDATA/pg_hba.conf"', input=b'local all all trust\nhostssl all all 127.0.0.2/32 scram-sha-256\nhost all all 127.0.0.2/32 reject\nhost all all 0.0.0.0/0 reject\nhost all all ::/0 reject\n')
        settings = {'shared_preload_libraries': 'pg_iroh', 'pg_iroh.enabled': 'on', 'pg_iroh.helper_path': BIN,
                    'pg_iroh.key_file': '/run/demo/server.key', 'pg_iroh.peer_policy_file': '/run/demo/peers',
                    'pg_iroh.udp_address': '127.0.0.1:15433', 'pg_iroh.backend_address': '127.0.0.1:5432',
                    'pg_iroh.backend_source': '127.0.0.2',
                    'pg_iroh.relay_urls': 'default' if mode == 'default' else RELAY if mode == 'relay' else 'direct'}
        for key, value in settings.items():
            sql(f"ALTER SYSTEM SET {key} = '{value}'")
        run('restart', '--time', '15', name)
        wait(lambda: 'server_ready' in logs())
        evidence['helper_before_restart'] = wait(helper_identity)
        start_forward(identities['server'])
        wait(lambda: sql('SELECT 1', tunnel=True, check=False).returncode == 0)
        bad_password = sql('SELECT 1', tunnel=True, good_password=False, check=False)
        assert bad_password.returncode != 0 and b'password authentication failed for user' in bad_password.stderr, bad_password.stderr.decode()
        assert sql("SELECT to_regprocedure('pg_iroh_version()') IS NULL").stdout.strip() == b't'
        sql('CREATE EXTENSION pg_iroh', tunnel=True)
        version = sql('SELECT pg_iroh_version()', tunnel=True).stdout.decode().strip()
        assert version == expected_sql_version, version  # module reports the package version
        installed_version = sql("SELECT extversion FROM pg_extension WHERE extname='pg_iroh'").stdout.decode().strip()
        accepted_versions = {'0.1.0', '0.1.1', expected_sql_version} if measurement is not None else {expected_sql_version}
        assert installed_version in accepted_versions, (installed_version, expected_sql_version)
        evidence['expected_extension_version'] = expected_sql_version
        evidence['installed_extension_version'] = installed_version
        if installed_version != '0.1.0':
            wait(lambda: sql('SELECT public.pg_iroh_ready()').stdout.strip() == b't')
        source = sql("SELECT host(inet_client_addr()) || '|' || ssl::text FROM pg_stat_ssl WHERE pid=pg_backend_pid()", tunnel=True).stdout.decode().strip()
        assert source == '127.0.0.2|true', source
        sql("CREATE TABLE fixture_orders (item text PRIMARY KEY, quantity integer, cents integer); INSERT INTO fixture_orders VALUES ('coffee',2,350),('tea',3,250),('cake',1,500)", tunnel=True)
        query = "SELECT count(*) || ' orders, ' || sum(quantity) || ' items, ' || sum(quantity*cents) || ' cents' FROM fixture_orders"
        expected = '3 orders, 6 items, 1950 cents'
        assert sql(query, tunnel=True).stdout.decode().strip() == expected
        assert sql("SELECT rolpassword LIKE 'SCRAM-SHA-256$%' FROM pg_authid WHERE rolname='postgres'").stdout.strip() == b't'
        sql('DROP EXTENSION pg_iroh', tunnel=True)
        assert sql("SELECT to_regprocedure('pg_iroh_version()') IS NULL").stdout.strip() == b't'
        assert helper_identity() == evidence['helper_before_restart']
        assert sql(query, tunnel=True).stdout.decode().strip() == expected
        evidence['drop_keeps_cluster_helper_and_tunnel'] = True
        path = 'relay:' + RELAY if mode == 'relay' else 'relay:' + evidence['advertised_home_relays'][-1] if mode == 'default' else 'ip:127.0.0.1:15433'
        forward_log = inside('cat', '/run/demo/forward.log').stdout.decode()
        paths = [line.split(' path=', 1)[1] for line in forward_log.splitlines() if line.startswith('connected ')]
        expected_paths = {'relay:' + url for url in evidence['default_relay_map']} if mode == 'default' else {path}
        assert paths and set(paths) <= expected_paths, forward_log
        path = ', '.join(sorted(set(paths)))
        evidence.update({'version': version, 'source_and_tls': source, 'selected_paths': sorted(set(paths)), 'endpoint_ids': identities, 'sql_result': expected, 'wrong_password_rejected': True})
        if measurement is not None:
            measurement(inside, sql, evidence)
        else:
            ready_before_restart = logs().count('server_ready endpoint=' + identities['server'])
            run('restart', '--time', '15', name)
            wait(lambda: inside('pg_isready', '-q', '-U', 'postgres', check=False).returncode == 0)
            wait(lambda: logs().count('server_ready endpoint=' + identities['server']) > ready_before_restart)
            wait(helper_identity)
            evidence['helper_after_restart'] = helper_identity()
            start_forward(identities['server'])
            wait(lambda: sql(query, tunnel=True, check=False).stdout.decode().strip() == expected)
            restarted_forward_log = inside('cat', '/run/demo/forward.log').stdout.decode()
            restarted_paths = [line.split(' path=', 1)[1] for line in restarted_forward_log.splitlines() if line.startswith('connected ')]
            expected_paths = {'relay:' + url for url in evidence['default_relay_map']} if mode == 'default' else {path}
            assert restarted_paths and set(restarted_paths) <= expected_paths, restarted_forward_log
            evidence['selected_paths_after_restart'] = sorted(set(restarted_paths))
            evidence['endpoint_identity_survives_restart'] = True
            evidence['data_survives_postgres_restart'] = True
        evidence['status'] = 'passed'
        print(f'pg_iroh {version}; PostgreSQL TLS verified; source {source}\n{expected}\nselected path {path}\n' + evidence.get('helper_after_restart', evidence['helper_before_restart']), flush=True)
    except BaseException as error:
        evidence['status'] = 'failed'
        evidence['error'] = str(error)
        if STATE.exists():
            evidence['server_log'] = logs()
            evidence['forward_log'] = inside('cat', '/run/demo/forward.log', check=False).stdout.decode(errors='replace')
        raise
    finally:
        evidence['finished_at_utc'] = datetime.now(timezone.utc).isoformat()
        RESULT.write_text(json.dumps(evidence, indent=2) + '\n')
        cleanup()
        evidence['cleanup_removed_container_and_volume'] = True
        RESULT.write_text(json.dumps(evidence, indent=2) + '\n')
        print('Evidence: test-results/package/results.json', flush=True)


def main():
    if not __debug__:
        raise SystemExit('Run without python -O: fixture checks require assertions')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('build', 'run', 'smoke', 'cleanup'))
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--direct', action='store_true', help='explicit offline runtime (build still downloads)')
    modes.add_argument('--default-relay', action='store_true', help='use the normal Iroh public relay default')
    modes.add_argument('--datum-relay', action='store_true', help='explicitly validate through the Datum San Jose relay')
    args = parser.parse_args()
    if args.command in ('build', 'smoke'):
        build()
    if args.command in ('run', 'smoke'):
        run_case('direct' if args.direct or not args.default_relay and not args.datum_relay else 'relay' if args.datum_relay else 'default')
    if args.command == 'cleanup':
        cleanup()


if __name__ == '__main__':
    main()
