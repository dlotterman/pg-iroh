#!/usr/bin/env python3
"""Fresh-image acceptance: real supervisor signals, live SQL, measured cleanup."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import secrets
import select
import subprocess
import time

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('demo', ROOT / 'test/package/smoke.py')
d = importlib.util.module_from_spec(spec)
spec.loader.exec_module(d)


class Session:
    def __init__(self, name, conn, password):
        self.p = subprocess.Popen([d.PODMAN, 'exec', '-i', name, 'env', 'PGPASSWORD=' + password,
                                   'psql', '-XAtq', '-v', 'ON_ERROR_STOP=1', conn],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.buffer = b''

    def query(self, sql, seconds=5):
        marker = secrets.token_hex(10).encode()
        self.p.stdin.write(sql.encode() + b'\n\\echo ' + marker + b'\n')
        self.p.stdin.flush()
        end = time.monotonic() + seconds
        while marker + b'\n' not in self.buffer:
            left = end - time.monotonic()
            assert left > 0, 'live SQL exceeded deadline'
            assert select.select([self.p.stdout], [], [], left)[0], 'live SQL stalled'
            data = os.read(self.p.stdout.fileno(), 4096)
            assert data, 'live SQL disconnected: ' + self.p.stderr.read().decode()
            self.buffer += data
        result, self.buffer = self.buffer.split(marker + b'\n', 1)
        return result.decode().strip()

    def close(self):
        if self.p.poll() is None:
            self.p.stdin.close()
            try:
                self.p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.p.kill()
                self.p.wait()
        self.p.stdout.close()
        self.p.stderr.close()


def test(mode):
    name = 'pg-iroh-reload33-' + secrets.token_hex(5)
    password = secrets.token_urlsafe(20)
    sessions = []
    evidence = {'mode': mode, 'image': d.IMAGE, 'cases': [], 'bound_seconds': 5, 'clock': 'PostgreSQL clock_timestamp, before publication through backend disappearance'}
    relay = 'default' if mode == 'default' else d.RELAY if mode == 'datum' else 'direct'
    ports = {'a': 16432, 'b': 16434, 'unknown': 16436}
    def inside(*args, **kwargs):
        return d.run('exec', '-i', name, *args, **kwargs)
    def sql(query):
        return inside('psql', '-XAtq', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-c', query).stdout.decode().strip()
    def logs():
        result = d.run('logs', name)
        return result.stdout.decode() + result.stderr.decode()
    def write(text, mode='644'):
        # Replace a completely written, correctly owned inode in the same directory.
        inside('sh', '-ec', 'cat > /run/reload/policy.next; chown postgres:postgres /run/reload/policy.next; chmod "$1" /run/reload/policy.next; mv /run/reload/policy.next /run/reload/policy', 'write', mode, input=text.encode())
    def reload(expect='success'):
        old = logs().count('policy_reload ' + expect)
        started = time.monotonic()
        assert sql('SELECT pg_reload_conf()') == 't'
        d.wait(lambda: logs().count('policy_reload ' + expect) > old, seconds=5)
        return started
    def conn(peer, role=None):
        role = role or ('agent_' + peer)
        return (f'host=demo.local hostaddr=127.0.0.1 port={ports[peer]} user={role} dbname=postgres '
                'sslmode=verify-full sslrootcert=/run/reload/cert.pem channel_binding=require connect_timeout=3')
    def session(peer):
        item = Session(name, conn(peer), password)
        sessions.append(item)
        return item
    def attempt(peer):
        return inside('env', 'PGPASSWORD=' + password, 'psql', '-XAtq', '-v', 'ON_ERROR_STOP=1', conn(peer, 'agent_a' if peer == 'unknown' else None), '-c', 'SELECT 1', check=False)
    def disconnected(item):
        try:
            item.query('SELECT 1;', seconds=5)
        except (AssertionError, BrokenPipeError):
            return
        raise AssertionError('revoked peer SQL connection survived')
    def pids():
        worker = logs().split("pg_iroh started pid=")[-1].split()[0]
        helper = logs().split('lifecycle event=child_forked generation=')[-1].split(' pid=')[1].splitlines()[0].strip()
        assert worker.isdigit() and helper.isdigit(), (worker, helper)
        inside('sh', '-ec', 'test -d /proc/"$1" && test -d /proc/"$2"', 'pids', worker, helper)
        return worker, helper
    def reload_release(condition):
        # Time signal-to-backend-release inside PostgreSQL, independent of Podman
        # process-launch/log retrieval latency. The bound starts BEFORE publication.
        old = logs().count('policy_reload success')
        result = admin.query("""TRUNCATE reload_observation;
DO $$ DECLARE began timestamptz := clock_timestamp(); BEGIN
  PERFORM pg_reload_conf();
  LOOP
    PERFORM pg_stat_clear_snapshot();
    EXIT WHEN NOT EXISTS (SELECT FROM pg_stat_activity WHERE """ + condition + """);
    IF clock_timestamp() - began >= interval '5 seconds' THEN
      RAISE EXCEPTION 'revoked backend survived 5 seconds';
    END IF;
    PERFORM pg_sleep(.01);
  END LOOP;
  INSERT INTO reload_observation VALUES (extract(epoch from clock_timestamp()-began));
END $$;
SELECT seconds FROM reload_observation;
""", seconds=7)
        elapsed = float(result.splitlines()[-1])
        assert elapsed < 5
        d.wait(lambda: logs().count('policy_reload success') > old, seconds=5)
        return elapsed
    try:
        evidence['image_id'] = d.run('image', 'inspect', '--format', '{{.Id}}', d.IMAGE).stdout.decode().strip()
        startup = '''mkdir -p /run/reload
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 2 -subj /CN=demo.local -addext subjectAltName=DNS:demo.local -keyout /run/reload/key.pem -out /run/reload/cert.pem
for peer in server a b unknown; do /usr/lib/postgresql/18/bin/pg-iroh keygen /run/reload/$peer.key > /run/reload/$peer.id; done
printf '%s 127.0.1.17\\n%s 127.0.1.18\\n' "$(cat /run/reload/a.id)" "$(cat /run/reload/b.id)" > /run/reload/policy
chown -R postgres:postgres /run/reload; chmod 600 /run/reload/*.key /run/reload/key.pem
exec docker-entrypoint.sh postgres -c listen_addresses=127.0.0.1 -c ssl=on -c ssl_cert_file=/run/reload/cert.pem -c ssl_key_file=/run/reload/key.pem -c shared_preload_libraries=pg_iroh -c pg_iroh.enabled=on -c pg_iroh.helper_path=/usr/lib/postgresql/18/bin/pg-iroh -c pg_iroh.key_file=/run/reload/server.key -c pg_iroh.peer_policy_file=/run/reload/policy -c pg_iroh.udp_address=127.0.0.1:16433 -c pg_iroh.backend_source=127.0.0.2 -c pg_iroh.backend_address=127.0.0.1:5432 -c pg_iroh.relay_urls="$1"
'''
        d.run('run', '-d', '--name', name, *d.network('direct' if mode == 'direct' else 'relay'),
              '--tmpfs', '/var/lib/postgresql', '-e', 'POSTGRES_PASSWORD=' + password,
              d.IMAGE, 'sh', '-ec', startup, 'startup', relay)
        d.wait(lambda: inside('sh', '-ec', 'test "$(cat /proc/1/comm)" = postgres && pg_isready -q -U postgres', check=False).returncode == 0)
        d.wait(lambda: 'server_ready' in logs())
        keys = {peer: inside('cat', f'/run/reload/{peer}.id').stdout.decode().strip() for peer in ('server', *ports)}
        original = f"{keys['a']} 127.0.1.17\n{keys['b']} 127.0.1.18\n"
        for peer in ('a', 'b'):
            sql(f"CREATE ROLE agent_{peer} LOGIN PASSWORD '{password}'")
        sql('CREATE TABLE reload_items(peer text); GRANT SELECT,INSERT ON reload_items TO agent_a,agent_b')
        hba = ('local all all trust\nhostssl postgres agent_a 127.0.1.17/32 scram-sha-256\n'
               'hostssl postgres agent_b 127.0.1.18/32 scram-sha-256\n'
               'host all all 127.0.1.19/32 reject\nhost all all 127.0.0.0/8 reject\n')
        inside('sh', '-ec', 'cat > "$PGDATA/pg_hba.conf"', input=hba.encode())
        reload()
        options = ['--relay-urls', relay]
        if mode == 'default':
            ready = [line for line in logs().splitlines() if line.startswith('server_ready ')][-1]
            home = ready.split(' relay=')[1].split()[0]
            members = {line.split(' url=', 1)[1] for line in logs().splitlines() if line.startswith('configured_relay mode=Default url=')}
            assert home in members
            options += ['--remote-relay', home]
        for peer, port in ports.items():
            d.run('exec', '--user', 'postgres', '--detach', name, 'sh', '-ec',
                  'label=$1; shift; exec "$@" > /run/reload/$label.log 2>&1', 'start', peer,
                  d.BIN, 'forward', f'/run/reload/{peer}.key', f'127.0.0.1:{port}', keys['server'], '127.0.0.1:16433', *options)
            d.wait(lambda: b'client_ready' in inside('cat', f'/run/reload/{peer}.log').stdout)
        print('forwarders ready; beginning live transactions', flush=True)
        before_pids = pids()
        admin = Session(name, 'user=postgres dbname=postgres', password)
        sessions.append(admin)
        admin.query('CREATE TEMP TABLE reload_observation(seconds numeric);')
        a, b = session('a'), session('b')
        apid, atx = a.query("BEGIN; INSERT INTO reload_items VALUES('a'); SELECT pg_backend_pid() || '|' || txid_current();").split('|')
        bpid, btx = b.query("BEGIN; INSERT INTO reload_items VALUES('b'); SELECT pg_backend_pid() || '|' || txid_current();").split('|')
        assert a.query('SELECT host(inet_client_addr());') == '127.0.1.17'
        # Invalid complete snapshots must leave both sessions and new admission intact.
        invalid = [('malformed', 'invalid\n', '644'),
                   ('truncated', keys['a'][:20], '644'),
                   ('duplicate_peer', original + keys['a'] + '\n', '644'),
                   ('duplicate_source', f"{keys['a']} 127.0.1.17\n{keys['b']} 127.0.1.17\n", '644'),
                   ('unsafe', original, '666')]
        for label, text, permissions in invalid:
            time.sleep(1.05)  # failure reporting is intentionally limited to once/second
            write(text, permissions)
            reload('failed')
            assert a.query("SELECT pg_backend_pid() || '|' || txid_current();") == apid + '|' + atx
            assert b.query("SELECT pg_backend_pid() || '|' || txid_current();") == bpid + '|' + btx
            assert attempt('a').returncode == 0
            evidence['cases'].append(label + '_retains_sessions_and_admission')
            print('retained policy on ' + label, flush=True)
        time.sleep(1.05)
        inside('rm', '/run/reload/policy')
        reload('failed')
        assert b.query("SELECT pg_backend_pid() || '|' || txid_current();") == bpid + '|' + btx
        evidence['cases'].append('missing_retains_last_valid')
        write(f"{keys['b']} 127.0.1.18\n")
        evidence['removal_backend_release_seconds'] = reload_release('pid=' + apid)
        disconnected(a)
        assert sql("SELECT count(*) FROM reload_items WHERE peer='a'") == '0'
        assert b.query("SELECT pg_backend_pid() || '|' || txid_current();") == bpid + '|' + btx
        before = logs().count('backend_dial ')
        assert attempt('a').returncode != 0
        assert logs().count('backend_dial ') == before
        assert pids() == before_pids
        evidence['cases'].append('a_disconnect_rollback_no_reconnect_b_unchanged')
        print('A removed; B transaction retained', flush=True)
        write(original)
        reload()
        a2 = session('a')
        a2pid = a2.query("BEGIN; INSERT INTO reload_items VALUES('a-remap'); SELECT pg_backend_pid();")
        write(f"{keys['a']} 127.0.1.19\n{keys['b']} 127.0.1.18\n")
        evidence['remap_backend_release_seconds'] = reload_release('pid=' + a2pid)
        disconnected(a2)
        assert sql("SELECT count(*) FROM reload_items WHERE peer='a-remap'") == '0'
        denied = attempt('a')
        assert denied.returncode and b'pg_hba.conf rejects connection' in denied.stderr, denied.stderr
        assert 'local=127.0.1.19:' in logs()
        assert b.query("SELECT pg_backend_pid() || '|' || txid_current();") == bpid + '|' + btx
        evidence['cases'].append('mapping_change_revokes_old_backend_and_uses_fresh_hba')
        print('A remapped with fresh HBA; B transaction retained', flush=True)
        # Repeated accepted/revoked transitions plus simultaneous connects exercise publication.
        race_results = []
        for _ in range(12):
            write(original)
            reload()
            racer = Session(name, conn('a'), password)
            sessions.append(racer)
            write(f"{keys['b']} 127.0.1.18\n")
            elapsed = reload_release("usename='agent_a'")
            try:
                racer.query('SELECT 1;', seconds=5)
            except (AssertionError, BrokenPipeError):
                pass
            assert admin.query("SELECT count(*) FROM pg_stat_activity WHERE usename='agent_a';") == '0'
            race_results.append(elapsed)
            before = logs().count('backend_dial ')
            assert attempt('a').returncode
            assert attempt('unknown').returncode
            assert logs().count('backend_dial ') == before
        evidence['reload_accept_races'] = {'iterations': len(race_results), 'max_cleanup_seconds': max(race_results)}
        assert b.query("SELECT pg_backend_pid() || '|' || txid_current();") == bpid + '|' + btx
        assert b.query('COMMIT; SELECT count(*) FROM reload_items;') == '1'
        assert sql("SELECT string_agg(peer,',') FROM reload_items") == 'b'
        assert pids() == before_pids
        evidence['retained_worker_helper_backend_pids'] = [*before_pids, bpid]
        evidence['cases'].append('b_original_transaction_commits_after_all_reloads')
        evidence['paths'] = {}
        for peer in ('a', 'b'):
            text = inside('cat', f'/run/reload/{peer}.log').stdout.decode()
            paths = [line.split(' path=')[1] for line in text.splitlines() if line.startswith('connected ')]
            assert paths
            if mode == 'direct':
                assert all(path.startswith('ip:') for path in paths)
            elif mode == 'datum':
                assert all(path == 'relay:' + d.RELAY for path in paths)
            else:
                assert all(path in {'relay:' + member for member in members} for path in paths)
            evidence['paths'][peer] = paths
        for item in sessions:
            item.close()
        sessions.clear()
        # pg_ctl fast stop must reap the actual helper and leave no networking process.
        old_shutdowns = logs().count('database system is shut down')
        old_reaps = logs().count('helper reaped on shutdown') + logs().count('helper already absent on shutdown')
        stopped = inside('su', 'postgres', '-c', 'pg_ctl -D "$PGDATA" -m fast -w stop', check=False)
        # Stopping PID1 also ends the exec process; require new server/reap evidence.
        d.wait(lambda: logs().count('database system is shut down') > old_shutdowns, seconds=5)
        assert logs().count('helper reaped on shutdown') + logs().count('helper already absent on shutdown') > old_reaps
        assert d.run('inspect', '--format', '{{.State.Running}}', name).stdout.strip() == b'false'
        evidence['shutdown_exec_returncode'] = stopped.returncode
        evidence['cases'].append('supervisor_shutdown_reaps_helper')
        evidence['status'] = 'passed'
    except BaseException:
        evidence['status'] = 'failed'
        try:
            Path(args.output + '.server.log').write_text(logs())
        except Exception:
            pass
        raise
    finally:
        for item in sessions:
            item.close()
        try:
            Path(args.output + '.server.log').write_text(logs())
        except Exception:
            pass
        d.run('rm', '-f', '--ignore', name)
        assert d.run('container', 'exists', name, check=False).returncode == 1
        evidence['cleanup_verified'] = True
        Path(args.output).write_text(json.dumps(evidence, indent=2) + '\n')
        print(json.dumps(evidence, indent=2), flush=True)


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Run without Python optimization: acceptance checks require assertions')
    parser = argparse.ArgumentParser()
    parser.add_argument('--mode', choices=['direct', 'default', 'datum'], default='direct')
    parser.add_argument('--output', required=True)
    args = parser.parse_args()
    test(args.mode)
