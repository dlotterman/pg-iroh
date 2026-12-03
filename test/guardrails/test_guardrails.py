#!/usr/bin/env python3
"""Disposable SQL-only PG18 acceptance. No image pull, build, port, or cloud API."""
import json
import os
from pathlib import Path
import secrets
import shlex
import subprocess
import time
import tempfile
import uuid

ROOT = Path(__file__).resolve().parents[2]
IMAGE = 'docker.io/library/postgres:18-bookworm@sha256:e742a2668255221388004f3a42b6150a2103f5054ab3a4a93ae9e4f01e551c35'
ENGINE = shlex.split(os.environ.get('PODMAN', 'podman'))
NAME = 'pg-iroh-guardrails-' + uuid.uuid4().hex[:10]
PASSWORD = secrets.token_hex(24)
RESULTS = []
SESSIONS = []


def engine(*args, **kw):
    return subprocess.run(ENGINE + list(args), text=True, capture_output=True,
                          timeout=kw.pop('timeout', 15), **kw)


def command(sql, user='postgres', db='agents'):
    # Credentials passed on stdin below, never in argv or repository files.
    return ['exec', '-i', NAME, 'sh', '-c',
            'read -r PGPASSWORD; export PGPASSWORD; exec psql -X -w -h 127.0.0.1 '
            '-v ON_ERROR_STOP=1 -v VERBOSITY=verbose -At -U "$1" -d "$2"',
            'guardrails', user, db]


def sql(query, user='postgres', db='agents', timeout=10):
    return engine(*command(query, user, db), input=PASSWORD + '\n' + query + '\n', timeout=timeout)


def ok(query, user='postgres', db='agents', expected=None):
    p = sql(query, user, db)
    assert p.returncode == 0, p.stderr
    if expected is not None:
        assert p.stdout.strip() == expected, (query, p.stdout, expected)
    return p.stdout.strip()


def denied(label, query, message, user='agent', db='agents'):
    start = time.monotonic()
    p = sql(query, user, db)
    assert p.returncode != 0 and message in p.stderr, (label, p.returncode, p.stderr)
    if label in ('statement timeout', 'lock timeout'):
        assert .1 < time.monotonic()-start < 7, (label, 'timeout outside demonstration bound')
    RESULTS.append({'case': label, 'error': message, 'seconds': round(time.monotonic()-start, 3)})


def session(query, user='postgres'):
    p = subprocess.Popen(ENGINE + command(query, user), text=True, stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    SESSIONS.append(p)
    p.stdin.write(PASSWORD + '\n' + query + '\n')
    p.stdin.flush()
    return p


def finish(p):
    p.stdin.close()
    p.stdin = None
    return p.communicate(timeout=12)


def wait_activity(predicate):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if ok('SELECT count(*) FROM pg_stat_activity WHERE ' + predicate) == '1':
            return
        time.sleep(.1)
    raise AssertionError('session did not reach expected state: ' + predicate)


def main():
    assert engine('image', 'exists', IMAGE).returncode == 0, 'pinned image must already exist; no automatic pull'
    image_id = engine('image', 'inspect', '--format', '{{.Id}}', IMAGE).stdout.strip()
    try:
        with tempfile.TemporaryDirectory(prefix='pg-iroh-guardrails-') as secret_dir:
            secret = Path(secret_dir) / 'password'
            secret.write_text(PASSWORD + '\n')
            secret.chmod(0o600)
            p = engine('run', '-d', '--name', NAME, '--network=none', '--tmpfs', '/var/lib/postgresql',
                       '-v', f'{secret}:/run/guardrails-password:ro',
                       '-e', 'POSTGRES_HOST_AUTH_METHOD=scram-sha-256',
                       '-e', 'POSTGRES_PASSWORD_FILE=/run/guardrails-password', IMAGE)
            assert p.returncode == 0, p.stderr
            # Keep the bind file alive until entrypoint has consumed it below.
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline:
                try:
                    ready = sql('SELECT 1', db='postgres', timeout=min(3, deadline - time.monotonic()))
                except subprocess.TimeoutExpired:
                    continue
                if ready.returncode == 0:
                    break
                time.sleep(.5)
            else:
                raise AssertionError('PostgreSQL startup failed')
        ok('CREATE ROLE app_owner NOLOGIN; CREATE DATABASE agents OWNER app_owner; '
           'CREATE DATABASE forbidden; REVOKE ALL ON DATABASE forbidden FROM PUBLIC;', db='postgres')
        ok('SET ROLE app_owner; CREATE SCHEMA app; CREATE TABLE app.items(id int, tenant name); '
           "INSERT INTO app.items VALUES (1, 'agent'), (2, 'other'); "
           'CREATE SCHEMA private; CREATE TABLE private.secret(id int); '
           'CREATE TABLE app.ungranted(id int);')
        template = (ROOT / 'sql/agent-role-template.sql').read_text()
        variables = '\\set db agents\n\\set owner app_owner\n\\set reader agent_read\n\\set agent agent\n\\set schema app\n\\set table items\n'
        ok(variables + template)
        ok("SET password_encryption='scram-sha-256'; ALTER ROLE agent PASSWORD '" + PASSWORD + "'; CREATE ROLE outsider LOGIN PASSWORD '" + PASSWORD + "';")
        ok('SET ROLE app_owner; CREATE FUNCTION app.future_function() RETURNS int LANGUAGE sql AS $$SELECT 42$$;')
        denied('future function PUBLIC execute removed', 'SELECT app.future_function()', '42501')
        ok('SELECT count(*) FROM app.items', 'agent', expected='2')
        for label, query, message in [
            ('write', "INSERT INTO app.items VALUES (3, 'agent')", '42501'),
            ('ungranted object', 'SELECT * FROM app.ungranted', '42501'),
            ('private schema', 'SELECT * FROM private.secret', '42501'),
            ('create schema', 'CREATE SCHEMA escape', '42501'),
            ('create public object', 'CREATE TABLE public.escape(id int)', '42501'),
            ('temporary object', 'CREATE TEMP TABLE escape(id int)', '42501'),
            ('change owner', 'ALTER TABLE app.items OWNER TO agent', '42501'),
            ('owner role', 'SET ROLE app_owner', '42501'),
            ('read group SET denied', 'SET ROLE agent_read', '42501'),
            ('predefined privileged role', 'SET ROLE pg_write_server_files', '42501'),
            ('grant membership', 'GRANT app_owner TO agent', '42501'),
            ('create role', 'CREATE ROLE escape', '42501'),
            ('create database', 'CREATE DATABASE escape', '42501'),
        ]:
            denied(label, query, message)
        denied('wrong database valid credentials', 'SELECT 1', 'User does not have CONNECT privilege.', db='forbidden')
        denied('wrong role valid password', 'SELECT 1', 'User does not have CONNECT privilege.', user='outsider')
        ok("SELECT rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls FROM pg_roles WHERE rolname='agent'", expected='f')
        ok("SELECT count(*) FROM pg_auth_members WHERE member='agent'::regrole", expected='1')
        defaults = 'SHOW statement_timeout; SHOW lock_timeout; SHOW idle_in_transaction_session_timeout;'
        ok(defaults, 'agent', expected='1500ms\n300ms\n1500ms')
        ok('SET statement_timeout=0; SET lock_timeout=0; SET idle_in_transaction_session_timeout=0; ' + defaults,
           'agent', expected='SET\nSET\nSET\n0\n0\n0')
        ok(defaults, 'agent', expected='1500ms\n300ms\n1500ms')
        ok('SET statement_timeout=0; SET lock_timeout=0; SET idle_in_transaction_session_timeout=0; SET ROLE agent; ' + defaults,
           expected='SET\nSET\nSET\nSET\n0\n0\n0')
        denied('statement timeout', 'SELECT pg_sleep(8)', '57014')
        holder = session('BEGIN; LOCK app.items IN ACCESS EXCLUSIVE MODE; SELECT pg_sleep(8); ROLLBACK;')
        try:
            wait_activity("usename='postgres' AND wait_event='PgSleep'")
            denied('lock timeout', 'SELECT * FROM app.items', '55P03')
        finally:
            finish(holder)
        idle = session('BEGIN; SELECT 1;', 'agent')
        try:
            idle_start = time.monotonic()
            wait_activity("usename='agent' AND state='idle in transaction'")
            time.sleep(2.5)
            idle.stdin.write('SELECT 1;\n')
            idle.stdin.flush()
            out, err = finish(idle)
            assert idle.returncode != 0 and '25P03' in err and 'idle-in-transaction timeout' in err, (out, err)
            assert 1 < time.monotonic()-idle_start < 8, 'idle timeout outside demonstration bound'
            RESULTS.append({'case': 'idle transaction terminated', 'error': '25P03'})
        finally:
            if idle.poll() is None:
                idle.kill()
        holders = [session('SET statement_timeout=0; SELECT pg_sleep(8);', 'agent') for _ in range(2)]
        try:
            deadline = time.monotonic() + 10
            while ok("SELECT count(*) FROM pg_stat_activity WHERE usename='agent'") != '2':
                assert time.monotonic() < deadline
                time.sleep(.1)
            denied('connection limit', 'SELECT 1', 'too many connections for role')
        finally:
            for h in holders:
                finish(h)
        ok('SELECT 42', 'agent', expected='42')
        ok('ALTER TABLE app.items ENABLE ROW LEVEL SECURITY; '
           'CREATE POLICY tenant_read ON app.items FOR SELECT TO agent_read USING (tenant=current_user);')
        ok('SELECT id FROM app.items', 'agent', expected='1')
        ok('SET ROLE app_owner; SELECT count(*) FROM app.items', expected='SET\n2')
        ok('ALTER TABLE app.items FORCE ROW LEVEL SECURITY; SET ROLE app_owner; SELECT count(*) FROM app.items', expected='ALTER TABLE\nSET\n0')
        RESULTS.append({'case': 'fresh login, overrides, SET ROLE, connection recovery, RLS and owner bypass', 'result': 'pass'})
        evidence = {'image': IMAGE, 'image_id': image_id, 'version': ok('SELECT version()'),
                    'cases': RESULTS, 'hba_peer_mapping': 'pending; SQL-only direct TCP'}
    finally:
        try:
            cleanup = engine('rm', '-f', '-v', NAME, timeout=30)
        finally:
            # A container-engine timeout must not skip reaping local psql clients.
            for child in SESSIONS:
                if child.poll() is None:
                    child.kill()
                child.wait(timeout=5)
        assert cleanup.returncode == 0, cleanup.stderr
        absent = engine('container', 'exists', NAME)
        assert absent.returncode == 1, (absent.returncode, absent.stderr)
    evidence['cleanup_removed_container'] = True
    print(json.dumps(evidence, indent=2))


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Run without Python optimization; assertions are acceptance checks')
    main()
