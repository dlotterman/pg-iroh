"""Native secure cancellation probe for test_secure_cancel.py's isolated fixture.

No wire messages, cancel credentials, or TLS interception. The observer is an
independent fixture-only administrative SQL connection, never the cancel path.
"""
import hashlib
import json
from pathlib import Path
import sys
import threading
import time

import psycopg
from psycopg import pq


class SecureConnection(psycopg.Connection):
    def cancel(self):
        raise AssertionError('legacy PQcancel fallback forbidden')


def wait_for(check, seconds=5):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = check()
        if value:
            return value
        time.sleep(.05)
    raise TimeoutError('fixture barrier timed out')


def main():
    if not __debug__:
        raise SystemExit('assertions must be enabled')
    assert psycopg.__version__ == '3.3.9', psycopg.__version__
    assert 170000 <= pq.version() < 190000, pq.version()
    assert psycopg.capabilities.has_cancel_safe()
    assert hasattr(pq.PGconn, 'cancel_conn') and hasattr(pq.PGcancelConn, 'start')
    assert hasattr(pq.PGcancelConn, 'poll')
    proof = Path('/proof')
    observer = psycopg.connect('host=127.0.0.1 user=postgres dbname=postgres '
                              'sslmode=disable', autocommit=True)
    assert 170000 <= observer.info.server_version < 190000
    modes = ['postgres', 'direct']
    records = []
    for mode in modes:
        info = ('host=secure-cancel.local hostaddr=127.0.0.1 port=6432 '
                'user=postgres dbname=postgres password=disposable-lab-only '
                'sslmode=verify-full sslrootcert=/proof/root.pem '
                f'channel_binding=require connect_timeout=3 sslnegotiation={mode}')
        with SecureConnection.connect(info) as conn:
            assert conn.pgconn.ssl_in_use
            pid = conn.info.backend_pid
            conn.execute("create temp table secure_cancel_session as select 'original'::text marker")
            conn.commit()
            original_start = observer.execute('select backend_start::text from pg_stat_activity '
                                              'where pid=%s', (pid,)).fetchone()[0]
            conn.execute("set statement_timeout='30s'")
            outcome = {}

            def query():
                try:
                    conn.execute('/* secure cancel */ select pg_sleep(60)')
                    outcome['unexpected_success'] = True
                except psycopg.Error as exc:
                    outcome.update(sqlstate=exc.sqlstate, message=exc.diag.message_primary)

            def active():
                return observer.execute("select count(*) from pg_stat_activity where pid=%s "
                                        "and state='active' and wait_event='PgSleep'", (pid,)).fetchone()[0] == 1

            worker = threading.Thread(target=query, daemon=True)
            worker.start()
            wait_for(active)
            negatives = []
            try:
                for variant, expected in [('untrusted', 'certificate verify failed'),
                                          ('wrong-host', 'does not match host name')]:
                    (proof / 'current.pem').write_bytes((proof / f'{variant}.pem').read_bytes())
                    observer.execute('select pg_reload_conf()')
                    # Confirm the reload reached fresh connections before cancelling.
                    def reloaded():
                        try:
                            with SecureConnection.connect(info):
                                return False
                        except psycopg.OperationalError as exc:
                            return expected in str(exc)
                    wait_for(reloaded)
                    started = time.monotonic()
                    try:
                        conn.cancel_safe(timeout=3)
                    except psycopg.OperationalError as exc:
                        error = str(exc)
                    else:
                        raise AssertionError('certificate-invalid cancel succeeded')
                    elapsed = time.monotonic() - started
                    assert expected in error, error
                    assert worker.is_alive() and active() and not outcome, outcome
                    negatives.append(dict(certificate=variant, error=error,
                                          elapsed_seconds=elapsed, original_query_still_active=True))
            finally:
                (proof / 'current.pem').write_bytes((proof / 'good.pem').read_bytes())
                observer.execute('select pg_reload_conf()')
            def restored():
                try:
                    with SecureConnection.connect(info):
                        return True
                except psycopg.OperationalError:
                    return False
            wait_for(restored)
            started = time.monotonic()
            conn.cancel_safe(timeout=3)
            worker.join(timeout=3)
            elapsed = time.monotonic() - started
            assert not worker.is_alive() and elapsed < 3, outcome
            assert outcome == dict(sqlstate='57014', message='canceling statement due to user request'), outcome
            assert conn.info.transaction_status == pq.TransactionStatus.INERROR
            conn.rollback()
            recovered = conn.execute('select pg_backend_pid(), marker from secure_cancel_session').fetchone()
            assert recovered == (pid, 'original'), recovered
            backend_start = observer.execute('select backend_start::text from pg_stat_activity '
                                              'where pid=%s', (pid,)).fetchone()[0]
            assert backend_start == original_start
            conn.commit()
            # Same SQLSTATE has different meaning: retain an explicit timeout control.
            conn.execute("set statement_timeout='100ms'")
            try:
                conn.execute('select pg_sleep(2)')
            except psycopg.errors.QueryCanceled as exc:
                timeout = dict(sqlstate=exc.sqlstate, message=exc.diag.message_primary)
            else:
                raise AssertionError('statement_timeout control did not fire')
            assert timeout == dict(sqlstate='57014', message='canceling statement due to statement timeout')
            conn.rollback()
            assert conn.execute('select pg_backend_pid(), marker from secure_cancel_session').fetchone() == recovered
            records.append(dict(sslnegotiation=mode, backend_pid=pid, backend_start=original_start,
                                original_sql_ssl=conn.pgconn.ssl_in_use, negatives=negatives,
                                cancel=outcome, cancel_completion_seconds=elapsed,
                                rollback_same_backend_and_temp_table=True, timeout_control=timeout))
    observer.close()
    libraries = {}
    for line in Path('/proc/self/maps').read_text().splitlines():
        path = line.split()[-1]
        if path.startswith('/') and any(name in path for name in ('libpq-', 'libssl-', 'libcrypto-')):
            libraries[path] = hashlib.sha256(Path(path).read_bytes()).hexdigest()
    print(json.dumps(dict(python=sys.version, psycopg=psycopg.__version__, libpq=pq.version(),
                         implementation=pq.__impl__, libraries=libraries,
                         cancel_safe_capability=True, legacy_fallback_forbidden=True,
                         cases=records), indent=2))


if __name__ == '__main__':
    main()
