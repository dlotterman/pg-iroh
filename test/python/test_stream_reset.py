"""Fixture-only upstream Iroh RESET/STOP isolation with ordinary psycopg.

Invoked by test_cancel.py with PG_IROH_TEST_STREAM_RESET=1. No client SDK.
"""
import argparse
import asyncio
import ipaddress
import json
import os
from pathlib import Path
import uuid

import iroh
import psycopg
from psycopg.conninfo import conninfo_to_dict

# The application remains documentation; tests import it without copying it.
import sys
example = Path('/example') if Path('/example/query.py').is_file() else Path(__file__).resolve().parents[2] / 'docs/examples/python'
sys.path.insert(0, str(example))
from query import report_path


async def wait_pumps(pumps):
    try:
        await asyncio.gather(*pumps)
    finally:
        for pump in pumps:
            pump.cancel()
        outcomes = await asyncio.gather(*pumps, return_exceptions=True)
        unexpected = [outcome for outcome in outcomes
                      if isinstance(outcome, BaseException)
                      and not isinstance(outcome, asyncio.CancelledError)]
        if unexpected:
            # A cancelled gather must not hide a concurrent sibling failure.
            raise RuntimeError('unexpected forwarding pump failure') from unexpected[0]


async def wait_backend_gone(database, backend_pid, timeout=5):
    deadline = asyncio.get_running_loop().time() + timeout
    async with asyncio.timeout(timeout):
        while True:
            await database.execute('select pg_stat_clear_snapshot()')
            exists = (await (await database.execute(
                'select exists(select 1 from pg_stat_activity where pid=%s)',
                (backend_pid,))).fetchone())[0]
            # Also reject a late result if an API delays cancellation delivery.
            if asyncio.get_running_loop().time() >= deadline:
                raise TimeoutError('reset backend release observation exceeded deadline')
            if not exists:
                return
            await asyncio.sleep(.05)


async def check(args):
    iroh.iroh_ffi.uniffi_set_event_loop(asyncio.get_running_loop())
    options = conninfo_to_dict(os.environ['PG_IROH_CONNINFO'])
    if options.get('sslmode') != 'verify-full' or options.get('channel_binding') != 'require':
        raise ValueError('verified PostgreSQL TLS and channel binding are required')
    if not options.get('host') or ',' in options['host'] or not options.get('sslrootcert'):
        raise ValueError('one certificate hostname and root certificate are required')
    key = Path(args.key_file)
    secret = key.read_bytes()
    if key.stat().st_mode & 0o077 or len(secret) != 32:
        raise ValueError('expected protected 32-byte client key')
    pin = iroh.EndpointId.from_string(args.server_id)
    mode = iroh.RelayMode.default_mode() if args.server_relay else iroh.RelayMode.disabled()
    if args.server_relay:
        hint = iroh.RelayMap.from_urls([args.server_relay]).urls()[0]
        if not mode.relay_map().contains(hint):
            raise ValueError('relay hint outside public default map')
        remote = iroh.EndpointAddr(pin, hint, [])
    else:
        host, port = args.server_address.rsplit(':', 1)
        if not ipaddress.ip_address(host).is_loopback or not 0 < int(port) < 65536:
            raise ValueError('fixture requires loopback UDP')
        remote = iroh.EndpointAddr(pin, None, [args.server_address])
    endpoint = await iroh.Endpoint.bind(iroh.EndpointOptions(
        preset=iroh.preset_minimal(), bind_addr='127.0.0.1:0',
        secret_key=secret, relay_mode=mode))
    handlers, sessions, all_handlers = set(), [], []
    listener = connection = a = b = None
    try:
        if args.server_relay:
            await endpoint.online()
        connection = await endpoint.connect(remote, b'pg-iroh/1')
        if str(connection.remote_id()) != str(pin):
            raise RuntimeError('server endpoint pin mismatch')
        identity = connection.stable_id()
        report_path(connection, 'reset_connected')

        async def forward(reader, writer):
            task = asyncio.current_task()
            handlers.add(task)
            all_handlers.append(task)
            pumps = []
            try:
                stream = await connection.open_bi()
                session = dict(send=stream.send(), recv=stream.recv(), writer=writer,
                               pumps=pumps, reset=False, fin=False)
                sessions.append(session)

                async def upload():
                    while data := await reader.read(65536):
                        await session['send'].write_all(data)
                    if not session['reset']:
                        await session['send'].finish()
                        session['fin'] = True

                async def download():
                    while data := await session['recv'].read(65536):
                        writer.write(data)
                        await writer.drain()
                    if writer.can_write_eof():
                        try:
                            writer.write_eof()
                        except OSError:
                            # libpq may already have closed both socket halves.
                            if not reader.at_eof():
                                raise

                pumps.extend([asyncio.create_task(upload()), asyncio.create_task(download())])
                await wait_pumps(pumps)
            finally:
                for pump in pumps:
                    pump.cancel()
                await asyncio.gather(*pumps, return_exceptions=True)
                writer.close()
                await writer.wait_closed()
                handlers.discard(task)

        listener = await asyncio.start_server(forward, '127.0.0.1', 0)
        options.update(hostaddr='127.0.0.1', port=listener.sockets[0].getsockname()[1])
        a = await psycopg.AsyncConnection.connect(**options)
        b = await psycopg.AsyncConnection.connect(**options)
        table = 'reset_' + uuid.uuid4().hex
        # Generated lowercase hexadecimal identifier, never user input.
        await b.execute(f'create table {table}(value integer)')
        await b.commit()
        a_pid = (await (await a.execute('select pg_backend_pid()')).fetchone())[0]
        await a.execute(f'insert into {table} values (11)')
        before = await (await b.execute('select pg_backend_pid(), txid_current()')).fetchone()
        if len(sessions) != 2 or a_pid == before[0]:
            raise RuntimeError('expected two distinct SQL backends on two streams')
        target = sessions[0]
        target['reset'] = True
        for pump in target['pumps']:
            pump.cancel()
        await asyncio.gather(*target['pumps'], return_exceptions=True)
        # Explicit upstream operations, not FIN or whole-connection close.
        await target['send'].reset(43)
        await target['recv'].stop(43)
        target['writer'].transport.abort()
        await wait_backend_gone(b, a_pid)
        after = await (await b.execute('select pg_backend_pid(), txid_current()')).fetchone()
        count = (await (await b.execute(f'select count(*) from {table}')).fetchone())[0]
        if after != before or count != 0 or connection.close_reason() is not None:
            raise RuntimeError('sibling transaction disrupted or reset write committed')
        await b.execute(f'insert into {table} values (22)')
        await b.commit()
        rows = await (await b.execute(f'select value from {table}')).fetchall()
        if rows != [(22,)] or connection.stable_id() != identity or target['fin']:
            raise RuntimeError('sibling commit, pooled identity, or RESET distinction failed')
        await b.execute(f'drop table {table}')
        await b.commit()
        report_path(connection, 'reset_sibling_complete')
        await b.close()
        b = None
        async with asyncio.timeout(5):
            while not sessions[1]['fin']:
                await asyncio.sleep(.01)
            outcomes = await asyncio.gather(*all_handlers, return_exceptions=True)
        unexpected = [outcome for outcome in outcomes
                      if isinstance(outcome, BaseException)
                      and not isinstance(outcome, asyncio.CancelledError)]
        if unexpected:
            raise RuntimeError('unexpected forwarding task failure') from unexpected[0]
        print(json.dumps(dict(reset_backend_pid=a_pid, sibling_backend_pid=before[0],
            sibling_transaction_id=before[1], same_connection=identity,
            reset_and_stop=True, reset_rollback=True, sibling_commit=True,
            reset_stream_fin=False, sibling_graceful_fin=True)), flush=True)
    finally:
        for database in (a, b):
            if database is not None:
                await database.close()
        if listener:
            listener.close()
            await listener.wait_closed()
        for task in list(handlers):
            task.cancel()
        await asyncio.gather(*all_handlers, return_exceptions=True)
        if connection:
            connection.close(0, b'fixture complete')
        await endpoint.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--key-file', required=True)
    parser.add_argument('--server-id', required=True)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument('--server-address')
    target.add_argument('--server-relay')
    asyncio.run(asyncio.wait_for(check(parser.parse_args()), timeout=60))
