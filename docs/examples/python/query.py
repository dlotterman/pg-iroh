#!/usr/bin/env python3
"""One Python process: psycopg -> ephemeral loopback TCP -> Iroh -> pg-iroh."""
import argparse
import asyncio
import ipaddress
import json
import os
import sys
import uuid
from pathlib import Path
from urllib.parse import urlsplit

import iroh
import psycopg
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict


async def query(args):
    # UniFFI async callbacks must use this process's running event loop.
    iroh.iroh_ffi.uniffi_set_event_loop(asyncio.get_running_loop())
    key = Path(args.key_file)
    if key.stat().st_mode & 0o077:
        raise ValueError('client key must have mode 0600 (or stricter)')
    secret = key.read_bytes()
    if len(secret) != 32:
        raise ValueError('client key must contain exactly 32 raw bytes')
    options = conninfo_to_dict(os.environ.get('PG_IROH_CONNINFO', ''))
    for setting, required in [('sslmode', 'verify-full'), ('channel_binding', 'require')]:
        if options.get(setting) != required:
            raise ValueError(f'PG_IROH_CONNINFO must explicitly set {setting}={required}')
    if not options.get('host') or ',' in options['host'] or not options.get('sslrootcert'):
        raise ValueError('set one certificate hostname and sslrootcert in PG_IROH_CONNINFO')
    server_id = iroh.EndpointId.from_string(args.server_id)
    if args.server_address:
        host, port = args.server_address.rsplit(':', 1)
        if not ipaddress.ip_address(host.strip('[]')).is_loopback or not 0 < int(port) < 65536:
            raise ValueError('--server-address must be a loopback IP:port')
        mode = iroh.RelayMode.disabled()
        remote = iroh.EndpointAddr(server_id, None, [args.server_address])
    else:
        mode = iroh.RelayMode.default_mode()
        # Canonicalize with Iroh's own RelayUrl parser, then check membership in
        # the configured production map. A hint locates a peer; it is not identity.
        url = urlsplit(args.server_relay)
        if (url.scheme != 'https' or not url.hostname or url.username is not None
                or url.password is not None or url.fragment or url.query
                or any(c.isspace() for c in args.server_relay) or len(args.server_relay) > 2048):
            raise ValueError('--server-relay must be a public production HTTPS relay URL')
        hint = iroh.RelayMap.from_urls([args.server_relay]).urls()[0]
        if not mode.relay_map().contains(hint):
            raise ValueError('--server-relay is outside the production relay map')
        remote = iroh.EndpointAddr(server_id, hint, [])
    endpoint = await iroh.Endpoint.bind(iroh.EndpointOptions(
        preset=iroh.preset_minimal(), bind_addr='127.0.0.1:0', secret_key=secret,
        relay_mode=mode))
    listener = None
    handlers = set()
    connections = set()
    failures = []

    async def forward(reader, writer):
        task = asyncio.current_task()
        handlers.add(task)
        connection = None
        try:
            # Keep one stream per Iroh connection, also on pooled servers. PostgreSQL's
            # CancelRequest arrives on a separate local socket and must get its
            # own transport connection, even while the query socket is active.
            connection = await endpoint.connect(remote, b'pg-iroh/1')
            if str(connection.remote_id()) != str(server_id):
                raise RuntimeError('authenticated server endpoint ID differs from pin')
            connections.add(connection)
            report_path(connection, 'connected')
            bi = await connection.open_bi()
            send, recv = bi.send(), bi.recv()

            async def upload():
                while data := await reader.read(65536):
                    await send.write_all(data)
                await send.finish()

            async def download():
                while data := await recv.read(65536):
                    writer.write(data)
                    await writer.drain()
                if writer.can_write_eof():
                    writer.write_eof()

            pumps = [asyncio.create_task(upload()), asyncio.create_task(download())]
            try:
                await asyncio.gather(*pumps)
                report_path(connection, 'socket_complete')
            finally:
                for pump in pumps:
                    pump.cancel()
                await asyncio.gather(*pumps, return_exceptions=True)
        except Exception as error:
            # libpq closes its CancelRequest socket without waiting for a reply.
            # The server can then reset that transport. Errors while the local
            # client is still reading remain fatal; SQL errors reach psycopg.
            if not reader.at_eof():
                failures.append(error)
        finally:
            if connection is not None:
                connections.discard(connection)
                connection.close(0, b'local socket closed')
            writer.close()
            try:
                await writer.wait_closed()
            finally:
                handlers.discard(task)

    try:
        if args.server_relay:
            await endpoint.online()
            home = endpoint.addr().relay_url()
            if home is None or not mode.relay_map().contains(home):
                raise RuntimeError('client home relay is outside the production relay map')
            print(f'client_home_relay={home}', file=sys.stderr, flush=True)
        listener = await asyncio.start_server(forward, '127.0.0.1', 0)
        options.update(hostaddr='127.0.0.1', port=listener.sockets[0].getsockname()[1])
        # host remains the certificate's DNS name; hostaddr selects the local tunnel.
        async with await psycopg.AsyncConnection.connect(
                **options, autocommit=args.notify is not None) as database:
            async with database.cursor() as cursor:
                if args.notify is not None:
                    await notify_roundtrip(database, options, args.notify)
                elif args.cancel_after is None:
                    await cursor.execute(args.sql, args.params)
                    for row in await cursor.fetchall():
                        print(row)
                else:
                    await cursor.execute('select pg_backend_pid()')
                    backend_pid = (await cursor.fetchone())[0]
                    pending = asyncio.create_task(cursor.execute(args.sql, args.params))
                    try:
                        await asyncio.sleep(args.cancel_after)
                        if pending.done():
                            await pending
                            raise RuntimeError('query completed before cancellation')
                        await database.cancel_safe(timeout=5)
                        try:
                            await pending
                        except psycopg.errors.QueryCanceled as error:
                            print(f'cancel_sqlstate={error.sqlstate}', flush=True)
                        else:
                            raise RuntimeError('expected PostgreSQL SQLSTATE 57014')
                    finally:
                        if not pending.done():
                            pending.cancel()
                        await asyncio.gather(pending, return_exceptions=True)
                    await database.rollback()
                    await cursor.execute('select pg_backend_pid(), 1')
                    row = await cursor.fetchone()
                    if row != (backend_pid, 1):
                        raise RuntimeError('connection reuse failed')
                    print(f'connection_reuse={(row[1],)} backend_pid={backend_pid}', flush=True)
            for connection in connections:
                report_path(connection, 'query_complete')
        if failures:
            raise RuntimeError('Iroh forwarding failed') from failures[0]
    finally:
        if listener:
            listener.close()
            await listener.wait_closed()
        for task in list(handlers):
            task.cancel()
        await asyncio.gather(*handlers, return_exceptions=True)
        await endpoint.close()


async def notify_roundtrip(listener, options, payload):
    # LISTEN must commit before the other session sends. Both use autocommit;
    # each psycopg socket receives its own pinned Iroh connection in forward().
    channel = 'python_iroh_' + uuid.uuid4().hex
    await listener.execute(sql.SQL('LISTEN {}').format(sql.Identifier(channel)))
    before = await (await listener.execute('select pg_backend_pid()')).fetchone()
    async with await psycopg.AsyncConnection.connect(**options, autocommit=True) as sender:
        sender_pid = (await (await sender.execute('select pg_backend_pid()')).fetchone())[0]
        if sender_pid == before[0]:
            raise RuntimeError('notification requires two distinct PostgreSQL sessions')
        await sender.execute('select pg_notify(%s, %s)', (channel, payload))
        notifications = listener.notifies(timeout=5, stop_after=1)
        try:
            notification = await anext(notifications, None)
        finally:
            await notifications.aclose()
        if notification is None:
            raise RuntimeError('notification deadline expired')
        if (notification.channel, notification.payload, notification.pid) != (channel, payload, sender_pid):
            raise RuntimeError('notification channel/payload/sender mismatch')
    after = await (await listener.execute('select pg_backend_pid(), 1')).fetchone()
    if after != (before[0], 1):
        raise RuntimeError('listener connection reuse failed')
    await listener.execute(sql.SQL('UNLISTEN {}').format(sql.Identifier(channel)))
    print(json.dumps(dict(notification_channel=channel, notification_payload=payload,
                          sender_pid=sender_pid, listener_pid=before[0], listener_reuse=True)), flush=True)


def report_path(connection, phase):
    selected = [p for p in connection.paths() if p.is_selected]
    if len(selected) != 1:
        raise RuntimeError('expected exactly one selected Iroh path')
    path = selected[0]
    print(json.dumps(dict(phase=phase, server_id=str(connection.remote_id()),
                          selected_path=path.remote_addr, is_relay=path.is_relay,
                          is_ip=path.is_ip, rtt_ms=path.rtt_ms)), file=sys.stderr, flush=True)


def parse_params(value):
    params = json.loads(value)
    if not isinstance(params, (list, dict)):
        raise argparse.ArgumentTypeError('--params must be a JSON array or object')
    return params


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--key-file', required=True)
    parser.add_argument('--server-id', required=True)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument('--server-address', help='direct loopback UDP IP:port (relays disabled)')
    target.add_argument('--server-relay', help='home relay from trusted server_ready output; production map only')
    parser.add_argument('--sql', default='select version()')
    parser.add_argument('--params', type=parse_params,
                        help='JSON array or object bound by psycopg to --sql placeholders')
    operation = parser.add_mutually_exclusive_group()
    operation.add_argument('--notify', metavar='PAYLOAD',
                           help='bounded two-session LISTEN/NOTIFY round-trip instead of --sql')
    operation.add_argument('--cancel-after', type=float,
                        help='cancel SQL after this many seconds, require 57014, then SELECT 1')
    parser.add_argument('--timeout', type=float, default=20)
    args = parser.parse_args()
    if args.notify is not None and args.params is not None:
        parser.error('--params applies to --sql, not --notify')
    if args.notify is not None and len(args.notify.encode('utf-8')) >= 8000:
        parser.error('--notify payload must be shorter than 8000 UTF-8 bytes')
    if args.cancel_after is not None and args.cancel_after <= 0:
        parser.error('--cancel-after must be positive')
    asyncio.run(asyncio.wait_for(query(args), timeout=args.timeout))


if __name__ == '__main__':
    main()
