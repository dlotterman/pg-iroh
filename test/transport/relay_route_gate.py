#!/usr/bin/env python3
"""Fixture-only opaque CONNECT gate; selectively sever/reject a relay authority."""
import argparse
import asyncio
import json
import time
from urllib.parse import urlsplit


async def main(args):
    blocked = set()
    pairs = {}
    serial = 0

    def emit(event, **fields):
        record = dict(event=event, ns=time.monotonic_ns(), **fields)
        print(json.dumps(record), flush=True)
        return record

    async def control(reader, writer):
        try:
            request = json.loads(await asyncio.wait_for(reader.readline(), 2))
            authority = request.get('block')
            if authority:
                blocked.add(authority)
                for target, sockets in list(pairs.values()):
                    if target == authority:
                        for socket in sockets:
                            socket.close()
            record = emit('control', blocked=sorted(blocked), active=len(pairs))
            writer.write(json.dumps(record).encode() + b'\n')
            await writer.drain()
        finally:
            writer.close()

    async def connect(reader, writer):
        nonlocal serial
        serial += 1
        ident = serial
        upstream = None
        counts = [0, 0]
        authority = None
        try:
            header = await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), 5)
            method, authority, version = header.split(b'\r\n', 1)[0].decode('ascii').split()
            # Iroh also probes /generate_204 over HTTP through the proxy. Route
            # that request to the same relay group without suppressing probes.
            if method == 'GET':
                probe = urlsplit(authority)
                if probe.scheme != 'http' or probe.path != '/generate_204' or probe.query or probe.username:
                    raise ValueError('unexpected probe')
                authority = (probe.hostname or '') + ':443'
            if method not in ('CONNECT', 'GET') or authority not in args.allow or ident > 128:
                writer.write(b'HTTP/1.1 403 Fixture allowlist\r\nContent-Length: 0\r\n\r\n')
                await writer.drain()
                return
            if authority in blocked:
                emit('rejected', id=ident, authority=authority)
                writer.write(b'HTTP/1.1 503 Fixture outage\r\nContent-Length: 0\r\n\r\n')
                await writer.drain()
                return
            remote, upstream = await asyncio.wait_for(asyncio.open_connection(args.upstream_host, args.upstream_port), 5)
            pairs[ident] = (authority, (writer, upstream))
            # Recheck after the only await before registration. No blocked dial escapes.
            if authority in blocked:
                return
            upstream.write(header)
            await upstream.drain()
            response = await asyncio.wait_for(remote.readuntil(b'\r\n\r\n'), 10)
            emit('connected', id=ident, authority=authority, method=method, status=response.split(b'\r\n', 1)[0].decode('ascii'))
            writer.write(response)
            await writer.drain()

            async def copy(source, destination, side):
                while data := await source.read(16384):
                    if authority in blocked:
                        return
                    destination.write(data)
                    await destination.drain()
                    counts[side] += len(data)
            tasks = [asyncio.create_task(copy(reader, upstream, 0)), asyncio.create_task(copy(remote, writer, 1))]
            try:
                await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            finally:
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
        except (OSError, ValueError, asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError) as error:
            emit('error', id=ident, kind=type(error).__name__)
        finally:
            pairs.pop(ident, None)
            writer.close()
            if upstream:
                upstream.close()
            emit('closed', id=ident, authority=authority, payload_bytes=counts)

    tcp = await asyncio.start_server(connect, '127.0.0.1', args.port)
    unix = await asyncio.start_unix_server(control, args.control)
    emit('ready', allow=args.allow)
    async with tcp, unix:
        await tcp.serve_forever()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, required=True)
    parser.add_argument('--control', required=True)
    parser.add_argument('--upstream-host', required=True)
    parser.add_argument('--upstream-port', type=int, required=True)
    parser.add_argument('--allow', action='append', required=True)
    asyncio.run(main(parser.parse_args()))
