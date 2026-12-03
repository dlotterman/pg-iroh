"""Fixture-only opaque CONNECT routing for the Python binding's missing proxy API.

Run only in the disposable client namespace with matching --add-host entries.
TLS passes unchanged to the real production relay; this does not implement Iroh.
"""
import asyncio
import os
from urllib.parse import urlsplit

RELAYS = ['aps1-1', 'euc1-1', 'use1-1', 'usw1-1']


async def route(reader, writer, host):
    upstream = None
    tasks = []
    try:
        proxy = urlsplit(os.environ['HTTPS_PROXY'])
        remote, upstream = await asyncio.open_connection(proxy.hostname, proxy.port)
        upstream.write(f'CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n'.encode())
        await upstream.drain()
        header = await remote.readuntil(b'\r\n\r\n')
        print(host, header.split(b'\r\n')[0].decode(), flush=True)
        if header.split()[1] != b'200':
            raise RuntimeError('relay CONNECT failed')

        async def pump(src, dst):
            while data := await src.read(65536):
                dst.write(data)
                await dst.drain()

        tasks = [asyncio.create_task(pump(reader, upstream)),
                 asyncio.create_task(pump(remote, writer))]
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        writer.close()
        if upstream:
            upstream.close()


async def main():
    servers = []
    for i, region in enumerate(RELAYS, 2):
        async def handle(r, w, host=f'{region}.relay.n0.iroh.link.'):
            await route(r, w, host)
        servers.append(await asyncio.start_server(handle, f'127.0.0.{i}', 443))
    print('shim_ready', flush=True)
    await asyncio.Future()


if __name__ == '__main__':
    asyncio.run(main())
