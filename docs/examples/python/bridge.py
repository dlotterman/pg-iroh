"""Example-local glue between psycopg's TCP socket and upstream Iroh streams.

Not an installed client library. The application owns the Iroh endpoint and
psycopg connection; this context owns only an ephemeral loopback listener.
"""
import asyncio
from contextlib import asynccontextmanager
from pathlib import Path
import stat
from urllib.parse import urlsplit

import iroh


def private_key(filename):
    path = Path(filename)
    metadata = path.stat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o077:
        raise ValueError('client key must be a private regular file (mode 0600)')
    secret = path.read_bytes()
    if len(secret) != 32:
        raise ValueError('client key must contain exactly 32 raw bytes')
    return secret


@asynccontextmanager
async def postgres_tunnel(endpoint, remote):
    """Yield a loopback (hostaddr, port), closing every stream on exit.

    One authenticated Iroh connection per local TCP socket, including libpq's
    separate cancellation socket. This example uses standard public relays.
    """
    hint = remote.relay_url()
    url = urlsplit(hint or '')
    if (url.scheme != 'https' or not url.hostname or url.username is not None
            or url.password is not None or url.query or url.fragment
            or any(c.isspace() for c in hint) or len(hint) > 2048):
        raise ValueError('supply the server advertised public HTTPS relay URL')
    mode = iroh.RelayMode.default_mode()
    canonical = iroh.RelayMap.from_urls([hint]).urls()[0]
    if not mode.relay_map().contains(canonical):
        raise ValueError('server relay is outside the standard public relay map')
    await endpoint.online()
    home = endpoint.addr().relay_url()
    if home is None or not mode.relay_map().contains(home):
        raise RuntimeError('client home relay is outside the standard public relay map')
    handlers, failures = set(), []

    async def forward(reader, writer):
        connection = None
        pumps = []
        try:
            connection = await endpoint.connect(remote, b'pg-iroh/1')
            if str(connection.remote_id()) != str(remote.id()):
                raise RuntimeError('authenticated server endpoint differs from pin')
            stream = await connection.open_bi()
            send, recv = stream.send(), stream.recv()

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
            await asyncio.gather(*pumps)
        except Exception as error:
            # A cancellation socket may close without a server reply. Failures
            # while the local SQL client is still reading remain errors.
            if not reader.at_eof():
                failures.append(error)
        finally:
            for pump in pumps:
                pump.cancel()
            await asyncio.gather(*pumps, return_exceptions=True)
            if connection is not None:
                connection.close(0, b'local socket closed')
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionError, OSError):
                pass

    def accept(reader, writer):
        task = asyncio.create_task(forward(reader, writer))
        handlers.add(task)
        task.add_done_callback(handlers.discard)

    listener = await asyncio.start_server(accept, '127.0.0.1', 0)
    try:
        yield listener.sockets[0].getsockname()[:2]
    finally:
        listener.close()
        await listener.wait_closed()
        tasks = list(handlers)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
    if failures:
        raise RuntimeError('Iroh forwarding failed') from failures[0]
