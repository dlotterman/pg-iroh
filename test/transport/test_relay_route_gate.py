#!/usr/bin/env python3
"""Local-only checks of selective sever/reject and surviving opaque traffic."""
import asyncio
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest


class RouteGateTest(unittest.IsolatedAsyncioTestCase):
    async def test_selective_loss(self):
        async def upstream(reader, writer):
            try:
                await reader.readuntil(b'\r\n\r\n')
                writer.write(b'HTTP/1.1 200 OK\r\n\r\n')
                await writer.drain()
                while data := await reader.read(16384):
                    writer.write(data)
                    await writer.drain()
            finally:
                writer.close()
        server = await asyncio.start_server(upstream, '127.0.0.1', 0)
        with socket.socket() as reservation:
            reservation.bind(('127.0.0.1', 0))
            port = reservation.getsockname()[1]
        with tempfile.TemporaryDirectory() as directory:
            control = Path(directory)/'control.sock'
            with open(Path(directory)/'gate.log', 'wb') as output:
                process = subprocess.Popen([sys.executable, str(Path(__file__).with_name('relay_route_gate.py')),
                    '--port', str(port), '--control', str(control), '--upstream-host', '127.0.0.1',
                    '--upstream-port', str(server.sockets[0].getsockname()[1]),
                    '--allow', 'first.example:443', '--allow', 'second.example:443'], stdout=output)
                sockets = []
                try:
                    for _ in range(100):
                        if control.exists():
                            break
                        await asyncio.sleep(.02)
                    self.assertTrue(control.exists())

                    async def connect(target, probe=False):
                        reader, writer = await asyncio.open_connection('127.0.0.1', port)
                        sockets.append(writer)
                        request = f'GET http://{target}/generate_204 HTTP/1.1' if probe else f'CONNECT {target}:443 HTTP/1.1'
                        writer.write((request+'\r\n\r\n').encode())
                        await writer.drain()
                        status = await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), 2)
                        return reader, writer, status
                    first, first_writer, status = await connect('first.example')
                    self.assertIn(b'200', status)
                    second, second_writer, status = await connect('second.example')
                    self.assertIn(b'200', status)
                    _, _, status = await connect('second.example', probe=True)
                    self.assertIn(b'200', status)
                    _, _, status = await connect('outside.example')
                    self.assertIn(b'403', status)
                    reader, writer = await asyncio.open_unix_connection(str(control))
                    sockets.append(writer)
                    writer.write(b'{"block":"first.example:443"}\n')
                    await writer.drain()
                    ack = json.loads(await asyncio.wait_for(reader.readline(), 2))
                    self.assertEqual(ack['blocked'], ['first.example:443'])
                    self.assertEqual(await asyncio.wait_for(first.read(), 2), b'')
                    _, _, status = await connect('first.example')
                    self.assertIn(b'503', status)
                    _, _, status = await connect('first.example', probe=True)
                    self.assertIn(b'503', status)
                    payload = bytes(range(256))*128
                    second_writer.write(payload)
                    await second_writer.drain()
                    self.assertEqual(await asyncio.wait_for(second.readexactly(len(payload)), 2), payload)
                finally:
                    for writer in sockets:
                        writer.close()
                    process.terminate()
                    await asyncio.to_thread(process.wait, 5)
        server.close()
        await server.wait_closed()


if __name__ == '__main__':
    unittest.main()
