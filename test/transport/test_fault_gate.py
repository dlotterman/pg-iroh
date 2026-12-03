#!/usr/bin/env python3
"""Verify the fault instrument itself, including its held-queue cap."""
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest


class GateTest(unittest.TestCase):
    def test_barrier_cap_outage_restore(self):
        socket.setdefaulttimeout(3)
        upstream = socket.socket()
        upstream.bind(('127.0.0.1', 0))
        upstream.listen(2)
        reserve = socket.socket()
        reserve.bind(('127.0.0.1', 0))
        port = reserve.getsockname()[1]
        reserve.close()
        with tempfile.TemporaryDirectory() as directory:
            control = str(Path(directory)/'control')
            log = open(Path(directory)/'gate.log', 'wb')
            proc = subprocess.Popen([sys.executable, str(Path(__file__).with_name('fault_gate.py')),
                '--port', str(port), '--upstream-port', str(upstream.getsockname()[1]),
                '--control', control], stdout=log, stderr=subprocess.STDOUT)
            sockets = []
            def command(value):
                with socket.socket(socket.AF_UNIX) as c:
                    c.connect(control)
                    c.sendall(value.encode())
                    return json.loads(c.recv(65536))
            def eventually(predicate):
                deadline = time.monotonic()+5
                while time.monotonic() < deadline:
                    self.assertIsNone(proc.poll())
                    value = predicate()
                    if value:
                        return value
                    time.sleep(.02)
                self.fail('bounded gate condition expired')
            try:
                eventually(lambda: Path(control).exists())
                client = socket.create_connection(('127.0.0.1', port))
                backend, _ = upstream.accept()
                sockets += [client, backend]
                client.sendall(b'authenticated-barrier')
                self.assertEqual(backend.recv(100), b'authenticated-barrier')
                blackhole = command('blackhole')
                self.assertTrue(blackhole['blackholed'])
                prior = blackhole['snapshot'][0]['delivered']
                client.sendall(b'client-stalled')
                backend.sendall(b'backend-stalled')
                time.sleep(.1)
                self.assertEqual(command('status')['snapshot'][0]['delivered'], prior)
                client.settimeout(.1)
                backend.settimeout(.1)
                with self.assertRaises(socket.timeout): client.recv(100)
                with self.assertRaises(socket.timeout): backend.recv(100)
                command('restore')
                client.settimeout(3); backend.settimeout(3)
                self.assertEqual(backend.recv(100), b'client-stalled')
                self.assertEqual(client.recv(100), b'backend-stalled')
                ack = command('hold')
                self.assertTrue(ack['held'])
                backend.sendall(b'x'*(1024*1024))
                full = eventually(lambda: (s if (s:=command('status'))['snapshot'][0]['queued'][1] == 65536 else None))
                self.assertEqual(full['snapshot'][0]['received'][1], 65536 + len(b'backend-stalled'))
                self.assertEqual(full['snapshot'][0]['delivered'][1], len(b'backend-stalled'))
                client.settimeout(.15)
                with self.assertRaises(socket.timeout):
                    client.recv(1)
                outage = command('outage')
                self.assertTrue(outage['snapshot'][0]['closed'])
                with socket.create_connection(('127.0.0.1',port)) as denied:
                    self.assertIn(b'503', denied.recv(200))
                self.assertEqual(client.recv(1), b'')
                command('restore')
                fresh = socket.create_connection(('127.0.0.1',port))
                restored, _ = upstream.accept()
                sockets += [fresh,restored]
                payload = b'z'*32768
                fresh.sendall(payload)
                fresh.shutdown(socket.SHUT_WR)
                received = bytearray()
                while chunk := restored.recv(65536):
                    received.extend(chunk)
                self.assertEqual(received, payload)
                restored.sendall(b'fresh')
                restored.shutdown(socket.SHUT_WR)
                self.assertEqual(fresh.recv(20), b'fresh')
                self.assertEqual(fresh.recv(1), b'')
            finally:
                for s in sockets:
                    s.close()
                proc.terminate()
                proc.wait(timeout=5)
                log.close()
                upstream.close()


if __name__ == '__main__':
    unittest.main()
