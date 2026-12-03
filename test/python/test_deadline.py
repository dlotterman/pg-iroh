"""No-network process deadline checks; no helper or database build required.

The child simulates stalled cancellation/cleanup. This tests ownership and the
supervisor's contract, not Iroh path recovery or real PostgreSQL behavior.
"""
import asyncio
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    'deadline', ROOT / 'docs/examples/python/deadline.py')
deadline = importlib.util.module_from_spec(spec)
spec.loader.exec_module(deadline)

CHILD = '''
import asyncio, os, signal, sys
operation, log = sys.argv[1:]
with open(log, 'a') as f:
    f.write(f'{operation} {os.getpid()}\\n')
if operation == 'slow':
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    async def stuck():
        try:
            await asyncio.sleep(60)
        except asyncio.CancelledError:
            await asyncio.sleep(60)
    asyncio.run(asyncio.wait_for(stuck(), .01))
elif operation == 'error':
    print('DivisionByZero sqlstate=22012', file=sys.stderr)
    sys.exit(1)
else:
    print('(1,)')
'''


class Deadlines(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.log = Path(self.directory.name) / 'operations'

    def run_operation(self, operation, *, timeout):
        return deadline.run_owned_process(
            [sys.executable, '-c', CHILD, operation, str(self.log)],
            timeout=timeout, cleanup_timeout=.1)

    def records(self):
        return [line.split() for line in self.log.read_text().splitlines()]

    def test_deadline_reaps_owner_before_separate_fresh_success(self):
        started = time.monotonic()
        with patch.object(deadline, 'run_operation', self.run_operation):
            deadline.demonstrate(.3, 2)
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 1.5)
        records = self.records()
        self.assertEqual([op for op, pid in records], ['slow', 'probe'])
        self.assertNotEqual(records[0][1], records[1][1])
        for _, pid in records:
            with self.assertRaises(ProcessLookupError):
                os.kill(int(pid), 0)

    def test_server_error_propagates_without_retry_or_second_operation(self):
        def fail(operation, *, timeout):
            return self.run_operation('error', timeout=timeout)
        with patch.object(deadline, 'run_operation', fail):
            with self.assertRaises(subprocess.CalledProcessError) as found:
                deadline.demonstrate(2, 2)
        self.assertIn('sqlstate=22012', found.exception.stderr)
        self.assertEqual([op for op, pid in self.records()], ['error'])

    def test_success_executes_only_once(self):
        self.assertEqual(self.run_operation('probe', timeout=2), '(1,)')
        self.assertEqual(len(self.records()), 1)

    def test_cleanup_failure_stops_before_fresh_operation(self):
        with patch.object(deadline, 'run_operation', side_effect=deadline.CleanupFailed):
            with self.assertRaises(deadline.CleanupFailed):
                deadline.demonstrate(.1, 2)

    def test_invalid_budgets_start_no_process(self):
        for timeout in (0, -1, float('inf'), float('nan')):
            with self.assertRaises(ValueError):
                self.run_operation('probe', timeout=timeout)
        self.assertFalse(self.log.exists())

    def test_naive_wait_for_waits_for_cancellation(self):
        async def delayed_cancel():
            try:
                await asyncio.sleep(60)
            except asyncio.CancelledError:
                await asyncio.sleep(.1)
                raise

        async def check():
            started = time.monotonic()
            with self.assertRaises(TimeoutError):
                await asyncio.wait_for(delayed_cancel(), .01)
            self.assertGreater(time.monotonic() - started, .09)
        asyncio.run(check())


if __name__ == '__main__':
    unittest.main()
