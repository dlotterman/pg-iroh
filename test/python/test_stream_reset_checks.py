"""No-network regressions for the stream isolation acceptance oracle."""
import asyncio
import unittest

from test_stream_reset import wait_backend_gone, wait_pumps


class AcceptanceChecks(unittest.IsolatedAsyncioTestCase):
    async def test_cancel_does_not_hide_other_pump_failure(self):
        started = asyncio.Event()

        async def upload():
            started.set()
            await asyncio.Event().wait()

        async def download():
            await started.wait()
            raise RuntimeError('injected unexpected receive failure')

        pumps = [asyncio.create_task(upload()), asyncio.create_task(download())]
        await started.wait()
        pumps[0].cancel()
        with self.assertRaisesRegex(RuntimeError, 'unexpected forwarding pump failure') as found:
            await wait_pumps(pumps)
        self.assertIn('injected unexpected', str(found.exception.__cause__))

    async def test_intentional_cancel_without_failure_is_not_an_error(self):
        pumps = [asyncio.create_task(asyncio.sleep(30)), asyncio.create_task(asyncio.sleep(30))]
        pumps[0].cancel()
        with self.assertRaises(asyncio.CancelledError):
            await wait_pumps(pumps)
        self.assertTrue(all(pump.done() for pump in pumps))

    async def test_late_absence_cannot_pass(self):
        class SlowDatabase:
            async def execute(self, *_):
                # Simulate a driver whose cancellation completes late.
                try:
                    await asyncio.sleep(.04)
                except asyncio.CancelledError:
                    await asyncio.sleep(.02)
                return self

            async def fetchone(self):
                return (False,)

        with self.assertRaises(TimeoutError):
            await wait_backend_gone(SlowDatabase(), 123, timeout=.01)

    async def test_prompt_absence_passes(self):
        class Database:
            async def execute(self, *_):
                return self

            async def fetchone(self):
                return (False,)

        await wait_backend_gone(Database(), 123)


if __name__ == '__main__':
    unittest.main()
