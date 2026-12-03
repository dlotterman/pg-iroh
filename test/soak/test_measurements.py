#!/usr/bin/env python3
"""Fail-closed sampler checks without containers or services."""
import importlib.util
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

spec = importlib.util.spec_from_file_location('soak', Path(__file__).with_name('run.py'))
soak = importlib.util.module_from_spec(spec)
spec.loader.exec_module(soak)


class Measurements(unittest.TestCase):
    def test_missing_resources_and_latency_fail(self):
        for raw, process in [(b'0 1 100 0 1 1\n', b''), (b'', b'server 1 2 3 4\nclient 5 6 7 8\n')]:
            with self.subTest(raw=raw), tempfile.TemporaryDirectory() as tmp:
                def inside(*args, **kwargs):
                    output = b'abc helper' if 'sha256sum' in args else process if any(isinstance(a, str) and soak.PROC in a for a in args) else raw if 'cat "$1".*' in args else b''
                    return SimpleNamespace(stdout=output, stderr=b'', returncode=0)
                args = SimpleNamespace(output=Path(tmp), duration=1, window=1, clients=1, rate=100, sample_seconds=.01)
                with self.assertRaisesRegex(RuntimeError, 'missing'):
                    soak.measure(args, inside, None, {})

    def test_nearest_rank(self):
        self.assertEqual(soak.percentile([1, 2, 3, 4], .95), 4)


if __name__ == '__main__':
    unittest.main()
