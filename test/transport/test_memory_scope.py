#!/usr/bin/env python3
"""Offline fail-closed gate tests: no helpers, containers, or memory load."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import memory_scope


class GateTests(unittest.TestCase):
    def test_regular_directory_cannot_impersonate_controller(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            (parent / 'cgroup.subtree_control').write_text('memory')
            result = memory_scope.probe(parent)
            self.assertFalse(result['ready'])
            self.assertIn('parent is not on a cgroup-v2 mount', result['blockers'])

    def test_run_refuses_before_executing_any_command(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            output = parent / 'result.json'
            marker = parent / 'must-not-exist'
            result = subprocess.run([sys.executable, str(Path(memory_scope.__file__)),
                '--parent', str(parent), '--output', str(output), '--run', '--',
                '/usr/bin/touch', str(marker)], capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 77, result.stderr)
            self.assertFalse(marker.exists())
            record = json.loads(output.read_text())
            self.assertFalse(record['runtime_attempted'])
            self.assertTrue(record['runtime_refused'])
            self.assertEqual(record['acceptance'], 'NOT RUN')
            self.assertEqual(sorted(p.name for p in parent.iterdir()), ['result.json'])

    def test_probe_only_does_not_create_scope(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            output = parent / 'result.json'
            result = subprocess.run([sys.executable, str(Path(memory_scope.__file__)),
                '--parent', str(parent), '--output', str(output)], capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 77)
            self.assertEqual(sorted(p.name for p in parent.iterdir()), ['result.json'])


if __name__ == '__main__':
    unittest.main()
