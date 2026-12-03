"""Check the CI boundary: failure status and allowlisted output, no container engine."""
from pathlib import Path
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class CheckRunner(unittest.TestCase):
    def test_failed_smoke_preserves_status_and_only_known_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'scripts/ci').mkdir(parents=True)
            shutil.copy2(ROOT / 'scripts/ci/check.py', root / 'scripts/ci/check.py')
            fake = root / 'bin'
            fake.mkdir()
            python = fake / 'python3'
            python.write_text('''#!/bin/sh
mkdir -p test-results/package-direct
printf 'intentional smoke failure\\n'
printf '{"status":"failed"}\\n' > test-results/package-direct/results.json
printf 'server failure\\n' > test-results/package-direct/postgres.log
printf 'never upload\\n' > test-results/package-direct/private.key
exit 23
''')
            python.chmod(0o755)
            out = root / 'ci-artifacts/installed-smoke'
            out.mkdir(parents=True)
            (out / 'stale-success').write_text('must disappear')
            r = subprocess.run([sys.executable, str(root / 'scripts/ci/check.py'), 'installed-smoke'],
                               env=dict(os.environ, PATH=str(fake) + ':' + os.environ['PATH']),
                               capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 23, r.stderr)
            self.assertEqual((out / 'exit-code.txt').read_text(), '23\n')
            self.assertIn('intentional smoke failure', (out / 'output.log').read_text())
            self.assertEqual({p.name for p in out.iterdir()},
                             {'results.json', 'postgres.log', 'output.log', 'exit-code.txt'})


if __name__ == '__main__':
    unittest.main()
