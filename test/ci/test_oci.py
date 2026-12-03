"""Exercise OCI orchestration failures without an engine or compiler."""
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class OCI(unittest.TestCase):
    def test_smoke_failure_keeps_evidence_and_cleans_owned_tags(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for file in ('scripts/ci/oci.py', 'scripts/ci/check.py', 'test/package/Containerfile',
                         'scripts/ci/Containerfile', 'test/package/runtime.Containerfile'):
                (root / file).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / file, root / file)
            (root / 'test/package/smoke.py').write_text('''
from pathlib import Path
import os
ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / 'test-results/package'
STATE = OUTPUT / 'state.json'
RESULT = OUTPUT / 'results.json'
PODMAN = os.environ['PODMAN']
def source_commit(): return 'a' * 40
def network(*args, **kwargs): return []
def build(): pass
def run_case(mode):
    OUTPUT.mkdir(parents=True)
    RESULT.write_text('{"status":"failed","cleanup_removed_container_and_volume":true}')
    (OUTPUT / 'private.key').write_text('never upload')
    raise RuntimeError('intentional SQL assertion failure')
''')
            engine = root / 'engine'
            engine.write_text('''#!/usr/bin/env python3
import io
import json, pathlib, sys
with open('engine-calls', 'a') as log: log.write(json.dumps(sys.argv[1:]) + '\\n')
if sys.argv[1] == 'build':
    context = pathlib.Path(sys.argv[-1])
    assert [p.name for p in context.iterdir()] == ['Containerfile']
''')
            engine.chmod(0o755)
            result = subprocess.run([sys.executable, 'scripts/ci/check.py', 'oci'], cwd=root,
                                    env=dict(os.environ, PODMAN=str(engine)),
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 1, result.stderr)
            out = root / 'ci-artifacts/oci'
            self.assertEqual({p.name for p in out.iterdir()},
                             {'output.log', 'summary.json', 'results.json', 'exit-code.txt'})
            summary = json.loads((out / 'summary.json').read_text())
            self.assertEqual(summary['exit_code'], 1)
            self.assertEqual(summary['phases'][3]['name'], 'oci-direct-smoke')
            self.assertEqual(summary['phases'][3]['exit_code'], 1)
            calls = [json.loads(line) for line in (root / 'engine-calls').read_text().splitlines()]
            removals = [call for call in calls if call[0] == 'rmi']
            self.assertEqual(len(removals), 3)
            self.assertTrue(all(call[1:3] == ['--ignore', '--no-prune'] for call in removals))
            self.assertTrue(all(call[-1].startswith('localhost/pg-iroh-oci-') for call in removals))

    def test_source_stream_entrypoint_without_git(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'source'
            for file in ('scripts/ci/oci.py', 'scripts/ci/check.py', 'test/package/Containerfile',
                         'scripts/ci/Containerfile', 'test/package/runtime.Containerfile'):
                (source / file).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / file, source / file)
            (source / 'test/package/smoke.py').write_text("""
from pathlib import Path
import os
ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / 'test-results/package'
STATE = OUTPUT / 'state.json'
RESULT = OUTPUT / 'results.json'
PODMAN = os.environ['PODMAN']
def source_commit():
    assert not (ROOT / '.git').exists()
    return os.environ['PG_IROH_SOURCE_COMMIT']
def network(*args, **kwargs): return []
def build(): pass
def run_case(mode):
    OUTPUT.mkdir(parents=True)
    RESULT.write_text('{"status":"passed","cleanup_removed_container_and_volume":true}')
""")
            engine = root / 'engine'
            engine.write_text('#!/bin/sh\nexit 0\n')
            engine.chmod(0o755)
            installed = root / 'installed'
            installed.mkdir()
            shutil.copy2(ROOT / 'scripts/ci/oci_transfer.py', installed / 'oci_transfer.py')
            # Relocate only the image-owned path for this local protocol test.
            entrypoint = root / 'entrypoint'
            entrypoint.write_text((ROOT / 'scripts/ci/oci-entrypoint.sh').read_text().replace(
                '/opt/pg-iroh-executor', str(installed)))
            stream = io.BytesIO()
            with tarfile.open(fileobj=stream, mode='w') as archive:
                for file in source.rglob('*'):
                    if file.is_file():
                        archive.add(file, arcname=file.relative_to(source).as_posix())
            result = subprocess.run(['sh', str(entrypoint)], input=stream.getvalue(),
                                    env=dict(os.environ, PODMAN=str(engine),
                                             PG_IROH_SOURCE_COMMIT='b' * 40),
                                    capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            with tarfile.open(fileobj=io.BytesIO(result.stdout), mode='r:') as archive:
                self.assertEqual(set(archive.getnames()),
                                 {'output.log', 'summary.json', 'results.json', 'exit-code.txt'})
                summary = json.load(archive.extractfile('summary.json'))
                self.assertEqual(summary['source_commit'], 'b' * 40)
                self.assertEqual(summary['exit_code'], 0)
                self.assertEqual(archive.extractfile('exit-code.txt').read(), b'0\n')


if __name__ == '__main__':
    unittest.main()
