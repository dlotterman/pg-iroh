"""Adversarial tests for the trusted archive reader."""
import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('transfer', ROOT / 'scripts/ci/oci_transfer.py')
transfer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(transfer)


def archive(name='results.json', kind=tarfile.REGTYPE, size=2):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode='w') as tar:
        entry = tarfile.TarInfo(name)
        entry.type = kind
        entry.linkname = '/etc/passwd'
        entry.size = size if kind == tarfile.REGTYPE else 0
        tar.addfile(entry, io.BytesIO(b'{}') if entry.size else None)
    out.seek(0)
    return out


class Transfer(unittest.TestCase):
    def test_round_trip_allowlisted_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / 'new'
            transfer.unpack(archive(), dest, 'results')
            self.assertEqual((dest / 'results.json').read_text(), '{}')

    def test_reject_escapes_links_devices_unknown_and_noncanonical(self):
        for name, kind in [('../results.json', tarfile.REGTYPE),
                           ('/results.json', tarfile.REGTYPE),
                           ('results.json', tarfile.SYMTYPE),
                           ('results.json', tarfile.LNKTYPE),
                           ('results.json', tarfile.CHRTYPE),
                           ('private.key', tarfile.REGTYPE),
                           ('./results.json', tarfile.REGTYPE)]:
            with self.subTest(name=name, kind=kind), tempfile.TemporaryDirectory() as tmp:
                with self.assertRaises(ValueError):
                    transfer.unpack(archive(name, kind), Path(tmp) / 'new', 'results')

    def test_reject_nonempty_destination_and_oversized_stream(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / 'existing').write_text('keep')
            with self.assertRaises(ValueError):
                transfer.unpack(archive(), tmp, 'results')
            with self.assertRaises(ValueError):
                transfer.unpack(io.BytesIO(b'x' * (transfer.LIMIT + 1)), tmp, 'results')

    def test_reject_ancestor_collisions_before_any_writes(self):
        for names in [('src', 'src/a'), ('src/a', 'src')]:
            stream = io.BytesIO()
            with tarfile.open(fileobj=stream, mode='w') as tar:
                for name in names:
                    entry = tarfile.TarInfo(name)
                    entry.size = 1
                    tar.addfile(entry, io.BytesIO(b'x'))
            stream.seek(0)
            with tempfile.TemporaryDirectory() as tmp:
                with self.assertRaises(ValueError):
                    transfer.unpack(stream, tmp, 'source')
                self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_wire_limit_includes_tar_overhead(self):
        old_limit = transfer.LIMIT
        transfer.LIMIT = 10240
        try:
            with tempfile.TemporaryDirectory() as tmp:
                result = Path(tmp) / 'output.log'
                result.write_text('small')
                stream = io.BytesIO()
                transfer.pack_results(tmp, stream)
                self.assertEqual(len(stream.getvalue()), 10240)
                result.write_bytes(b'x' * 10240)
                stream = io.BytesIO()
                with self.assertRaises(ValueError):
                    transfer.pack_results(tmp, stream)
                self.assertEqual(stream.getvalue(), b'')
        finally:
            transfer.LIMIT = old_limit

    def test_source_rejects_git_and_build_cache(self):
        for name in ['.git/config', 'transport/target/cache', 'transport/.git/config']:
            self.assertFalse(transfer.allowed(name, 'source'))
        self.assertTrue(transfer.allowed('transport/src/main.rs', 'source'))


if __name__ == '__main__':
    unittest.main()
