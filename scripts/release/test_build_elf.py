#!/usr/bin/env python3
"""Release build target checks; synthetic headers are not runtime qualification."""
import argparse
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

import artifact


def elf(machine, kind=3):
    header = bytearray(64)
    header[:7] = b'\x7fELF\x02\x01\x01'
    struct.pack_into('<HHI', header, 16, kind, machine, 1)
    struct.pack_into('<H', header, 52, 64)
    return bytes(header)


class ElfHeaderTests(unittest.TestCase):
    def test_supported_headers(self):
        for arch, machine in [('amd64', 62), ('arm64', 183)]:
            for component, kinds in [('helper', [2, 3]), ('shim', [3])]:
                for kind in kinds:
                    self.check(elf(machine, kind), arch, component)

    def test_invalid_headers(self):
        valid = elf(62)
        cases = [b'', valid[:63], b'not ELF' + valid[7:], elf(183), elf(62, 1)]
        for offset, value in [(4, 1), (5, 2), (6, 0), (20, 0), (52, 0)]:
            changed = bytearray(valid)
            changed[offset] = value
            cases.append(bytes(changed))
        for data in cases:
            with self.subTest(header=data):
                with self.assertRaisesRegex(ValueError, 'ELF.*amd64'):
                    self.check(data, 'amd64', 'helper')
        with self.assertRaisesRegex(ValueError, 'shim.*ELF'):
            self.check(elf(62, 2), 'amd64', 'shim')
        with self.assertRaisesRegex(ValueError, 'ELF.*arm64'):
            self.check(elf(62), 'arm64', 'shim')

    def check(self, data, arch, component):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'binary'
            path.write_bytes(data)
            artifact.check_elf(path, arch, component)


class BuildTargetTests(unittest.TestCase):
    def test_wrong_helper_rejected_before_execution(self):
        self.build_mismatch(helper_machine=183, shim_machine=62, component='helper')

    def test_wrong_shim_rejected_before_packaging(self):
        self.build_mismatch(helper_machine=62, shim_machine=183, component='shim')

    def build_mismatch(self, *, helper_machine, shim_machine, component):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'release').mkdir()
            (root / 'transport').mkdir()
            (root / 'transport/Cargo.lock').write_text('version = 4\npackage = []\n')
            (root / 'pg_iroh.control').write_text("default_version = '0.1.2'\n")
            (root / 'LICENSE').write_text('fixture')
            target = root / 'target'
            out = root / 'out'
            helper = target / 'release/pg-iroh'
            calls = []

            def command(*args, **kwargs):
                calls.append(args)
                if args[:2] == ('git', 'ls-files'):
                    return 'pg_iroh.control\nLICENSE\ntransport/Cargo.lock'
                if args[0] == 'pg_config':
                    return 'PostgreSQL 18.7'
                if args[0] == str(helper):
                    return 'pg-iroh fixture'
                if args[:2] == ('cargo', 'metadata'):
                    return '{"packages": [], "resolve": {"nodes": []}}'
                if args[:2] == ('git', 'rev-parse'):
                    return 'fixture-source'
                if args[:2] == ('make', '-pn'):
                    return 'DATA = \n'
                raise AssertionError(f'build proceeded past target checks: {args}')

            def compiler(args, **kwargs):
                if args[0] == 'cargo':
                    helper.parent.mkdir(parents=True)
                    helper.write_bytes(elf(helper_machine))
                elif args[0] == 'make':
                    (root / 'pg_iroh.so').write_bytes(elf(shim_machine))
                else:
                    raise AssertionError(args)

            import os
            previous = Path.cwd()
            try:
                with patch.object(artifact, '__file__', str(root / 'scripts/release/artifact.py')), \
                     patch.object(artifact, 'target', return_value='amd64'), \
                     patch.object(artifact, 'run', side_effect=command), \
                     patch.object(artifact.subprocess, 'run', side_effect=compiler):
                    with self.assertRaisesRegex(ValueError, f'{component}.*ELF.*amd64'):
                        artifact.build(argparse.Namespace(output=str(out), target_dir=str(target),
                            pg_config=['pg_config'], build_image='fixture'))
            finally:
                os.chdir(previous)
            self.assertEqual(list(out.glob('*.tar.gz')), [])
            if component == 'helper':
                self.assertFalse(any(c[0] == str(helper) for c in calls))


if __name__ == '__main__':
    unittest.main()
