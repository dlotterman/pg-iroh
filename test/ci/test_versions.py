"""The package has one version; every place that reports it must agree."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def read(path):
    return (ROOT / path).read_text()


def control_version():
    versions = re.findall(r"^default_version\s*=\s*'([^']+)'", read('pg_iroh.control'), re.MULTILINE)
    assert len(versions) == 1, 'pg_iroh.control must declare exactly one default_version'
    return versions[0]


class VersionConsistency(unittest.TestCase):
    def test_version_is_semver(self):
        self.assertRegex(control_version(), r'^\d+\.\d+\.\d+$')

    def test_helper_crate_matches(self):
        match = re.search(r'^\[package\].*?^version\s*=\s*"([^"]+)"', read('transport/Cargo.toml'),
                          re.MULTILINE | re.DOTALL)
        self.assertEqual(match[1], control_version())

    def test_lockfile_matches(self):
        match = re.search(r'name = "pg-iroh"\nversion = "([^"]+)"', read('transport/Cargo.lock'))
        self.assertEqual(match[1], control_version())

    def test_compiled_module_matches(self):
        match = re.search(r'cstring_to_text\("([^"]+)"\)', read('src/pg_iroh.c'))
        self.assertEqual(match[1], control_version())

    def test_install_and_upgrade_scripts_are_shipped(self):
        version = control_version()
        makefile = read('Makefile')
        self.assertTrue((ROOT / f'sql/pg_iroh--{version}.sql').is_file())
        self.assertIn(f'sql/pg_iroh--{version}.sql', makefile)
        upgrades = sorted((ROOT / 'sql').glob(f'pg_iroh--*--{version}.sql'))
        self.assertTrue(upgrades, f'no upgrade script ends at {version}')
        for script in upgrades:
            self.assertIn(f'sql/{script.name}', makefile)

    def test_changelog_has_the_current_version(self):
        self.assertRegex(read('CHANGELOG.md'), rf'(?m)^## \[{re.escape(control_version())}\]')


if __name__ == '__main__':
    unittest.main()
