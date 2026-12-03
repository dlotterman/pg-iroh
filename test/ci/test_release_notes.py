import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('notes', ROOT / 'scripts/release/notes.py')
notes = importlib.util.module_from_spec(spec)
spec.loader.exec_module(notes)

CHANGELOG = """# Changelog

## [Unreleased]

## [0.2.0]

### Added

- Newer thing.

## [0.1.3]

First public release.

[Unreleased]: https://example.test/compare
[0.1.3]: https://example.test/tag
"""


class ReleaseNotes(unittest.TestCase):
    def test_returns_only_the_requested_section(self):
        self.assertEqual(notes.section(CHANGELOG, '0.2.0'), '### Added\n\n- Newer thing.\n')

    def test_last_section_stops_at_the_link_list(self):
        self.assertEqual(notes.section(CHANGELOG, '0.1.3'), 'First public release.\n')

    def test_missing_or_empty_section_fails(self):
        with self.assertRaises(SystemExit):
            notes.section(CHANGELOG, '9.9.9')
        with self.assertRaises(SystemExit):
            notes.section(CHANGELOG, 'Unreleased')


if __name__ == '__main__':
    unittest.main()
