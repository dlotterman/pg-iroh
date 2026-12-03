#!/usr/bin/env python3
"""Print one version's section of CHANGELOG.md, for use as GitHub release notes."""
import re
import sys
from pathlib import Path


def section(text, version):
    """Return the body under '## [VERSION]' up to the next '## ' heading or link list."""
    start = re.search(rf'(?m)^## \[{re.escape(version)}\][^\n]*\n', text)
    if not start:
        raise SystemExit(f'CHANGELOG.md has no section for {version}')
    rest = text[start.end():]
    end = re.search(r'(?m)^(## |\[[^\]]+\]: )', rest)
    body = (rest[:end.start()] if end else rest).strip()
    if not body:
        raise SystemExit(f'CHANGELOG.md section for {version} is empty')
    return body + '\n'


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('usage: notes.py VERSION')
    root = Path(__file__).resolve().parents[2]
    sys.stdout.write(section((root / 'CHANGELOG.md').read_text(), sys.argv[1]))
