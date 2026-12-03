#!/usr/bin/env python3
"""Bounded tar transport. Install the trusted result reader outside branch code.

Archives contain regular files only. No extractall, links, devices, ownership,
permissions, or timestamps from an archive are applied.
"""
import argparse
import io
from pathlib import Path, PurePosixPath
import sys
import tarfile

LIMIT = 32 * 1024 * 1024
RESULTS = {'output.log', 'results.json', 'summary.json', 'exit-code.txt'}
SOURCE_FILES = {'Makefile', 'pg_iroh.control'}
SOURCE_DIRS = {'src', 'sql', 'transport', 'scripts', 'test'}


def allowed(name, kind):
    parts = PurePosixPath(name).parts
    if not parts or name.startswith('/') or '..' in parts or '\\' in name:
        return False
    if any(p in {'.git', 'target', '__pycache__'} for p in parts):
        return False
    if kind == 'results':
        return name in RESULTS
    return name in SOURCE_FILES or parts[0] in SOURCE_DIRS


def unpack(stream, dest, kind):
    # Read a bounded stream first: tar parsers may otherwise seek past limits.
    data = stream.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError('Archive exceeds 32 MiB')
    dest = Path(dest)
    if dest.exists() and any(dest.iterdir()):
        raise ValueError('Destination must be empty')
    dest.mkdir(parents=True, exist_ok=True)
    total = 0
    files = []
    seen = set()
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:') as archive:
        for member in archive:
            name = member.name
            if not member.isfile() or not allowed(name, kind) or name in seen:
                raise ValueError(f'Forbidden archive entry: {name!r}')
            # Reject alternate spellings rather than silently normalize them.
            if str(PurePosixPath(name)) != name:
                raise ValueError('Noncanonical archive path')
            if any(parent.as_posix() in seen for parent in PurePosixPath(name).parents
                   if parent.as_posix() != '.') or any(old.startswith(name + '/') for old in seen):
                raise ValueError('Archive file/ancestor collision')
            seen.add(name)
            total += member.size
            if total > LIMIT or len(seen) > 10000:
                raise ValueError('Expanded archive exceeds limits')
            files.append((name, archive.extractfile(member).read()))
    # Validate the entire archive before writing anything. Destination is private,
    # newly allocated by the trusted caller, never a shared/controller workspace.
    for name, contents in files:
        target = dest / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open('xb') as out:
            out.write(contents)


def pack_results(source, stream):
    source = Path(source)
    total = 0
    encoded = io.BytesIO()
    with tarfile.open(fileobj=encoded, mode='w') as archive:
        for name in sorted(RESULTS):
            path = source / name
            if not path.exists():
                continue
            if path.is_symlink() or not path.is_file():
                raise ValueError('Results must be regular files')
            if path.stat().st_size > LIMIT:
                raise ValueError('Results exceed limits')
            contents = path.read_bytes()
            total += len(contents)
            if total > LIMIT:
                raise ValueError('Results exceed limits')
            info = tarfile.TarInfo(name)
            info.size = len(contents)
            info.mode = 0o600
            archive.addfile(info, io.BytesIO(contents))
    # Include tar headers, block padding and end records in the wire limit.
    if encoded.tell() > LIMIT:
        raise ValueError('Encoded result archive exceeds limits')
    stream.write(encoded.getvalue())


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('unpack-source', 'unpack-results', 'pack-results'))
    parser.add_argument('directory')
    args = parser.parse_args()
    if args.command == 'pack-results':
        pack_results(args.directory, sys.stdout.buffer)
    else:
        unpack(sys.stdin.buffer, args.directory, args.command.removeprefix('unpack-'))
