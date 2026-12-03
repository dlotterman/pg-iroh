#!/usr/bin/env python3
"""Run one CI check, preserving its real exit status and combined output."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[2]
p = argparse.ArgumentParser()
p.add_argument('check', choices=('fmt', 'clippy', 'test', 'audit', 'package', 'smoke', 'installed-smoke', 'oci'))
a = p.parse_args()
os.chdir(ROOT)
out = ROOT / 'ci-artifacts' / a.check
# A failed command must not publish results left by an earlier invocation.
if out.exists():
    shutil.rmtree(out)
out.mkdir(parents=True)
evidence = {
    'oci': ('test-results/oci/results.json', 'test-results/oci/summary.json',
            'test-results/oci/exit-code.txt'),
    'package': ('regression.diffs', 'regression.out'),
    'smoke': ('test-results/package/results.json',),
    'installed-smoke': ('test-results/package-direct/results.json',
                        'test-results/package-direct/postgres.log',
                        'test-results/package-direct/forward.log'),
}.get(a.check, ())
for name in evidence:
    (ROOT / name).unlink(missing_ok=True)
env = os.environ.copy()
env['CARGO_BUILD_JOBS'] = '2'
manifest = ['--manifest-path', 'transport/Cargo.toml']
commands = {
    'oci': ['python3', 'scripts/ci/oci.py'],
    'fmt': ['cargo', 'fmt', *manifest, '--', '--check'],
    'clippy': ['cargo', 'clippy', '--locked', *manifest, '--all-targets', '--', '-D', 'warnings'],
    'test': ['cargo', 'test', '--locked', *manifest],
    'audit': ['cargo', 'audit', '--file', 'transport/Cargo.lock', '--deny', 'warnings'],
    'package': ['sh', 'test/package/check.sh'],
    'installed-smoke': ['python3', 'test/package/direct.py'],
    'smoke': ['python3', 'test/package/smoke.py', 'smoke', '--direct'],
}
with (out / 'output.log').open('w') as log:
    try:
        process = subprocess.Popen(commands[a.check], env=env, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, text=True)
    except OSError as error:
        message = f'Cannot start {a.check}: {error}\n'
        print(message, end='', flush=True)
        log.write(message)
        result = 127
    else:
        for line in process.stdout:
            print(line, end='', flush=True)
            log.write(line)
        result = process.wait()
# Copy only known evidence: never upload runtime state, keys, or whole workspaces.
for name in evidence:
    source = ROOT / name
    if source.exists():
        shutil.copy2(source, out / source.name)
(out / 'exit-code.txt').write_text(f'{result}\n')
raise SystemExit(result)
