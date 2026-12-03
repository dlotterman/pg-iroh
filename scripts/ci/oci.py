#!/usr/bin/env python3
"""Build this checkout's three OCI recipes and run the offline packaged smoke.

Run only inside an operator-provided disposable executor; this is not an
isolation mechanism. PODMAN may select a local rootless engine wrapper.
"""
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / 'test-results/oci'


def main():
    if not __debug__:
        raise RuntimeError('Run without python -O: smoke checks require assertions')
    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir(parents=True)
    spec = importlib.util.spec_from_file_location('package_smoke', ROOT / 'test/package/smoke.py')
    smoke = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(smoke)
    # Never reuse another run's fixture state or published result.
    if smoke.STATE.exists():
        raise RuntimeError('Existing smoke state requires explicit recovery before running OCI checks')
    smoke.RESULT.unlink(missing_ok=True)
    prefix = 'localhost/pg-iroh-oci-' + secrets.token_hex(8)
    tags = [prefix + ':' + name for name in ('base', 'tools', 'runtime')]
    smoke.IMAGE = tags[2]
    os.environ['PG_IROH_BUILD_JOBS'] = '1'
    commit = smoke.source_commit()
    recipes = {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
               for name in ('test/package/Containerfile', 'scripts/ci/Containerfile',
                            'test/package/runtime.Containerfile')}
    phases = []
    status = 0

    def phase(name, action):
        nonlocal status
        row = {'name': name, 'started_at': datetime.now(timezone.utc).isoformat()}
        phases.append(row)
        try:
            action()
            row['exit_code'] = 0
        except Exception as error:
            row['exit_code'] = getattr(error, 'returncode', 1) or 1
            row['error'] = str(error)
            status = 1
            print(f'{name}: {error}', file=sys.stderr, flush=True)
        finally:
            row['finished_at'] = datetime.now(timezone.utc).isoformat()
        return row['exit_code'] == 0

    def build(recipe, tag, extra=()):
        # These recipes need only their Containerfile. Never send .git, caches,
        # databases, historical results, or credentials as a build context.
        with tempfile.TemporaryDirectory(prefix='pg-iroh-recipe-') as tmp:
            shutil.copy2(ROOT / recipe, Path(tmp) / 'Containerfile')
            subprocess.run([smoke.PODMAN, 'build', *smoke.network('direct', build=True),
                            *extra, '-t', tag, tmp], check=True, timeout=1800)

    try:
        base_ok = phase('package-recipe', lambda: build('test/package/Containerfile', tags[0]))
        if base_ok:
            phase('ci-recipe', lambda: build('scripts/ci/Containerfile', tags[1],
                                           ('--build-arg', f'CI_BASE={tags[0]}')))
        runtime_ok = phase('runtime-recipe', smoke.build)
        if runtime_ok:
            phase('oci-direct-smoke', lambda: smoke.run_case('direct'))
    except BaseException:
        status = 1
        raise
    finally:
        # Only per-invocation tags. No system prune or deletion of shared inputs.
        for tag in reversed(tags):
            phase('remove-' + tag.rsplit(':', 1)[-1], lambda tag=tag: subprocess.run(
                [smoke.PODMAN, 'rmi', '--ignore', '--no-prune', tag], check=True, timeout=120))
        if smoke.RESULT.is_file() and not smoke.RESULT.is_symlink():
            shutil.copyfile(smoke.RESULT, OUT / 'results.json')
        (OUT / 'summary.json').write_text(json.dumps({'source_commit': commit, 'recipes_sha256': recipes,
                                                       'phases': phases, 'exit_code': status}, indent=2) + '\n')
        (OUT / 'exit-code.txt').write_text(f'{status}\n')
    return status


if __name__ == '__main__':
    raise SystemExit(main())
