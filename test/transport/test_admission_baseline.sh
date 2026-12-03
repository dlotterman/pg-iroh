#!/bin/sh
# Export only prior source files into an evidence directory, not a Git checkout.
# Run in the same Rust tool environment/cache as current tests, serially.
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$root"
baseline=fe177ef3e3593a5daf03c306be440e093dcca28c
root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
fixture="$root/test-results/issue32/baseline"
mkdir -p "$fixture/src"
git show "$baseline:transport/src/main.rs" > "$fixture/src/main.rs"
git show "$baseline:transport/Cargo.toml" > "$fixture/Cargo.toml"
git show "$baseline:transport/Cargo.lock" > "$fixture/Cargo.lock"
cat "$root/test/transport/fixtures/admission-baseline.rs" >> "$fixture/src/main.rs"
# Give this test-only package a distinct Cargo identity. With identical names,
# Cargo reuses the test executable path and can overwrite the current artifact.
python3 - "$fixture" <<'RENAME'
import pathlib, sys
for name in ('Cargo.toml', 'Cargo.lock'):
    path = pathlib.Path(sys.argv[1]) / name
    text = path.read_text()
    assert text.count('name = "pg-iroh"') == 1
    path.write_text(text.replace('name = "pg-iroh"', 'name = "pg-iroh-admission-baseline"'))
RENAME
if [ "${1:-}" = "--export-only" ]; then exit 0; fi
cargo test --locked --release --jobs 2 --manifest-path "$fixture/Cargo.toml" \
    issue32_baseline -- --test-threads=1 --nocapture
