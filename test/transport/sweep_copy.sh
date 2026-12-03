#!/bin/sh
# Build fixture assets first; serialize the entire controlled measurement phase.
set -eu
if [ "${1:-}" != --locked ]; then
    exec flock /tmp/pg-iroh-heavy-build.lock "$0" --locked
fi
cd "$(dirname "$0")/../.."
root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
output=${PG_IROH_COPY_RESULTS:-$root/test-results/window-copy-sweep}
binary=${PG_IROH_TRANSPORT_BINARY:-$root/test-results/transport-build/target/debug/pg-iroh}
proxy=${PG_IROH_COPY_PROXY:-$root/test-results/udp-delay}
mkdir -p "$output"
for window in 262144 1048576 4194304; do
    for delay in 0 10 40; do
        target="$output/w${window}-d${delay}.json"
        if [ -e "$target" ]; then
            echo "Refusing to overwrite evidence: $target" >&2
            exit 1
        fi
        python3 test/transport/benchmark_copy.py --binary "$binary" --proxy "$proxy" \
            --window "$window" --delay-ms "$delay" --output "$target"
    done
done
python3 - "$output" <<'PY'
import json
from pathlib import Path
import sys
files = list(Path(sys.argv[1]).glob('w*-d*.json'))
assert len(files) == 9, files
for file in files:
    result = json.loads(file.read_text())
    assert 'result' in result, (file, result)
    assert all(item['status'] == 'PASS' for item in result['result']['outcomes']), (file, result)
print('PASS: nine full-size COPY combinations, both directions')
PY
