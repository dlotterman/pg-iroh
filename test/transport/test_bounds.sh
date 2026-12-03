#!/bin/sh
# Run serially: the test process records FD/RSS observations between phases.
set -eu
PODMAN=${PODMAN:-podman}
transport=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH='' cd -- "$transport/../.." && pwd)
results="$root/test-results"
relay=$(awk '$2 == "relay.example.test" {print $1; exit}' /etc/hosts)
set -- --network=host
if [ -n "$relay" ]; then
    set -- "$@" --add-host "relay.example.test:$relay"
fi
"$PODMAN" run --rm "$@" -w /transport \
    -v "$root/transport:/transport:ro" \
    -v "$results/transport-build:/test-results/transport-build" \
    -e CARGO_HOME=/test-results/transport-build/cargo \
    -e CARGO_TARGET_DIR=/test-results/transport-build/target \
    -e PG_IROH_TEST_RELAY="${PG_IROH_TEST_RELAY:-direct}" \
    docker.io/library/rust:1.91.1-slim-bookworm@sha256:8514999d4786ef12efe89239e86b3d0a021b94b9d35108c8efe6c79ca7dc1a65 \
    cargo test --locked --jobs 2 -- --test-threads=1 --nocapture
