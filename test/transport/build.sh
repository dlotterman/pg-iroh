#!/bin/sh
set -eu
PODMAN=${PODMAN:-podman}
export PODMAN

transport=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH='' cd -- "$transport/../.." && pwd)
results="$root/test-results"
mkdir -p "$results/transport-build/tmp"

# The build needs external repositories. Direct mode runs without egress.
relay=$(awk '$2 == "relay.example.test" {print $1; exit}' /etc/hosts)
set -- --network=host
if [ -n "$relay" ]; then
    set -- "$@" --add-host "relay.example.test:$relay"
fi

"$PODMAN" build "$@" --layers=false -t "${PG_IROH_TRANSPORT_IMAGE:-localhost/pg-iroh-transport:pg18}" \
    -f "$transport/image/Containerfile" "$transport/image"
"$PODMAN" run --rm "$@" -w /transport \
    -v "$root/transport:/transport:ro" \
    -v "$results/transport-build:/test-results/transport-build" \
    -e TMPDIR=/test-results/transport-build/tmp \
    -e CARGO_HOME=/test-results/transport-build/cargo \
    -e CARGO_TARGET_DIR=/test-results/transport-build/target \
    docker.io/library/rust:1.91.1-slim-bookworm@sha256:8514999d4786ef12efe89239e86b3d0a021b94b9d35108c8efe6c79ca7dc1a65 \
    cargo build --locked --jobs 2
