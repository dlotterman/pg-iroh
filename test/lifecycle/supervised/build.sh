#!/bin/sh
set -eu
PODMAN=${PODMAN:-podman}
export PODMAN
lab=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
root=$(CDPATH='' cd -- "$lab/../.." && pwd)
results="$root/test-results"
base=${PG_IROH_SUPERVISOR_BASE_IMAGE:-localhost/pg-iroh-supervisor-base:pg18}
"$lab/build.sh" "$base"
"$root/test/transport/build.sh"
context="$results/supervised-image"
mkdir -p "$context"
"$PODMAN" run --rm --network=none --entrypoint cat \
    "$base" \
    /usr/lib/postgresql/18/lib/pg_iroh_probe.so > "$context/pg_iroh_probe.so"
cp "$lab/supervised/bind_fault.c" "$context/"
cp "$lab/supervised/Containerfile" "$context/Containerfile"
cp "$results/transport-build/target/debug/pg-iroh" "$context/"
# Keep full debug symbols in the workspace, not in the runtime image.
"$PODMAN" run --rm --network=none --entrypoint strip \
    -v "$context:/package" \
    docker.io/library/rust:1.91.1-slim-bookworm@sha256:8514999d4786ef12efe89239e86b3d0a021b94b9d35108c8efe6c79ca7dc1a65 \
    /package/pg-iroh
"$PODMAN" run --rm --network=none --entrypoint cc \
    -v "$context:/package" \
    docker.io/library/rust:1.91.1-slim-bookworm@sha256:8514999d4786ef12efe89239e86b3d0a021b94b9d35108c8efe6c79ca7dc1a65 \
    -shared -fPIC -Wall -Werror -o /package/bind-fault.so /package/bind_fault.c -ldl
"$PODMAN" build --network=none --layers=false --build-arg "TRANSPORT_IMAGE=${PG_IROH_TRANSPORT_IMAGE:-localhost/pg-iroh-transport:pg18}" -t "${PG_IROH_SUPERVISED_IMAGE:-localhost/pg-iroh-supervised:pg18}" "$context"
