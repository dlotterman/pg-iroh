#!/bin/sh
set -eu
PODMAN=${PODMAN:-podman}
export PODMAN

lab_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH='' cd -- "$lab_dir/../.." && pwd)
image=${1:-localhost/pg-iroh-lab:pg18}
relay=$(awk '$2 == "relay.example.test" {print $1; exit}' /etc/hosts)

set -- --layers=false --tag "$image"
if [ -n "$relay" ]; then
    # Use the guest network to reach its relay with rootless Podman 4.3.
    # Podman forwards the project's proxy variables into the build container.
    set -- "$@" --network=host --add-host "relay.example.test:$relay"
fi

# Stage only the shared source and lab wrapper, not results or package caches.
context=$(mktemp -d)
trap 'rm -rf "$context"' EXIT HUP INT TERM
mkdir -p "$context/test/lifecycle/worker" "$context/src"
cp "$lab_dir/worker/Makefile" "$lab_dir/worker/pg_iroh_probe.c" "$context/test/lifecycle/worker/"
cp "$root/src/pg_iroh.c" "$root/src/parent_death.h" "$context/src/"
"$PODMAN" build "$@" -f "$lab_dir/Containerfile" "$context"
