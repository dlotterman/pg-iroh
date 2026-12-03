#!/bin/sh
# Reviewed copy is baked into the executor image, outside the source archive.
# stdin: uncompressed source tar; stdout: result tar only; stderr: progress.
set -eu
umask 077
case "${PG_IROH_SOURCE_COMMIT:-}" in
  *[!0-9a-f]*|'') exit 64;;
esac
[ "${#PG_IROH_SOURCE_COMMIT}" -eq 40 ] || exit 64
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
python3 /opt/pg-iroh-executor/oci_transfer.py unpack-source "$work"
cd "$work"
status=0
python3 scripts/ci/check.py oci >&2 || status=$?
# Use the image-owned packer, never a branch-provided export script.
python3 /opt/pg-iroh-executor/oci_transfer.py pack-results ci-artifacts/oci
exit "$status"
