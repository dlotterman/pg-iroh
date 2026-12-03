# Disposable OCI executor

Status: repository implementation with local native Podman validation. No
hosted executor is deployed, so this check is not part of the required core
checks.

## Runnable repository check

Inside a disposable Linux executor with rootless Podman and Python 3:

```sh
python3 scripts/ci/check.py oci
```

Set `PODMAN` to use a different Podman wrapper. The check builds **this
checkout's** `test/package/Containerfile`, then `scripts/ci/Containerfile`
against that new base, then `test/package/runtime.Containerfile`. It runs the
latter through the network-disabled direct OCI smoke, including real tunneled
SQL and restart/data persistence. Each build has a 30-minute deadline.
Compiler concurrency is one.

The first two recipe contexts contain only their Containerfile; the runtime
context uses the smoke fixture's source allowlist. It never sends `.git`, prior
results, compiled targets, database volumes or credential directories.

`ci-artifacts/oci/` contains only `output.log`, `exit-code.txt`, `summary.json`
and, when smoke reached runtime, `results.json`. A failed build, smoke or tag
cleanup returns nonzero, with phase exit status retained. The smoke owns its
randomly named container and volume; driver cleanup removes only random image
tags, with `--no-prune`. No global storage pruning occurs. Logs and results are
untrusted test output, never credentials.

## Running it in an isolated executor

Run this check only where the whole task can be destroyed afterwards: a
dedicated account or VM with a private container store, resource limits, and no
access to host engine sockets, controller credentials or other tasks' data.
Never share writable Cargo, image or source caches across jobs. The executor
must be launched by a trusted controller, not by branch code.

The controller selects the exact commit, archives it and feeds it to the
executor over stdin. `scripts/ci/oci-entrypoint.sh` runs inside the executor
image with only `PG_IROH_SOURCE_COMMIT=<verified SHA>` set. It reads an
uncompressed tar of regular source files on stdin and writes an uncompressed,
allowlisted result tar to stdout; build progress goes to stderr.

- The controller must drain stdout and stderr concurrently, cap the stdout
  archive at 32 MiB and stderr at 16 MiB, and kill the task on either overflow.
  Treat truncation or overflow as a failed check and keep the reason.
- The source archive needs `Makefile`, `pg_iroh.control`, `src`, `sql`,
  `transport`, `scripts/ci` and `test/package`. Exclude directory records,
  `.git`, targets and results. Keep the SHA separately, since the archive has
  no Git metadata.
- Both source extraction and result extraction use the reviewed
  `scripts/ci/oci_transfer.py`, installed outside the source checkout. It
  rejects duplicate and noncanonical names, absolute or parent paths, links,
  devices, unknown result names, input over 32 MiB, and expanded files over
  32 MiB or 10,000 entries. It writes into a new private empty directory.
- The controller accepts only four flat result names, never extracts under its
  own checkout and never executes an artifact. A malformed or missing result
  archive, missing or nonzero exit code, absent or failed phase, wrong expected
  commit, timeout or executor error fails the check. An artifact's reported exit
  status is not a substitute for the actual task exit.
- Do not disable TLS verification. Provide only the public CA and a fixed egress
  configuration in the executor image or network.

## Before relying on an executor

Prove each of these on the actual executor, recording the Podman, runtime,
kernel and image versions:

1. One attached run accepts stdin, preserves stdout and stderr, and propagates a
   nonzero exit without needing `exec`. Exercise EOF and large streams.
2. Nested rootless Podman builds all three recipes and starts the OCI smoke.
3. Branch code cannot read host sockets, controller tokens, host paths, other
   tasks' stores or neighboring accounts. Verify egress and the enforced CPU,
   memory, PID and disk ceilings, not only the configured values.
4. Cancellation, timeout and controller restart leave no VM, process, volume or
   private store behind.

Then run a positive canary, deliberately fail a real SQL assertion in the OCI
smoke and confirm the check fails, download the artifacts, check cleanup, and
restore the assertion. Only after that should the check become required.

## Local validation, 2026-12-03

Native rootless Podman 4.3.1 with crun 1.8.1 built all three current recipes and
ran the real direct OCI smoke in about 15 minutes with exit 0. The runtime image
installed extension 0.1.2, returned `3 orders, 6 items, 1950 cents`, rejected
the wrong password, kept the helper after DROP, and preserved identity and data
across restart. All seven build, smoke and tag-cleanup phases exited 0; the
container, data volume and per-run image tags were removed.

Nine focused tests cover failure and allowlist handling, archive rejection and
size edges, and streamed source-to-entrypoint-to-result orchestration without
`.git`. That protocol test uses a mock engine and smoke. Neither run proves
hosted check failure propagation or downloadable hosted artifacts.
