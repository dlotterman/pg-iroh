# Tests

[Contributing](../CONTRIBUTING.md) · [Documentation](../docs/README.md)

Application examples live in [docs/examples](../docs/examples/README.md).
Keep generated output in ignored `test-results/` and findings in
[docs/research](../docs/research/README.md).

## PostgreSQL regression tests

PostgreSQL compares `pgxs/sql/package.sql` with the checked-in
`pgxs/expected/package.out`. Keep both files when changing a regression test.

After installing into a compatible PostgreSQL server, run:

```sh
make installcheck
```

For the disposable build, staging, SQL, and lifecycle suite, follow
[package validation](../docs/install.md#focused-package-validation), which runs
`test/package/check.sh` inside the package test image.

## Package smoke and measurements

`package/runtime.Containerfile` builds the installed package into a PostgreSQL
runtime image. `package/smoke.py` is an internal disposable integration fixture:

```sh
python3 test/package/smoke.py smoke --direct
```

This builds an image and tests verified PostgreSQL TLS, authentication, a SQL query,
extension metadata, and helper lifecycle through a direct Iroh tunnel. The fixture
creates fresh credentials and removes its container and volume.

Results go in `test-results/package/`. After an interrupted run, clean up before
trying again:

```sh
python3 test/package/smoke.py cleanup
```

Select the same Podman executable and store for build, run, and cleanup. Never use
this fixture against an existing database.

`soak/` adds bounded measurements and restart probes to disposable fixtures.
It requires an explicitly selected existing image. These checks are separate
from the required core CI check; see [CI coverage](../scripts/ci/README.md).

## Local Linux version matrix

`matrix/` contains the offline sequential Ubuntu/Alpine PostgreSQL 15–19 source,
install and bounded runtime fixtures. Read the [pinned contract, prerequisites,
results and qualification boundaries](../docs/research/releases.md)
before running them. They hold the shared heavy-build lock and use one compiler
job; they are standalone local drivers, not a new CI job.

## Python clients

Install the [example dependencies](../docs/examples/python/requirements.txt), then
run the lightweight checks:

```sh
python3 test/python/check_compatibility.py --installed-api
python3 test/python/test_stream_reset_checks.py
python3 test/python/test_deadline.py
```

The compatibility check inspects the pinned API surface;
it does not prove current server behavior. `python/test_cancel.py` and
`python/test_secure_cancel.py` are isolated integration fixtures requiring a
helper binary, installed dependencies, and container images. Their module
instructions document the required environment.

## Transport and lifecycle

`transport/` contains protocol, relay, fault, admission, and resource-pressure
checks. Build the transport test image and helper with `test/transport/build.sh`,
then run `python3 test/transport/test_protocol.py` for direct protocol checks.
Relay modes need external connectivity and must be selected explicitly.

`lifecycle/` contains the fault-enabled PostgreSQL worker wrapper and supervised
integration image. The wrapper includes the canonical C implementation with test
hooks enabled; it is not installed by the project Makefile. Build it with
`test/lifecycle/supervised/build.sh` for supervised protocol experiments.

The other directories cover configuration, discovery, SQL permissions, metrics,
physical replication, relays, and upgrades. Read each fixture's prerequisites
before running it; do not run every Python file through test discovery, since
some are standalone container drivers. Earlier experimental limitations remain
in the research archive.

- `major-upgrade/`: bounded offline PG18→19 `pg_upgrade` acceptance. It needs a prepared version-matrix workspace and that matrix's summary JSON (`--inputs`, `--matrix-summary`); results and scope in [research notes](../docs/research/releases.md).

### Installed direct smoke in CI

After the package check installs the current build, run
`python3 scripts/ci/check.py installed-smoke` as root inside the disposable PG18
job image. It creates its own cluster and keys, requires no container engine, and
checks TLS/authentication, tunneled SQL, restart and cleanup. Never run it against
an existing deployment. `python3 test/ci/test_check.py` checks failure-status and
artifact-allowlist handling without PostgreSQL.
