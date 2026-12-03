# Pull-request checks

`scripts/ci/check.py` runs formatting, Clippy with warnings denied, Rust tests,
dependency auditing, PGXS packaging checks, and an installed-package direct smoke.
It writes command output, exit codes, and regression artifacts under
`ci-artifacts/`, including when a check fails.

The [CI core workflow](../../.github/workflows/ci.yml) runs these checks on every
pull request and every push to `main`. It builds `test/package/Containerfile` and
then `scripts/ci/Containerfile` from stdin, so the image never contains the
checkout, and runs each check in that image with the checkout mounted at `/work`.
`installed-smoke` runs in the same container as `package`, because it tests the files
`package` installs. A failing check does not skip the others, and the job uploads `ci-artifacts/`
whether or not they pass. Workflow actions are pinned to commit SHAs and updated
by Dependabot.

Run an individual check in a compatible build environment with:

```sh
python3 scripts/ci/check.py fmt
python3 scripts/ci/check.py clippy
python3 scripts/ci/check.py test
python3 scripts/ci/check.py audit
python3 scripts/ci/check.py package
python3 scripts/ci/check.py installed-smoke
```

See [source installation](../../docs/install.md) for build dependencies and the
package-test container. Advisory findings and advisory database parsing errors
fail the audit; do not suppress them merely to obtain a passing check.

The installed smoke runs after packaging, using the installed helper, C module
and SQL files in a fresh local cluster. It checks direct tunneled SQL, verified
TLS/SCRAM/channel binding, password and hostname negatives, SQL version, DROP
without stopping the helper, restart/data persistence, and helper reaping. It
needs no nested container engine or external relay.

This is not OCI image-recipe validation, which needs a container engine. Do not
expose a host engine socket or runner credentials to job code to enable image
builds. Rebuild changed recipes separately and run
`python3 scripts/ci/check.py smoke` with Podman available; see the [test
guide](../../test/README.md).

Relay and fault experiments also remain separate from the core checks.

The [disposable OCI executor](oci-executor.md) provides
`python3 scripts/ci/check.py oci` for all three current-branch recipes and the
OCI direct smoke. It also defines bounded source/result transport for running
that check in a separate, isolated executor.
