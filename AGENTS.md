# AGENTS.md

Guidance for coding agents working in this repository. Read this first; it is
short on purpose and links to the detail.

## What this is

pg-iroh is an experimental PostgreSQL extension that carries PostgreSQL
connections over [Iroh](https://iroh.computer/). It has two parts:

- **C extension** (`src/pg_iroh.c`): a background worker that starts, supervises
  and stops the helper, plus SQL functions (`pg_iroh_ready()`, `pg_iroh_stats()`).
- **Rust helper** (`transport/`): the `pg-iroh` binary. It accepts Iroh
  connections, checks peer admission, and opens a loopback connection to
  PostgreSQL from `127.0.0.2`. It also has standalone `forward` and `keygen` modes.

PostgreSQL still does TLS, login and permissions. Iroh admission is a separate,
earlier check. Server setup is documented for PostgreSQL 18 on Linux/glibc.

## Repository map

| Path | What lives there |
| --- | --- |
| `src/`, `sql/`, `pg_iroh.control`, `Makefile` | The extension (PGXS). `make` also builds the Rust helper. |
| `transport/` | The Rust helper. `Cargo.lock` is authoritative; `vendor/netwatch-0.20.2` is a locally patched dependency. |
| `test/` | Regression tests (`test/pgxs`) and integration fixtures. See `test/README.md`. |
| `scripts/ci/` | The CI checks (`check.py`), the CI image Containerfile, and the OCI executor check. |
| `scripts/release/` | Release artifact build, signing and verification. |
| `.github/workflows/` | The `CI core` workflow (GitHub Actions). |
| `docs/` | All dense documentation. `docs/README.md` is the index. |
| `docs/examples/` | Runnable client examples (Rust, Python). |
| `docs/research/` | One short note per topic about past experiments. |

Ignored local output: `target/`, `test-results/`, `ci-artifacts/`, `release-output/`.

## Build and check

Build and stage (adjust `PG_CONFIG` for your PostgreSQL):

```sh
make PG_CONFIG=/usr/lib/postgresql/18/bin/pg_config with_llvm=no
make PG_CONFIG=/usr/lib/postgresql/18/bin/pg_config with_llvm=no DESTDIR=/tmp/pg-iroh-stage install
```

Run the checks your change touches:

```sh
python3 -m unittest discover -s test/ci
python3 scripts/ci/check.py fmt
python3 scripts/ci/check.py clippy
python3 scripts/ci/check.py test
python3 scripts/ci/check.py audit
python3 scripts/ci/check.py package
python3 scripts/ci/check.py installed-smoke
```

The toolchain is Rust 1.91.1. Cargo builds use `--locked`. `installed-smoke`
runs as root in a disposable image after `package`; never run it against an
existing deployment. The container smoke (`python3 scripts/ci/check.py smoke`)
and the OCI recipe check (`python3 scripts/ci/check.py oci`) need Podman and are
not part of the core checks. Run them when you change packaging or a Containerfile. See
[scripts/ci/README.md](scripts/ci/README.md).

## Testing rules

- Use disposable databases, containers and fresh endpoint keys. Never point a
  fixture at an existing database.
- Put output in the ignored `test-results/` directory, never in `docs/`.
- Do not run every Python file through test discovery; many are standalone
  container drivers. Read each fixture's header for its prerequisites.
- Relay modes need outbound internet and must be selected explicitly.
- Podman is the project's preference; Docker works too.
- The `test/matrix` drivers hold a shared heavy-build lock and build with one
  compiler job. Expect them to be slow.

## Rules for code changes

- `CREATE EXTENSION` only installs SQL metadata in one database. The worker and
  helper belong to the cluster and start from `postgresql.conf`. Never blur the
  two, and never infer network readiness from `CREATE EXTENSION`.
- The worker launches the helper with `supervised-v3` and the ALPN `pg-iroh/1`.
  Changing either breaks compatibility; treat them as contracts.
- Keep fault-injection hooks out of the packaged build. Test-only hooks live in
  `test/lifecycle/`.
- Open an issue before adding a runtime setting (`pg_iroh.*` GUC or helper flag).
- Keep support claims within what was tested: platform, PostgreSQL major, relay
  mode, and whether the path was direct or relayed.

## Rules for documentation

- `README.md` stays short: overview, quick start, a Rust example, a sidecar
  example, and links. Dense material goes in `docs/`.
- Explain the current task first; prerequisites before steps, options after.
- Use short sentences and paragraphs of no more than three sentences.
- Link to the full page (ours, PostgreSQL's, or Iroh's) instead of re-explaining.
- Show real output only when you ran it, and say where it came from.
- Check that relative links resolve before you push.

## Research notes

`docs/research/` holds one Markdown note per topic (`transport.md`,
`releases.md`, and so on). When you finish an experiment, add a section to the
matching note:

- **What we did**: setup in one to three sentences.
- **What happened**: the result, with the numbers that matter.
- **What it means / limits**: what it does and does not prove.

Do not commit raw logs, JSON result dumps, packet captures, hashes, per-attempt
folders, host or account names, IP addresses, or personal details. Include a
short snippet only when it shows something a reader needs, such as the error
that identifies a failure mode. Record failures honestly, and update a note when
a later run supersedes it rather than appending a second version. Keep raw
evidence in the ignored `test-results/` directory.

## Secrets

Never commit or print endpoint private keys, database passwords, generated
certificates, database volumes, or provider tokens. Keep them out of container
build contexts. Pass credentials to fixtures at run time only.

## Client integration facts

These cost time to rediscover:

- **Rust:** `tokio_postgres::Config::connect_raw` runs PostgreSQL directly inside
  an Iroh bi-stream (`tokio::io::join(recv, send)`). Use `tokio-postgres-rustls`
  0.14 or newer; 0.13.0 never computes channel binding. rustls rejects a
  self-signed certificate used directly as the server certificate
  (`CaUsedAsEndEntity`), so test servers need a CA-issued certificate. See
  [docs/examples/rust/](docs/examples/rust/README.md).
- **Python:** libpq (and so psycopg) can only open its own socket, so the Python
  example needs a small local bridge ([bridge.py](docs/examples/python/bridge.py)). That is
  temporary until an upstream forwarding helper exists. libpq ignores `sslmode`
  on Unix-domain sockets, so the bridge must stay TCP.
- **sqlx** has no public way to supply a stream. Use the sidecar.
- **Any client:** `pg-iroh forward` listens on a local TCP port; see
  [docs/first-connection.md](docs/first-connection.md).

## Environment notes

- Do not add proxy steps to user-facing docs. A few fault-injection fixtures
  (`test/transport/test_faults.py`, `test/transport/test_relay_failover.py`,
  `test/metrics/check.py`) expect an upstream proxy for egress control; read
  their headers.
- Container image builds are large. Check free disk space before building, and
  remove images you created when you are done.

## Pull requests

- Branch from `main` and open the pull request against `main`. Keep each one to
  one topic.
- The `CI core` check must pass before merging.
- Say in the description what you ran, what passed, and what you did not test.
