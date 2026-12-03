# Source installation (version 0.1.3)

This experimental package targets PostgreSQL 18 on Linux/glibc. PG16/17 artifact
results are in the [research archive](research/releases.md).

Other architectures, libc implementations and managed providers are not validated.
The C module uses PostgreSQL's major-specific ABI; a separate Rust executable
speaks PostgreSQL's wire protocol.

Install PostgreSQL 18 server headers/PGXS, a C compiler, make, and Rust/Cargo
(the optional package check uses Rust 1.91.1). From the repository root:

```sh
make PG_CONFIG=/usr/lib/postgresql/18/bin/pg_config with_llvm=no
sudo make PG_CONFIG=/usr/lib/postgresql/18/bin/pg_config with_llvm=no install
```

Put `PG_CONFIG=...` after `make`, as shown. Omit it when `pg_config` on your
`PATH` selects this PostgreSQL installation. Build unprivileged; installation
may need administrator privileges to write into PostgreSQL's system directories.
See PostgreSQL's [PGXS extension build guidance](https://wiki.postgresql.org/wiki/Building_and_Installing_PostgreSQL_Extension_Modules).

To inspect staged files before a live installation, use a temporary, empty
`DESTDIR`. This is an optional alternative to the second command above:

```sh
make PG_CONFIG=/usr/lib/postgresql/18/bin/pg_config with_llvm=no DESTDIR=/tmp/pg-iroh-stage install
```

`with_llvm=no` skips LLVM bitcode and needs no LLVM toolchain.

The build uses `transport/` and `cargo build --locked --release`. `CARGO`,
`CARGO_JOBS` (default 2), and `CARGO_TARGET_DIR` (default `target`) are configurable.

The helper build artifact is `$(CARGO_TARGET_DIR)/release/pg-iroh`; its installed
name is `pg-iroh`. Run `make` as the unprivileged build user; it always invokes
Cargo so Cargo can detect stale Rust inputs. `make install` copies the prebuilt
helper without invoking Cargo, including when run as an administrator or with
`DESTDIR`.

Use the same `CARGO_TARGET_DIR` for build and install. If the helper is missing,
installation fails with guidance to run the build first.

The installation contains exactly these runtime package files, under the selected
`pg_config` paths (each prefixed by `DESTDIR` when staging):

- `--pkglibdir`: `pg_iroh.so`
- `--bindir`: `pg-iroh`
- `--sharedir` `/extension`: `pg_iroh.control`, `pg_iroh--0.1.0.sql`, `pg_iroh--0.1.1.sql`,
  `pg_iroh--0.1.0--0.1.1.sql`, `pg_iroh--0.1.2.sql`, `pg_iroh--0.1.1--0.1.2.sql`,
  `pg_iroh--0.1.3.sql`, and `pg_iroh--0.1.2--0.1.3.sql`

`make uninstall` removes installed files. `make clean` removes C and pg-iroh release
artifacts under the configured target directory; shared caches and runtime
keys/configuration remain.

Stop/disable the worker before removing binaries. For a compatible helper
replacement use the [atomic replacement and rollback procedure](helper-upgrades.md);
do not install over a running executable. Neither command manages live PostgreSQL
configuration.

## Create the extension in a database

The supporting files must be installed first. In the target database, create the
extension as a PostgreSQL superuser; `pg_iroh` is not trusted. See PostgreSQL's
[`CREATE EXTENSION` reference](https://www.postgresql.org/docs/current/sql-createextension.html)
for privileges, schema rules, and available-extension views.

```sql
CREATE EXTENSION pg_iroh;
SELECT pg_iroh_version(); -- compiled module version: 0.1.3
```

This creates database-local metadata and SQL functions. The available versions
can be inspected with
`SELECT * FROM pg_available_extensions WHERE name = 'pg_iroh';`. Create a schema
before using it in an explicit `SCHEMA` clause. No preload is needed to query the
compiled module version; it is not a helper-version handshake. There is no SQL
tunnel administration API.

## Enable cluster transport

Creating the extension does not start networking. The PostgreSQL background
worker starts and supervises a separate transport helper.

```mermaid
flowchart LR
  main["PostgreSQL postmaster"] -.->|starts| worker["Supervisor worker"]
  worker -.->|starts and monitors| helper["pg-iroh helper"]
  helper <-->|"SQL traffic over loopback"| backend["PostgreSQL backend"]
```

Create a private directory owned by the PostgreSQL OS user and run the installed
helper's `keygen FILE` as that user. Keep the key private, regular, mode 0600 and
owned by that user. Create an administrator-controlled peer policy file with one
authenticated endpoint ID per line; an empty file denies all peers.

Set these paths in the cluster's `postgresql.conf`:

```conf
shared_preload_libraries = 'pg_iroh' # append to any existing preload list
pg_iroh.enabled = on
pg_iroh.helper_path = '/usr/lib/postgresql/18/bin/pg-iroh'
pg_iroh.key_file = '/var/lib/pg-iroh/endpoint.key'
pg_iroh.peer_policy_file = '/var/lib/pg-iroh/peers'
pg_iroh.udp_address = '127.0.0.1:7432'
pg_iroh.backend_address = '127.0.0.1:5432'
pg_iroh.backend_source = '127.0.0.2'
pg_iroh.relay_urls = 'default' # normal Iroh public map; or one custom URL, or direct
```

Use the actual `pg_config --bindir` in `helper_path`. All settings require a
postmaster restart. Defaults are `enabled=off`, empty helper/key/policy paths, UDP
`127.0.0.1:7432`, backend `127.0.0.1:5432`, source `127.0.0.2`.

Preloading with defaults does not start a worker. Enabling with an empty helper path
logs an error and retries with backoff.

The helper must be an absolute administrator-owned executable with no group/world
write, set-ID bits or file capabilities. Protect its parent directories as well:
path validation followed by exec is not atomic.

Restart PostgreSQL once the key, peer policy, and configuration are in place.

The helper uses `supervised-v3`, ALPN `pg-iroh/1`, and GUC-derived flags. See
[configuration](configuration.md) for limits, timeouts and standalone commands.
SIGINT to the verified worker PID requests a disruptive helper restart; there is no
stable control CLI.

Install the supervisor and helper together. See the [lifecycle status
contract](research/lifecycle.md)
for status semantics.

The helper honors standard proxy environment variables if set (none are needed with
normal outbound access); transport settings come exclusively from flags. Authenticate peers before backend access; use the dedicated source with
PostgreSQL HBA/SCRAM/TLS as documented. The source address is not a cryptographic
peer identity.

Keep endpoint keys outside PGDATA where possible. Backups, clones and HA replicas
must not accidentally start with a copied live endpoint identity. A SQL dump only
restores extension metadata, not binaries, preload settings, key custody or peer
policy.

Retain known-good binaries and configuration. Plan a cluster restart for module,
contract or postmaster-setting changes; see the [upgrade procedure](helper-upgrades.md).

The project is released under the [Unlicense](../LICENSE) (SPDX: `Unlicense`).
Dependencies retain their own licenses; before distributing binaries or images,
follow the [third-party distribution guidance](releases.md#third-party-notices).

## Local SQL startup readiness probe

After installing the new package files, upgrade each existing database:

```sql
ALTER EXTENSION pg_iroh UPDATE TO '0.1.3';
```

The extension remains relocatable. SQL package version 0.1.1 adds `pg_iroh_ready()`.
Since 0.1.3 the SQL package, the compiled module (`pg_iroh_version()`) and the
helper (`pg-iroh --version`) report the same version. Launch `supervised-v3` and
ALPN `pg-iroh/1` are separate and unchanged. Restart PostgreSQL
after replacing the shared library so all processes use the same code.

The function returns false without preload or with transport disabled. The snapshot
is cluster-wide; install the SQL extension in the probe database.

As an administrator, grant only the needed access (replace `monitor` with the
extension's actual schema and `postgres` with the probe database):

```sql
CREATE ROLE readiness_monitor LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
  NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 2;
GRANT CONNECT ON DATABASE postgres TO readiness_monitor;
GRANT USAGE ON SCHEMA monitor TO readiness_monitor;
GRANT EXECUTE ON FUNCTION monitor.pg_iroh_ready() TO readiness_monitor;
```

PUBLIC has no execution privilege on this function. Configure local HBA and
credentials for this login separately; use a protected passfile if needed. No
monitoring role membership, table grants, superuser login, or secret access is
needed.

A schema USAGE grant alone does not grant access to its other objects. For a fresh
install in this schema use `CREATE SCHEMA monitor; CREATE EXTENSION pg_iroh WITH
SCHEMA monitor;` as the administrator.

Copyable exec probe (set socket directory/database/schema to your installation):

```sh
timeout 5s sh -c 'ready=$(PGCONNECT_TIMEOUT=2 PGOPTIONS="-c statement_timeout=2000" psql -XAtw -h /var/run/postgresql -U readiness_monitor -d postgres -v ON_ERROR_STOP=1 -c "SELECT monitor.pg_iroh_ready()") && test "$ready" = t'
```

The shell comparison is required: `psql` alone exits zero for SQL false. This
command exits zero only for `t`; false, connection/query errors and the outer
five-second deadline fail. `-w` prevents password prompts, `-X` ignores psqlrc,
and the connection and query each have their own bounded timeout.

This volatile read-only function reports the supervisor's current helper **startup
readiness**, observed at its accept loop after required initial relay registration
(direct mode needs no relay). It is not ongoing relay health, authenticated
SQL/backend health, or a guarantee of future connections. The supervisor normally
observes child death within its 200ms polling interval; SQL may still show its last
observation during that interval or if the supervisor is paused.

Status loss, child exit/backoff, shutdown, replacement startup and cluster restart
clear readiness. No ready value is carried between generations. A missing/dropped
ready message fails closed until a new helper starts; it does not infer success from
process liveness.

No SQL control or HTTP listener is added.

SQL package 0.1.2 adds [operational statistics and HTTP migration guidance](relay-metrics.md).
Grant `pg_iroh_stats()` explicitly to a monitoring login; filter `available` when exporting.

## Focused package validation

Contributors and packagers can optionally check install/removal, SQL setup, and
helper startup/cleanup in a disposable PG18/glibc environment. Podman is not
required for normal installation. The pinned image keeps the test environment consistent.

Build the test image using rootless Podman:

```sh
podman build --network=host \
  -t localhost/pg-iroh-package:pg18 -f test/package/Containerfile test/package
cache_dir=/tmp/pg-iroh-package-cargo
mkdir -p "$cache_dir"
podman run --rm --network=host \
  -v "$PWD:/work" -v "$cache_dir:/cargo" -e CARGO_HOME=/cargo -w /work \
  localhost/pg-iroh-package:pg18 make with_llvm=no
podman run --rm --network=none \
  -v "$PWD:/work" -v "$cache_dir:/cargo" -e CARGO_HOME=/cargo \
  -e CARGO_NET_OFFLINE=true -w /work \
  localhost/pg-iroh-package:pg18 test/package/check.sh
```

The first Cargo build needs dependency downloads; the separate cache persists
between the online build and offline check. The script checks staged paths and
uninstall, SQL via `make installcheck`, no preload/default-off behavior, explicit
preload/helper launch and clean reaping, and compilation of the lab wrapper. `make
installcheck` alone needs an already running server and the package installed.

Broader protocol/fault suites remain historical lab evidence, not an expanded
platform or package validation claim.


## Optional: remove database-local extension objects

As a superuser connected to the database where the extension was created:

```sql
DROP EXTENSION pg_iroh;
```

This removes database-local objects. It does not stop cluster networking or
remove installed package files.

## Next steps

For a Python application using Iroh and psycopg in one process, see the
[Python example](examples/python/README.md). For `psql` or another TCP client,
follow [command-line client setup](first-connection.md).
