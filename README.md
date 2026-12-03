![Iroh plus PostgreSQL](docs/assets/header.svg)

# pg-iroh

A Postgres extension that enables Iroh connectivity into Postgres databases.

**[Documentation](docs/README.md)**

## Overview

pg-iroh carries PostgreSQL connections over [Iroh](https://iroh.computer/).
Applications use Iroh to reach the database and their PostgreSQL client to run
queries. The PostgreSQL protocol, queries, and authentication remain unchanged.

- **PostgreSQL-managed lifecycle.** The background worker starts, monitors, and stops the helper.
- **Iroh connectivity.** Connect using endpoint identities over configured direct or relay paths.
- **Application-native connectivity.** Run SQL over Iroh from a [Rust](docs/examples/rust/README.md) or [Python](docs/examples/python/README.md) application.
- **SQL visibility.** Inspect readiness and [operational statistics](docs/relay-metrics.md) from PostgreSQL.

**Status:** experimental proof of concept. The documented server setup targets
PostgreSQL 18 on Linux/glibc. Production readiness, high availability, and
managed-provider integration are not established.

```mermaid
flowchart LR
  app["Python app: psycopg + Iroh"] <-->|"Iroh stream"| helper["pg-iroh helper"]
  subgraph server["Database server"]
    helper <-->|"PostgreSQL protocol"| db[("PostgreSQL")]
  end
```

## Quick start

Build and install from a source checkout (PostgreSQL 18 server headers, a C
compiler, Make, and Rust; adjust `PG_CONFIG` for your distro, and see
[installation](docs/install.md) for details):

```sh
make PG_CONFIG=/usr/lib/postgresql/18/bin/pg_config with_llvm=no
sudo make PG_CONFIG=/usr/lib/postgresql/18/bin/pg_config with_llvm=no install
```

Create the server's identity as the PostgreSQL OS user, and list the client IDs
you admit (one per line, blank file admits nobody):

```sh
sudo install -d -o postgres -g postgres -m 700 /var/lib/pg-iroh
sudo -u postgres /usr/lib/postgresql/18/bin/pg-iroh keygen /var/lib/pg-iroh/server.key  # prints the server ID
sudo -u postgres install -m 600 /dev/null /var/lib/pg-iroh/peers
```

Enable it in `postgresql.conf` and restart PostgreSQL:

```conf
shared_preload_libraries = 'pg_iroh'  # append to any existing list
pg_iroh.enabled = on
pg_iroh.helper_path = '/usr/lib/postgresql/18/bin/pg-iroh'
pg_iroh.key_file = '/var/lib/pg-iroh/server.key'
pg_iroh.peer_policy_file = '/var/lib/pg-iroh/peers'
pg_iroh.relay_urls = 'default'
# udp_address, backend_address and backend_source default to 127.0.0.1:7432,
# 127.0.0.1:5432 and 127.0.0.2; the pg_hba.conf rule in the next guide uses 127.0.0.2.
```

Then, as a database superuser:

```sql
CREATE EXTENSION pg_iroh;
SELECT pg_iroh_ready();  -- t once the transport is up
```

`CREATE EXTENSION` only adds SQL functions; the settings above turn the transport on.
To connect you still need to admit a client ID in `peers`, create a PostgreSQL
login with TLS and a `hostssl … 127.0.0.2/32` rule, and get the server's relay URL.
[First connection](docs/first-connection.md#2-create-a-database-login) walks through it.

## Connect from Rust

`tokio-postgres` accepts any async stream, so a Rust app runs its PostgreSQL
session directly inside an Iroh stream:

```rust
let connection = endpoint.connect(server, b"pg-iroh/1").await?;
let (send, recv) = connection.open_bi().await?;
let (client, session) = config.connect_raw(tokio::io::join(recv, send), tls).await?;
tokio::spawn(session);

let row = client.query_one("SELECT current_user", &[]).await?;
```

The [full example](docs/examples/rust/README.md) has the
complete runnable app, keys, and setup.

### Any client, with a sidecar

If you can run a second process next to the app, no code changes are needed.
`pg-iroh forward` listens on a local port and carries each connection over Iroh:

```sh
pg-iroh forward client.key 127.0.0.1:6432 SERVER_ENDPOINT_ID 127.0.0.1:7432 \
  --relay-urls default --remote-relay https://SERVER_ADVERTISED_RELAY/
```

Then point any PostgreSQL client at it, such as `psql`, psycopg, SQLAlchemy, or sqlx:
`host=postgres.example.test hostaddr=127.0.0.1 port=6432 sslmode=verify-full channel_binding=require`.
`host` stays the certificate name, so TLS still verifies the real server. See
[command-line clients and sidecars](docs/first-connection.md) for the full setup.

### See it from SQL

On the server, `pg_iroh_stats()` shows what the transport is doing. This is a real
sample from a test server (FreeBSD 14.5, PostgreSQL 18.7, over a relay) after a
Python app made eight connections:

```sql
SELECT generation, observed_at, available, stale, endpoint_open,
       relay_connected_relays, connections_accepted, connections_rejected,
       bytes_to_backend, bytes_to_peer, setup_count, setup_sum_seconds
FROM pg_iroh_stats();
```

```text
-[ RECORD 1 ]----------+------------------------------
generation             | 13397761000
observed_at            | 2026-12-03 00:39:18.261834+00
available              | t
stale                  | f
endpoint_open          | t
relay_connected_relays | 1
connections_accepted   | 8
connections_rejected   | {0,0,0,0}
bytes_to_backend       | 23005
bytes_to_peer          | 23049
setup_count            | 8
setup_sum_seconds      | 0.140650838
```

Eight connections were accepted, none rejected, and setup averaged about 18 ms.
See [SQL operational statistics](docs/relay-metrics.md) for every column.

## How it works

The application opens an Iroh connection to the server's endpoint identity and
carries the PostgreSQL session over an Iroh stream. On the server, pg-iroh's
supervised helper passes that stream to PostgreSQL.

Iroh peer admission and PostgreSQL login are separate checks: an accepted peer
still needs database credentials. PostgreSQL remains responsible for SQL
authentication, authorization, and TLS. See [architecture](docs/architecture.md).

## Documentation

| Guide | What it covers |
| --- | --- |
| [Installation](docs/install.md) | Build, install, enable, and check server readiness |
| [Deployment](docs/deploy.md) | Add Iroh connectivity to an existing PostgreSQL server and connect Python apps |
| [Rust application](docs/examples/rust/README.md) | Run SQL over Iroh with tokio-postgres, no bridge |
| [Python application](docs/examples/python/README.md) | Import Iroh and psycopg, connect, and run SQL |
| [Command-line clients and sidecars](docs/first-connection.md) | Use a separate forwarder with `psql` or other TCP clients |
| [Configuration](docs/configuration.md) | Helper settings, relays, and transport configuration |
| [Authentication and peer policy](docs/authentication-operations.md) | Database authentication, peer identities, and key rotation |
| [Operations and recovery](docs/operator-recovery.md) | Diagnose failures and recover connections |
| [Client interoperability](docs/client-interoperability.md) | Client APIs, stream behavior, and tested boundaries |

The [documentation index](docs/README.md) also lists service discovery, metrics,
upgrades, and releases. [Research notes](docs/research/README.md) record the
experiments behind the design.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[Unlicense](LICENSE). Dependencies and artwork keep their own terms; see
[third-party notices](docs/releases.md#third-party-notices) and
[artwork sources](docs/assets/README.md).
