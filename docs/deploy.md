# Deploy pg-iroh

[Documentation](README.md) · [Project overview](../README.md)

Add Iroh connectivity to an existing PostgreSQL server, then connect a Python
application using its existing database credentials.

```mermaid
flowchart LR
  app["Python app: Iroh + psycopg"] <-->|"Iroh stream"| helper["pg-iroh helper"]
  subgraph server["Database server"]
    worker["PostgreSQL supervisor worker"] -.->|supervises| helper
    helper <-->|"PostgreSQL over TLS"| pg["PostgreSQL backend"]
  end
```

## Before you start

You need:

- PostgreSQL 18 on Linux/glibc, with administrator access and permission to install extensions and restart the server.
- An application database and login, PostgreSQL TLS configured, and the server CA certificate available to the app.
- PostgreSQL listening on `127.0.0.1:5432` in the helper's network namespace.
- Outbound access to Iroh's public relays from both server and app. No inbound PostgreSQL port is needed for this path.

For database prerequisites, see PostgreSQL's [TLS setup](https://www.postgresql.org/docs/18/ssl-tcp.html)
and [SCRAM authentication](https://www.postgresql.org/docs/18/auth-password.html).
The Python bindings reach the relays directly and expose no proxy setting, so run
the app on a host with normal outbound internet access; see the [client notes](research/clients.md).

The examples use database `appdb`, role `app_user`, and certificate hostname
`postgres.example.test`. Substitute your existing values.

## 1. Install the extension

Follow [source installation](install.md) to install the module and helper for
your PostgreSQL version. In an administrator database, run:

```sql
CREATE EXTENSION pg_iroh;
```

This installs diagnostic functions; networking is configured below. Application
databases do not need the extension merely to accept tunneled connections.

**Container option:** build an image containing PostgreSQL and pg-iroh from the
repository root, then use it with your existing PostgreSQL deployment configuration:

```sh
podman build -f docs/examples/deploy/Containerfile -t localhost/pg-iroh:local .
```

Podman is our preference, not a requirement. Replace `podman` with `docker` to
build with Docker. Retain your existing data, TLS, and configuration mounts;
run the SQL command above after the updated server starts.

## 2. Create endpoint identities

On the server, create a persistent key as the PostgreSQL OS user:

```sh
sudo install -d -o postgres -g postgres -m 700 /var/lib/pg-iroh
sudo -u postgres /usr/lib/postgresql/18/bin/pg-iroh keygen /var/lib/pg-iroh/endpoint.key
```

Keep the printed public endpoint ID. Keep the private key outside images and
source control; container deployments must persist `/var/lib/pg-iroh` across recreation.
Run server commands inside the container when PostgreSQL is containerized, using
its equivalent administrator and `postgres` user execution mechanism.

On the app host, [install the Python dependencies](examples/python/README.md#install-the-python-dependencies)
and [generate its endpoint key](examples/python/README.md#give-the-application-an-identity).
Exchange public endpoint IDs through your trusted administration channel.

On the server, admit the app's public ID:

```sh
printf '%s\n' 'CLIENT_ENDPOINT_ID' | sudo tee /var/lib/pg-iroh/peers >/dev/null
sudo chown postgres:postgres /var/lib/pg-iroh/peers
sudo chmod 600 /var/lib/pg-iroh/peers
```

This creates the initial policy for a new deployment. For an existing policy,
use the [atomic replacement procedure](peer-source-policy.md#reload-and-revocation-contract).

## 3. Configure and restart PostgreSQL

Add these settings to `postgresql.conf`. Append `pg_iroh` to any existing
`shared_preload_libraries` list and use your installation's helper path.

```conf
shared_preload_libraries = 'pg_iroh'
pg_iroh.enabled = on
pg_iroh.helper_path = '/usr/lib/postgresql/18/bin/pg-iroh'
pg_iroh.key_file = '/var/lib/pg-iroh/endpoint.key'
pg_iroh.peer_policy_file = '/var/lib/pg-iroh/peers'
pg_iroh.udp_address = '127.0.0.1:7432'
pg_iroh.backend_address = '127.0.0.1:5432'
pg_iroh.backend_source = '127.0.0.2'
pg_iroh.relay_urls = 'default'
```

Add these `pg_hba.conf` rules **before broader host rules**, keeping your existing
local administration rules:

```conf
hostssl appdb app_user 127.0.0.2/32 scram-sha-256
host    all   all      127.0.0.2/32 reject
```

Iroh admission permits the connection; PostgreSQL still checks the database login.
The dedicated source address selects these HBA rules. See [peer source policy](peer-source-policy.md)
for per-application mappings and [configuration](configuration.md) for other settings.

Restart PostgreSQL through your existing service or container management tooling.
A configuration reload is insufficient for the startup settings above.

## 4. Check readiness and connect

In the database where you created the extension:

```sql
SELECT pg_iroh_ready();
```

Wait for `t`, then find `server_ready` in the PostgreSQL log. Give the app operator
the public endpoint ID and advertised relay URL; see [recovery](operator-recovery.md#failed-readiness-or-fresh-connection)
if startup fails. Readiness alone does not verify an application connection.

On the app host, use your existing database password mechanism and CA certificate.
A [libpq passfile](https://www.postgresql.org/docs/18/libpq-pgpass.html) needs a wildcard
port (`*`) for the Python bridge's dynamically allocated local port.

```sh
export IROH_KEY_FILE="$HOME/.config/pg-iroh/python-client.key"
export IROH_SERVER_ID='SERVER_ENDPOINT_ID'
export IROH_SERVER_RELAY='https://SERVER_ADVERTISED_RELAY/'
export PG_IROH_CONNINFO='host=postgres.example.test dbname=appdb user=app_user sslrootcert=/absolute/path/ca.crt connect_timeout=5'
python docs/examples/python/app.py
```

Run from the checkout root with the Python environment activated. The example
requires verified PostgreSQL TLS and channel binding, and prints the greeting
with `app_user` when authentication succeeds.

## Add or revoke applications

Give each application its own endpoint key and database role. Update peer admission
using [policy reload](peer-source-policy.md#reload-and-revocation-contract); use
[per-peer HBA mappings](peer-source-policy.md#hba-and-migration) when each endpoint
must be restricted to a particular database login.

Removing a peer cancels its active sessions. Preserve the server key, peer policy,
and database configuration across restarts; clients may need an updated advertised
relay URL after a restart.
