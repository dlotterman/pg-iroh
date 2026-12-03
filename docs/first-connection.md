# Command-line clients and sidecars

[Documentation](README.md) · [Project overview](../README.md)

This guide connects `psql` and other ordinary TCP clients to PostgreSQL through
a separate `pg-iroh forward` process and an Iroh public relay. Install pg-iroh
from source first using the [README commands](../README.md#quick-start). The
server and client may be on different machines; both need outbound access to
Iroh's public relays, and no inbound public PostgreSQL port is needed. See the
[architecture diagram](architecture.md) for the server-side process boundary.

## Before you start

You need:

- A running PostgreSQL 18 server on Linux/glibc and an administrator login.
- The installed `pg-iroh` helper on the server and a matching build on the client.
  On another Linux/glibc client, build the helper from the same checkout with
  `cargo build --locked --release --manifest-path transport/Cargo.toml` and use
  `transport/target/release/pg-iroh`. That client-only build does not need PGXS.
- PostgreSQL TLS already configured: `ssl = on`, a server certificate/key, and
  the issuing CA certificate available on the client. This guide uses
  `postgres.example.test` as the certificate hostname; substitute your own.
- PostgreSQL accepting loopback TCP connections on `127.0.0.1:5432`.

The commands below assume the server's helper is installed at
`/usr/lib/postgresql/18/bin/pg-iroh`. Use your installation's `pg_config --bindir`
if different. Run server administration commands on the server and client
commands on the machine where you will run `psql`.

## 1. Create the endpoint identities

On the **server**, create a private directory and a server key owned by the
PostgreSQL operating-system user:

```sh
sudo install -d -o postgres -g postgres -m 700 /var/lib/pg-iroh
sudo -u postgres /usr/lib/postgresql/18/bin/pg-iroh keygen /var/lib/pg-iroh/server.key
```

The command prints the server's public endpoint ID. Keep it for step 5.
The key file is private; do not copy it to the client or reuse a live identity
on another server.

On the **client**, with `pg-iroh` on your `PATH`:

```sh
install -d -m 700 "$HOME/.config/pg-iroh"
pg-iroh keygen "$HOME/.config/pg-iroh/client.key"
```

Keep the printed client endpoint ID. Exchange the two **public IDs** over a trusted
channel. The client pins the server ID, and the server admits the client ID.

Neither ID is a PostgreSQL password.

On the **server**, put the client's public ID in the peer policy:

```sh
printf '%s\n' 'CLIENT_ENDPOINT_ID' | sudo tee /var/lib/pg-iroh/peers >/dev/null
sudo chown postgres:postgres /var/lib/pg-iroh/peers
sudo chmod 600 /var/lib/pg-iroh/peers
```

Replace `CLIENT_ENDPOINT_ID` with the actual value. These paths are for a new
setup; use distinct paths if you already have pg-iroh identities or a peer policy.

## 2. Create a database login

Open `psql` as a PostgreSQL administrator on the **server**. Create a dedicated
login and database, and set a password interactively:

```sql
SET password_encryption = 'scram-sha-256';
CREATE ROLE pgiroh_client LOGIN;
\password pgiroh_client
CREATE DATABASE pgiroh_example OWNER pgiroh_client;
CREATE EXTENSION pg_iroh;
```

The extension in this administrator's database supplies readiness and statistics
functions. It does not start networking, and client databases do not need their
own copy merely to accept tunneled SQL connections. The client login above is
not a superuser.

## 3. Configure the server

Add the following to the **server's** `postgresql.conf`:

```conf
shared_preload_libraries = 'pg_iroh'
pg_iroh.enabled = on
pg_iroh.helper_path = '/usr/lib/postgresql/18/bin/pg-iroh'
pg_iroh.key_file = '/var/lib/pg-iroh/server.key'
pg_iroh.peer_policy_file = '/var/lib/pg-iroh/peers'
pg_iroh.udp_address = '127.0.0.1:7432'
pg_iroh.backend_address = '127.0.0.1:5432'
pg_iroh.backend_source = '127.0.0.2'
pg_iroh.relay_urls = 'default'
```

If `shared_preload_libraries` already has entries, append `pg_iroh` to that list.
Keep the existing TLS configuration. The helper executable must be owned by an
administrator and not writable by the PostgreSQL user; `make install` as root
provides that ownership in a standard system prefix.

Add these rules to `pg_hba.conf` **before broader matching host rules**:

```conf
hostssl pgiroh_example pgiroh_client 127.0.0.2/32 scram-sha-256
host    all            all           127.0.0.2/32 reject
```

The helper uses `127.0.0.2` when connecting to PostgreSQL. These rules require TLS
and the dedicated database login, and reject other connections from that source.
Keep your existing local administration rules.

This loopback address identifies the transport path, not an individual remote peer.

Restart PostgreSQL with your installation's service manager. Reloading alone
is insufficient for the `pg_iroh.*` startup settings.

## 4. Check that the server is ready

In the administrator database where you installed the extension:

```sql
SELECT pg_iroh_ready();
```

Wait for `t`. If it stays `f`, inspect the PostgreSQL server log and follow the
[recovery guide](operator-recovery.md). Readiness is local to the server; it does
not prove that the remote client can connect.

Find the helper's `server_ready` line in the PostgreSQL log. It includes:

```text
server_ready endpoint=SERVER_ENDPOINT_ID ... relay=https://...
```

Confirm that the endpoint ID matches step 1. Copy the advertised relay URL to the
client through your trusted administration channel. Use the actual value; it can
change after a restart.

See [relay configuration](research/transport.md).

## 5. Start the client tunnel

On the **client**, substitute the server ID and advertised relay URL, then
leave this command running in a terminal:

```sh
pg-iroh forward "$HOME/.config/pg-iroh/client.key" \
  127.0.0.1:6432 SERVER_ENDPOINT_ID 127.0.0.1:7432 \
  --relay-urls default --remote-relay https://SERVER_ADVERTISED_RELAY/
```

Wait for `client_ready`. The local TCP listener is `127.0.0.1:6432`. In this
relay-only mode the `127.0.0.1:7432` argument is a required placeholder; the
server's public identity and relay address determine the destination.

No inbound UDP port or direct-path fallback is used by this mode.

## 6. Connect and run SQL

In a second **client** terminal:

```sh
psql "host=postgres.example.test hostaddr=127.0.0.1 port=6432 dbname=pgiroh_example user=pgiroh_client sslmode=verify-full sslrootcert=/path/to/server-ca.pem channel_binding=require"
```

Replace the certificate hostname and CA path, and enter the database password
from step 2. `hostaddr` sends traffic to your local tunnel while `host` verifies
the remote PostgreSQL certificate. Do not replace `host` with `localhost`
unless that is actually a name covered by the server certificate.

Run:

```sql
SELECT current_user, current_database();
SELECT inet_client_addr(), ssl
FROM pg_stat_ssl WHERE pid = pg_backend_pid();
CREATE TABLE greeting (message text);
INSERT INTO greeting VALUES ('Hello over Iroh');
SELECT * FROM greeting;
DROP TABLE greeting;
```

Expect `pgiroh_client`, `pgiroh_example`, a source address of `127.0.0.2`, TLS
reported as `t`, and the message `Hello over Iroh`. These results establish a
real PostgreSQL session through the helper, rather than only an Iroh connection.

## Stop or troubleshoot

Exit `psql` with `\q` and stop the foreground tunnel with Ctrl-C. This ends the
client connection but leaves PostgreSQL and its server helper running. To stop the
server helper, set `pg_iroh.enabled = off` and restart PostgreSQL.

`DROP EXTENSION` alone does not disable networking.

If Iroh connects but SQL fails, check the database password, certificate name, CA
trust, and HBA rule order. If Iroh itself fails, check the peer IDs, policy,
outbound relay access, and advertised relay hint. Connection failures can leave a
transaction's outcome uncertain; reconnecting does not replay it. See the
[owned-connection deadline example](examples/python/README.md#bound-an-operation-and-discard-its-connection)
for bounded client abandonment and a separate fresh operation.

See the [recovery runbook](operator-recovery.md) and [client
limits](client-interoperability.md).

This guide keeps your database, identities, and configuration in place. It is
an experimental setup, not a production-readiness or high-availability claim.

For an application that imports Iroh and psycopg in one Python process, see the
[Python example](examples/python/README.md).
