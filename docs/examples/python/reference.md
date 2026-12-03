# Python transport reference and advanced examples

This page covers the advanced Python CLI and historical transport experiments.

`query.py` runs the upstream Iroh bindings, an ephemeral TCP listener bound to
`127.0.0.1:0`, and psycopg's async client in one Python process. It opens an Iroh
connection with ALPN `pg-iroh/1` and one bidirectional QUIC stream for each local
TCP connection, including PostgreSQL cancellation and notification sessions. This
retains compatibility with the older single-stream server used by historical smokes.

The example keeps one Iroh connection per socket. See the [interoperability
reference](../../client-interoperability.md) for the wire contract. No client-side
Rust helper is required.

The existing server-side pg-iroh helper still forwards the stream to PostgreSQL.

Choose direct loopback UDP (`--server-address`) or the standard n0 production
relays (`--server-relay`). The endpoint uses `preset_minimal()` with an explicit
relay mode, so no discovery service supplies or overrides the server identity.
No server, extension, or CI changes are required.

## Run

Use Python 3.11 or newer and install `requirements.txt` in a virtual environment.
The upstream wheel includes a native Rust library; this is not a pure-Python
implementation. Use your environment's approved public-package download route.

Create a client identity with the installed helper:

```sh
pg-iroh keygen /private/path/python-client.key
```

Keep the raw 32-byte key private (mode 0600). Authorize its printed endpoint ID in
the server's existing peer policy. Start with a disposable local server whose UDP
socket is reachable at the address below, following the project's normal TLS and
SCRAM setup.

The server backend source must match its TLS/SCRAM HBA rule; see [server setup](../../first-connection.md).

```sh
export PG_IROH_CONNINFO='host=database.example dbname=postgres user=postgres sslmode=verify-full sslrootcert=/absolute/path/ca.pem channel_binding=require connect_timeout=5'
# Supply the database password via PGPASSFILE or your usual protected environment.
python docs/examples/python/query.py \
  --key-file /private/path/python-client.key \
  --server-id SERVER_ENDPOINT_ID \
  --server-address 127.0.0.1:15433 \
  --sql 'select current_user, ssl, version from pg_stat_ssl where pid=pg_backend_pid()'
```

For a server using `--relay-urls default`, obtain its endpoint ID and current
home relay from trusted `server_ready` output. Replace `--server-address` with:

```sh
  --server-relay https://use1-1.relay.n0.iroh.link./
```

Use the actual reported home, which may differ from this example. The hint must
parse as an HTTPS URL without credentials, query, fragment or whitespace and belong
to `RelayMode.default_mode().relay_map()`. The client waits for its own home relay
and validates that against the same map.

No direct server IP is supplied in this mode. The two address options are mutually
exclusive; direct mode only accepts loopback IP addresses and disables relays.

`--server-id` is the trusted Iroh public-key pin in both modes. Iroh authenticates
that ID during the QUIC handshake; the example also checks `remote_id()` before
forwarding bytes from each accepted local TCP socket. A relay hint locates the
pinned endpoint; relay map membership does not establish server identity or prove
that a supplied hint is the server's current home.

Obtain both values through a trusted channel.

Path reports are snapshots, not continuous audits. The bindings cannot disable IP
transports, so peers may migrate to direct paths. See [relay research](../../research/clients.md).

`host` remains the certificate hostname. The script overrides `hostaddr` with
`127.0.0.1` and `port` with the assigned local listener port. It requires explicit
`sslmode=verify-full`, `channel_binding=require`, a single hostname, and a CA path.

The default whole-operation deadline is 20 seconds (`--timeout`). It runs one query
(or the notification demonstration below), prints its results, and closes the
listener, forwarding tasks and endpoint. Use SQL returning rows; this is not an
interactive SQL shell or a connection pool.

Bind values with `--params`, a JSON array for positional `%s` placeholders or an
object for named `%(name)s` placeholders. The script calls psycopg's public
`execute(sql, params)`; it never interpolates values into SQL. SQL must return rows.

For example, append to the same key/pin/address command:

```sh
  --sql 'select %s::text, %s::int, %s::text' --params '["quotes '\'' ; -- 雪", 43, null]'
# Or named values:
  --sql 'select %(value)s::int' --params '{"value":43}'
```

For a bounded LISTEN/NOTIFY round-trip, replace `--sql` with:

```sh
  --notify "hello ' quoted 雪" --timeout 30
```

This opens two independent authenticated database sessions over two pinned Iroh
connections. The listener uses a fresh channel name, safely quoted with
`psycopg.sql.Identifier`, and autocommit so LISTEN takes effect before sending. The
second session invokes `pg_notify(%s, %s)` with bound channel/payload values.

The listener waits up to five seconds, verifies the notification, reuses its backend
PID for a query, then UNLISTENs. Payloads must be shorter than 8000 UTF-8 bytes.

The whole-operation `--timeout` also applies. This is a short round-trip
demonstration, not a long-lived notification service. `--notify` and
`--cancel-after` are mutually exclusive; `--params` applies only to `--sql`.

To exercise psycopg's separate CancelRequest connection with a bounded sleep:

```sh
# Use the same key, server pin, address and PG_IROH_CONNINFO as above.
python docs/examples/python/query.py --key-file /private/path/python-client.key \
  --server-id SERVER_ENDPOINT_ID --server-address 127.0.0.1:15433 \
  --sql 'select pg_sleep(30)' --cancel-after 1 --timeout 15
```

This requires a real `psycopg.errors.QueryCanceled` (`57014`), rolls back the
aborted transaction, and executes `SELECT pg_backend_pid(), 1` on the original
connection, checking that the backend PID is unchanged. Without `--cancel-after`,
the normal single-query behavior is unchanged. Each local socket owns and closes its
Iroh connection; libpq closes the cancellation socket without waiting for a reply,
so a transport reset after local EOF is accepted.

The bridge reads up to 64 KiB at a time using `RecvStream.read()` and
`StreamReader.read()`, applies backpressure with `write_all()` and `drain()`, and
propagates normal EOF with `SendStream.finish()` and TCP `write_eof()`. It does
not use `read_to_end()` for the live PostgreSQL protocol.

psycopg itself fetches
all result rows for printing, so the example does not promise bounded result-set
memory. A local process able to reach the listener can attempt database login
while it is open; PostgreSQL authentication remains required.

## Research

Recorded results and limitations are in [Python transport experiments](../../research/clients.md).

For a small application example, see the [Python client guide](README.md).
