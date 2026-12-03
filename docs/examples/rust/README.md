# A Rust application with Iroh and tokio-postgres

[Project overview](../../../README.md) · [Documentation](../../README.md)

[`src/main.rs`](src/main.rs) connects to PostgreSQL over Iroh and runs a
parameterized query. It is about 100 lines, and most of them are settings and TLS.

`tokio-postgres` accepts any async byte stream through
[`Config::connect_raw`](https://docs.rs/tokio-postgres/0.7/tokio_postgres/config/struct.Config.html#method.connect_raw).
An Iroh bi-stream is one, so the PostgreSQL session runs directly inside it:

```rust
let connection = endpoint.connect(server, b"pg-iroh/1").await?;
let (send, recv) = connection.open_bi().await?;
let (client, session) = config.connect_raw(tokio::io::join(recv, send), tls).await?;
tokio::spawn(session);

let row = client.query_one("SELECT current_user", &[]).await?;
```

There is no local socket, listener, or bridge. PostgreSQL TLS runs end to end
inside the Iroh stream, and the server still checks the database password.

## Prerequisites

- Rust 1.91 or newer.
- A server with [pg-iroh installed](../../install.md), your client admitted in its
  peer policy, and a PostgreSQL login with TLS and SCRAM. The
  [server setup steps](../../first-connection.md#1-create-the-endpoint-identities)
  cover this; stop after the readiness check in step 4.
- The server's public endpoint ID and advertised home relay, from a trusted channel.

## Give the application an identity

The example reads a 32-byte raw key, the same format `pg-iroh keygen` writes:

```sh
install -d -m 700 "$HOME/.config/pg-iroh"
pg-iroh keygen "$HOME/.config/pg-iroh/rust-client.key"
```

Give the printed public endpoint ID to the database administrator to admit. Keep
the key file private.

## Run the app

From this directory, replacing the server ID, relay URL, certificate hostname and
CA path:

```sh
export IROH_KEY_FILE="$HOME/.config/pg-iroh/rust-client.key"
export IROH_SERVER_ID='SERVER_ENDPOINT_ID'
export IROH_SERVER_RELAY='https://SERVER_ADVERTISED_RELAY/'
export PG_IROH_CONNINFO='host=postgres.example.test dbname=pgiroh_example user=pgiroh_client'
export PG_IROH_CA_FILE=/absolute/path/server-ca.pem
export PGPASSWORD='...'   # or load it from your usual secret store
cargo run --locked
```

With the example database login, the output is:

```text
("Hello over Iroh", "pgiroh_client")
```

## What the example enforces

- `host` in `PG_IROH_CONNINFO` is the PostgreSQL certificate hostname. rustls
  checks the server certificate against `PG_IROH_CA_FILE` and that name.
- The app sets `sslmode=require` and `channel_binding=require` itself.
  `connect_raw` enforces both: it fails if the server refuses TLS or does not use
  SCRAM channel binding.
- The server ID pins the Iroh peer; the relay URL only helps find it.
- The server certificate must be issued by the CA in `PG_IROH_CA_FILE`. Unlike
  libpq, rustls rejects a self-signed certificate used directly as the server
  certificate (`CaUsedAsEndEntity`).
- Use `tokio-postgres-rustls` 0.14 or newer. 0.13.0 never computes the channel
  binding, so `channel_binding=require` always fails with "server did not use
  channel binding".
- The whole run has a 30-second deadline.

`connect_raw` uses only `user`, `password`, `dbname`, `options`,
`application_name`, `sslmode` and `channel_binding` from the connection string;
it ignores `port` and `hostaddr`, because the Iroh stream replaces them.

This is a small example, not a connection pool. Each PostgreSQL session uses its
own Iroh stream; open another stream on the same connection for another session.
`sqlx` cannot be used this way, because it has no public way to supply a stream.
