# Upstream Iroh / PostgreSQL interoperability reference

Compose upstream Iroh APIs with ordinary PostgreSQL drivers. There is no installed
project client SDK. This reference covers the wire contract and driver boundaries.

## Wire and identity contract

- Negotiate exactly the bytes `pg-iroh/1` as the Iroh QUIC ALPN. Do not use the
  historical lab ALPN, the helper supervisor launch string, or Datum Connect's
  protocol. There is no extra pg-iroh framing inside the bidirectional stream:
  forward the ordinary PostgreSQL wire bytes, including TLS negotiation.
- Obtain the server endpoint ID through a trusted channel and pass that pin to
  upstream `Endpoint.connect`. Iroh authenticates the public key; the Python
  example additionally compares `Connection.remote_id()` before forwarding.
  A reachable address or a relay-map entry is not server identity.
- The server authenticates and authorizes the client endpoint, applies admission
  limits, and binds each backend TCP socket to its policy-mapped source address.
  PostgreSQL HBA, role credentials, TLS and database permissions still apply.
  Iroh endpoint authentication does not replace database authentication.
- Each client-initiated bidirectional stream maps to one backend TCP socket and one
  PostgreSQL protocol session (or CancelRequest). No SQL/session state is shared
  between streams. Stream boundaries are not PostgreSQL message boundaries.

  Unidirectional streams and datagrams are not application entry points.

Sources: [server/forwarder](../transport/src/main.rs),
[admission and source policy](peer-source-policy.md),
[limits](resource-limits.md), [configuration](configuration.md).

## Connection reuse, cancellation and teardown

The server accepts concurrent streams on admitted connections. The Rust forwarder
reuses one authenticated connection per peer; clients may open one connection per
socket.

Connection reuse is optional for clients. See [pooling details](research/performance.md).

| Event | Required interpretation / current behavior |
| --- | --- |
| Normal EOF | Half-close that direction: TCP read EOF calls `SendStream.finish`; stream read EOF shuts down the TCP write half. Continue the reverse direction until it completes or fails. The Rust bridge bounds acknowledgement drain with `send.stopped()`. |
| Abort one session | Reset/stop that stream's halves using upstream APIs when abandoning it. A stream failure releases its backend and permit. Do not call `Connection.close` to abort a session on a shared connection: that terminates siblings. |
| PostgreSQL query cancellation | Send a PostgreSQL CancelRequest on a separate socket/stream with the driver's cancel API; resetting the query stream is not QueryCanceled. On a pooled transport this can use another stream; Python currently uses a separate Iroh connection. Roll back an aborted transaction before reusing it. |
| CancelRequest EOF | PostgreSQL cancellation has no normal result row on that socket; libpq may close it without waiting for a reply. Python tolerates a resulting transport error only after local EOF. |
| Connection loss / policy revocation | All affected streams fail. Changed/removed peer mappings cancel their sessions and connections. Only a later session may establish a replacement; never retry an open session or replay SQL/COMMIT. A lost COMMIT response leaves an outcome the application must resolve. |

Cancellation uses a separate PostgreSQL CancelRequest socket. Never close a shared
Iroh connection to abort one session, and never retry or replay an open session after
transport loss. A lost COMMIT response leaves the outcome for the application to
resolve.

The Python example uses one Iroh connection per socket. Shared-connection Python
stream pooling and reset/stop isolation remain unverified.

## Relay hints and paths

Use a trusted, fresh server home relay hint alongside the pinned endpoint ID. The
Python example accepts either loopback direct UDP with relays disabled or an HTTPS
hint belonging to the upstream production relay map. It canonicalizes with Iroh's
RelayUrl parser and rejects credentials, whitespace, queries and fragments.

Membership is a routing constraint, not proof of identity or of a current server
home. Discovery is disabled by the Minimal preset.

Path reports are snapshots. Python 1.2.0 cannot disable IP transports, so peers may
migrate to direct paths.

The [relay research](research/clients.md)
describes the tested topology and limitations. The CLI supports the standard
production relay map only.

## PostgreSQL TLS, SCRAM and driver boundaries

Keep the PostgreSQL certificate hostname independent of the Iroh endpoint ID and the
forwarding address. Python requires explicit `sslmode=verify-full`, `sslrootcert`,
`channel_binding=require`, and one certificate hostname in `host`. It sets
`hostaddr=127.0.0.1` and the ephemeral port for routing while retaining `host` for
libpq hostname verification.

Use `hostssl` with `scram-sha-256`; do not weaken TLS or channel binding for a
driver. Local processes can reach the temporary loopback listener, so database
authentication remains necessary.

| Driver / upstream API inspected | Status and integration boundary |
| --- | --- |
| psycopg 3.3.9 / binary libpq 18.6 | Runnable example uses ordinary async TCP connection and public cursor/cancel APIs. No custom driver or driver internals. The `iroh.iroh_ffi.uniffi_set_event_loop` call is generated UniFFI runtime setup in the pinned wheel, not a private psycopg connector or a cross-version API promise. |
| tokio-postgres 0.7.18 `Config::connect_raw` | Public arbitrary-stream API. The [Rust example](examples/rust/README.md) passes `tokio::io::join(recv, send)` from an Iroh bi-stream, with a rustls connector (`tokio-postgres-rustls` 0.14; 0.13.0 never computes channel binding) given the certificate hostname. Tested end to end over the public n0 relay: query, wrong password and wrong certificate hostname. Despite the method's doc comment, the 0.7.18 source enforces `sslmode=require` (fails if the server refuses TLS) and `channel_binding=require` (fails without SCRAM-PLUS); `host`, `port` and `hostaddr` are not used for routing. |
| sqlx-postgres 0.8.6 | Inspected `PgStream::connect` is `pub(super)` and opens TCP/UDS from options. This is not a public arbitrary-stream injection API. Do not use private stream/socket internals or promise a native adapter. A local forwarder is the candidate path; verified hostname and required channel binding still need driver-specific validation. No sqlx execution claimed. |

Pinned public sources inspected (not claims about newest releases):
[Iroh FFI endpoint and stream APIs](https://github.com/n0-computer/iroh-ffi/blob/66a8d619a4d791d458d582f312df6e0ab42bc541/src/endpoint.rs),
[tokio-postgres connect_raw](https://github.com/sfackler/rust-postgres/blob/tokio-postgres-v0.7.18/tokio-postgres/src/connect_raw.rs),
[sqlx stream connector](https://github.com/launchbadge/sqlx/blob/v0.8.6/sqlx-postgres/src/connection/stream.rs),
[sqlx options](https://github.com/launchbadge/sqlx/blob/v0.8.6/sqlx-postgres/src/options/mod.rs).

## Research and compatibility checks

The examples pin `iroh==1.2.0` and psycopg 3.3.9. Package version numbers for Python
bindings and their embedded Rust Iroh implementation are independent. The [Python
research archive](research/clients.md) records tested combinations, query
binding, notifications, cancellation, and stream teardown.

Those results are historical observations, not a supported version range.

Run the offline audit of the retained cancellation record with:

```sh
python3 test/python/check_compatibility.py
```

Add `--installed-api` in the example's configured Python environment to inspect
the pinned upstream API. These checks inspect recorded results and API shape;
they do not start a server or establish current runtime compatibility.

For a runnable application example, see the
[Python client example](examples/python/README.md).
