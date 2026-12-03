# Transport configuration and compatibility

Peer protocol and process launch are independently versioned:

| Contract | Current | Experimental predecessor |
| --- | --- | --- |
| Peer QUIC ALPN | `pg-iroh/1` | `pg-iroh-transport-lab/1` |
| Supervisor launch command | `supervised-v3` | `supervised-v2` |

There is no fallback or dual-ALPN negotiation. Schedule a coordinated maintenance
cutover: stop forwarders/tunnels, disable or stop the supervisor, install the new
module and helper together, replace all peer forwarders, configure the settings
below, then restart PostgreSQL and forwarders. Keep keys and peer policies; their
formats and authentication semantics are unchanged.

Verify `--version`, `effective_config`, `server_ready`, and a fresh authenticated
PostgreSQL connection. Existing tunnels disconnect; failed operations are never
replayed. Roll back the module, helper, forwarders and configuration together during
another outage.

An old supervisor launching the new helper with `supervised-v2` gets an explicit
unsupported-contract error before file access or networking. A new supervisor's
`supervised-v3` is rejected by the old helper's command parser. This is an
administrator-managed compatibility boundary, not binary attestation or a readiness
handshake: `helper started` only reports a successful fork.

Old/new peers fail QUIC application-protocol negotiation; neither side opens a
PostgreSQL backend tunnel with mismatched ALPN.

All `pg_iroh.*` settings are administrator-only, `PGC_POSTMASTER` settings. Changes
require a PostgreSQL restart. Reload leaves SHOW and helper configuration values
unchanged and sets `pg_settings.pending_restart`.

A helper-only restart reuses the supervisor's startup settings. The supervisor
passes every configurable relay, limit and timeout value explicitly through direct
exec; no shell parses it. The production helper reads no `IROH_LAB_*` settings.

In relay mode the helper honors the standard `HTTP_PROXY`, `HTTPS_PROXY` and
`NO_PROXY` variables if they are set; a host with normal outbound access needs none of them.

| GUC (`pg_iroh.` prefix) | Helper flag | Default | Accepted values |
| --- | --- | --- | --- |
| `relay_urls` | `--relay-urls` | `default` | `direct`, `default`, or 1–8 comma-separated absolute HTTP(S) URLs (≤2048 bytes each, ≤16391 total; no whitespace, credentials, fragments or canonical duplicates) |
| `max_connections` | `--max-connections` | 64 | 1–1024 |
| `max_pending_handshakes` | `--max-pending-handshakes` | 16 | 1–1024 |
| `max_connections_per_peer` | `--max-connections-per-peer` | 8 | 1–1024 |
| `max_streams` | `--max-streams` | 64 | 1–1024 |
| `max_streams_per_peer` | `--max-streams-per-peer` | 8 | 1–1024 |
| `setup_timeout_ms` | `--setup-timeout-ms` | 10000 | 1–120000 |
| `idle_timeout_ms` | `--idle-timeout-ms` | 10000 | 1–120000 |
| `drain_timeout_ms` | `--drain-timeout-ms` | 10000 | 1–120000 |
| `relay_timeout_ms` | `--relay-timeout-ms` | 20000 | 1–120000 |
| `stream_receive_window` | `--stream-receive-window` | 262144 | 4096–16777216 bytes, <= receive_window |
| `receive_window` | `--receive-window` | 262144 | 4096–16777216 bytes |
| `send_window` | `--send-window` | 262144 | 4096–16777216 bytes |
| `keepalive_interval_ms` | `--keepalive-interval-ms` | 1000 | 1–120000, strictly less than idle timeout |

Production reserves the `pg_iroh` prefix after registering its settings. A typo
already present during preload emits a warning and is removed; later unknown
settings are rejected. Nonempty helper, key and policy paths must be absolute; empty
defaults remain valid.

Parsing does not inspect files, permissions or ownership: startup retains those
checks. UDP and backend addresses require strict dotted-decimal IPv4 loopback plus a
port from 0 through 65535. Port zero is accepted because the helper accepts it;
acceptance does not promise a usable backend target.

Backend source must be in 127/8 other than 127.0.0.1.

The five timeout/interval settings retain their `_ms` names and integer millisecond
defaults/ranges, and accept PostgreSQL units such as `777ms`, `9s` and `1min`.
`SHOW` can format these as seconds or minutes. Consumers requiring raw helper values
should read `pg_settings.setting` with `unit = 'ms'` instead.

The supervisor continues to pass integer milliseconds to the helper. The lab probe
retains its historical setting parsing and unit behavior.

`relay_urls` accepts a selector or a bounded custom list; see [relay
configuration](#relays) for exact syntax and trusted home selection.
Empty, malformed, duplicate, unknown and out-of-range CLI options fail before files
or sockets. GUC integer ranges are also checked by PostgreSQL.

Cross-setting coherence and URL syntax are checked during helper startup before
endpoint creation; invalid settings produce a visible startup error and no listening
helper. SHOW describes configured startup values; require `effective_config` and
`server_ready` to establish that a helper is running.

Normal operation uses the pinned standard Iroh public relay map; no Datum relay is
mandatory or preferred. A custom list replaces that selection. Explicit `direct`
uses loopback QUIC without relays.

Public default and custom relay modes force relay-only paths with no discovery.
Other defaults preserve the former behavior: bounded concurrent bidirectional
streams and zero unidirectional streams per connection; 256 KiB stream, connection
receive and send windows; two runtime workers. Window budgets are bounded
restart-only tunables; see [flow control](resource-limits.md#quic-flow-control-windows).

Server admission is per process: pending handshakes have a separate budget;
`max_connections` counts authenticated connections including stream setup;
`max_streams` counts backend setup, bridges and final drain. The two per-peer caps
apply to authenticated endpoint keys. Each cap is independent; effective capacity is
the minimum of relevant caps, so per-peer caps may exceed global caps.

Bidirectional stream credit follows the per-peer stream budget; active streams also
consume the global and per-peer admission budgets. Reserve global capacity above a
single peer's caps when other peers need to progress. No fairness or arbitrary
hostile-load availability guarantee exists.

A full pending budget can still refuse an allowed peer before its identity is known.
These four new budgets apply only to servers; `forward` retains its local
`max_connections` cap. Setup is one total handshake/backend connection/stream
deadline.

Idle/keepalive are QUIC settings; drain bounds the final outbound acknowledgement;
relay timeout bounds registration. None is a PostgreSQL query/transaction timeout.
The forwarder reuses one authenticated QUIC connection per configured peer; every
client TCP socket still gets its own stream and backend socket.

Opt-in mixed IP/relay mode is described in
[transport](research/transport.md). Policy file contents reload as
described in [peer source policy](peer-source-policy.md); configuration values
remain restart-only.

The exact launch grammar is:

```text
pg-iroh supervised-v3 KEY UDP POLICY BACKEND SOURCE \
  --relay-urls SELECTOR --max-connections N --max-pending-handshakes N \
  --max-connections-per-peer N --max-streams N --max-streams-per-peer N \
  --setup-timeout-ms MS \
  --idle-timeout-ms MS --drain-timeout-ms MS --relay-timeout-ms MS \
  --keepalive-interval-ms MS --stream-receive-window BYTES \
  --receive-window BYTES --send-window BYTES
```

All eleven options are mandatory once for `supervised-v3`, in any order. Existing
absolute key/policy file checks and dedicated IPv4 loopback source rules apply.
The helper logs every effective setting plus `mode=serve|forward|supervised-v3`
and its supported launch version on startup, independently of readiness.

```mermaid
flowchart LR
  subgraph server["Database server"]
    postmaster["PostgreSQL postmaster"] --> worker["background worker / supervisor"]
    worker -.->|execs, monitors, restarts| helper["pg-iroh helper"]
    helper <-->|"PostgreSQL protocol"| backend["PostgreSQL backend"]
  end
```

The worker manages the helper lifecycle; PostgreSQL backends carry SQL.

Standalone commands use the same flags, with table defaults for omitted flags:

```sh
pg-iroh --version
pg-iroh keygen /private/server.key
pg-iroh serve /private/server.key 127.0.0.1:7432 ALLOWED_ID 127.0.0.1:5432 127.0.0.2 --relay-urls direct
pg-iroh forward /private/client.key 127.0.0.1:6432 SERVER_ID 127.0.0.1:7432 --relay-urls direct
# Datum mode: use the same --relay-urls URL on serve and forward.
# Default mode: pass --relay-urls default on serve, then use its advertised home:
pg-iroh forward /private/client.key 127.0.0.1:6432 SERVER_ID 127.0.0.1:7432 --relay-urls default --remote-relay ADVERTISED_HOME_URL
```

`--remote-relay` is only accepted by `forward` with default mode and must belong to
the pinned default map. It is an address hint, not a replacement map. Obtain a fresh
hint from `server_ready` after server restart/key rotation, and restart the
forwarder when it changes.

Direct mode uses SERVER_UDP; custom relay mode uses its configured URL. No
ambient-config precedence exists: flags configure standalone helpers, explicit
GUC-derived flags configure supervised helpers.

The admission update extends the required `supervised-v3` flags. Deploy the module
and helper together: a previous v3 module omits the new flags and the new helper
fails closed with an explicit missing-option error. This is still an
administrator-managed coordinated rollout, with no version fallback.

Conversely, the previous v3 helper rejects the new supervisor's unknown admission
flags. `--version` alone cannot distinguish these two v3 flag grammars: install
matched module/helper artifacts and require the extended `effective_config` fields
and `server_ready`. Peer ALPN remains compatible; forwarders do not require these
server admission options.

Server endpoints install an Iroh 1.4.2 `EndpointHooks::after_handshake` allowlist
check. Identity is authenticated by TLS at that point: rejection avoids application
admission and backend work, **not** cryptographic/network work. The hook retains
only the shared policy state, never a strong endpoint or connection.

The same policy is checked at authenticated admission and immediately before backend
dial. Policy contents reload on SIGHUP; publication synchronizes with that dial
boundary and cancels removed/remapped sessions (see [policy
reload](peer-source-policy.md)). Global and per-peer connection/stream counts change
atomically; RAII releases them on errors, timeout, cancellation and tunnel close.

Zero-count peer entries are removed and unlisted keys never create entries. Pending
permits end when the handshake finishes (for grant ALPN, when the first grant
verifies); a server-owned task set aborts live tunnel tasks on server cancellation.
Authentication, PostgreSQL TLS, dedicated source binding, fixed QUIC windows and no
replay semantics are unchanged.

## SQL statistics

SQL package 0.1.2 provides bounded `pg_iroh_stats()` snapshots through PostgreSQL
privileges. No metrics listen GUC or helper HTTP listener remains. See
[SQL statistics and migration](relay-metrics.md).

Window credit and memory planning: [QUIC flow-control windows](resource-limits.md#quic-flow-control-windows).

### Supervisor wait event

On PostgreSQL 17 and later, the worker registers the extension wait event
`PgIrohSupervisorMain`. It identifies the existing 200 ms latch wait between
supervisor iterations, both while a helper runs and during restart backoff.
It is not a helper network wait, readiness signal, or separate backoff metric.
PostgreSQL 16 retains the generic `Extension` event because it lacks the custom
wait-event API.

After the worker starts, PG17+ exposes the event definition in `pg_wait_events`:

```sql
SELECT type, name, description
FROM pg_wait_events
WHERE type = 'Extension' AND name = 'PgIrohSupervisorMain';
```

This is a registry query, not a sample of a particular worker. The supervisor
uses shared memory without attaching to a database, so it has no row in
`pg_stat_activity`; naming its wait does not change that. Continue using
`pg_iroh_ready()`, `pg_iroh_stats()` and lifecycle logs for supported operational
observations. No extra database connection, SQL API or privilege is introduced.

## Relays

The `pg_iroh.relay_urls` setting selects the server helper's relay map:

| Value | Behavior |
| --- | --- |
| `default` | Use the pinned Iroh public relay map. |
| `direct` | Use direct loopback QUIC without relays. |
| A comma-separated URL list | Replace the default map with the configured relays. |

The installed helper's public-default and custom relay modes force relay-only
paths and disable discovery. This behavior belongs to the helper; applications
using native Iroh bindings configure their own endpoint behavior.

For the standalone forwarder in default mode, pass the server's advertised home
relay as `--remote-relay`. It must belong to the pinned default map. Obtain it
through a trusted channel and update the forwarder if it changes.

It is an address hint, not an alternative relay map or a replacement for pinning the
server endpoint identity.

See the settings above for accepted URL syntax, flags, and restart
requirements, and the [Python client guide](examples/python/README.md) for
application setup. Earlier relay experiments are in the
[research archive](research/transport.md).
