# Bounded transport admission (experimental)

Standalone and `supervised-v3` share the same limits. Use explicit flags or the
administrator-only restart-required GUCs in [configuration](configuration.md).
`max_connections` defaults to 64 (1–1024), `setup_timeout_ms` to 10000 (1–120000);
all idle/drain/relay/keepalive timeouts are now explicit there too.

A helper restart disconnects its tunnels. No production `IROH_LAB_*` settings are
read. The observations below are historical evidence from the original experiments
implementation; current reproduction scripts build `transport/`.

Server admission is **per process**: a separate pending-handshake semaphore bounds
unfinished `Incoming::accept()` futures; authenticated connection and backend-stream
budgets each enforce global and per-authenticated-key caps. Forwarders retain one
local connection semaphore spanning setup and bridges. Pick server budgets below
PostgreSQL's available backend slots, with headroom for direct administration and
application needs.

A peer can reach its own cap without filling the global cap only if configuration
leaves room. There is no fair scheduling or reserved capacity. Pending-handshake
saturation can still refuse an allowed peer before its identity is known.

Grant-ALPN connections keep their pending permit until the first stream presents a
valid grant, under the same setup deadline, so unproven identities never hold
authenticated capacity.

Each accept loop tries to acquire pending capacity synchronously before spawning. A
full server refuses the incoming QUIC handshake; a full forwarder drops the accepted
TCP socket. Neither queues rejected work.

Server TLS-complete policy rejection runs in Iroh's `after_handshake` hook, before
application acceptance; it cannot prevent cryptographic work already done. The same
policy is checked at authenticated admission and immediately before backend dial.
Denied keys do not allocate per-peer accounting.

Server-owned tasks are reaped during service and aborted when the server future is
cancelled. RAII returns permits on error, timeout, close and cancellation and
removes zero-use peer-map entries.

Kernel TCP backlog and Iroh's internal endpoint/handshake queues still exist; these
are application admission bounds, not a proof of all endpoint memory bounds under
arbitrary hostile packet rates. Server rejection reporting uses three fixed-size,
saturating counters: hook denial (`denied peer=...` with a sampled authenticated
ID), pending overload (`server_overload`), and connection task errors. Each emits
the first event immediately and at most one event per second thereafter, with
cumulative and since-last-report counts.

Suppressed events do not allocate peer state or format log messages; they are
included in the next event's count. No final summary is promised if events stop. The
sampled denial is before backend admission, not an exhaustive list of rejected keys.

Forwarder overload retains its at-most-once-per-second admitted-connection summary.
Readiness logs include all configured admission capacities.

One total setup deadline covers handshake, first stream and backend connect. Later
streams each receive a setup deadline from stream acceptance. Authenticated peer
admission still precedes stream acceptance and backend dial; the bounded policy
snapshot is shared and atomically reloaded, not copied per connection.

Dedicated-source binding remains fail-closed. Bidirectional stream credit follows
the per-peer stream budget; zero unidirectional streams are advertised. Each
admitted stream opens a separate PostgreSQL backend connection and consumes global
and per-peer stream capacity.

A completed bridge leaves sibling streams and the pooled QUIC connection available.
Send, connection receive and stream receive windows default to 256 KiB each and are
configurable within [bounded byte ranges](#quic-flow-control-windows). These are
flow-control budgets, not an RSS ceiling: encryption, endpoint state, TCP/kernel
buffers and runtime overhead are additional.

Tokio copy uses bounded buffering and propagates backpressure.

A slow reader or idle established SQL connection continues to hold its slot. The
setup deadline does **not** terminate established PostgreSQL work. Keepalive and
QUIC's transport idle timeout (10 seconds by default) retain their behavior;
keepalives mean that timeout is not an SQL inactivity deadline.

Operators need application/SQL timeouts and verified OS resource controls for
stronger bounds. Closing a tunnel does not guarantee immediate backend exit or
statement cancellation; PostgreSQL may still be executing work after TCP closure.
This cap does not replace PostgreSQL connection limits, statement timeouts or
application outcome handling.

The forwarder reuses its QUIC connection and replaces a closed connection only for
subsequent client sessions. It never retries an established stream or replays SQL.

## Cancellation at capacity

PostgreSQL CancelRequest uses a separate connection and consumes an ordinary slot in
both forwarder and server. When either is full, cancellation can fail; there is **no
reserved cancellation capacity** in this milestone. The protocol regression verifies
cancellation through a separate stream and backend TCP socket with spare capacity.

Opaque PostgreSQL traffic, including TLS negotiation and encrypted sessions,
precludes simply classifying every incoming socket as cancellation safely. Reserving
unclassified slots would also let ordinary traffic consume them. Applications must
retain headroom or use an independent administrative path; headroom is an
operational convention, not a guaranteed cancellation reserve.

Reserved cancellation capacity remains unimplemented.

## Validation scope

Admission tests cover finite workloads, quota recovery, stalled setup, slow readers,
policy denial and no-replay behavior. They do not establish throughput or memory at
the 64-connection default or 1024-connection ceiling, nor protect against hostile
packet floods, FD or memory exhaustion.

OS resource controls and PostgreSQL limits
remain necessary. See [recorded results](research/transport.md)
and [fault experiments](research/transport.md) for test details.

### Admission details

Server pending handshakes (default 16) are separate from authenticated connections
(default 64). Connections and backend streams have atomic global and per-peer RAII
quotas (peer defaults 8; global streams 64).

These are application-work bounds, not
availability guarantees. There is no queue or fairness guarantee; one peer leaves
room for another only when global capacity exceeds its use.

Subsequent connection reuse, source mapping and policy reload retain these quotas.
See [connection pooling](research/performance.md), [peer
policy](peer-source-policy.md) and [admission validation](research/security.md)
for implementation and test details. Standard public relays remain the default;
Datum is optional.

### Native cancellation under occupied capacity

The [bounded native psql
characterization](research/security.md) confirms that
ordinary CancelRequest traffic has no reserved admission capacity. It succeeds with
spare slots, but fails when the forwarder TCP cap, server global stream cap, or peer
QUIC bidirectional stream credit is occupied. The target remains active at the
cancellation deadline and ends only at the separately identified statement-timeout
cleanup guard.

Unrelated sessions survive and normal SQL/native cancellation recover after explicit
capacity release. This demonstrates the gap; it does not provide protected
cancellation capacity.

## QUIC flow-control windows

The stream receive, connection receive and connection send windows default to
262144 bytes. Change them only when the deployment has measured memory headroom;
there is no BDP measurement supporting different defaults.

Standalone `serve` and `forward` accept these byte-valued flags:

- `--stream-receive-window`
- `--receive-window`
- `--send-window`

Each accepts 4096–16777216 bytes inclusive. Stream receive must not exceed
connection receive.

The matching administrator-only `pg_iroh.stream_receive_window`,
`pg_iroh.receive_window` and `pg_iroh.send_window` settings have the same bounds
and require a PostgreSQL restart. Supervised launch requires all three flags; an
incompatible helper or invalid combination fails startup.

Iroh exposes a stream receive budget and connection receive/send budgets. There is
no independent local per-stream send budget: peer stream credit limits each sender,
and local connection send credit limits aggregate unacknowledged data.

## Capacity planning

For C admitted connections, H pending handshakes and S active streams, use this
conservative payload-credit envelope:

```text
(C + H) * (receive_window + send_window) + S * 2 * 8192 bytes
```

It excludes transport metadata, socket buffers, backend memory, keys, TLS, packet
queues and allocator retention. It is not an RSS limit.

At defaults (64 admitted,
16 pending, 64 streams), the envelope is 41 MiB; at all maximum settings it is
about 64 GiB. Budget the settings together.

Receive credit can be advertised before backend admission, but remains bounded per
connection. Forwarders pool one peer connection and bound local sessions with
`max_connections`; pending server handshakes apply only to `serve`. Tokio copying
remains bounded and propagates backpressure.

Window changes do not alter stream admission, setup/drain deadlines, half-close,
reconnect or replay behavior. Credit arithmetic does not establish a measured
memory bound. The [flow-control research](research/performance.md)
records measured trials and their limits; historical full-size public-default COPY
failures remain unresolved; see the [COPY investigation](research/performance.md).
