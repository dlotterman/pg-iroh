# Observability research

[Research archive](README.md)

We built and checked ways to see what a pg-iroh helper is doing: SQL startup readiness, relay-connection state, connection admission counters, forwarded-byte counters and a connection-setup histogram. These first shipped on a local HTTP metrics listener, which was later removed and replaced by SQL statistics.

All checks ran in disposable containers with offline builds. The relay loss and recovery numbers are one measurement per mode, not guarantees.

## SQL startup readiness

**What we did.** Added `pg_iroh_ready()`, a SQL function reporting whether the supervisor has seen the helper finish startup. We tested it across extension upgrade (0.1.0 to 0.1.1) and schema moves, with and without privileges, and through crashes of the helper and the supervisor, in direct, public-default and Datum relay modes.

**What happened.** It returned true only once the current helper was ready, and false during startup, child death and backoff, replacement startup, helper restart, and after a graceful supervisor exit. It is not granted to PUBLIC; a plain login with one grant could run it. A shell probe returned distinct codes for false and for connection failure. After a killed supervisor, all three relay modes went back to true once PostgreSQL recovered.

**What it means / limits.** This is startup readiness only. It does not notice a live helper later losing its relay, and says nothing about authenticated or backend SQL health. Child death is polled every 200 ms.

## Relay state gauges (HTTP, now removed)

**What we did.** Exposed eight unlabelled gauges (endpoint open, relay required, observation known, home and connected relay counts, any-connected, error and auth-denied counts) from a loopback listener. To test loss, a fixture proxied only the helper's relay connection and dropped bytes in both directions (new connections too), then restored it. No SQL traffic ran. The test hosts could only reach the internet through an HTTP CONNECT proxy, so the fixture chained to it; a normally connected host does not need that.

**What happened.** State went unknown, then connected, then lost, then connected again in the same live helper.

| Mode | Cut to first "lost" scrape | Restore to first "connected" scrape |
| --- | ---: | ---: |
| Public default | 13.8 s | 10.6 s |
| Datum | 13.6 s | 10.0 s |

Both met the original 30-second loss criterion. The error gauge read zero during loss, because a reconnecting actor may already have cleared it. So read connected/known state, not the error gauge. Offline direct mode and the listener passed bounds checks (4096-byte header cap, four clients, two-second expiry, 404 for unknown routes, scrape failure when the helper is killed, startup failure if the port is taken). The installed supervisor passed in all three modes, including after a worker crash.

**What it means / limits.** One cut per mode at one point in time. Timings include scrape and scheduling delay. Not tested: auth rejection, partial loss with several home relays, relay forwarding correctness, FD exhaustion. Direct mode is not a reachability test, and fast flaps between scrapes can be missed. One build attempt was lost to an environment restart whose cause was never found; no result is claimed from it.

## Connection admission counters

**What we did.** Added cumulative counters for accepted connections and rejections, with four fixed reasons: pending-handshake limit, peer denied, global limit, peer limit. We inspected the three places a connection can be refused so one attempt counts once, then tested over real direct QUIC.

**What happened.** Exact counts: two pending-handshake refusals; a peer-cap rejection with global room left; 64 denied and 16 allowed peers giving exactly 64 and 16 increments; 128 denied identities allocating no admission state. Counters survived permit release and policy reload, reset only on helper restart, and saturate rather than wrap.

**What it means / limits.** They do not cover handshake or ALPN failures, stream rejections, backend errors, SQL success or client retries. Do not add accepted and rejected to estimate all attempts. No online relay test was repeated for this change.

## Forwarded-byte counters

**What we did.** Counted bytes accepted by each destination write on the server (peer to backend, backend to peer), using a writer wrapper that adds only the length of successful writes.

**What happened.** Two exchanges (17,003/29,011 then 731/113 bytes) gave cumulative totals 17,003/29,011 and then 17,734/29,124, so no double counting. 64 denied attempts added no bytes, and 16 allowed requests added exactly 256 and 32. A writer failing at 101 bytes left each direction at exactly 101. A 43-byte undrained destination counted exactly 43 after a timeout cancel.

**What it means / limits.** A counted byte was accepted by a local socket or QUIC stream; it may never have been delivered or committed. The two directions are not one atomic snapshot.

## Setup-time histogram

**What we did.** Added a histogram (buckets from 1 ms to 120 s) of successful server setup time, from after pending-handshake admission through backend TCP connect.

**What happened.** Known inputs (0, 0.005, 0.25, 121 s) landed in the right cumulative buckets with sum 121.255. Real tunnels added exactly one observation each. Streamless connections, a refused backend, stalled handshakes and revoked policy added none.

**What it means / limits.** Only successes are recorded, so slow or timed-out setups are invisible; do not use it as an availability signal. It measures backend TCP readiness, not PostgreSQL startup or query time. No full PostgreSQL or online relay run was done for it.

## SQL statistics replace the HTTP listener

**What we did.** Moved these signals to SQL (package 0.1.2): the helper sends samples to the PostgreSQL worker, which exposes them through SQL. Checked with 32 Rust tests and an installed test suite: upgrade from 0.1.1, privilege checks, 13 kinds of malformed packet, stale and recovered samples, and relay loss and recovery over a local socket with no tunneled SQL.

**What happened.** A 16,817-byte echo counted exactly that in both directions with one setup; a denied peer added one rejection and no bytes; a backend reset kept partial write counts. Malformed packets cleared readiness and needed a restart to recover. No-sample was distinct from zero, and a stopped helper became stale. Relay loss and recovery: public default 13.8 s / 10.0 s, Datum 14.0 s / 9.9 s. The helper has no TCP listener.

**What it means / limits.** One loss and recovery per mode, no universal SLA, and no claims about backend health, partial loss with several relays, or auth denial. Partial write totals depend on kernel buffering and do not show remote consumption. Generation values are not unique across hosts or boots.
