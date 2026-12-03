# SQL operational statistics

SQL package 0.1.2 exposes `pg_iroh_stats()`. The helper has no HTTP listener. An
existing PostgreSQL exporter can collect these values using its normal SQL
connection and grants.

No query contacts the helper or any network endpoint.

```sql
GRANT USAGE ON SCHEMA public TO monitoring;
GRANT EXECUTE ON FUNCTION public.pg_iroh_stats() TO monitoring;
SELECT generation, observed_at, available, stale, relay_required,
       relay_observation_known, relay_connected_relays,
       connections_accepted, connections_rejected,
       bytes_to_backend, bytes_to_peer, setup_count, setup_sum_seconds
FROM public.pg_iroh_stats();
-- Export counters only from a fresh sample:
SELECT generation, bytes_to_backend, bytes_to_peer
FROM public.pg_iroh_stats() WHERE available;
-- Fixed cumulative finite buckets; setup_count is also the +Inf bucket:
SELECT generation, unnest(setup_bucket_seconds) AS le,
       unnest(setup_bucket_counts) AS cumulative_count
FROM public.pg_iroh_stats() WHERE available;
```

PUBLIC has no execution privilege. Grant only schema USAGE and function EXECUTE; no
superuser, table, configuration or credential access is required. Functions follow
extension relocation.

The function is VOLATILE: each call copies the latest shared-memory publication,
even in a read-only repeatable-read transaction. Use one function call per
collection for one coherent published packet.

## Availability and lifecycle

`available` means a valid sample from the current helper is at most three seconds
old by CLOCK_MONOTONIC. `stale` means a sample exists but has exceeded that age.
Before preload/enablement/first sample, or after supervisor-observed status failure,
child exit, replacement or shutdown, both are false and all other columns NULL.

Stale sample values remain visible for diagnosis; exporters must filter available. A
stopped worker/helper becomes stale even if it cannot publish invalidation.
Cluster/worker startup resets shared memory.

Normal supervisor polling is 200ms; publication is once per second. Packet loss may
therefore make data unavailable. `observed_at` is the supervisor's wall-clock
receive time adjusted by monotonic sample age; wall-clock corrections affect that
display, not freshness.

`generation` is a supervisor-assigned monotonic start identifier. It changes with
helper replacement; compare generation with counters, never difference across
resets. It is not globally unique or a persistent cluster identifier; it may repeat
after host reboot/reset and must not identify samples across hosts or boots.

No helper measurement has a durable history. SQL transaction snapshots do not freeze
these operational statistics. `pg_iroh_ready()` retains its startup-only meaning;
statistics freshness is independent of that boolean.

## Measurement semantics

Endpoint open is process transport state, not SQL health. In direct mode relay
required is false, observation is known and home/connected counts are zero. For
relay modes, Iroh's current home status defines known/connectivity; configured
candidates are not connected homes.

Connected means at least one observed home when its count is positive.
Error/auth-denied counts are current observations, without private error text. Empty
relay status is unknown.

Endpoint closure invalidates its relay observations. No backend, peer or
forwarding-path health is inferred. Idle relay loss is observed through Iroh's own
connection/ping state; the original measured target remains 30 seconds, not a
universal SLA.

Counters are saturating unsigned u64 totals represented exactly as SQL numeric.
Accepted counts authenticated QUIC connection permits, before stream/backend
success; grant connections count only after their first grant verifies.
`connections_rejected[1..4]` are peer_denied, pending_handshake_limit,
connection_limit, peer_connection_limit.

Policy precedes quotas, global precedes peer quota; hook denial is not counted
twice. Pending refusal may be unauthenticated. Handshake/stream/backend failures are
not admission rejection counts.

Directional bytes count each successful destination write acceptance, including
partial progress before failure/cancellation. They exclude source reads, wire
headers, retransmission and remote consumption/ACK/SQL success. Existing Tokio
backpressure, half-close and drain semantics are preserved.

Setup records one observation per successful backend-ready stream. For the first
stream it starts at the pending-handshake permit through authenticated
handshake/admission, policy registration, first client stream wait/admission, source
bind and backend TCP connect/address validation. It ends before forwarding.

It includes task scheduling and client stream wait; it excludes ep.accept wait,
pending refusals, failed/cancelled/revoked/timed-out setup and SQL
authentication/query time. Later streams on a reused connection start their own
setup deadline and observation at server stream acceptance, through stream
admission, policy registration, source bind and backend readiness. Later bridge
failure adds no observation.

Ten fixed cumulative seconds buckets are .001/.005/.01/.025/.05/.1/.25/1/10/120.
Count is the +Inf bucket. One lock preserves bucket/count/sum coherence; other
counter groups are independent observations without a cross-counter transaction.

Successful-only quantiles do not measure availability or SQL latency.

## Example: counters that stop moving

In one deployment test, an app held an established connection to a FreeBSD
server over a direct UDP path. At 00:39:28Z, packets on that path were dropped
(a one-off blackhole; relay traffic was left alone), and the app's SQL loop
stalled. `pg_iroh_stats()` was sampled once a second:

| Sample (UTC) | `available` | `relay_connected_relays` | `connections_accepted` | `bytes_to_backend` | `bytes_to_peer` |
| --- | --- | --- | --- | --- | --- |
| 00:39:19 | t | 1 | 8 | 23005 | 23049 |
| 00:39:28 | t | 1 | 8 | 24064 | 24047 |
| 00:39:29 | t | 1 | 8 | 24145 | 24141 |
| 00:39:32 | t | 1 | 8 | 24145 | 24141 |
| 00:39:46 | t | 1 | 8 | 24145 | 24141 |

The sample is fresh, the endpoint is open, and a relay stays connected, yet both
byte counters have stopped. A connected relay does not mean a given session is
healthy. If clients are active and these counters stop advancing, suspect the
path. In this run a fresh connection after the drop was removed worked normally,
but the stalled connection never moved to the relay.

This is one run on one fixture, not a general failover guarantee.

## Collection behavior

The helper publishes fixed-size status packets once per second on a private inherited
socket. The supervisor validates packets and publishes a bounded snapshot to shared
memory; SQL reads that snapshot without contacting the helper or waiting on it.

Malformed or incompatible status disables the channel and clears readiness and
statistics. Packet layout and validation details are implementation contracts; see
[observability research](research/observability.md).

## Migration from the HTTP PoC

Remove `pg_iroh.metrics_listen` from postgresql.conf/ALTER SYSTEM and remove
`--metrics-listen` from standalone helper commands before restarting. The CLI
rejects the removed flag; PostgreSQL's custom-placeholder behavior may only warn
about obsolete settings, so remove them explicitly. There is no replacement port.

Deploy matched module/helper binaries, restart PostgreSQL, then run:

```sql
ALTER EXTENSION pg_iroh UPDATE TO '0.1.3';
```

The 0.1.0 -> 0.1.1 -> 0.1.2 -> 0.1.3 upgrade chain and schema relocation are
supported. The compiled module and helper report the package version (0.1.3
and later); ALPN remains `pg-iroh/1`. Configure your
PostgreSQL exporter with SQL above and explicit grants; remove HTTP scrape jobs.

Standalone helpers retain transport behavior but do not export SQL statistics
without a PostgreSQL supervisor. The retired HTTP design is documented in the [archived contract](research/observability.md).
