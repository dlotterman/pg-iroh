# Operator recovery

Use this runbook for the packaged supervisor and native `pg-iroh` helper. Record the
affected cluster/host, time, postmaster/worker/helper PIDs, lifecycle logs, helper
version/hash and client error before changing anything. Keep keys, passwords and
signing seeds out of incident reports.

Pause application write retries while transaction outcomes are unresolved. This PoC
supplies no automatic transaction recovery or production HA controller.
The [architecture diagram](architecture.md) shows which process supervises the
helper and which process carries PostgreSQL traffic.

## Failed readiness or fresh connection

Inspect locally through an independently trusted SQL connection. In these examples
`public` is the extension's actual schema; substitute it if relocated. SQL metadata
must include `pg_iroh_ready()` and, for statistics, package 0.1.2.

A database administrator can grant a pre-existing monitoring role only:

```sql
GRANT USAGE ON SCHEMA public TO monitoring;
GRANT EXECUTE ON FUNCTION public.pg_iroh_ready() TO monitoring;
GRANT EXECUTE ON FUNCTION public.pg_iroh_stats() TO monitoring;
```

PUBLIC has no execution privilege on these two functions. Do not grant superuser
or broad table/configuration access for monitoring. A missing function or denied
query is an installation/grant problem, not a false health sample; inspect the
extension schema/version and use the [installation procedure](install.md#local-sql-startup-readiness-probe).

```sql
SELECT public.pg_iroh_ready();
SELECT generation, observed_at, available, stale, endpoint_open,
       relay_required, relay_observation_known, relay_connected_relays,
       relay_error_relays, relay_auth_denied_relays
FROM public.pg_iroh_stats();
```

Interpret these observations separately:

| Observation | Meaning and next check |
| --- | --- |
| Readiness true | Supervisor observed initial endpoint readiness for its current child. It does not re-probe relay, backend or SQL authentication. |
| Readiness false | Check preload/enablement, recovery role and current-generation launch/status/exit diagnostics. Fork success alone is insufficient. |
| `available=true` | Valid current-helper sample no more than three monotonic seconds old; no network query was made. |
| `stale=true` | Old sample remains for diagnosis; do not treat its values as current health or export its counters. |
| Both flags false | No usable sample: startup, disabled/missing preload, exit/replacement or status failure can cause this; remaining stats columns are NULL. |
| Fresh relay observation known with connected count > 0 | Helper observes home connectivity; this does not prove a client path, backend reachability or SQL success. Direct mode requires no relay. |

Read current-generation `child_forked`, `helper_entered`, `endpoint_ready`,
`status_unavailable` and `helper_exit` records with child PID. Check the actual
running executable and `effective_config`, not just the file installed at
`helper_path`. Inspect configured paths, ownership/modes, policy validity,
backend/source addresses, relay map and launch compatibility using
[configuration](configuration.md) and [helper maintenance](helper-upgrades.md).

Do not print private key contents. A physical standby normally has no packaged
worker until promotion; readiness is not leader election.

Correct the identified configuration/file/dependency problem first. Postmaster
settings require a PostgreSQL restart; helper-only restart reuses startup settings.
When a helper restart is necessary, follow the PID/parent verification and SIGINT
procedure in [helper maintenance](helper-upgrades.md#administrator-procedure).

```mermaid
flowchart LR
  admin["Administrator"] -.->|"SIGINT to verified PID"| worker["Supervisor worker"]
  worker -.->|"stops and replaces"| helper["pg-iroh helper"]
  helper <-->|"new SQL sessions"| backend["PostgreSQL backend"]
```

It disconnects all tunnels. Do not kill the worker or signal a guessed PID: worker
failure can trigger cluster-wide recovery. Peer policy reload has its own
[validation and session-removal semantics](peer-source-policy.md).

After correction, choose an incident deadline (for example 60 seconds), allow for
the configured registration timeout and supervisor retry delay, and collect one
readiness/stats sample per second until that deadline. Launch failures retry at 1,
2, 4, 8, 16, then at most 30 seconds indefinitely; this is no recovery SLA. Do not
loop restarts.

Require readiness for the new logged PID/generation and fresh stats, then one fresh
authenticated SQL connection through the intended forwarder using the independently
pinned PostgreSQL hostname, verified TLS and required channel binding. Run a
read-only probe such as `SELECT 1` under a client connection deadline and SQL
statement timeout. Preserve the failure and escalate if the bound expires; do not
relax TLS, peer policy or authentication to pass.

Counters reset with helper generation; never difference across a replacement. SQL
generation is not globally unique and can repeat across boots/hosts. A successful
probe proves that connection at that time, not recovery of old sessions.

See [statistics semantics](relay-metrics.md).

## Expired or rejected discovery manifest

Inspect the forwarder's diagnostics, trusted bootstrap, protected state directory,
clock synchronization and configured HTTPS publication/mirrors. Preserve state and
compare against independently trusted operator publication records. Verify service
name, pinned signer, generation floor/high-water, exact payload identity, manifest
and primary endpoint time intervals, endpoint ID and allowed relay hint.

The [discovery contract](service-discovery.md) specifies exact signature/text format
and state durability checks; a fetched file or relay observation alone is not
authority.

A network failure may use verified in-memory content only until the earlier
primary/manifest expiry. Refresh is demand-driven, normally at most every 30
seconds, with a five-second fetch budget and network-failure retry after at most
five seconds. There is no content cache restored on restart or stale/raw-pin
fallback.

Manifest lifetime is at most 300 seconds; expiry has no positive grace.
Signature/schema, signed-content, persistence or clock/state rollback failures can
poison the resolver until administrator correction and restart.

Have the authorized operator validate the endpoint and route independently,
then prepare a valid short-lived payload and sign on the protected signing host:

```sh
pg-iroh manifest-sign /private/operator.key /private/payload > /private/manifest
```

Publish the verified artifact through the bootstrap's configured HTTPS URLs, keeping
mirrors consistent. Use a generation above the accepted high-water for changed
content; never publish differing payloads at one generation. Correct
clock/publication/permissions/storage failures before restarting a poisoned
forwarder.

Stop the old forwarder before reusing its key and state; service mode holds an
exclusive state lock. Restart with the existing trusted bootstrap/state:

```sh
pg-iroh forward-service /private/client.key 127.0.0.1:6432 /private/bootstrap /private/state --relay-urls default
```

Paths/listen port/map are deployment-specific; retain reviewed limits and options.
This mode uses static peer authorization and rejects `--grant-file`. Allow one
bounded refresh/reconnect window, then require fresh verified SQL as above.

Do not repeatedly restart to extend expiry; both monotonic lifetime and wall time
limit use. A restart cannot make expired content valid.

Never delete/reset STATE, lower the trusted floor, roll back the clock, disable
signature checks or substitute raw endpoint pins as routine recovery.
`discovery-init BOOTSTRAP STATE` is one-time provisioning and refuses existing
state, not a repair command. Missing/corrupt or restored state requires deliberate
administrator recovery with the bootstrap and an independently trusted current
floor/high-water; an old disk snapshot can roll back both state and clock.

If trustworthy recovery information is unavailable, keep resolution blocked and
escalate. Signer replacement requires administrator reprovisioning. Endpoint owners,
relay providers and grant issuers cannot authorize discovery updates.

Current `endpoint_home_observed` messages are unsigned, sampled local diagnostics.
They do not publish a manifest or authorize a route. An operator must validate a
changed home, sign generation N+1 and publish it.

Raw-pin `forward` retains its startup hint: default/multi-relay operation needs a
trusted `--remote-relay` in the configured map and a forwarder restart for a changed
hint. Never guess the next URL from map order. Changing a discovery hint can close
pooled connections and sibling SQL sessions; no active-session migration or SQL
replay is provided.

See the [relay failover investigation](research/transport.md) for historical recovery behavior.

## Lost SQL connection or COMMIT acknowledgement

A disconnect, helper restart, timeout, backend disappearance or nonzero client
exit does not establish rollback. The server may continue work until it detects
socket loss; an autocommit statement or explicit COMMIT may already be durable.
Never blindly resend SQL or COMMIT on a new connection.

- **Observed rollback:** only classify this when independent authoritative SQL
  evidence establishes the specific transaction did not commit. The controlled
  before-COMMIT experiment also proves no COMMIT was sent, backend termination
  and no committed marker. A connection error alone supplies none of this.
- **Unknown durable outcome:** if COMMIT or an autocommit write may have reached
  PostgreSQL and its success was not received, retain the operation identifier and
  reconcile through an independent trusted SQL connection to the authoritative
  database. Inspect the application's durable operation/result record and affected
  data using a fresh snapshot. A row can prove commit; absence is insufficient while
  the original backend may still commit, on a lagging replica, or after promotion
  that may have lost WAL.

  Resolve writer ownership and replication loss before interpreting absence. Keep
  the outcome unknown if evidence is inadequate.

The application owns durable idempotency keys, uniqueness/transaction design,
external side-effect reconciliation and the decision to retry after reconciliation.
Transport statistics, sequence increments and logs of COMMIT receipt are not proof
of commit durability.

The [fault experiments](research/transport.md)
show that client failure can coexist with a durable commit. They do not define a retry policy.

## Recovery involving another PostgreSQL host

Before promotion or identity reuse, independently fence and verify the old writer
and every restart/restore path. A signed manifest changes routing authority; it is
neither fencing nor revocation of raw pins. Only one active owner may advertise a
given endpoint key.

Readiness after promotion provides no distributed lease, consensus or split-brain
protection.

Provision helper/module, preload/per-node settings, endpoint secrets, peer/issuer
policy, source/HBA, TLS material, bootstrap and discovery state/publication
separately. WAL does not distribute arbitrary key/configuration edits, even inside
PGDATA. Confirm required WAL replay barriers for data and role/password/revocation
changes; asynchronous promotion can lose all of these.

Failback requires deliberate resynchronization and fencing, not routing back to
stale data. Use the [non-WAL provisioning and HA
limits](research/discovery.md)
and [identity ownership
obligations](research/security.md)
when preparing a deployment-specific plan.
