# Security and admission

These are notes on who may open a tunnel to a Postgres cluster, what happens when that permission changes, and what the design does not protect against. Everything ran in disposable containers on one host with PostgreSQL 18, mostly over direct loopback; none of it is a production qualification.

## Trust boundaries (read first)

- Iroh identity (the endpoint ID) and PostgreSQL identity (role, password, TLS) are separate. Admission does not map a peer to a role. An admitted peer can try any role whose credentials it holds.
- The tunnel copies bytes. PostgreSQL TLS, certificate checks, SCRAM and channel binding stay end to end.
- The loopback source address (127.0.0.2 by default) selects Postgres HBA rules. It is not a cryptographic identity, and other local processes can bind it.
- The `postgres` OS account, the database superuser and the host administrator are trusted. A helper running as `postgres` is not a privilege boundary.

## Peer authentication and endpoint operations

**What we did.** Ran the helper standalone and under the Postgres supervisor, with one Ed25519 endpoint key per cluster, a file of allowed peer IDs, and HBA rules that send tunnel traffic through `hostssl ... scram-sha-256` before a reject rule. Ran the full suite over direct paths and over a forced public relay.

**What happened.** Both runs passed (17 connections each). Unknown peers were rejected before any backend dial. Wrong password, wrong role, wrong hostname and plaintext were rejected. A 16,880,794-byte COPY each way, dump/restore, cancellation over a separate connection and PgBouncer reconnect all worked. Key handling failed closed: `keygen` refuses to overwrite, a missing or unsafe key file stops the tunnels without generating a key, and symlinks and loose modes are rejected. When the dedicated-source bind was made to fail (injected fault), the connection failed instead of falling back to a trusting loopback rule. A direct SQL session survived helper restarts; killing the worker triggered Postgres crash recovery.

**What it means / limits.**
- In this early run the peer file was read only at helper start, so editing it revoked nothing. Revocation meant restarting the helper (SIGINT to the worker), which drops every tunnel, allowed peers included, and does not drain. The 200 ms client-connection check in the lab is what let Postgres notice the lost client; a statement may still commit before detection, so clients must resolve ambiguous COMMITs themselves.
- Rotating the endpoint key works the same way: old pins fail, and clients must pin the new ID. Every 32-byte seed is a valid key, so a size check cannot catch a swapped key.
- A key file placed in PGDATA is not replicated usefully by WAL, and a backup of PGDATA may contain it. Only one active owner may advertise an endpoint ID. There is no lease, fencing or clone detection, so copying a key to two live clusters causes conflicting advertisements.
- Only loopback IPv4 backends were built. Managed-database providers and Unix-socket backends were not tested.
- Audit logs (peer ID, connection ID, TCP tuples) are rate limited and are not a durable audit system.

## Admission limits

**What we did.** Added per-peer and global connection and stream caps, a separate cap on pending handshakes, and a setup deadline. Tested with 13 Rust tests, a baseline fixture that keeps the old accept loop, and a package check that all eleven new settings are postmaster-only and that a reload of `max_connections` leaves the old value in force with `pending_restart` set.

**What happened.** With the old loop, one stalled accept held the only permit and an allowed peer was refused before the setup deadline. With the new accounting, peer A at its caps did not block peer B, stalled handshakes timed out and were reaped, and 64 denied peers plus 16 allowed exchanges caused zero denied backend dials. Permits were released on error, timeout and cancellation. Denial reports are rate limited.

**What it means / limits.**
- Stalls were simulated with a test hook after a real TLS handshake. This is not a wire-level flood.
- The 64/16 workload stayed below pending capacity, so it does not show availability under flood. Kernel and QUIC queues and crypto work are not bounded by these permits.
- The launch grammar changed under the same name. An old helper and a new helper reject each other's arguments, so helper and module must be deployed together.
- Re-running the suite after merging with later work gave the same results (13 tests, direct and relay smokes). The relay runs are small SQL/auth/restart smokes; the full COPY fixture ran direct only.
- Some harness hiccups happened and were fixed in the fixture: a slow-reader test finished too fast because of host TCP buffer tuning, and a shared Cargo name made one run exercise the old code, so that log is not evidence.

## Policy reload and per-peer source mapping

**What we did.** Made the policy file reloadable on SIGHUP (file contents only), with an optional per-peer loopback source so HBA can tell peers apart. Tested malformed, truncated, duplicate-peer, duplicate-source, unsafe and missing files, removal and remapping of a live peer, and 12 reload-versus-accept races per mode. Ran direct, default relay and a third-party relay. 17 Rust tests passed.

**What happened.** Bad files kept the last valid policy and the existing sessions. Removing or remapping a peer ended its backend quickly (removal 0.002 to 0.013 s, remap 0.011 to 0.093 s, worst race cleanup about 0.1 s), rolled back its open transaction and did not reconnect. Peer B's transaction committed after all reloads. A remapped peer used the new HBA source. When the mapped source could not be bound, the connection failed with no fallback. A SIGHUP delivered before the helper was ready did not kill it.

**What it means / limits.**
- Replacement must be atomic. An in-place edit that leaves a valid prefix looks like the intended policy. An empty policy denies everyone.
- Only the policy contents reload. Paths, limits, relays and settings still need a postmaster restart.
- The 5 s bound was met under a small finite load. It is not a real-time guarantee or a stalled-filesystem guarantee.
- The case where SIGHUP arrives during supervisor startup was checked at the helper process and by reading the C code, not by injecting a delay in the real supervisor.
- Five harness failures were kept (wrong file owner for keys, a measurement that included container command latency, and others); the final runs used a timer inside PostgreSQL.

## Signed peer grants

**What we did.** Added signed grants that tie a peer to an audience, a source and a validity window, and ran scoped SQL through them: reads, writes, a crossed role/database attempt and an unknown grant. Ran direct, default relay and a third-party relay, then re-ran after merging with the diagnostics work (39 default and 40 feature Rust tests, full direct protocol suite).

**What happened.** Reads and writes were attributed to the right source. Crossed role/database attempts were rejected by HBA. An unknown grant was refused before any backend dial. All three paths passed. The first scoped run timed out waiting for an invalid-grant message, so the test now uses a fresh server and checks that the backend dial count did not change.

**What it means / limits.**
- No production issuer provisioning exists.
- Grants do not replace SQL credentials. A grant does not enforce a role inside opaque Postgres TLS, so HBA scoping and least-privilege roles are still required.
- These are standalone helper tests, not the supervised package lifecycle, real NAT or failover.

## Least-privilege SQL for agents

**What we did.** Wrote a role template (a login per agent class, a NOLOGIN owner, a read-only group, membership with SET FALSE) and ran 21 checks on PostgreSQL 18.7 over direct TCP.

**What happened.** The agent could read the one granted table and nothing else. Writes, other schemas, object creation, temp objects, ownership changes, owner and privileged roles, CREATE ROLE/DATABASE, and a wrong database or role with valid credentials all failed (42501, or a CONNECT denial). A connection limit of 2 rejected extra logins and recovered. Statement timeout (57014), lock timeout (55P03) and idle-transaction termination (25P03) fired. Row-level security filtered reads; owners bypassed it unless FORCE was set. Three earlier harness attempts failed on probe timing and cleanup.

**What it means / limits.**
- The timeouts are defaults the agent can reset to 0. They stop accidents, not hostile queries. `search_path` is a default too.
- The template revokes PUBLIC privileges, which affects other users. PostgreSQL has no DENY, so each database in the cluster needs an audit, including PUBLIC EXECUTE paths on functions.
- Pooling with a forced backend user collapses these identities. PgBouncer was not tested here.
- This test is SQL-only. It does not show that peer A cannot use peer B's credentials; that rests on the source-mapping tests above.

## Cancel requests at capacity

**What we did.** Filled each limit in turn (forwarder local TCP, server global streams, peer streams / QUIC credit) with two running queries, then sent a native `psql` Ctrl-C and checked whether the query stopped within 3 s. The 3 s budget starts before the signal is sent, after a review found the first version counted from after it.

**What happened.** With spare capacity the cancel worked in about 2.1 s (user-request 57014, one extra backend dial). At every full boundary no extra dial happened and the query ended only at its 8 s statement timeout (7.1 to 7.9 s). Normal queries and cancels worked again once capacity freed.

```
ERROR:  57014: canceling statement due to statement timeout   <- the cancel never arrived
```

**What it means / limits.**
- Cancellation has no protected capacity today. A spare slot would not fix that, because ordinary sessions can use it.
- psql's Ctrl-C uses the old unencrypted cancel call, so this does not cover modern secure cancellation. One attempt per case, direct loopback only. The last case moves peer permits and QUIC credit together.

## Why a cancellation reserve is not built

**What we did.** Read the libpq 16 to 18, psycopg, psycopg2 and Iroh sources to see whether a cancel connection can be told apart from an ordinary one.

**What we found.** libpq 17/18 secure cancel opens a new connection to the same host and port, after TLS setup, with no way to choose another route or attach a capability. Under end-to-end TLS the forwarder cannot see that a socket is a cancel, and cancel uses PID plus secret, not a new authentication. A separate stream, ALPN or datagram helps only if the client says which to use, and a label from an ordinary peer proves nothing. Only the old plaintext cancel can be recognised by reading ahead. So an opaque reserve needs an upstream client hook or a change to the TLS boundary (a Postgres-aware proxy). This holds for the versions inspected only.

**Mitigations.** Statement timeouts and an independently reachable admin connection using `pg_cancel_backend`. Neither is a transparent reserve. Evicting sessions, trusting a cancel flag or bypassing policy were rejected as unsafe. Even a built reserve would not guarantee service under a flood from an authorized peer or CPU/FD exhaustion.

## Secure cancellation at spare capacity

**What we did.** Used psycopg 3.3.9 `cancel_safe` with libpq 18.6 and server 18.7, in both `sslnegotiation=postgres` and `direct` modes, with the legacy `cancel()` disabled. While the query ran, we swapped the server certificate for one from an untrusted issuer, then one with the wrong hostname, then restored the good one.

**What happened.** Both bad certificates made the cancel connection fail with a certificate error (about 5 to 8 ms) while the original query kept running. After restoring the certificate, the cancel worked in about 90 ms with 57014 "user request", and the session recovered after rollback.

**What it means / limits.** The cancel connection does its own TLS and certificate checks. We did not capture a successful cancel's cipher. Each figure is one run. Only libpq 18 and server 18 were tested, not 17. Relay, GSS, a malicious peer, saturation and discovery rotation were not tested. This does not solve the reserve problem.
