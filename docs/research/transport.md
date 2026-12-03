# Transport and failure recovery

Notes on carrying PostgreSQL connections over Iroh: protocol checks, relay configuration, mixed direct/relay paths, relay-route loss, hint rotation, and file-descriptor and memory pressure. Most checks passed in narrow, disposable setups; real gaps remain: old-hint recovery is not automatic, full-size COPY over the default relay timed out, real NAT was never tested, and the memory-pressure test could not be run.

Unless noted: single host, rootless Podman, PostgreSQL 18, Iroh 1.4.x helper, throwaway certificate; SQL clients used `verify-full` TLS, SCRAM and `channel_binding=require`. These are correctness experiments, not benchmarks or production qualification. The test hosts could reach the internet only through an HTTP CONNECT proxy, which is why some relay tests need a proxy "gate" (below); a normally connected host does not need one.

## 1. Protocol baseline over Iroh

**What we did.** One container held PostgreSQL, PgBouncer, clients and two connector processes: a listener that accepts only one allowed endpoint ID, and a forwarder. Each client TCP socket gets its own QUIC stream over one shared authenticated connection. Runs: direct loopback, and forced single-relay paths (Datum San Jose, Ashburn, Dallas), discovery off.

**What happened.**
- Direct, San Jose and Ashburn passed everything: SCRAM with channel binding and wrong-password rejection, TLS with wrong-hostname rejection, `COPY` in and out with byte comparison (16,384 rows, 16,880,794 bytes), dump/restore, cancellation (SQLSTATE 57014, on a separate stream), and a killed connector mid-PgBouncer-transaction (rolled back, next query got a fresh backend).
- Dallas reached the relay and passed auth/SCRAM/TLS, but COPY input timed out in one run and COPY output in another; a third run timed out registering at the relay. Coverage there stops.
- After pooling work, the full-size direct suite passed again (35 Rust tests).

**Limits.** No path switching, production concurrency or cgroup enforcement. The killed transaction never sent COMMIT, so a lost COMMIT reply is not covered here (see 4). The Datum Connect CLI was only inspected: its preview build uses its own HTTP CONNECT framing and has no raw-ALPN option, so no Datum Connect traffic was tried.

## 2. Relay selection and custom relays

**What we did.** The helper takes `--relay-urls`: `direct` (loopback QUIC), 1 to 8 custom URLs (replace the map, relay-only), or `default` (the pinned library's production map, relay-only). Default or multi-URL forwarders need `--remote-relay`, the server's home relay, from a trusted `server_ready` record. Limits: 8 entries, 2048 bytes each, 16,391 bytes total; empty entries, whitespace, credentials, fragments, non-HTTP(S) and duplicates are rejected. We ran 32 Rust tests, plus a PostgreSQL fixture (setting -> supervisor -> helper) with two unreachable local relay URLs.

**What happened.** 32 tests passed. The fixture showed both configured relays and no public ones in the map, a trailing empty entry failed before startup, and no `server_ready` appeared for unreachable relays. In the default-relay runs the selected path was one region (`usw1-1`) of the four-member map; each region was not shown separately.

**Limits.** Configuration handling only. Map membership restricts a hint; it does not authenticate or freshen it. A stale hint can fail and a running forwarder keeps its initial hint.

**Default-relay COPY gap.** The default-relay protocol run with the full fixture failed the 120 s COPY FROM deadline after about 14.3 MB (13,824 tuples). A 1,024-row run passed standalone and supervised. Full-size default-relay throughput stayed unresolved; it is not a benchmark.

## 3. Mixed direct and relay paths

**What we did.** Opt-in `mixed:` mode keeps a relay in the map but also binds a UDP socket for direct paths. Two local network namespaces were joined by a mapped UDP port; a forced relay-only connection was the control. The helper logs the selected path and RTT once a second.

**What happened.** 34 Rust tests passed, then a direct path across namespaces and the SQL checks (verified identity, TLS, bad password, bad hostname and plaintext rejected, backend source `127.0.0.2`). A CNI bridge failed first (the VM lacks an iptables extension), so user-mode networking was used. With pooling integrated, 35 tests and the mixed suite passed again.

**Limits.** This shows non-loopback IP transport works. It does not show NAT hole punching or a direct-to-relay fallback (both recorded as not tested). Mixed mode still needs relay registration at startup, so an unreachable relay blocks startup even if a direct route exists. Home, corporate/symmetric NAT and mobile trials were not done.

## 4. Deterministic faults: lost replies and relay egress loss

**What we did.** A test-only opaque TCP gate between psql and the forwarder can hold, sever or reject traffic. (a) Sever before COMMIT. (b) Send COMMIT, then sever with the reply withheld. Separately, one client forwarder's egress to its relay (San Jose) was cut during an idle transaction and during `COPY FROM STDIN` (1,024 rows): sockets closed, new ones refused with 503. Inserts went into a table with no uniqueness constraint so duplicates would show.

**What happened.**
- Before COMMIT: client error, backend gone, zero rows, one INSERT logged.
- Committed, reply withheld: client exited non-zero, yet exactly one committed row, one INSERT, one COMMIT. The forwarder never replayed SQL, and a dropped connection cannot be read as a rollback.
- Relay egress loss: client failed, backend vanished, transaction and COPY rolled back; a fresh connection worked after restore. Original sessions were not resumed.
- A smaller COPY probe (16,512 bytes) never reached the progress assertion and was discarded: PostgreSQL only updates its tuple count when an insert batch flushes.

**Limits.** Standalone mode only. This is loss of one client's relay path, not a relay-service outage or failover. No application retry exists.

## 5. Relay failover with a blocked home relay

**What we did.** Server and client used a two-region Datum map. A gate (needed here because of the CONNECT proxy) blocked the server's current home relay and rejected reconnects while the other region stayed up. Bounds set beforehand: fresh SQL with the old hint within 60 s; an explicit restart with a fresh trusted hint within 35 s.

**What happened.** The active session died cleanly within about 13 s (`SSL error: unexpected eof while reading`), rolled back, no replay. No fresh old-hint SQL succeeded within 60 s, so automatic recovery failed. After restarting server and client with the same endpoint key and the new `server_ready` hint, SQL worked through the other region in 4.3 s.

**What it means.** Operator recovery works; automatic recovery did not. The helper then had no hint watcher, so we could not tell whether Iroh moved home internally. Simultaneous multi-home registration was not shown. One outage, one helper build.

## 6. Live relay hints with signed rotation

**What we did.** A later helper emits `endpoint_home_observed`. We blocked the server's relay route and waited up to 60 s for a new home for the same endpoint identity. An operator then signed and published a generation-2 address manifest (verified HTTPS, about 30 s fetch cadence) and fresh SQL had to succeed within another 60 s. Run on the Datum map and on the pinned public default map.

**What happened.** Both passed; the first recovery probe timed out and the next succeeded in each run.

| Run | Home change | Publish to fresh SQL |
| --- | --- | --- |
| Datum | 14.2 s | 13.1 s |
| Public default | 17.9 s | 13.0 s |
| Datum, updated dependency | 18.6 s | 13.1 s |
| Public default, updated dependency | 16.2 s | 12.8 s |

Old transactions exited with an error and rolled back (0 rows, 1 INSERT, 0 COMMIT); no restart, replay or guessed hint was used. Three fixture mistakes came first (a 600 s manifest rejected as too long; a CA certificate used as the HTTPS leaf, twice) and were fixed without changing the bounds. A separate direct-mode rotation test also refused the old pin, a removed key, wrong hostnames and an untrusted CA, and refused an expired cache while accepting a verified one during an outage.

**Limits.** Publishing was an operator action, not automatic signing. Replacing a signed address closes old pooled sibling sessions. Not covered: unattended failover, session migration, full-size public COPY, real NAT.

## 7. File-descriptor exhaustion

**What we did.** One helper at a time (server, then forwarder) ran with `RLIMIT_NOFILE=32`. Native clients opened sessions until the first failure (max 40), and a real OS error 24 was required.

**What happened.**
- Server: 21 sessions, 32 descriptors; the next attempt was rejected in 0.6 s. After release it dropped to 11 and fresh SQL worked, no restart.
- Forwarder: 19 sessions, then the accept loop exited on error 24, all tunnels dropped, and new connections got `Connection refused` until it was restarted.

```
accepted = listener.accept() => accepted?   // error leaves the forward loop
```

**Limits.** Low-limit direct loopback only; not a flood or memory test.

## 8. Forwarder accept recovery (fix)

**What we did.** The forwarder now keeps its listener and tunnels on transient accept errors (EMFILE, ENFILE, ENOBUFS, ENOMEM, interrupted, would-block, aborted, reset), retrying with backoff from 50 ms up to 1 s; other errors still propagate. Same low-limit test, plus Rust tests of the backoff schedule.

**What happened.** The same process stayed up at 32 descriptors; an existing tunnel kept working, 19 accepts failed during the outage, and fresh SQL worked after release without a restart. SIGTERM during an outage ended the process in 0.66 s.

**Limits.** Setup timeout and admission start only after accept, so a client stuck in the kernel backlog is bounded only by its own connect deadline. Graceful bridge cleanup on shutdown is untested.

## 9. Memory pressure (not run)

**What we did.** Tried to set up a per-helper memory ceiling. The environment had no writable, delegated cgroup-v2 parent with the memory controller enabled, so the probe exited "unsupported" (exit 77) and nothing was started.

**What happened.** Nothing: no memory failure or recovery was observed, and no ceiling was chosen or measured. Earlier descriptor and slow-reader checks must not be called memory tests.

**What it means.** A written plan exists but has never run: eight sessions, at most 8 MiB each (64 MiB total), a ceiling of max(32 MiB, 1.25 times the measured small-load peak) and no more than 128 MiB, and strict rules for what counts as an OOM (an admission rejection or `podman --memory` alone does not). It needs a host with delegated cgroups.

## Resource limits baseline

**What we did.** Bounded-admission tests with defaults of 64 connections per process, a 10 s setup deadline and 256 KiB QUIC windows (one incoming bidirectional stream), using one application slot.

**What happened.** Nine invalid settings were rejected before the key was created or a socket opened. Overload and slow-reader checks passed in direct and relay modes; rejections took under 2 ms.

**Limits.** The cap is global per process, with no per-peer fairness: one peer or a stalled setup can use all slots. A cancel request takes an ordinary slot, so cancellation was only shown with spare capacity. QUIC windows are not a memory bound, and the descriptor/RSS snapshots are not peaks, leak proofs or exhaustion tests. The container had no per-container cgroup enforcement.
