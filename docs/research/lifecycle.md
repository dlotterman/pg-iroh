# Lifecycle and configuration

We tested whether the Iroh transport can run as a helper process supervised by a small PostgreSQL background worker, so a helper crash leaves ordinary sessions alone. It does, and a worker crash still sends the cluster through recovery. The later tests (helper replacement, configuration, wait events, status ordering, repeated failures) all passed in bounded, single-host runs, and none of them is a long soak, a public-relay test or a multi-host test.

Everything ran on Linux amd64 with PostgreSQL 18 (except the wait-event test, which also used 16 and 17), Debian bookworm, in disposable offline containers.

## Design being tested

Preload a small C background worker. It forks and execs a separate Rust helper that runs Iroh in its own process. The client connects to a local TCP listener, and each client connection becomes one Iroh stream. The server checks the peer's Iroh ID against an allowlist before dialing PostgreSQL on loopback, from a dedicated source address that a `pg_hba.conf` rule can match. PostgreSQL keeps its own TLS and SCRAM. The alternative was running Iroh inside the worker. Modern PostgreSQL requires shared-memory access for background workers, so an abnormal exit there can crash the cluster. The worker is the only part still in that crash domain.

## Process-boundary experiment (dummy helper)

**What we did.** A C probe worker either waited on its latch (embedded) or exec'd `/bin/sleep infinity` as a stand-in helper (supervisor mode). We killed, signalled and restarted things around an open SQL session in both modes.

**What happened.**
- Killing the helper: the worker and the SQL session survived and a new helper started.
- A handled worker `FATAL` (SIGUSR2): the session survived and PostgreSQL replaced the worker.
- SIGKILL on the worker: the session was disconnected and the cluster went through recovery. The committed row survived, and in supervisor mode the old helper stopped.
- SIGTERM stopped the worker cleanly. Container restart and fast shutdown exited 0.
- TCP login with the right password worked and a wrong one failed.

**What it means / limits.** This shows the crash boundary only. A sleeping child does not model Iroh threads, sockets or draining. A dead helper can linger briefly as a zombie after supervisor death (we checked it was not running), and container shutdown can hide bugs a host install would show. Immediate shutdown, direct postmaster death, reload and resource exhaustion were not tested. The guest reported no cgroup, so memory and process limits were not enforced.

## Supervised transport (real Iroh helper)

**What we did.** Swapped in the real transport and ran the protocol suite over direct loopback and a forced Datum relay: peer rejection before backend dial, SCRAM, verified TLS, COPY both ways, dump/restore, cancellation, PgBouncer disruption, helper SIGKILL, supervisor SIGKILL, PostgreSQL restart and bad helper executables.

**What happened.** Both runs passed, with 13 selected Iroh paths recorded per baseline. After the helper was killed, an unrelated direct session survived, new tunnel connections recovered, and an interrupted transaction rolled back without any replay. After a PostgreSQL restart the same endpoint identity authenticated again on the expected path. Missing, immediately exiting and set-ID helpers were retried with backoff (1, 2, 4, 8, 16, then 30 s, reset after 60 s alive) while SQL stayed available. Measured gaps were about 1.0/2.0/4.0 s for a missing file and 1.2/2.2/4.2 s for a helper that exits at once. A launch with an unsupported version string was rejected.

Launch rules: the helper must be a regular file owned by root or postgres, not group- or other-writable, with no set-ID bits or file capabilities (a credential change clears the parent-death signal). The key file must be absolute, private and postgres-owned. The worker closes inherited descriptors, redirects stdin and uses `PR_SET_PDEATHSIG`. These checks are not atomic and are not a privilege boundary against the postgres account.

An early run failed an exactly-one-backend-dial assertion because a log snapshot raced; we fixed the snapshot timing and kept the exact-count check.

**What it means / limits.** Dallas relay and `datumctl` Connect interoperability were not covered. No production resource bounds, graceful transaction draining or ambiguous-COMMIT handling. The first build ran out of space in a small container store, which was an environment problem and not a transport failure.

## Status events

**What we did.** Added lifecycle logging to the supervisor. It writes `child_forked`, `helper_entered`, `endpoint_ready`, `status_unavailable` and `helper_exit` lines with a generation number and PID, replacing a misleading "helper started" line. The helper reports entry and ready as single bytes over a private datagram socket (`--status-fd 3`).

**What it means / limits.** Delivery is best effort, and a lost message leaves readiness unknown. `endpoint_ready` means initial setup finished, not that SQL or the relay is healthy, and relay loss afterwards is not tracked. PIDs can be reused, so correlate by generation. This is a protocol for a trusted installed helper, not authentication of arbitrary executables.

## Helper-only upgrade and rollback

**What we did.** In a fresh isolated cluster, replaced the helper binary by atomic rename with a compatible test build (0.1.1-test), then with an old v2 helper, then put the original back and restarted the worker with SIGINT.

**What happened.** The postmaster, worker and an open local SQL backend (with its temp table) survived every phase. Fresh tunnel queries worked after the upgrade and after rollback. Old tunnel clients failed after about 10.2 s, the normal 10-second QUIC idle timeout, so detection is bounded but not instant. The v2 helper rejected the current launch arguments, exited 1 and never became ready. The supervisor retried with backoff, and restoring the file recovered service.

**What it means / limits.** Compatible helper only, loopback only, no release claimed. Only part of the peer-source and relay suites was rerun after a small log-parsing change.

## Configuration settings (PG18)

**What we did.** Checked the postmaster-start settings on PG18: default-off, preload typos, path and socket bounds, dedicated-source settings, ms/s/min units, `pg_settings`, `SHOW`, and the helper's `effective_config` log.

**What happened.** Everything matched, including effective values of 2000, 60000, 4321, 21000 and 777 ms. A relative path, malformed values and out-of-range values were rejected. Two harness failures came first: the cached images had no Python, and one check expected a generic error where PG18 gives a more specific reserved-prefix one.

**What it means / limits.** URL validation and cross-setting checks are left to the helper at startup. This run did not test reload, transport or relay behavior.

## Configuration and dependency integration

**What we did.** Rebuilt current source (Iroh 1.4.2) in a multistage image and ran public-relay, Datum-relay and direct demos: SQL write and read, wrong password, restart, and metadata `DROP` behavior. Also checked 30 invalid numeric settings, rejection of the old helper's launch arguments, and package install and uninstall.

**What happened.** All passed. Selected paths matched the mode before and after restart, the endpoint identity and data survived restart, and a wrong password was rejected. A reload left `SHOW` at the effective value with `pending_restart=true`. The default two-job build was killed by the OOM killer while compiling a netlink crate (about 2.5 GiB RAM, no swap), so a one-job build option was added.

**What it means / limits.** These are small SQL demos, not full-size COPY tests. The earlier full protocol record was tied to Iroh 1.4.1 and was not rerun.

## Supervisor wait event

**What we did.** Gave the supervisor a named wait event and compiled the module against native headers for PG16.16, PG17.12 and PG18.7. In throwaway clusters a test-only probe read the live supervisor's wait field, after helper death and its retry log, then checked replacement readiness and that worker and child processes were gone after shutdown.

**What happened.** All three majors built with no warnings and showed the expected name: `Extension` on PG16 (no custom wait events) and `PgIrohSupervisorMain` on PG17 and 18. PG17 and 18 each registered one matching `pg_wait_events` entry. The worker has no `pg_stat_activity` row, as intended. The first inspector used `BackendPidGetProc`, which cannot see a shared-memory-only worker, so the PG16 check failed. We fixed the test probe with a bounded process-slot scan, and no production code changed.

**What it means / limits.** The name covers the main-loop latch sleep, including retry intervals. It does not tell you whether the network is ready. The helper was a synthetic status producer, so this is not Iroh, package, release or PG15/19 coverage.

## Generation ordering

**What we did.** Ran an installed PG18 supervisor with a synthetic status producer and a read-only SQL monitoring query, for eight helper replacement cycles. Each cycle stopped the supervisor, had the new child send a ready message with a poisoned counter (`999999`, sequence 100), killed the child, then resumed the supervisor. The queued packet was under one second old, inside the three-second freshness bound. The fixture then required SQL to show no generation, no ready state and no poisoned counter, no endpoint-ready log for the dead child, and no invalid-status log that could hide the real check. The next child sent sequence 1 and had to show fresh statistics under a new generation.

**What happened.** All eight cycles passed in about 17 s, with nine distinct healthy generations. The same SQL backend and supervisor stayed up, and the supervisor's descriptor count was exactly 7 at each boundary. Queued samples were 16 to 20 ms old when released. The existing stats test passed. The first run of the existing lifecycle test failed because our setup left an old helper in the image, which rejected a newer flag. That failure is a setup mistake. Fixing the setup, with a helper from the same artifact, made it pass. A deadline oracle rejects a late success.

**What it means / limits.** A packet from a dead child cannot publish state after replacement. Polling cannot rule out every instantaneous transient, so the log check backs it up. The producer is synthetic, with no Iroh transport, relay or sustained load.

## Bounded lifecycle churn

**What we did.** Combined repeated failures with a live sibling, so a successful reconnect could not hide a leaked resource. The write-up first maps each owner to its terminal paths: pending handshake, authenticated connection, backend setup, active stream, pooled outgoing connection, task trees, and helper/supervisor. Then three tests ran, all on direct paths. The Rust regressions use native Iroh and loopback TCP. The SQL fixture used PG18 with real backends.

- Rust, 32 remove/re-add cycles with no yield between them: an old registered setup must never dial after the same identity becomes valid again, and the retained peer is never invalidated.
- Rust, 24 cycles of first-stream timeout, FIN, RESET/STOP and rapid remove/re-add with one retained bridge. Only two global connection and stream slots exist, so leaked permits would show up as failure.
- SQL, 12 rounds. Each rejected a bad SCRAM password, started a transaction on A, and every third round tried a malformed replacement policy. A was then retired by remove/re-add or source remap. We required A's backend to disappear and roll back, fresh verified-TLS SQL to work, and descriptor counts to stay flat. B kept the same backend PID, transaction ID and temp-table contents, and committed at the end.

**What happened.** All passed. The 51-test Rust suite, Clippy with warnings denied and formatting passed. In SQL, the worst publication-to-backend-absence time was 0.179 s against a 5 s bound, and the whole fixture took 63 s against 600. Server, A and B descriptor counts returned to exactly 12/12/13 after every round, and PIDs and start times never changed. The final owned backend count was zero and no marker rows survived. Four bad replacement policies were retained and 12 bad passwords refused. RSS was recorded but not read as proof of no leak.

The first SQL attempt failed and is not a pass. Separate container exec launches for the two policy publications used up the five-second window before the backend check, so it says nothing about retirement latency. The fix used an already-open control shell, started the timer before publication, kept the 5 s bound and rejected late observations. An intermediate pass (0.193 s worst) was kept, then the final fixture added an overall completion check and repeated the same twelve rounds. No production change was needed.

**What it means / limits.** Bounded cycles, not a leak soak. Descriptor counts are OS-level, not a count of every Tokio or Iroh task. TCP teardown stops a backend only through the client-connection check (set to 200 ms here); it is not a PostgreSQL CancelRequest. Policy publications wait for acknowledgement but not for old backend cleanup. No simultaneous file publications, helper restarts, cancellation reserve, memory pressure, public relay, NAT, HA or managed-provider claim.

## Fast shutdown during a tunneled COPY

**What we did.** The installed direct smoke ran on PostgreSQL 18 on Linux with one idle TLS session and one transaction in `COPY FROM STDIN`. The fixture observed both backends through a local control connection before requesting fast shutdown and kept the forwarder alive until both clients exited.

**What happened.** The initial five-second wait expired. We then measured each client from the return of the stop command, polling both processes every 10 ms. Each row below covers two fresh clusters with the same settings applied to the server and forwarder.

| QUIC idle (s) | Stream drain (s) | COPY client exit (s) | Idle client exit (s) |
| ---: | ---: | ---: | ---: |
| 10 | 10 | 10.003–10.009 | 10.003–10.009 |
| 4 | 10 | 4.011 both runs | 4.011 both runs |
| 16 | 10 | 16.006–16.008 | 16.006–16.008 |
| 10 | 3 | 10.005–10.010 | 10.005–10.010 |
| 10 | 18 | 10.003–10.005 | 10.003–10.005 |

Both clients exited within the same polling interval in every run. All ten restarts preserved only the previously committed row.

**What it means / limits.** Client-visible disconnect followed the QUIC idle timeout across this direct-path fast shutdown. Changing the stream drain timeout alone had no observable effect. The cause was the helper: it took `SIGTERM` with the default action and exited without sending QUIC `CONNECTION_CLOSE`, so each forwarder noticed only when its idle timer fired (#13). The experiment used one forwarder and matched endpoint settings. Relay paths, asymmetric settings, smart shutdown, and a lost commit acknowledgement remain untested.

To reproduce inside the installed PG18 smoke environment, run `python3 test/package/direct.py` for the default and pass `--idle-ms` or `--drain-ms` for each override. The fixture writes both client times to `test-results/package-direct/results.json` and uses a shared 60-second observation deadline.

## Closing connections on SIGTERM

**What we did.** The helper now handles `SIGTERM` in its server modes. It stops accepting, aborts its tunnel tasks and closes the endpoint within one second, then exits 0. We reran the installed PG18 direct smoke with default timeouts, which now fails if either client takes 3 seconds or more to notice the stop.

**What happened.** In one run, both the COPY client and the idle client exited within the first 10 ms polling interval after the stop command returned. Previously they took about 10 seconds. Both helper stops logged `shutdown signal=terminate` and `exit_code=0`, and neither reached the one-second close limit. The interrupted transaction still rolled back.

**What it means / limits.** Peers now learn of a planned stop from the server rather than from their idle timer. This covers stops through `SIGTERM` only. A crash, `SIGKILL` or host loss still leaves peers waiting for the idle timeout. Relay paths were not rerun.

## Open items

- Relay fallback and failure, half-closes and a lost `COMMIT` response need coverage. Never replay SQL on a replacement session.
- Peer and stream limits, key rotation and revocation, and cloned endpoint keys are untested here. A clone presents the same endpoint ID, so an allowlist alone cannot tell the holders apart.
- Linux process APIs, libc and architecture compatibility, package upgrades and identity lifecycle must be validated separately. Splitting out the helper does not by itself give portability or privilege isolation.
