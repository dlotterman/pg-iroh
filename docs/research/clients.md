# Clients

We ran ordinary PostgreSQL clients (Python with the upstream Iroh bindings plus psycopg) against the pg-iroh helper, over direct loopback and over a public n0 relay. SQL, TLS, SCRAM, bound parameters, LISTEN/NOTIFY, cancellation and per-stream teardown all worked, but only in small single-host tests: the Python bindings cannot use an HTTP proxy, and nothing was tried across real hosts or networks.

Common setup: Python 3.11, `iroh` 1.2.0, psycopg and psycopg-binary 3.3.9 (libpq 18.6), PostgreSQL 18.7, Linux x86_64. Each run used a disposable PostgreSQL and helper with fresh keys and a fresh certificate. `pg_hba.conf` required `hostssl` plus SCRAM from a dedicated loopback source and rejected other TCP. The client kept `sslmode=verify-full` and `channel_binding=require`.

## Direct loopback smoke

**What we did.** Ran a small example (`query.py`: a local loopback socket bridged to one Iroh stream, with psycopg on top) against a helper in direct mode, with no relay.

**What happened.** The Iroh handshake and byte echo worked, and SCRAM succeeded with channel binding. PostgreSQL reported TLS 1.3 (`TLS_AES_256_GCM_SHA384`). `select repeat('x', 262144)` returned all 262,150 bytes, so results larger than the bridge's 64 KiB chunks are fine. A wrong password and a wrong certificate hostname were rejected by libpq. `sslmode=disable` was rejected by the example before it opened an endpoint.

**What it means / limits.** Direct loopback only. No remote hosts, reconnects, COPY, long sessions or other platforms.

## Public relay

**What we did.** Ran the same example with client and server in separate network namespaces on one machine, so traffic had to cross a real n0 production relay. The server helper had IP transports disabled, which made it relay-only.

**What happened.** SQL over TLS and SCRAM worked. Every path snapshot showed the relay (`is_relay=true`, `is_ip=false`), with RTTs of about 65 to 350 ms across runs. The 262 KB result came back intact. These failed as intended: wrong password, wrong hostname, a wrong server pin (fails in the Iroh connect step, before any SQL), and a relay hint that was unmapped, carried credentials, was malformed or used HTTP. `sslmode=disable`, `channel_binding=prefer` and a non-loopback direct IP were refused before the endpoint was bound. A direct-mode regression (`select 42`) still passed on an IP path.

**What it means / limits.** The Python bindings do not expose `proxy_url`, `proxy_from_env` or `clear_ip_transports`, and setting `HTTPS_PROXY` did nothing. The test hosts could only reach the internet through an HTTP CONNECT proxy, and an unmodified endpoint timed out waiting for a relay. So the fixture used a small test-only forwarder that tunnelled the encrypted relay connection through that proxy. It did not terminate TLS or change trust. It was scaffolding for that restricted network, and a normally connected client does not need it. Relay-only was enforced by the server's setup, not by the Python API, and path snapshots are samples, not proof of every packet's route. Not tested: multiple hosts, NAT traversal, failover, concurrent or long sessions, COPY. Relay hints can go stale after a restart.

## Cancellation

**What we did.** Started `pg_sleep(30)`, cancelled after one second, then reused the same connection. Ran direct and relay.

**What happened.** Both returned SQLSTATE 57014, and after rollback the same backend PID answered the next query. Exactly three backend connections were opened per mode: the normal query, the sleeping query and the CancelRequest. Recovery opened no fourth. In relay mode the query and the cancel both used the relay (RTT 64 to 83 ms).

**What it means / limits.** One successful cancel per mode. No fault-injected cancellation, stress or failover.

## Bound parameters and notifications

**What we did.** Extended the fixture with JSON positional or named parameters passed to ordinary `execute(sql, params)`, and a two-session LISTEN/NOTIFY check. Ran direct and relay against a helper that supports pooling.

**What happened.** Values containing quotes, semicolons, comment characters, Unicode, an integer, NULL and empty text round-tripped in both modes. The notification arrived with the exact channel, payload and sender PID, and the listener's original backend stayed usable. Cancellation and all the negative cases passed again. Six CLI misuse cases (scalar, null or malformed JSON, params with notify, and similar) exit with code 2 before any key or endpoint is touched.

**What it means / limits.** Each Python session still gets its own Iroh connection. This does not show several Python streams sharing one connection, native proxy support, or multi-host use. The cancellation evidence above used an earlier helper build, not the pooled one.

## Stream teardown (reset and stop)

**What we did.** Opened two SQL streams on one Iroh connection. Session A inserted an uncommitted row. Session B held its own open transaction. We cancelled A's bridge tasks, called `SendStream.reset(43)` and `RecvStream.stop(43)`, then closed B normally.

**What happened.** A's backend disappeared within five seconds and its row rolled back. B kept its backend PID and transaction ID, saw none of A's rows, and committed. Both streams were on the same connection, which stayed open. B's normal close used FIN; A's did not.

The first attempt exited 0 but logged an unretrieved `ENOTCONN` on socket shutdown, so we did not accept it. A review of the rerun then found two holes in the check: a pump failure could be hidden by the cancellation, and a slow observer could report "gone" after the 5-second limit and still pass. The final version checks every pump outcome and rejects late success, with four small no-network tests for those cases. The corrected direct and relay runs passed. The earlier passing results do not count for acceptance.

**What it means / limits.** This shows RESET plus STOP together versus a normal FIN. It does not isolate STOP alone, partial-write races or transparent reconnect. The fixture needs a disposable superuser to inspect backends.

## Application showcase

A short app (`app.py` with a local `bridge.py` adapter) ran a parameterized query over the relay fixture and printed `('Hello over Iroh', 'postgres')`. A wrong password, a wrong hostname and an out-of-map relay were rejected, and the earlier parameter, notify and cancel checks passed again. It is one query plus negatives, not a pool or a long-running workload.

## Secure native cancellation

Separately, psycopg's `cancel_safe()` was tried against the Rust helper's TCP listener (not the Python Iroh bridge), with verify-full and channel binding kept. During certificate rotation, native cancellation rejected an untrusted issuer and a wrong hostname while the query kept running. After the certificate was restored it produced 57014 and the original backend and its temp table recovered. Legacy fallback is not allowed. Details live in the security notes, and this does not cover the Python Iroh bridge.

## Operation deadline and owned connection discard

**What we did.** Added [deadline.py](../examples/python/deadline.py), using the
existing upstream Python bridge with an isolated owner process per operation.
Six no-network checks exercise delayed asyncio cancellation, a SIGTERM-resistant
owner, reaping before fresh success, no replay, error propagation and invalid budgets.

A disposable PostgreSQL 18.7 relay fixture then ran the exact worker entrypoint
with Python 3.11.2, Iroh 1.2.0, psycopg 3.3.9 and libpq 18.6 on Linux x86_64.
It used a retained helper from the earlier admission-limit work, not a newly
built current-main helper, and required verified TLS plus channel binding.

**What happened.** All six process checks passed; the timeout-and-fresh-success
check finished below its 1.5-second acceptance bound with a 0.3-second deadline
and two 0.1-second cleanup allowances. In the SQL smoke, a five-second slow-read
deadline returned after 5.013 seconds and the owner was confirmed reaped.

A new owner then completed `SELECT 1`; a separate division-by-zero operation
propagated SQLSTATE 22012 without retry. PostgreSQL logged exactly one execution
each of the slow read, the fresh probe and the failing statement. The disposable
containers and volumes were removed afterward.

**What it means / limits.** This validates the example's process ownership and
upstream API usage in one local disposable topology with a relay-only server.
The client namespace used the existing opaque relay proxy fixture because the
bindings lack a proxy API. It does not show recovery under UDP loss, multi-host
behavior, immediate remote-backend termination, or a general pool implementation.

The supervisor allows a separate cleanup budget, and process creation and OS
scheduling are not strict real-time bounded. A timeout leaves transaction outcome
unknown; no statement or COMMIT is automatically replayed. A new TCP session
through the pooled helper may reuse cached QUIC, so it is not proof of fresh
transport; use the existing relay-only configuration when avoiding direct paths.
