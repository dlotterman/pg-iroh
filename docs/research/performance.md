# Performance research

[Research archive](README.md)

We measured COPY throughput, QUIC flow-control windows, connection reuse and sustained load. The main open finding: a full-size COPY (16,384 rows, 16,880,794 bytes) through the public default relays hits the 120-second deadline in every run, while direct and Datum-relay controls finish in seconds, and we never established why.

These are single-run results on shared machines, taken during development. They are not benchmarks or acceptance results.

## Full COPY over the public default relay

**What we did.** Ran the fixed COPY fixture through disposable PostgreSQL 18 with verified TLS and SCRAM, in three modes: direct loopback, the public default relays, and the Datum relay (San Jose). Each COPY had a 120-second deadline. An outside observer sampled `pg_stat_progress_copy` every few seconds. Times include process start, auth, TLS and teardown, so they are not QUIC RTT. The original helper printed no RTT, window or byte statistics.

**What happened.**

| Mode | COPY FROM | COPY TO |
| --- | ---: | ---: |
| Direct loopback | 3.3 s | 3.6 s |
| Datum San Jose | 16.4 s | 15.7 s |
| Public default | timeout at 120 s | not reached |

The default run made progress, but slowly. In the quiet repeat only 6 of 26 observer calls returned (the rest timed out); the last good sample was about 9.2 MB (8,896 tuples) at 80 s, with the session waiting on `ClientRead`. A repeat on another region got 13.9 MB (13,504 tuples) by about 119 s, and 30 of 35 observer calls worked. A first attempt was spoiled by other builds running on the machine and gave no usable data.

We then wrote a separate diagnostic that runs FROM and TO in independent labs, observer off, and uses a newer helper that reports the selected relay URL. Results: direct 1.2 s / 1.2 s, Datum about 3.9 s / 4.0 s, public default FROM timed out on one region and TO timed out on another.

**What it means / limits.** The public-relay failure reproduces, on the old and newer helper, with and without the observer. Iroh's docs say the public relays are rate limited with unpublished limits, but a passing direct or Datum control does not show throttling caused our timeouts. The public map picked different regions on different runs, so none of these are matched-route comparisons. Observer-on versus observer-off pairs were not run.

## Relay warning capture

**What we did.** Added an off-by-default build feature that surfaces only Iroh's own relay-module WARN/ERROR events (no payload, no other logs, and `RUST_LOG` cannot widen it). Ran one public-default transfer in each direction, once.

**What happened.** Both transfers again hit 120 s. The relay client logged a `RateLimited` status once in each run (upload on one region, download on another), inside that run's time window and from the relay we had selected.

**What it means / limits.** The relay told us it was rate limiting in these two runs. That does not give the limit, show it was the only cause, or say how long it lasted. Flow control or proxy effects are not ruled out. We did not rerun to chase a different result. No warning would have been inconclusive, not proof of no throttling.

## Flow-control windows and simulated RTT

**What we did.** Put a UDP delay proxy (0, 10 or 40 ms one-way, nominal RTT 0/20/80 ms) between forwarder and server, and ran the full COPY both ways at stream and connection windows of 256 KiB (the default), 1 MiB and 4 MiB. One trial per cell. A preload shim kept the forwarder on the proxy path, and runs where the real server path leaked through were treated as failed controls. We also recorded peak helper memory.

**What happened.** All nine cases passed both directions. Peak helper memory stayed at about 26 to 31 MB.

| Window | Nominal RTT | Measured RTT (median) | FROM | TO |
| --- | --- | --- | ---: | ---: |
| 256 KiB | 0 ms | 2.5 ms | 3.9 s | 2.2 s |
| 256 KiB | 20 ms | 37.5 ms | 2.7 s | 3.2 s |
| 256 KiB | 80 ms | 189 ms | 16.9 s | 8.8 s |
| 1 MiB | 80 ms | 84 ms | 6.1 s | 6.7 s |
| 4 MiB | 80 ms | 102 ms | 6.6 s | 5.9 s |

The other cells ran 1.6 to 5.7 s; one 4 MiB, 0 ms FROM took 5.7 s, so timings are noisy. Measured RTT did not track nominal closely. We also rechecked the public-default COPY on yet another region: FROM failed at 120 s again.

Separately, window settings propagate through PostgreSQL settings (1 MiB / 2 MiB / 3 MiB values reported back, 4095 and 16,777,217 rejected). Later functional runs on merged code (Rust tests, clippy, PG18 install, direct COPY both ways, cancel, PgBouncer, a window larger than aggregate credit blocking readiness) passed, and a slow-reader memory test passed at all three window sizes.

**What it means / limits.** A larger window helped at high RTT, but with one trial per cell and noisy RTT this is only a tendency. Defaults stay at 256 KiB. Window tuning does not explain or fix the public-relay timeout. The slow-reader test is not a maximum-concurrency memory bound. The functional runs added no timing results.

## Connection reuse

**What we did.** The forwarder now keeps one authenticated connection to its peer and opens a new stream per local session. A failed stream open is not retried and SQL is never replayed. We timed 100 `psql -c 'select 1'` sessions before and after, per path. A direct test also covered four simultaneous first requests sharing one connection, sibling streams, transport loss (only later sessions reconnect), source remapping and peer removal.

**What happened.**

| Path | Before p50 / p99 (ms) | Pooled p50 / p99 (ms) |
| --- | --- | --- |
| Direct | 201 / 390 | 194 / 391 |
| Public default | 896 / 1798 | 667 / 1297 |
| Datum | 1441 / 1899 | 1297 / 1401 |

Before, each forwarder logged 107 connections; pooled, one. Early relay attempts hit the harness time limit and were rerun with a longer one.

**What it means / limits.** The gain is nil on direct and modest on relays. Timings were taken under machine contention (other builds and fixtures running), are not isolated handshake costs, and prove no causal link to pooling. No defaults were tuned.

## Sustained-load and fault runs

**What we did.** Built a runner: pgbench `SELECT 1` windows with RSS and file-descriptor sampling, a storm of 72 slow or stalled sockets, a helper kill, a COMMIT-ambiguity check, a slow-reader test, a PostgreSQL restart, and (Datum only) 5/15/60-second relay blackholes. Thresholds were declared first: p95 under 1 s, p99 under 2 s, zero errors, recovery within 20 to 35 s.

**What happened.**
- Early direct run, 6 s at 100 TPS: 576 transactions, no errors, p99 59 ms; helper recovery 2.8 s, PostgreSQL restart recovery 8.4 s.
- Later direct run: 599 transactions, no errors, p99 48 ms; whole suite passed in 72 s; helper recovery 2.4 s, restart recovery 4.2 s.
- Datum at 100 TPS **failed** the latency threshold: 244 transactions, p95 3.2 s, p99 3.3 s. The run stopped there.
- We lowered Datum to 10 TPS and reran, as a different workload. It passed: p99 197 ms. Relay cuts lasted 6.7/18.9/65.1 s (requested 5/15/60) with recovery 1.4 to 1.5 s; helper recovery 3.8 s, PostgreSQL restart recovery 20.7 s.
- A first slow-reader attempt failed its precondition (a single 8 MiB value never produced backpressure), so it became many small rows.
- A separate probe killed the server helper: the supervisor replaced it, seven fresh sessions succeeded, and one session took 2.5 s across the gap. The exact outage length was not measured, and the first version of the probe failed on a bad assertion before being fixed.
- A 24-hour direct run (100 TPS) and then a 24-hour Datum run (10 TPS) were started. Only the first direct window is recorded (2,956 transactions, no errors, p99 82 ms). No completed result exists, so no 24-hour claim.

**What it means / limits.** Short bounded runs only: no leak analysis, no fairness test, no compound faults under load. Everything ran in one shared container, whose resource caps were not enforced. The 10 TPS Datum pass does not replace the 100 TPS failure. Latencies include harness overhead and shared-machine noise. Resource samples are sparse and can miss spikes.

## Still open

The public-relay COPY timeout is unexplained. RTT and wire-byte telemetry on the original helper, observer-on versus off comparisons, a completed long soak and compound-fault runs were not done.
