# Direct-path UDP loss

[Research notes](README.md)

When UDP on the direct path is dropped in one direction, an established
pg-iroh session stalls and ends with an unexpected TLS EOF. A new connection
opened during the same loss succeeds over the relay. We reproduced this on a
local helper pair and again without PostgreSQL, using a minimal Iroh
request/reply program. This note records what we saw and what we did not prove.
No transport defaults or SQL replay behavior changed.

## What we saw in the field

A Python client behind a Linux NAT fixture connected to a FreeBSD 14.5 /
PostgreSQL 18.7 server. A firewall rule dropped only client-to-server UDP on the
direct port for about 38 seconds, leaving relay TCP open.

- The path stayed `direct` until the last sample, and SQL stalled and then
  returned an unexpected TLS EOF.
- `pg_iroh_stats()` kept reporting the endpoint open, fresh and relay-connected,
  while backend byte counters froze. Counters aggregate connections, so they
  show endpoint activity, not session progress.
- Logs had relative timestamps only, so the exact time from loss to error is
  unknown. This run does not show a ten-second failure.

## Local helper pair

**What we did.** Two current-source helpers ran in a disposable Linux container
with verified TLS, SCRAM and channel binding. We held a transaction open, then
dropped only `OUTPUT` UDP to the server's loopback port inside that container's
network namespace, with relay TCP intact. Each query was sent once and never
replayed. While the drop was in place, an independent helper tried a fresh SQL
connection.

**What happened.**

| Run | Active session | Fresh connection during loss |
| --- | --- | --- |
| Defaults (10 s idle, 1 s keepalive) | No result. `connection lost: timed out`, then TLS EOF about 26 s after the drop. Path stayed direct. | Succeeded over the relay in about 3 s |
| 30 s idle | No result by the 35 s observation bound. Path switched direct to relay about 31 s in, but the query still did not complete. | Succeeded over the relay in about 2.6 s |

The drop lasted 37 s in practice, longer than the 35 s we planned, because
counter capture and rule removal ran after the observation loop.

```text
client connection ended: connection lost: timed out
```

**What it means / limits.** This shows an established-path failure on a local
Linux pair. A selected relay path alone did not mean the session progressed, and
a longer idle timeout did not rescue it. It does not identify a safe pg-iroh fix,
and a single run per setting says nothing about timing variance.

## Without PostgreSQL

**What we did.** `transport/examples/native_request_reply.rs` authenticates two
generated Iroh identities and sends three request/reply frames over one
bidirectional stream. We ran it with no loss to confirm the baseline, then with
the same one-way drop. A second, independent endpoint sent one request through
the relay while the drop was in place. We repeated the loss run with the
original connection given a relay hint.

**What happened.**

- Baseline: all three replies matched, direct path, about 5 s including cleanup.
- Loss, no relay hint: the pending request timed out at about 22 s. The independent relay request completed in about 3.8 s.
- Loss, with relay hint: a relay path was established and validated at both ends,
  but direct stayed selected. The request timed out at about 25 s, and the server
  never logged receiving it. The relay request completed in about 3.6 s.

**What it means / limits.** The stall does not need PostgreSQL, the TCP bridge
or SQL setup logic. It does not show an upstream defect or the cause on the
original pair.

## Why the request stayed on the direct path

**What we did.** We joined the application events of the hinted run to the QUIC
trace by endpoint, connection and stream.

**What happened.** The request's 16 stream bytes were sent once, in data packet
15 on the direct path. The server's last received data packet on that path was
14. The client then fired 12 probe timeouts on the direct path. Those probe
packets carried `IMMEDIATE_ACK` but no `STREAM` frame. The relay path validated
at both ends before either idle timer fired. Acknowledgements kept arriving on
the direct path for the relay path's packets, but the final acknowledged range
for the direct path excluded packet 15.

**What it means.** Reading the pinned noq-proto 1.5.0 and Iroh 1.4.2 sources,
two behaviors could explain this. First, a probe timeout queues probes but does
not necessarily resend the pending stream range. Second, while a validated
primary path exists, a backup path does not carry ordinary unpinned streams.
This matches the upstream report in
[noq #516](https://github.com/n0-computer/noq/issues/516). We did not run an
experiment that changes only one of these behaviors, so the explanation is a
hypothesis. Related upstream work is in
[#769](https://github.com/n0-computer/noq/pull/769),
[#770](https://github.com/n0-computer/noq/pull/770) and
[#918](https://github.com/n0-computer/noq/pull/918).

Timer semantics from the same source review:

- Direct paths idle out after 15 s with a 5 s heartbeat. Relay paths get a 30 s
  override. The helper's own connection idle is 10 s.
- Path and connection idle timers use at least three probe timeouts, so the
  configured milliseconds alone do not predict expiry.
- The last open path cannot be abandoned locally. Expiry of a path does not by
  itself close the connection.
- Authenticated packets from the peer reset idle timers. A one-way drop leaves
  the reverse direction alive, so a two-way blackhole is not a valid substitute.
- The default path selector prefers an IP path over a relay backup. A connected
  relay actor does not mean a usable relay path on a given connection.

## Limits

- Linux containers on one host, one direction of loss, one run per setting. No
  real NAT, no Python or FreeBSD reproduction of the local runs.
- The Python binding in the field run (`iroh` 1.2.0) bundles Iroh 1.4.1 and noq
  1.4.0, not the 1.4.2 / 1.5.0 pair analyzed above. The deployed binaries were
  not hashed at the time.
- Negotiated remote idle time is not exposed by the helper.
- Raising timeouts, reconnecting an active transaction, or promising session
  migration would go beyond this evidence.

## Reproduce

The fixtures are `test/transport/test_udp_loss.py` (helper pair) and
`test/transport/native_loss.py` (native example). Read each header for
prerequisites, build the helper or example yourself, and use fresh identities.
Both need a Linux host with `iptables` and a container engine.
