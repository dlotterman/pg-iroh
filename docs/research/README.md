# Research notes

[Documentation](../README.md)

Short write-ups of the experiments we ran while building pg-iroh: what we did,
what happened, and what it means. Raw logs, result dumps, and run-by-run
bookkeeping were removed; the notes keep the setup, the outcome, and the limits.

Treat them as history. A note describes one run at one point in time, not
current qualification, and a proposal is not an implemented feature. For setup
and operation, use the [documentation](../README.md).

| Note | Covers |
| --- | --- |
| [Clients](clients.md) | Python bindings, PostgreSQL client behavior, cancellation, stream teardown |
| [Lifecycle](lifecycle.md) | Worker supervision, helper upgrades, wait events, generation ordering, churn |
| [Supervisor matrix](supervisor-matrix.md) | Status IPC, reaping and wait events on PostgreSQL 15 to 19 |
| [FreeBSD portability](lifecycle/freebsd-portability.md) | Helper lifetime guard and file ownership on FreeBSD |
| [Transport](transport.md) | Direct and relay paths, protocol tests, descriptor pressure, failure recovery |
| [UDP loss](udp-loss.md) | Direct-path blackhole reproduction, native reduction, timer semantics |
| [Performance](performance.md) | COPY throughput, flow control, connection reuse, sustained load |
| [Observability](observability.md) | Readiness, SQL statistics, byte counters, relay diagnostics |
| [Security](security.md) | Peer identity, SQL permissions, signed grants, policy reload, cancellation limits |
| [Discovery](discovery.md) | Signed endpoint selection, key rotation, physical replication |
| [Releases](releases.md) | PostgreSQL 15–19 matrix, major upgrade, artifact verification, rollback, dependencies |
| [Deployments](deployments.md) | A disposable cloud deployment and what it taught us |
| [Surveys](surveys.md) | Other PostgreSQL extensions and what pg-iroh can learn from them |

To repeat an experiment, start from the maintained scripts in `test/`,
`scripts/`, or `docs/examples/python/`, build your own artifacts, and use fresh
identities. When you record a new run, say what you tested, what happened, and
what you did not test.
