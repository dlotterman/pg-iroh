# Supervisor behavior across PostgreSQL 15 to 19

[Research notes](README.md)

The supervisor's status IPC, helper reaping and wait events behaved as designed
on PostgreSQL 15.20, 16.16, 17.12, 18.7 and 19.0. This covers a synthetic
Python helper on Ubuntu 24.04 x86-64 with glibc. It does not cover the real
transport.

## What we did

We built each major from its upstream source archive, checked against the
published SHA256, and built the C module against it with one compiler job. Each
major ran sequentially in a disposable container with no network access and a
reaping PID 1 (`pg_ctl` daemonizes the postmaster, so a strict process-absence
check needs one). The driver is `test/matrix/supervisor.py`; the inputs are
prepared with `test/matrix/recover_supervisor.py`.

Each cell covered:

- 13 malformed status-IPC cases, sample expiry, a stopped worker, and SQL
  upgrade and privileges.
- Generation ordering: eight cycles of child death with queued ready and
  statistics messages, a sequence reset, the same SQL session, a fixed
  supervisor identity and descriptor count, and exact helper reaping.
- Wait events, read from the real `PGPROC` state: the generic `Extension` event
  on PostgreSQL 15 and 16, and the registered `PgIrohSupervisorMain` on 17 to 19.
  The supervisor never appears in `pg_stat_activity`.

## What happened

All five majors passed. Each cell took 45 to 49 seconds against a 600 second
bound, and the full run took about 4.5 minutes. Every container was confirmed
absent afterwards. An earlier version of the fixture failed cleanup on orphaned
zombie postmasters under a sleeping PID 1; we fixed the fixture rather than
exempting zombies.

## What it means / limits

This qualifies status IPC and supervisor behavior for the listed versions on one
platform. It does not qualify the real helper transport, musl, FreeBSD,
`pg_upgrade`, live helper replacement, or release signing. PostgreSQL binaries
were built at `-O0` for speed, and dependency versions come from the Ubuntu
archive of the day, so this is not a reproducible-build attestation.
