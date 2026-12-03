# Peer source policy

The helper verifies Iroh endpoint identity, then selects a source address from one
validated policy snapshot before binding a backend TCP socket. Atomically replace
the policy file, then call `SELECT pg_reload_conf()` to publish it without
restarting the worker/helper. Standalone `serve-file` accepts the same file and
reloads on SIGHUP.

Existing `serve ... ALLOWED_ID ...` is explicitly fixed-ID mode: SIGHUP is reported
and ignored; use `serve-file` for a reloadable standalone policy.

A UTF-8 policy contains one endpoint ID per nonblank line, optionally followed by
an explicit IPv4 loopback address, separated by whitespace:

```text
<peer-A-endpoint-ID> 127.0.1.17
<peer-B-endpoint-ID> 127.0.1.18
<legacy-endpoint-ID>
```

Replace the placeholders with real endpoint IDs. Comments and extra fields are
invalid. Every repeated endpoint ID is an error, including identical entries.

Explicit addresses must be unique, within 127.0.0.0/8, not 127.0.0.1, and different
from the configured shared fallback. IPv6, hostnames and nonloopback sources are
invalid. Startup errors identify the line and reason; no partially parsed policy is
installed.

An empty policy admits nobody. There is no automatic allocation.

ID-only entries preserve `pg_iroh.backend_source` (or the existing helper source
argument), normally 127.0.0.2. Several ID-only peers intentionally share that
boundary. Explicit mappings cannot reuse it, even when no ID-only entry exists.

An unknown authenticated peer cannot dial the backend. A source bind error fails the
connection; it never retries with an unbound socket or shared fallback.

## HBA and migration

Provision distinct, non-owner least-privilege roles and databases using the
[SQL role template](../sql/agent-role-template.sql) and
[SQL access-control notes](research/security.md). Retain TLS verification and SCRAM; Iroh
admission does not grant PostgreSQL credentials or database privileges.

Place these rules **before any broader loopback allow/trust rule**:

```conf
hostssl db_a agent_a 127.0.1.17/32 scram-sha-256
hostssl db_b agent_b 127.0.1.18/32 scram-sha-256
host    all  all     127.0.1.17/32 reject
host    all  all     127.0.1.18/32 reject
# Keep only deliberately needed legacy combinations while ID-only peers remain:
hostssl db_a agent_a 127.0.0.2/32 scram-sha-256
host    all  all     127.0.0.2/32 reject
# Reviewed ordinary local administration rules follow.
```

Inventory existing 127.0.0.2 rules and PUBLIC/direct/inherited grants first. Install
narrow dedicated allows and explicit rejects before changing the policy; reload HBA
and inspect `pg_hba_file_rules` for errors/order. Reload the policy with mappings
and test each allowed login, both crossed roles and databases with correct
credentials, and non-TLS rejection.

Remove old shared allows once all ID-only peers have migrated; retain an explicit
127.0.0.2 reject. Cover each mapped address with a reject, or deliberately reserve
and reject an encompassing subnet. Do not allow another broad rule to catch
forbidden role/database combinations.

Changing a peer mapping revokes its existing sessions; unchanged mappings retain
existing sessions. HBA changes alone do not reauthenticate existing sessions.

`inet_client_addr()` and `pg_stat_activity.client_addr` report the mapped source.
Local processes can bind these addresses and spoof source attribution. This is HBA
policy selection within the host trust boundary; Iroh identity is verified by the
helper.

It is not standalone cryptographic proof inside PostgreSQL. SQL role timeouts remain
user-overridable cooperative defaults, not adversarial resource enforcement. Poolers
can collapse backend identities/sources; audit the SQL access-control notes for
PgBouncer caveats before using one.

## Reload and revocation contract

Write the complete replacement to a new file in the same protected directory, set
ownership to the PostgreSQL OS user (or root) and mode 0600/0644, then rename it
over the configured absolute path. Do not edit the live inode in place: a
syntactically valid partial file cannot be distinguished from an intended policy. An
empty file is a valid deny-all policy.

The file is limited to 64 KiB; symlinks, nonregular files, unsafe
ownership/group/world write permissions, invalid UTF-8, invalid entries and
duplicates reject the entire replacement. A missing or invalid replacement retains
the last valid snapshot and all its sessions. Failure logs include a bounded
reason/line and cumulative count, at most once per second.

Signals can coalesce; completion is reported by `policy_reload success`, not the
boolean result of `pg_reload_conf()` (which only reports signal delivery).

The worker signal handler only sets a flag and latch. Its main loop forwards SIGHUP
to its own helper; SIGINT still requests a full helper restart. The child keeps
SIGHUP blocked across fork/exec until the helper subscribes, preserving an early
reload as a pending signal.

A standalone launcher must wait for `server_ready` before sending signals. No
SQL/backend credentials or privileged termination API are used by the helper.

Publication, authenticated session registration and each backend connect poll share
one short mutex. An Iroh hook checks current policy, never holds strong network
references, and does not grant a backend permit. Registration captures an immutable
source.

Publication marks removed/remapped sessions cancelled before making the new policy
visible; their setup/bridge futures drop sockets, streams and transport when
cancellation runs. A cancelled connect cannot be polled again, even if the same peer
is later readmitted. No lock spans an await.

Registry entries exist only for authenticated quota-held connections and remove on
task exit; RAII admission state also removes zero-count peers. Pending handshakes
finish against current hook/registration policy and retain their independent
deadline.

Controlled acceptance requires backend release/transaction rollback within **5
seconds** of successful reload, including already established and in-flight
connections. This is a tested operational bound under the declared finite load, not
a real-time scheduler or arbitrarily stalled filesystem guarantee. Closing ordinary
networking sockets releases PostgreSQL backends; no SQL is replayed and transactions
are never transferred.

Retained peers keep their existing backend, transaction and worker/helper PIDs.
Removing a peer or changing its source cannot silently relabel live SQL. New
connections use the new mapping and fresh HBA.

Restart-only GUC values, policy path, fallback, relay selection and budgets keep
their existing postmaster context. Only contents of the configured policy reload.

## Validation commands

Build and install the helper and module before running the reload harness:

```sh
PODMAN=podman PG_IROH_TEST_IMAGE=localhost/pg-iroh-reload:HEAD \
 python3 test/transport/test_policy_reload.py --mode direct --output /tmp/reload-direct.json
```

Repeat with `--mode default` and `--mode datum`. The harness exercises live sessions, mapping changes, HBA, failed replacements and
reload races. Historical results are in the
[policy reload archive](research/security.md).
