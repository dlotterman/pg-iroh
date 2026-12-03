# Helper replacement without restarting PostgreSQL

The supervisor can restart its exec helper under the same postmaster. This is a
disruptive maintenance operation: existing tunnels disconnect and their SQL
sessions/transactions end. Clients must reconnect and resolve uncertain commit
outcomes themselves; the transport does not replay SQL.

Unrelated local SQL backends survive. A remote forwarder can take its configured
QUIC idle timeout to detect a killed helper; replacement does not promise an
immediate client-side disconnect notification. Changes to the C module, preload
settings or postmaster GUCs still require a PostgreSQL restart.

```mermaid
sequenceDiagram
  participant A as Administrator
  participant W as Supervisor worker
  participant H as Current helper
  participant R as Replacement helper
  A->>W: SIGINT to verified worker PID
  W->>H: Stop helper
  H-->>W: exit; tunnels disconnect
  Note over W: Reap old helper
  W->>R: Start configured executable
```

The [architecture diagram](architecture.md) shows where SQL traffic flows
while the worker manages helper generations.

## Compatibility before replacement

Helper package version, supervisor launch contract, peer ALPN and SQL extension
version are independent. `pg_iroh_version()` reports the compiled C module version;
`pg_extension.extversion` reports SQL metadata. Neither identifies the helper.

`pg_iroh_ready()` reports initial endpoint readiness for the current generation, not
version agreement, current relay health or SQL/backend reachability.

For a helper-only replacement with the current module, validate all of these:

- `pg-iroh --version` advertises `launch=supervised-v3 alpn=pg-iroh/1`.
- The candidate accepts every flag sent by the installed supervisor, including
  admission limits, the optional private `--status-fd 3` S/R status extension and
  versioned statistics packets over the inherited status fd. A shared launch name alone is insufficient:
  older v3 implementations may lack newer flags. Test the actual combination.
- Peer ALPN, keys, peer policy format, backend source/HBA and configured limits
  remain compatible with the installed forwarders and deployment.
- The executable's provenance, hash, OS/architecture/libc and permissions have
  been checked. Retain the known-good executable and configuration.

The experimental `supervised-v1`/`v2` and lab ALPN are incompatible with this
module/peer contract. Do a coordinated, disconnecting supervisor/helper/forwarder
cutover for contract changes; a helper restart cannot update the loaded C module.
There is no automatic version negotiation or rollback.

Semantic version numbers alone do not establish compatibility.

## Administrator procedure

Use the configured absolute `pg_iroh.helper_path`. Keep that file and all parent
directories administrator-controlled; preserve required owner, mode and security
labels. Do not overwrite the live executable in place or run `make install` over it.

Stage a regular executable in the **same directory/filesystem**, then rename it
atomically. For example, with deployment-specific paths and a verified candidate:

```sh
helper=/usr/lib/postgresql/18/bin/pg-iroh
candidate=/secure/stage/pg-iroh
"$candidate" --version
sha256sum "$candidate"
cp --preserve=mode,ownership,timestamps "$helper" "$helper.rollback"
install -o root -g root -m 0755 "$candidate" "$helper.next"
"$helper.next" --version
sha256sum "$helper.next"
mv -T "$helper.next" "$helper"
```

Use the deployment's durability/fsync and package-management procedure if the
replacement must survive a host crash. The rename changes the next exec; the old
process continues running its old inode until the supervisor restarts it.

Find the `pg_iroh` background worker PID in the PostgreSQL startup/lifecycle logs.
Before signaling, verify its process title and that its parent is this cluster's
postmaster (for example through `/proc/PID/status` and `/proc/PID/cmdline`). Record
the postmaster PID/start time.

Signal **that worker**, using the PostgreSQL OS user or an administrator:

```sh
kill -INT "$verified_worker_pid"
```

The worker clears readiness, stops/reaps the old helper and execs the configured
path. The worker PID should remain unchanged. SIGHUP reloads peer policy; it does
not replace the helper.

Do not signal the postmaster or kill the worker: a worker crash can trigger
cluster-wide PostgreSQL recovery and disconnect local sessions.

Verify a new `child_forked` generation and `endpoint_ready` for the same generation
and child PID, plus the helper's `server_ready ... version=... launch=... alpn=...`
line. Read the actual running executable on Linux as an appropriately privileged
administrator:

```sh
/proc/VERIFIED_HELPER_PID/exe --version
sha256sum /proc/VERIFIED_HELPER_PID/exe
```

The version/hash at `helper_path` alone proves only what is installed. Older helpers
without the version field in `server_ready` require the running-executable check.
Correlate log lines to the new generation/PID; historical readiness is not proof of
a successful replacement.

Check `pg_iroh_ready()`, establish a fresh tunnel and execute SQL. Confirm the
original local backend PID and session state survive.

If startup fails, expect readiness false and bounded retry/backoff; examine the
launch/exit diagnostic. Atomically stage and rename the saved compatible binary back
to `helper_path`, signal the verified worker with SIGINT again, then repeat
generation, running-version/hash and fresh SQL checks. Rollback also disconnects any
active tunnels.

Do not change keys or policy during a helper-only rollback.

## Validation

The disposable PG18 harness exercises atomic replacement, running executable
identity, tunnel disconnection, fresh SQL, incompatible startup, rollback and local
backend survival:

```sh
python3 test/upgrade/check.py OLD_HELPER NEW_HELPER INCOMPATIBLE_HELPER OUTPUT_DIR
```

Inputs must be real executables with distinct OLD/NEW versions and hashes; each
must accept the installed supervisor's flags and current peer ALPN. Assertions must
be enabled.

Run only in an isolated disposable container. See [recorded validation](research/lifecycle.md)
for provenance and exact results.

Its candidate is test-only, not a released helper.
