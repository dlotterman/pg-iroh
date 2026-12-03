# Extension ecosystem surveys

[Research archive](README.md)

> Historical desk research, condensed. No instance was provisioned, no extension was executed, and this is not a security audit. Availability statements come from vendor documentation and selected upstream source, and may have changed.

We read the Supabase and AWS RDS PostgreSQL extension catalogues and the upstream source of the extensions closest to pg-iroh's problem (a packaged library plus a supervised helper with long-lived connections). We found precedents for each piece but none for the whole combination.

## What we did

- **Supabase**: the 66-entry extension catalogue, plus a few extra packaged modules (`pg_plan_filter`, `pg_stat_monitor`, `pg_tle`, `pgmq`, `safeupdate`, `supabase_vault`, `wal2json`).
- **AWS RDS for PostgreSQL**: the vendor's extension version matrix across all historical and preview tables, 105 normalized names. 51 overlap the Supabase catalogue (three were in its extra list). Of the other 51, three are PostGIS parts, two are library rows (ICU, libprotobuf), and 46 were read for ideas.
- Read upstream docs and source at pinned commits for packages with a companion executable, background workers, or long-lived external connections. Source for three (oracle_fdw, mysql_fdw, pglogical/pgactive) was compared in detail; the rest got documentation-level review.

## What happened

| Extension | Why it mattered |
| --- | --- |
| pg_repack, PostGIS loaders | Package ships a library and a versioned executable. The executable is operator-launched, not supervised. |
| supabase_vault, pgsodium | Server launches an external key script at preload. Execution precedent only; short-lived, not a service. |
| pg_net, pg_cron, pg_prewarm | Preloaded workers using libcurl or local libpq. Workers do not exec daemons. |
| pg_graphql, pg_jsonschema | Rust via pgrx is a normal implementation choice; still in-process. |
| oracle_fdw, mysql_fdw | Statement, transaction, session and cancel cleanup are separate paths. Cached connections are keyed by server and user and invalidated on config change. |
| pglogical, pgactive | Worker registration generations tell the wanted worker from one that reused its slot. |
| log_fdw | Validates file names at create time and again at read time. |
| pg_buffercache, auto_explain, pgcollection | Cheap summary versus costly detail; documented sampling; custom wait events and counters. |
| plrust, pg_tle | "Trusted" is a capability contract; neither lets a customer install a native exec helper. |

We found no catalogue example of a background worker continuously supervising an exec'd networking service.

## What it means / limits

**Packaging**
- One package holding the PG-specific library, SQL/control files and helper, at a deterministic path with a version handshake. No runtime download into PGDATA.
- `CREATE EXTENSION` does not install OS files, preload settings, keys or supervisor config, and a logical dump does not carry them.
- Helper selection stays administrator-controlled and launched by direct exec with an argument vector, never a shell. Running as the PostgreSQL OS user is not a sandbox.
- The supervisor is Linux-specific (fork/exec, parent-death signal, `/proc` in tests). Other OSes need different lifecycle code; arm64 and musl need their own tests. One Debian PG18 image proves little about portability.
- Managed providers decide whether helpers are allowed at all. We found no route to installing pg-iroh on managed RDS or Supabase. Self-hosted PostgreSQL is the target.

**Lifecycle and correctness**
- Write down who owns each resource (setup attempt, stream, pooled connection, helper, supervisor) and how it ends on success, timeout, cancel, policy change and exit.
- A reuse identity must name everything that matters (endpoint, source mapping, address, policy revision); revocation needs to be stronger than lazy FDW-style invalidation.
- A PID, slot or late "ready" message does not prove the current helper generation is healthy.
- Closing a socket does not stop a running query; CancelRequest is separate. A failure after COMMIT is ambiguous and must not trigger replay.

**Security and operations**
- Revalidate at use, not only at load. Keep status views default-denied, never log keys, passwords or SQL, and choose peer-identifier visibility on purpose.
- Name supervisor wait states; separate setup timeout, peer denial, capacity, backpressure and backend failure.
- Disruptive operations (helper upgrade, identity rotation) need stated preconditions and recovery; do not claim open sessions survive helper replacement.
- Do not add HLL, roaring bitmaps, planner hooks, SQL parsing, PL/Rust or a replication engine just because they appear in an inventory. Borrowed upstream code keeps its license notices.

**Limits.** "Listed in the matrix" is not "installable on every RDS major"; some rows are historical or preview only. Absence from the Supabase list does not mean unavailable there. A real instance needs `pg_available_extensions` and preload settings checked separately.

## Proposed tests (not run)

Extend the existing soak and lifecycle tests with ownership checks: 10,000 sequential sessions on one QUIC connection beside a long-lived sibling; error-heavy churn; prepared statements, cursors and LISTEN/NOTIFY alongside churn; revoke and re-add races; helper restart races; real CancelRequest at each capacity limit; 24-hour mixed traffic. Measure helper, supervisor, backends and forwarder separately. None of this was run and no leak was observed.
