# Releases, packaging, PostgreSQL versions and dependencies

[Research archive](README.md)

> Historical notes, condensed. Results describe the recorded experiments on the source of that day, not current qualification. Raw logs, hashes and fixture inventories were dropped.

We built and verified a signed pg-iroh package, ran it on PostgreSQL 15 to 19 on Ubuntu (glibc) and Alpine (musl), migrated a real PG18 cluster to PG19, and audited the dependency tree. Everything passed within a narrow, offline, x86-64 scope; ARM64 and FreeBSD were not qualified here, and nothing was signed by a real release identity.

All runs used disposable containers and disposable fixture signing keys.

## 1. Signed package: build, verify, install

**What we did.** Built the release artifact (a tar.gz with a detached signed manifest) for PostgreSQL 18.7 twice from the same inputs, then ran the verifier and the installer with no Cargo in the install step. The artifact holds the C module, control file, SQL (install 0.1.2 and upgrade 0.1.1 to 0.1.2) and the Rust helper. The builder image had no Git, so a Git binary and a filtered metadata snapshot were mounted in; that is a local arrangement.

**What happened.**
- The first build took about 10 minutes. Both archives were byte-identical. The second build reused Cargo output and only rebuilt the C shim, so this shows repeatable packaging, not independent clean-build reproducibility.
- The verifier checks the signature first, then manifest and payload hashes. A wrong key, a tampered manifest and modified helper bytes were rejected. The SBOM had 347 components, 345 with registry hashes, and a closed dependency graph.
- The installed extension created SQL 0.1.2, the supervisor reached ready, `SELECT 42` worked through a direct Iroh tunnel, and the helper was reaped at shutdown. A second container did `CREATE EXTENSION ... VERSION '0.1.1'` then `ALTER EXTENSION ... UPDATE` with the same result.
- Correctly signed but hostile archives were rejected: wrong PG major or architecture, path traversal, symlink, duplicate member, too many members, one member over 64 MiB, and over 144 MiB total.

**Gzip tail bug.** A test appended a second gzip member (zeros, bad CRC) to a validly signed archive. The verifier exited 0 and printed "Verified artifact", because tar iteration stopped at its end marker and never read the damaged tail. The payload signature was not bypassed, but whole-stream integrity was unchecked. The verifier now reads the bounded decompression stream to EOF before any install write. Tests cover bad CRC, a truncated trailer and an oversized decompressed tail, and assert that the staging directory is never created.

**Limits.** No production signing authority, key rotation or hosted release job. No generic downgrade path. The CI of that day did not run these release tests.

## 2. PostgreSQL 16, 17 and 18 package install

**What we did.** Installed the package fresh (SQL 0.1.2) and upgraded SQL 0.1.1 to 0.1.2 on source-built PostgreSQL 16.16, 17.12 and 18.7. One optimized helper was shared, with a small C shim per major.

**What happened.** All cases passed: file hashes and modes were right, preload defaults stayed off until enabled, the running helper was the installed one, `SELECT 42` went through a direct tunnel, and the helper was gone after shutdown. The verifier passed one positive install and eleven rejection cases. Some first attempts failed on test-harness problems before compilation (image id format, incomplete offline cache, non-empty prefix); the fixes were in the harness.

**Limits.** Servers were built with OpenSSL but without readline, ICU or zlib. The SQL upgrade changed SQL metadata; it did not replace a running old C module. Not a TLS or channel-binding run.

## 3. PostgreSQL 15 to 19 on Ubuntu and Alpine

**What we did.** Ran PostgreSQL 19.0, 15.20, 16.16, 17.12 and 18.7 (in that order) on Ubuntu 24.04 (glibc 2.39) and then Alpine 3.24 (musl 1.2.6), x86-64, offline, one compiler job at a time, in a private network namespace. Each cell built the server from the upstream source, built the shim, installed, and ran a bounded runtime check: fresh install, preload with default off, SQL 0.1.1 to 0.1.2 upgrade, statistics grants, enablement, verify-full TLS with required channel binding and SCRAM, bad-auth rejection, a small exact COPY, native libpq cancel (SQLSTATE 57014 and the "user request" message), one helper SIGKILL with bounded restart and fresh tunnel SQL, and independent local SQL surviving. A glibc helper cannot qualify musl, so the Alpine helper was built natively on Alpine.

**What happened.**

| OS / libc | PG 15.20 | 16.16 | 17.12 | 18.7 | 19.0 |
| --- | --- | --- | --- | --- | --- |
| Ubuntu 24.04 / glibc | pass | pass | pass | pass | pass |
| Alpine 3.24 / musl | pass | pass | pass | pass | pass |

Each cell ran in roughly 15 seconds of runtime against a 240 second bound. Failures along the way, all kept as failures until fixed:
- **PG19 shim did not compile cleanly.** Strict diagnostics showed an implicit declaration of `heap_form_tuple` and an incompatible signal-handler default. We did not try to reproduce a crash. A small C compatibility patch fixed both, and all ten final shims built with strict diagnostics.
- Ubuntu bootstrap: dpkg needed Python pre-dependencies installed in order; archive and bind-mount ownership broke under rootless UID mapping (fixed with `--no-same-owner` and tmpfs runtime directories); a live script was edited while running; reading `/proc` exe across a UID boundary failed; and a log/proc snapshot raced a helper restart. The first PG19 Ubuntu runtime attempt failed before these were fixed.
- Alpine bootstrap: Perl and Linux headers were missing for the PG19 build.

**What it means / limits.**
- This is a mild runtime slice, not full qualification. Not covered: malformed IPC, supervisor generation saturation, large COPY, prepared statements, LISTEN/NOTIFY, disconnect rollback and replay, and soak.
- The Ubuntu run used an earlier cleanup check that did not assert postmaster absence per cell; a later read-only audit of its logs filled part of that gap but did not change the limitation. Alpine used the stronger check (postmaster identity, `pg_ctl` stop status, PID file absent, process gone).
- The cancel probe uses legacy `PQcancel`. Passing TLS SQL does not show that cancel is encrypted; secure cancel is untested.
- Server builds used `-O0` (except the first PG19 build at `-O2`) to save compile time; the helper was optimized.
- FreeBSD was blocked: Linux containers cannot run a FreeBSD kernel. Reading the source also found Linux-only pieces (`prctl`, `security.capability` xattrs, `/proc/self` checks) that a port must replace. Separately reported FreeBSD, Arm64 and Alpine relay runs used different binaries and are not part of this matrix.
- Tests ran offline over loopback, so they say nothing about NAT traversal.

## 4. PostgreSQL 18 to 19 major upgrade

**What we did.** Seeded a real PG18.7 cluster with pg-iroh SQL 0.1.2 installed and enabled: three durable rows (UTF-8 and a 4096-byte value), a primary key, a login role with a SCRAM verifier, role membership, table grants, a denied UPDATE and a statistics grant. Shut it down, then ran PG19.0 `pg_upgrade --check` and a real `pg_upgrade` in copy mode, one job. Shims and helper were rebuilt from the source under test; the same helper went into both prefixes. No `ALTER EXTENSION UPDATE` was run.

**What happened.** It passed on Ubuntu 24.04 / glibc, x86-64.
- `--check` reported the clusters compatible, and the upgrade completed ("Copying user relation files", "Upgrade Complete").
- `pg_upgrade` does not carry `postgresql.conf`, so the new config explicitly preloaded the PG19 shim and pointed at the helper, with pg-iroh initially off. The PG19 binary and data version, the mapped PG19 shared object, SQL 0.1.2 and the catalog snapshot (equal before and after) all matched; the helper was off with no child.
- After a restart with enablement it became ready with fresh statistics and no pending restart.
- A tunnel connected as the preserved login role with verify-full, required channel binding and the preserved SCRAM verifier. Wrong password, wrong hostname, untrusted CA and the unauthorized UPDATE all failed. A granted INSERT through the tunnel persisted and was visible locally.
- Cleanup: postmasters and helpers gone, PID files absent, forwarders reaped, containers removed. The generated old-cluster delete script was kept and never run.
- Runtime took about 9 seconds; the whole fixture about 11 minutes, mostly the helper build (about 8 minutes).
- Bootstrap hiccups were kept: the package install first failed on Python pre-dependency ordering and passed on an ordered retry, and `make` warned about timestamps 1.6 to 2 seconds in the future (both shims visibly rebuilt). No product fix was needed and the runtime had no retry.

**Limits.** One offline Ubuntu/glibc x86-64 loopback migration. Not tested: Alpine, FreeBSD, Arm, replication, rollback, link or clone modes, live helper replacement, schema downgrade, secure cancel, or production signing. Install and enablement are separate steps from the cluster upgrade; the config and preload must be set on the new cluster by hand.

## 5. Helper upgrade and rollback

**What we did.** Verified fixture-signed archives, staged them, and replaced the helper atomically: upgrade, compatible rollback, and recovery after an incompatible launch contract. Also tried an unsupported SQL extension downgrade.

**What happened.** The postmaster, the supervisor and an already-open local SQL backend survived all of it. Old tunnels dropped in about 10 seconds; new tunneled SQL worked in each ready generation. Committed rows and a local temp row persisted; uncommitted inserts on interrupted tunnels were gone. The SQL downgrade was refused every time (message captured, SQLSTATE not).

**Limits.** Only the helper differed between fixture artifacts. A change to the C module, preload list or postmaster settings needs a cluster restart. Ambiguous COMMIT outcomes are not solved and nothing is replayed. Stage and verify a known-good package first; never install over running binaries. See [helper upgrades](../helper-upgrades.md).

## 6. ARM64

Not tested: no native or emulated ARM64 build and runtime was available. Two reader unit tests ran under QEMU, which is not package qualification. One fix came out of it: the builder used to infer architecture from the host; it now checks both outputs' ELF class, endianness, machine and object type (x86-64 and AArch64) before running anything. That proves target consistency only, not that the binaries work.

## 7. README and demo acceptance

**What we did.** From a clean checkout, followed the README: multi-stage image build, `make`, staged and root install, then ran the demo scripts in public-relay, direct and explicit-relay modes.

**What happened.** Passed, including PostgreSQL TLS with channel binding and SCRAM, wrong-password and wrong-hostname rejection, `DROP EXTENSION` leaving the tunnel and helper running, data surviving restart, and clean teardown. The first run failed only because the test runner still expected SQL 0.1.1; it now reads the version from the control file. After that change only the direct demo was re-run. Release compiles took about 11 to 20 minutes.

**Limits.** Single-host PG18 demos. No relay throughput run, replicated HA, ARM64 or finished soak. No production image was published.

## 8. Dependency audit and the vendored netwatch patch

**Why.** The first dependency set pulled in an old netlink/netdev chain, `paste` and `chrono`, which tripped the advisory audit gate.

**What we did.**
- Pinned only iroh to `=1.4.2` (default features off, `tls-ring` on). It requires netwatch `^0.20.2`, which moves Linux/Android to newer netlink crates and netdev 0.47, dropping the old chain and `paste`.
- netwatch 0.20.2 is the latest release and still pulls `chrono` (Windows) and default-featured `wmi`. We vendor the full published archive and change only its two manifests: remove the explicit `chrono` dependency and set `wmi = { version = "0.18", default-features = false, features = ["time"] }`.

```diff
-[target.'cfg(target_os = "windows")'.dependencies.chrono]
-version = "0.4.23"
+default-features = false
+features = ["time"]
```

- Why that should be safe: netwatch source never references chrono (its Windows WMI query reads a plain string), and wmi supports datetimes through its `time` feature. This is a source reading only; Windows runtime behavior was not tested.
- The lockfile was resolved with `cargo update -p iroh --precise 1.4.2`, not edited by hand. Newly selected: iroh 1.4.2, netwatch 0.20.2, netdev 0.47.0, netlink-proto 0.13.0. Gone: chrono, paste and the old netlink crates. Both iroh and netwatch declare an MSRV of 1.91.
- A byte-for-byte comparison with the published archive showed only the two manifests differ. The vendored tree is at `transport/vendor/netwatch-0.20.2` with a per-file checksum inventory; Cargo uses a path patch, so that inventory is review evidence that Cargo does not verify.

**Licenses.** netwatch is MIT OR Apache-2.0 (upstream: n0-computer/net-tools, `netwatch` subdirectory). The license texts were fetched from the exact upstream commit named in the archive and added to the vendor tree. pg-iroh stays under the Unlicense.

**Removing the patch.** Once a published netwatch fixes both items, drop `[patch.crates-io]`, let Cargo resolve, confirm the registry netwatch is chosen and chrono/paste stay absent, rerun the audit, then delete the vendor directory. If the patch must move to a newer netwatch, re-download, re-check licenses and source, and regenerate the patch and inventory. Do not carry it silently across API changes or add advisory exceptions.

**Limits.** At the time this was a resolution and diff check only. Hosted CI (cargo-audit with `--deny warnings`, formatting, pinned Rust 1.91.1) and relay regression runs on the combined runtime were still required.
