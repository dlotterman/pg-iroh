# Native release artifacts

This is a release foundation, not a published release or production signing
service. Linux/glibc amd64 artifact smokes cover PG18.7 and source-built PG16.16/17.12;
see the [current PG16/17 qualification](research/releases.md)
and [PG18 acceptance](research/releases.md) for scope.

A current
compatible helper replacement pair is not yet qualified. Arm64 remains unvalidated;
musl is rejected.

See the [platform inventory](research/releases.md).

Use the repository's PG18 builder (test/package/Containerfile) with populated
Cargo cache, Git, Python 3.11+, OpenSSL with Ed25519, and native PGXS toolchains.
No runtime fetch or install-time compilation occurs. Source and builder must
already be trusted; the verifier is obtained separately from the artifact.

```sh
python3 scripts/release/artifact.py build --target-dir /work/target \
  --output /work/release-output --build-image '<observed immutable image digest>' \
  --pg-config /usr/lib/postgresql/18/bin/pg_config
```

Repeat `--pg-config` for installed native PG16/17 toolchains only when actually
available. Cargo runs once with `--offline --locked --release --jobs 1` before all
major-specific C builds. Run sequentially in a dedicated source checkout; PGXS
overwrites its major-specific object files.

The version is read from pg_iroh.control; PGXS DATA determines included upgrade
scripts. The SQL package, compiled module and helper share one version, and
`test/ci/test_versions.py` checks that they agree. The launch protocol and ALPN
versions are separate concepts. Existing supervised-v3 handshake/status and
unsupported launch diagnostics remain authoritative; matching version strings alone
do not prove arbitrary cross-release helper replacements safe.

Each manifest pins the exact shim/helper bytes. Upgrade them as a pair with
PostgreSQL stopped.

The tarball contains relative bin/, lib/ and extension/ files, LICENSE, a CycloneDX
1.5 SBOM, provenance and manifest. SBOM uses the full Cargo-resolved graph,
including optional/non-host crates, their versions, license expressions, registry
archive checksums and dependency edges. It is not a claim that every listed crate is
linked.

System libraries appear in observed `ldd` provenance; this is not a complete
OS-image SBOM. Vendor files are bound by source hashes. Provenance records commit,
tracked source hashes, dirty status, compiler, Rust toolchain, PG version, libc,
image identity supplied by operator, and Cargo.lock hash.

It is self-reported build evidence, not a trusted builder attestation. Timestamps,
paths, live system packages and toolchain behavior prevent any claim of bit-for-bit
reproducibility. Never build from a checkout containing secrets in tracked files.

An authorized release operator signs the detached manifest **outside PR jobs**:

```sh
openssl pkeyutl -sign -inkey /secure/release-ed25519.pem -rawin \
  -in release.manifest.json -out release.manifest.sig
python3 scripts/release/artifact.py verify --archive release.tar.gz \
  --manifest release.manifest.json --signature release.manifest.sig \
  --public-key /etc/pg-iroh/trusted-release.pub --install
```

The operator must distribute and authenticate that public key independently. No
release identity, key, key rotation policy or hosted signing service has been
provisioned by this repository. `scripts/release/check.sh TAR MANIFEST` creates an ephemeral
fixture key in a temporary directory solely to test verification; its signatures
confer **no production release authority**.

It also checks wrong key, manifest/payload tampering, installation, SQL creation,
supervised readiness, a direct tunnel SELECT 42 and reaping. It uses trust
authentication in an isolated disposable cluster; it is not TLS/SCRAM or
public-relay acceptance.

Verification authenticates the manifest first, rejects wrong PG major/native
architecture/libc, checks archive membership and payload hashes, and only then
writes the installed files to pg_config's paths. Optional `--destdir` supports
staging. Install as administrator into administrator-owned directories; never
install while PostgreSQL or the helper is running.

Signature verification does not establish the identity of a key supplied alongside
an untrusted download. Retain previous authenticated artifacts for rollback; stop
PostgreSQL, restore the previous pair and restart. SQL upgrades and reversibility
must be assessed separately: there is no generic downgrade SQL.

Installation does not enable the cluster: follow [installation](install.md) for
keys, preload and restart.

## GitHub releases

Each `vX.Y.Z` tag publishes the Linux/glibc amd64 PostgreSQL 18 artifact, its
manifest and a `SHA256SUMS` file as a GitHub Release. A GitHub artifact
attestation records that the repository's release workflow built them from the
tagged commit. Check a download before using it:

```sh
gh attestation verify pg-iroh-0.1.3-pg18-linux-glibc-amd64.tar.gz --repo dlotterman/pg-iroh
sha256sum --check --ignore-missing SHA256SUMS
```

The attestation shows where the bytes came from. It is not an Ed25519 signature,
so `artifact.py verify --install` needs a signature you make yourself: after
checking the attestation, sign the manifest with your own key as shown above.

# Shared runner boundary

The core runner validates artifacts inside its prebuilt PostgreSQL toolchain
image. It does not rebuild Containerfiles or run the packaged OCI smoke. Image
build and smoke checks need a separate disposable builder and recorded results;
see [CI coverage](../scripts/ci/README.md).

Archive metadata uses `SOURCE_DATE_EPOCH` (default: source commit time), fixed
ownership/modes, sorted paths and a gzip header without filename/wall clock.
Observed ldd load addresses are normalized. Two builds with identical inputs should
produce identical archives; this does not imply reproducibility across builder
images, directories or toolchains.

Source hashes are checked again before packaging to detect concurrent source edits.

Run `python3 scripts/release/test_verify.py` for correctly fixture-signed PG/architecture
mismatches, traversal, links, duplicates, excessive member count, oversized member
and excessive uncompressed total. Verification bounds the input manifest, compressed
archive, incremental decompression, per-member bytes and total bytes.
`RELEASE_EVIDENCE_DIR=/evidence` optionally retains public fixture keys, signatures
and runtime logs; private keys are removed.

Set `RELEASE_REQUIRE_EMPTY_PREFIX=1` to require that every artifact install
destination is absent before installing. The smoke now also checks staged/installed
hashes and modes, no-preload/default-off boundaries, current statistics and window
arguments, effective settings, a restart-required reload and helper disappearance.
Run `scripts/release/check.sh` only in a disposable container with an isolated loopback
network (`--network=none`); its fixed fixture ports must not share a host network.

## Selecting a major for artifact smoke tests

The smoke fixture resolves the verifier, initdb, pg_ctl and psql from one
explicit `PG_CONFIG` instead of relying on potentially different PATH entries:

```sh
PG_CONFIG=/opt/pg16/bin/pg_config sh scripts/release/check.sh ARTIFACT MANIFEST
PG_CONFIG=/opt/pg16/bin/pg_config RELEASE_UPGRADE_FROM=0.1.1 \
  sh scripts/release/check.sh ARTIFACT MANIFEST
```

The first command tests a fresh install. The second creates SQL version 0.1.1 and
applies the packaged upgrade before checking readiness and tunneled SQL. Only empty
or 0.1.1 upgrade selection is accepted.

Run each in a disposable, unpublished native builder/runtime; tests install into the
selected PG paths.

Current native smoke scope and limitations are documented in the [PG18](research/releases.md)
and [PG16/17](research/releases.md) qualification records.
They do not establish the full protocol/fault matrix on PG16/17 or qualify Arm64,
production signing/delivery, or current helper rollback.

## Third-party notices

The root [LICENSE](../LICENSE) applies to pg-iroh project material. It does not
relicense dependencies, PostgreSQL, toolchains, operating-system packages or
container base images. Those components retain their upstream terms and notices.

The Rust helper uses Iroh, Tokio, anyhow and their transitive dependencies. The
resolved versions are recorded in [Cargo.lock](../transport/Cargo.lock);
consult each resolved crate's upstream license files and notices when preparing
a distribution. A Cargo SPDX declaration describes this package, not the entire
dependency graph.

The [package test container](../test/package/runtime.Containerfile) also includes PostgreSQL and Debian
packages from the pinned official PostgreSQL image, plus packages installed by
the recipe. Review the actual image contents and their supplied license and
copyright information separately from the Rust dependencies.

For each release artifact, inventory the included third-party components and
preserve or provide the license texts, notices, attribution and other materials
required by their respective terms. Requirements depend on the components and
how they are distributed; this note is not a completed license audit or a bundle
of dependency notices. Keep existing upstream notices when copying third-party
source into the repository.

The vendored [netwatch 0.20.2](../transport/vendor/netwatch-0.20.2/Cargo.toml)
is licensed **MIT OR Apache-2.0**, with complete
[MIT](../transport/vendor/netwatch-0.20.2/LICENSE-MIT) and
[Apache-2.0](../transport/vendor/netwatch-0.20.2/LICENSE-APACHE) texts retained.
Its [provenance and exact local manifest patch](research/releases.md)
are tracked separately from the project's Unlicense.
