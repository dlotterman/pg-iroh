# Changelog

All notable changes to pg-iroh are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Pre-1.0 releases may
change behavior between minor versions.

pg-iroh has one version number. The SQL package (`pg_iroh.control`), the compiled
module (`pg_iroh_version()`) and the helper (`pg-iroh --version`) all report it.
The launch protocol (`supervised-v3`) and ALPN (`pg-iroh/1`) are versioned
separately.

## [Unreleased]

## [0.1.3]

First public release.

### Changed

- The compiled module and the helper report the package version. Before this
  release they reported a fixed `0.1.0`.

### Added

- SQL scripts `pg_iroh--0.1.3.sql` and `pg_iroh--0.1.2--0.1.3.sql`. There are no
  SQL changes since 0.1.2. Upgrade with `ALTER EXTENSION pg_iroh UPDATE TO '0.1.3'`
  and restart PostgreSQL after replacing the shared library.
- `test/ci/test_versions.py`, which fails when the control file, helper crate,
  lockfile, compiled module, SQL scripts and this changelog disagree.

[Unreleased]: https://github.com/dlotterman/pg-iroh/compare/v0.1.3...HEAD
[0.1.3]: https://github.com/dlotterman/pg-iroh/releases/tag/v0.1.3
