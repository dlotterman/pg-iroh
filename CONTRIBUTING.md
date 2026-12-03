# Contributing

Thanks for helping. This is an experimental project, so keep changes small and
say plainly what you tested.

## Build

You need PostgreSQL 18 server headers, a C compiler, Make, and Rust. See
[installation](docs/install.md) for the details. To build and stage an install
into a throwaway directory:

```sh
make PG_CONFIG=/usr/lib/postgresql/18/bin/pg_config with_llvm=no
make PG_CONFIG=/usr/lib/postgresql/18/bin/pg_config with_llvm=no DESTDIR=/tmp/pg-iroh-stage install
```

## Test

The [test guide](test/README.md) lists the checks. [CI](scripts/ci/README.md)
runs the core set on every pull request. Run the integration tests only against
disposable databases and fresh identities.

## Ground rules

- `CREATE EXTENSION` only installs SQL metadata. The worker and helper belong to the cluster and start from `postgresql.conf`. Don't blur the two.
- Never commit private keys, passwords, certificates, database volumes, or build output.
- Keep claims about platforms and production use within what you actually tested.
- Open an issue before adding new runtime settings.
- Put test output in the ignored `test-results/` directory. Write up experiments briefly in [`docs/research/`](docs/research/README.md): what you did and what happened.

## Write documentation

- Cut anything the reader does not need.
- Explain the current task first: prerequisites before steps, optional next steps after.
- Use short sentences and paragraphs of no more than three sentences.
- Put commands near the task they perform; link to detail rather than repeat it.

## License

Contributions are under the [Unlicense](LICENSE). Only contribute material you
have the right to contribute. If you add third-party code, keep its notices and
document its terms in [third-party notices](docs/releases.md#third-party-notices).
