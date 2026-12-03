# pg-iroh documentation

[Project overview](../README.md)

## Get started

- [Rust application](examples/rust/README.md) — run SQL over an Iroh stream with tokio-postgres, no bridge.
- [Python application](examples/python/README.md) — import Iroh and psycopg, connect, and run SQL in one process.
- [Server installation](install.md) — source build, cluster enablement, SQL metadata, and readiness checks.
- [Deployment](deploy.md) — configure Iroh connectivity on an existing PostgreSQL server and connect a Python app.
- [Command-line clients and sidecars](first-connection.md) — separate forwarder setup for `psql` and other TCP clients.
- [Client interoperability](client-interoperability.md) — client API boundaries, stream/session contract, and remaining gaps.

## Configure and operate

- [Transport configuration and relays](configuration.md)
- [Authentication, peer policy, and key rotation](authentication-operations.md)
- [Signed peer grants](signed-peer-grants.md)
- [Operator-signed service discovery](service-discovery.md)
- [SQL operational statistics](relay-metrics.md)
- [Recovery runbook](operator-recovery.md)
- [Helper upgrades and rollback](helper-upgrades.md)
- [Resource limits and flow control](resource-limits.md)

## Understand and contribute

- [Architecture and process boundaries](architecture.md)
- [Contributor guidance](../CONTRIBUTING.md)
- [Release packaging and third-party notices](releases.md)
- [Tests and CI](../test/README.md) — what runs where
- [Research archive](research/README.md)

The project is experimental. Consult each guide's tested scope and limitations;
historical evidence describes a particular run, not a production-readiness guarantee.
