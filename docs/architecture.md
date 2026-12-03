# Architecture

pg-iroh carries PostgreSQL sessions over Iroh without changing the PostgreSQL wire protocol.

A Python application uses the native Iroh bindings and a PostgreSQL client. The
[Python example](examples/python/README.md) adapts the client's local socket to
an Iroh stream within the application. A [standalone forwarder](first-connection.md)
is also available for ordinary TCP clients.

On the server, a PostgreSQL background worker starts, monitors, and stops a separate
transport helper. The helper checks Iroh peer admission before opening a loopback
connection to PostgreSQL. Each client session has its own stream and backend
connection.

PostgreSQL handles TLS, login, queries, and database permissions.

```mermaid
flowchart LR
  app["Application: PostgreSQL client + Iroh"] <-->|"Iroh stream"| helper["pg-iroh helper"]
  subgraph server["Database server"]
    main["PostgreSQL postmaster"] -.->|starts| worker["Supervisor worker"]
    worker -.->|supervises| helper
    helper <-->|"PostgreSQL protocol"| db[("PostgreSQL backend")]
  end
```

The worker and helper belong to the cluster. `CREATE EXTENSION` installs
SQL metadata and diagnostic functions in one database; it does not start the
transport. See [installation](install.md) and [configuration](configuration.md).

A helper failure disconnects its tunneled sessions. It does not migrate sessions or
replay SQL. A lost response to COMMIT can leave the application's transaction
outcome uncertain.

The helper runs as the PostgreSQL OS user, so the process boundary is not a
privilege sandbox.

[Design history](research/lifecycle.md) explains the alternatives
and the original lifecycle experiments.
