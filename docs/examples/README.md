# Examples

[Documentation](../README.md)

Start with the [Rust example](rust/README.md): tokio-postgres runs the PostgreSQL
session directly inside an Iroh stream and runs a parameterized query.

The [Python example](python/README.md) does the same with Iroh and psycopg. It
needs a small local bridge for now, because libpq can only open its own socket;
that requirement is temporary while fixes are sent upstream.

The [Python reference](python/reference.md) adds bound parameters, notifications,
and cancellation. For existing TCP clients, see
[command-line clients and sidecars](../first-connection.md).

Example verification and integration fixtures are under [test/python](../../test/python).
