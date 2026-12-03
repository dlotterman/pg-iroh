# A Python application with Iroh and psycopg

[Project overview](../../../README.md) · [Documentation](../../README.md)

`app.py` connects to PostgreSQL using the upstream `iroh` and `psycopg`
packages in one Python process:

```python
import asyncio
import os

import iroh
import psycopg

from bridge import postgres_tunnel, private_key


async def main():
    iroh.iroh_ffi.uniffi_set_event_loop(asyncio.get_running_loop())
    server = iroh.EndpointAddr(
        iroh.EndpointId.from_string(os.environ['IROH_SERVER_ID']),
        os.environ['IROH_SERVER_RELAY'], [])
    endpoint = await iroh.Endpoint.bind(iroh.EndpointOptions(
        preset=iroh.preset_minimal(),
        secret_key=private_key(os.environ['IROH_KEY_FILE']),
        relay_mode=iroh.RelayMode.default_mode()))
    try:
        async with postgres_tunnel(endpoint, server) as (hostaddr, port):
            async with await psycopg.AsyncConnection.connect(
                    os.environ['PG_IROH_CONNINFO'], hostaddr=hostaddr, port=port,
                    sslmode='verify-full', channel_binding='require') as database:
                cursor = await database.execute(
                    'SELECT %s::text AS message, current_user', ('Hello over Iroh',))
                print(await cursor.fetchone())
    finally:
        await endpoint.close()


if __name__ == '__main__':
    asyncio.run(asyncio.wait_for(main(), timeout=30))
```

With the example database login, the output is:

```text
('Hello over Iroh', 'pgiroh_client')
```

[bridge.py](bridge.py) connects psycopg's local TCP socket to an Iroh stream
inside the app. No separate client-side helper is required. The server runs pg-iroh.

> **The bridge is temporary.** libpq, and so psycopg, can only open its own
> socket, and the Iroh Python bindings have no helper to forward one yet. The
> bridge fills that gap while fixes are sent upstream. Rust apps don't need it; see
> the [Rust example](../rust/README.md).

## Install the Python dependencies

Use Python 3.11 or newer. From the repository root:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r docs/examples/python/requirements.txt
```

The example pins `iroh==1.2.0` and `psycopg[binary]==3.3.9`. The Iroh wheel
contains a native Rust library; wheel availability depends on your platform.

## Give the application an identity

Generate a persistent private key with Python. This refuses to overwrite an
existing key; keep the file private and reuse it for subsequent app runs:

```sh
python - <<'PYTHON'
import os
from pathlib import Path
import iroh

path = Path.home() / '.config/pg-iroh/python-client.key'
path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
key = iroh.SecretKey.generate()
with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as file:
    file.write(key.to_bytes())
print(key.public())
PYTHON
```

Give the printed **public endpoint ID** to the database administrator to admit
in the server's peer policy. Do not share the private key. Obtain the server's
public endpoint ID and advertised home relay through a trusted channel.

The server needs [pg-iroh installed](../../install.md), peer admission, and a
PostgreSQL login with TLS/SCRAM configured. The [server setup
instructions](../../first-connection.md#1-create-the-endpoint-identities) cover
these steps. Use the Python-generated client ID above instead of generating another
client key with the helper; stop after the server readiness check in step 4.


## Run the app

Set your connection settings, replacing the server ID, relay URL, certificate
hostname and CA path:

```sh
export IROH_KEY_FILE="$HOME/.config/pg-iroh/python-client.key"
export IROH_SERVER_ID='SERVER_ENDPOINT_ID'
export IROH_SERVER_RELAY='https://SERVER_ADVERTISED_RELAY/'
export PG_IROH_CONNINFO='host=postgres.example.test dbname=pgiroh_example user=pgiroh_client sslrootcert=/absolute/path/server-ca.pem connect_timeout=5'
# Supply the database password through PGPASSFILE or your usual protected environment.
python docs/examples/python/app.py
```

`host` is the PostgreSQL certificate hostname. The app supplies the local socket
address and requires verified TLS and channel binding. It never disables PostgreSQL
authentication.

The server ID pins the Iroh peer; the relay URL only helps locate it. Use the actual
advertised home, which can change after restart.

The parameterized query uses psycopg normally. Replace it with your own SQL; the
database context commits on success and rolls back on exceptions. The example closes
its listener, streams, and endpoint when done, with a 30-second cooperative
timeout. Cancellation and cleanup can extend that wait; see the
[isolated-owner example](#bound-an-operation-and-discard-its-connection) for bounded
cleanup.

It is a small application example, not a connection pool or an automatic retry
mechanism.

The [application validation record](../../research/clients.md) covers the query and
negative authentication checks against a verified retained server artifact.

## More examples and client options

- [Query, bound parameters, LISTEN/NOTIFY, and cancellation](reference.md) — the
  more extensive `query.py` CLI, transport details, and historical evidence.
- [Command-line clients and sidecars](../../first-connection.md) — run a
  separate forwarder for `psql` or clients that need a stable TCP address.
- [Client interoperability](../../client-interoperability.md) — protocol
  contract and limitations of the upstream APIs.

The example selects the standard public relay map. The Python bindings do not
expose the Rust helper's relay-only enforcement switch, so path migration is
possible with peers that allow direct paths. See the [relay notes](../../research/clients.md)
for the tested topology and limitations.

## Bound an operation and discard its connection

After the setup above, run the isolated-owner example:

```sh
python docs/examples/python/deadline.py --timeout 5 --fresh-timeout 20
```

[deadline.py](deadline.py) attempts the read-only `SELECT pg_sleep(60)` once.
Its deadline includes Python startup, endpoint binding, connection setup, SQL,
and normal cleanup. On expiry, the supervisor terminates the owner process,
waits up to 0.5 seconds, then kills it and waits up to another 0.5 seconds.

Only after that owner has been reaped does the app explicitly start a separate
`SELECT 1` operation. A new process creates a new endpoint, tunnel and psycopg
connection; the expired connection can never return to a pool. Server errors,
authentication failures and cleanup failures stop the example without retrying.

This is illustrative isolation with startup cost, not a general pooling design.
The budget allows up to one additional second for cleanup; process creation and
OS scheduling are not strict real-time bounded. Failure to reap raises
`CleanupFailed` and stops further work.

The supervisor deliberately does not use `asyncio.wait_for()` to cancel psycopg.
That API waits for cancellation to finish, and psycopg may itself wait while
sending a cancellation request. Even closing the endpoint or async context can
stall, so cleanup runs inside the disposable owner too.

The example uses autocommit for its two independent reads and never replays SQL.
For application writes, timeout means **unknown outcome**: the server may have
executed the statement or committed before the reply was lost. Never replay
COMMIT automatically; reconcile using application-specific durable identifiers.

Discarding a connection loses session state: open transactions, temporary tables,
prepared statements, locks and LISTEN registrations cannot be continued on the
new connection. Killing the local owner does not prove the remote backend has
stopped immediately; a long-running query may detect the disconnect later.

A new local TCP connection to `pg-iroh forward` can still use its cached QUIC
connection while that connection reports no close reason. Reconnecting through
the same helper is therefore not a proven escape from a stuck path. This example
owns a whole endpoint per process and shares no helper connection cache.

For a pragmatic path workaround, use the existing [relay-only helper
configuration](../../first-connection.md#5-start-the-client-tunnel), including
`--relay-urls default --remote-relay` with the advertised relay URL.
The Python bindings do not expose that enforcement switch. Replacing a shared
forwarder affects its other sessions and must be an explicit operator action.

Do not add a generic bridge inactivity timeout: long queries and quiet LISTEN
sessions can legitimately have no bytes in flight. Choose an application
operation deadline and handle its outcome explicitly. See the [validation and
limits](../../research/clients.md#operation-deadline-and-owned-connection-discard).
