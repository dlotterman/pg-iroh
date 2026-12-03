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
