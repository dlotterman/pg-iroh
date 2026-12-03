#!/usr/bin/env python3
"""An operation deadline enforced outside the process that owns the connection."""
import argparse
import asyncio
import math
import os
from pathlib import Path
import subprocess
import sys
import time


class OperationDeadline(TimeoutError):
    """The operation's process has been reaped; SQL outcome may be unknown."""


class CleanupFailed(RuntimeError):
    """The owner could not be reaped within the cleanup budget. Stop here."""


def run_owned_process(command, *, timeout, cleanup_timeout=0.5):
    """Run once, allowing at most two cleanup waits after the operation deadline.

    No asyncio cancellation or database API is involved in enforcing this bound.
    A successful return also requires the child to exit, including its cleanup.
    Commands must own their resources directly, without spawning descendants.
    """
    if any(not math.isfinite(t) or t <= 0 for t in (timeout, cleanup_timeout)):
        raise ValueError('timeouts must be finite and positive')
    started = time.monotonic()
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               text=True)
    try:
        try:
            output, errors = process.communicate(
                timeout=max(0, timeout - (time.monotonic() - started)))
        except subprocess.TimeoutExpired:
            process.terminate()
            try:
                process.communicate(timeout=cleanup_timeout)
            except subprocess.TimeoutExpired:
                process.kill()
                try:
                    process.communicate(timeout=cleanup_timeout)
                except subprocess.TimeoutExpired:
                    raise CleanupFailed('operation owner did not exit; stop, do not reconnect')
            raise OperationDeadline('operation expired; owner reaped; SQL outcome unknown')
        if process.returncode:
            raise subprocess.CalledProcessError(process.returncode, command,
                                                output=output, stderr=errors)
        return output.strip()
    except CleanupFailed:
        raise
    except BaseException:
        # Also discard the owner on interruption of the supervisor itself.
        if process.poll() is None:
            process.kill()
            try:
                process.wait(timeout=cleanup_timeout)
            except subprocess.TimeoutExpired:
                raise CleanupFailed('operation owner did not exit; stop, do not reconnect')
        raise
    finally:
        process.stdout.close()
        process.stderr.close()


def run_operation(operation, *, timeout):
    return run_owned_process(
        [sys.executable, str(Path(__file__).resolve()), '--worker', operation],
        timeout=timeout)


async def operation_worker(operation):
    # Imports stay in the disposable owner; the supervisor has no native runtime.
    import iroh
    import psycopg
    from bridge import postgres_tunnel, private_key

    iroh.iroh_ffi.uniffi_set_event_loop(asyncio.get_running_loop())
    remote = iroh.EndpointAddr(
        iroh.EndpointId.from_string(os.environ['IROH_SERVER_ID']),
        os.environ['IROH_SERVER_RELAY'], [])
    endpoint = await iroh.Endpoint.bind(iroh.EndpointOptions(
        preset=iroh.preset_minimal(),
        secret_key=private_key(os.environ['IROH_KEY_FILE']),
        relay_mode=iroh.RelayMode.default_mode()))
    try:
        async with postgres_tunnel(endpoint, remote) as (hostaddr, port):
            async with await psycopg.AsyncConnection.connect(
                    os.environ['PG_IROH_CONNINFO'], hostaddr=hostaddr, port=port,
                    sslmode='verify-full', channel_binding='require',
                    autocommit=True) as database:
                # Fixed read-only operations. There is deliberately no retry loop.
                statement = {'slow': 'SELECT pg_sleep(60)',
                             'probe': 'SELECT 1',
                             'error': 'SELECT 1 / 0'}[operation]
                cursor = await database.execute(statement)
                print(await cursor.fetchone(), flush=True)
    finally:
        await endpoint.close()


def demonstrate(timeout, fresh_timeout):
    try:
        print(run_operation('slow', timeout=timeout))
    except OperationDeadline as error:
        print(error)
    # Explicit independent read, never a replay of the expired operation.
    # Other failures (including server SQL errors) propagate and stop here.
    print('Separate operation:', run_operation('probe', timeout=fresh_timeout))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--timeout', type=float, default=5)
    parser.add_argument('--fresh-timeout', type=float, default=20)
    parser.add_argument('--worker', choices=('slow', 'probe', 'error'),
                        help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.worker:
        try:
            asyncio.run(operation_worker(args.worker))
        except Exception as error:
            # Do not print conninfo or query parameters in supervisor diagnostics.
            print(f'{type(error).__name__} sqlstate={getattr(error, "sqlstate", None)}',
                  file=sys.stderr)
            raise SystemExit(1)
    else:
        try:
            demonstrate(args.timeout, args.fresh_timeout)
        except subprocess.CalledProcessError as error:
            print(error.stderr.strip(), file=sys.stderr)
            raise SystemExit(1)


if __name__ == '__main__':
    main()
