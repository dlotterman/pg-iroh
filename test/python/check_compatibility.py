#!/usr/bin/env python3
"""Check that the installed Iroh and psycopg Python packages expose the API the example uses.

No helper, endpoint, database, container, or network operation is started.
This checks API shape and pinned versions, not current server behavior.
"""
import argparse
import importlib.metadata
import inspect
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]
INSTALLED_API = False


class InstalledUpstreamApi(unittest.TestCase):
    def test_installed_upstream_surface(self):
        if not INSTALLED_API:
            self.skipTest('use --installed-api for pinned dependency inspection')
        # Import only on explicit request; no endpoint construction or network calls.
        import iroh
        import psycopg
        for package, version in [('iroh', '1.2.0'), ('psycopg', '3.3.9'),
                                 ('psycopg-binary', '3.3.9')]:
            self.assertEqual(importlib.metadata.version(package), version)
        surfaces = [
            (iroh.Endpoint, ('bind', 'connect', 'online', 'addr', 'close')),
            (iroh.Connection, ('remote_id', 'open_bi', 'paths', 'close')),
            (iroh.BiStream, ('send', 'recv')),
            (iroh.SendStream, ('write_all', 'finish', 'reset', 'stopped')),
            (iroh.RecvStream, ('read', 'stop')),
            (iroh.RelayMode, ('disabled', 'default_mode', 'relay_map')),
            (iroh.RelayMap, ('from_urls', 'urls', 'contains')),
            (psycopg.AsyncConnection, ('connect', 'cancel_safe', 'rollback')),
        ]
        for owner, methods in surfaces:
            for method in methods:
                with self.subTest(owner=owner.__name__, method=method):
                    self.assertTrue(callable(getattr(owner, method, None)))
        self.assertTrue(callable(iroh.preset_minimal))
        self.assertTrue(callable(iroh.iroh_ffi.uniffi_set_event_loop))
        options = inspect.signature(iroh.EndpointOptions).parameters
        self.assertTrue({'preset', 'bind_addr', 'secret_key', 'relay_mode'} <= set(options))
        # Record these as capabilities, not requirements that future versions lack them.
        for name in ('proxy_url', 'proxy_from_env', 'clear_ip_transports'):
            print(f'installed Iroh builder {name}={hasattr(iroh.EndpointBuilder, name)}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--installed-api', action='store_true')
    args = parser.parse_args()
    INSTALLED_API = args.installed_api
    unittest.main(argv=[__file__], verbosity=2)
