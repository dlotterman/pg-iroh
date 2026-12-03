#!/usr/bin/env python3
"""Offline audit of retained interoperability evidence; optional installed API check.

No helper, endpoint, database, container, or network operation is started.
This checks recorded results, not current server behavior.
"""
import argparse
import importlib.metadata
import inspect
import json
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / 'docs/research/clients/python/cancellation-results.json'
INSTALLED_API = False


class CompatibilityEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.evidence = json.loads(EVIDENCE.read_text())

    def test_recorded_paths_authenticate_expected_pin(self):
        self.assertEqual(set(self.evidence), {'direct', 'relay'})
        for mode, evidence in self.evidence.items():
            for operation in ('normal', 'cancel'):
                with self.subTest(mode=mode, operation=operation):
                    snapshots = [json.loads(line) for line in evidence[operation].splitlines()
                                 if line.startswith('{')]
                    self.assertTrue(snapshots)
                    self.assertIn('query_complete', {p['phase'] for p in snapshots})
                    connected = [p for p in snapshots if p['phase'] == 'connected']
                    self.assertEqual(len(connected), 2 if operation == 'cancel' else 1)
                    for path in snapshots:
                        self.assertEqual(path['server_id'], evidence['fixture']['server_id'])
                        self.assertEqual(path['is_ip'], mode == 'direct')
                        self.assertEqual(path['is_relay'], mode == 'relay')
                        self.assertEqual(path['selected_path'], evidence['fixture']['target'][1])

    def test_recorded_cancellation_preserves_backend(self):
        for mode, evidence in self.evidence.items():
            with self.subTest(mode=mode):
                self.assertIn("(True, 'TLSv1.3')", evidence['normal'])
                self.assertIn('cancel_sqlstate=57014', evidence['cancel'])
                recovered = re.search(r'connection_reuse=\(1,\) backend_pid=(\d+)',
                                      evidence['cancel'])
                self.assertIsNotNone(recovered)
                pg_log = '\n'.join(evidence['postgres_auth_and_cancel'])
                self.assertIn(f'[{recovered[1]}] ERROR:  canceling statement due to user request',
                              pg_log)
                self.assertEqual(pg_log.count('method=scram-sha-256'), 2)
                self.assertEqual(pg_log.count('SSL enabled (protocol=TLSv1.3'), 2)

    def test_recorded_cancel_socket_is_separate(self):
        for mode, evidence in self.evidence.items():
            with self.subTest(mode=mode):
                opens = re.findall(r'backend_open peer=(\S+) connection=(\d+) local=(\S+) remote=(\S+)',
                                   evidence['server'])
                # Normal query, sleeping query, CancelRequest. Recovery opens no fourth backend.
                self.assertEqual(len(opens), 3)
                self.assertEqual({row[0] for row in opens}, {evidence['fixture']['client_id']})
                self.assertEqual(len({row[1] for row in opens}), 3)
                self.assertEqual(len({row[2] for row in opens}), 3)
                self.assertTrue(all(row[2].startswith('127.0.0.2:') for row in opens))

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
