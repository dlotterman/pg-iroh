#!/usr/bin/env python3
"""Validate the actual executable before files/listeners, including old contracts."""
import os
from pathlib import Path
import subprocess
import tempfile

binary = Path(os.environ.get('PG_IROH_TEST_BINARY', Path(__file__).resolve().parents[2] / 'test-results/transport-build/target/debug/pg-iroh'))
base = ['serve', '/missing', '127.0.0.1:0', 'bad', '127.0.0.1:5432', '127.0.0.2']
options = ['--relay-urls', 'direct', '--max-connections', '64', '--setup-timeout-ms', '10000',
           '--max-pending-handshakes', '16', '--max-connections-per-peer', '8',
           '--max-streams', '64', '--max-streams-per-peer', '8',
           '--idle-timeout-ms', '10000', '--drain-timeout-ms', '10000',
           '--relay-timeout-ms', '20000', '--keepalive-interval-ms', '1000',
           '--stream-receive-window', '262144', '--receive-window', '262144',
           '--send-window', '262144']

def run(args, env=None):
    return subprocess.run([binary, *args], env=env, capture_output=True, timeout=5)

def rejected(args, message):
    result = run(args)
    assert result.returncode and message.encode() in result.stderr, result
    assert b'ready' not in result.stdout and b'endpoint_online' not in result.stdout

count = 0
for option in ('--max-pending-handshakes', '--max-connections-per-peer', '--max-streams',
               '--max-streams-per-peer', '--max-connections', '--setup-timeout-ms', '--idle-timeout-ms',
               '--drain-timeout-ms', '--relay-timeout-ms', '--keepalive-interval-ms'):
    for value in ('0', '1025' if option.startswith('--max-') else '120001', '-1', 'bad', '99999999999999999999999999999'):
        rejected([*base, option, value], option)
        count += 1
for args, message in ((['--unknown', '1'], 'unknown option'),
                      (['--max-connections'], 'requires a value'),
                      (['--max-connections', '1', '--max-connections', '2'], 'duplicate option'),
                      (['--idle-timeout-ms', '1000'], 'must be less than'),
                      (['--relay-urls', 'malformed'], 'an HTTP(S) authority'),
                      (['--relay-urls', 'direct', '--remote-relay', 'https://example.invalid/'], 'requires a relay-enabled mode')):
    rejected([*base, *args], message)
# All command addresses are parsed before a missing key can be accessed, even
# relay mode where SERVER_UDP is an otherwise-unused positional placeholder.
with tempfile.TemporaryDirectory() as directory:
    provisioned = run(['keygen', str(Path(directory) / 'key')])
    assert provisioned.returncode == 0, provisioned
    peer = provisioned.stdout.decode().strip()
    for local, udp, message in (('192.0.2.1:1234', '127.0.0.1:0', 'IPv4 loopback'),
                                ('127.0.0.1:0', '192.0.2.1:1234', 'IPv4 loopback')):
        rejected(['forward', '/missing', local, peer, udp, '--relay-urls', 'default'], message)
    for udp, backend, source, message in (('192.0.2.1:1234', '127.0.0.1:5432', '127.0.0.2', 'IPv4 loopback'),
                                         ('127.0.0.1:0', '192.0.2.1:5432', '127.0.0.2', 'IPv4 loopback'),
                                         ('127.0.0.1:0', '127.0.0.1:5432', '127.0.0.1', 'dedicated IPv4 loopback')):
        rejected(['serve', '/missing', udp, peer, backend, source], message)
for url, message in (
    ('ftp://example.invalid/', 'an HTTP(S) authority'),
    ('https://user:secret@example.invalid/', 'without credentials'),
    ('https://example.invalid/#fragment', 'without credentials or fragment'),
    ('https://example.invalid/ https://other.invalid/', 'no whitespace/control characters'),
    ('x' * 2049, '1..=2048 bytes'),
):
    rejected([*base, '--relay-urls', url], message)
for version in ('supervised-v1', 'supervised-v2', 'supervised-v999'):
    # Complete positional and option arguments: proves version mismatch, not arity.
    rejected([version, '/missing', '127.0.0.1:0', '/policy', '127.0.0.1:5432', '127.0.0.2', *options],
             f'unsupported supervisor launch contract {version}; expected supervised-v3')
rejected(['supervised-v3', '/missing', '127.0.0.1:0', '/policy', '127.0.0.1:5432', '127.0.0.2'],
         'requires explicit --relay-urls')
# The admission extension keeps the supervised-v3 name but requires four new
# explicit options. A complete pre-admission v3 command must fail closed too.
admission_options = {'--max-pending-handshakes', '--max-connections-per-peer',
                     '--max-streams', '--max-streams-per-peer'}
parent_options = [item for pair in zip(options[::2], options[1::2])
                  if pair[0] not in admission_options for item in pair]
rejected(['supervised-v3', '/missing', '127.0.0.1:0', '/policy', '127.0.0.1:5432',
          '127.0.0.2', *parent_options], 'requires explicit --max-pending-handshakes')
# Optional immutable pre-admission v3 executable: test the reverse direction.
prior = os.environ.get('PG_IROH_PRE_ADMISSION_BINARY')
if prior:
    result = subprocess.run([prior, 'supervised-v3', '/missing', '127.0.0.1:0',
                             '/policy', '127.0.0.1:5432', '127.0.0.2', *options],
                            capture_output=True, timeout=5)
    assert result.returncode and b'unknown option --max-pending-handshakes' in result.stderr, result
    assert b'ready' not in result.stdout and b'endpoint_online' not in result.stdout
    print('actual pre-admission v3 helper rejects extended flags before file access/networking')
# Ambient experimental settings are intentionally ignored, even when invalid.
environment = {**os.environ, 'IROH_LAB_RELAY': 'malformed', 'IROH_LAB_MAX_CONNECTIONS': '0',
               'IROH_LAB_SETUP_TIMEOUT_MS': 'bad', 'IROH_LAB_REMOTE_RELAY': 'invalid'}
# The private status extension is supervised-only and must name its reserved
# inherited datagram socket. Ordinary standalone/legacy launch stays optional.
rejected(['serve-file', '/missing', '127.0.0.1:0', '/missing', '127.0.0.1:5432', '127.0.0.2',
          '--status-fd', '3'], 'unknown option --status-fd')
rejected(['supervised-v3', '--status-fd', '4'], '--status-fd must be 3')
rejected(['supervised-v3', '--status-fd', '3'], 'status fd must be a datagram socket')
assert run(['--version'], environment).stdout == b'pg-iroh 0.1.3 launch=supervised-v3 alpn=pg-iroh/1\n'
with tempfile.TemporaryDirectory() as directory:
    key = str(Path(directory) / 'endpoint.key')
    provisioned = run(['keygen', key], environment)
    assert provisioned.returncode == 0, provisioned
    peer = provisioned.stdout.decode().strip()
    rejected(['forward', '/missing', '127.0.0.1:0', peer, '127.0.0.1:7432'],
             'default forward requires --remote-relay')
    for hint, message in ((None, 'default forward requires --remote-relay'),
                          ('https://example.invalid/', 'relay outside configured map'),
                          ('malformed', 'invalid --remote-relay')):
        args = ['forward', key, '127.0.0.1:0', peer, '127.0.0.1:7432', '--relay-urls', 'default']
        if hint is not None:
            args += ['--remote-relay', hint]
        rejected(args, message)
print(f'{count} invalid numeric configurations; invalid flags/coherence/hints and launch mismatches rejected; ambient lab settings ignored')

for option in ('--stream-receive-window', '--receive-window', '--send-window'):
    for value in ('0', '4095', '16777217', '-1', 'bad'):
        rejected([*base, option, value], option)
rejected([*base, '--stream-receive-window', '1048576'], 'must not exceed')
