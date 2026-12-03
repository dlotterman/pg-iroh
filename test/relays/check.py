#!/usr/bin/env python3
"""Small offline CLI + PG18 supervisor fixtures; root, current package installed.

Uses unreachable loopback relay URLs and a 50ms registration deadline. This
checks map construction/launch validation, not successful relay transport.
"""
import os
import pathlib
import pwd
import shutil
import subprocess
import tempfile
import time

HELPER = '/usr/lib/postgresql/18/bin/pg-iroh'
RELAYS = 'http://127.0.0.1:9/,http://127.0.0.1:10/'


def run(*args, ok=True):
    result = subprocess.run(args, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=15)
    assert not ok or result.returncode == 0, result.stdout
    return result


root = pathlib.Path(tempfile.mkdtemp(prefix='relay39-'))
owner = pwd.getpwnam('postgres')
os.chown(root, owner.pw_uid, owner.pw_gid)


def pg(*args, ok=True):
    return run('runuser', '-u', 'postgres', '--', *map(str, args), ok=ok)


try:
    key = root / 'key'
    peer = pg(HELPER, 'keygen', key).stdout.strip()
    policy = root / 'policy'
    policy.write_text(peer + '\n')
    policy.chmod(0o600)
    os.chown(policy, owner.pw_uid, owner.pw_gid)
    forward = [HELPER, 'forward', str(key), '127.0.0.1:0', peer, '127.0.0.1:0']
    invalid = ['', RELAYS + ',', 'https://ONE.invalid:443,https://one.invalid/', ','.join(f'http://127.0.0.1:{n}/' for n in range(1, 10))]
    for value in invalid:
        result = pg(*forward, '--relay-urls', value, ok=False)
        assert result.returncode and 'configured_relay' not in result.stdout, result.stdout
    result = pg(*forward, '--relay-urls', RELAYS, ok=False)
    assert result.returncode and 'requires --remote-relay' in result.stdout, result.stdout
    result = pg(*forward, '--relay-urls', RELAYS, '--remote-relay', 'http://127.0.0.1:11/', ok=False)
    assert result.returncode and 'outside configured map' in result.stdout, result.stdout
    for options in [[], ['--relay-urls', 'http://127.0.0.1:9/'], ['--relay-urls', RELAYS, '--remote-relay', 'http://127.0.0.1:10/']]:
        command = forward if options else [HELPER, 'serve', str(key), '127.0.0.1:0', peer, '127.0.0.1:5432', '127.0.0.2']
        result = pg(*command, *options, '--relay-timeout-ms', '50', ok=False)
        assert result.returncode and 'configured_relay' in result.stdout, result.stdout
        if options:
            emitted = [line.split(' url=')[1] for line in result.stdout.splitlines() if line.startswith('configured_relay')]
            assert set(emitted) == set((RELAYS if '--remote-relay' in options else options[1]).split(',')), result.stdout
    data = root / 'data'
    pg('initdb', '-D', data, '-A', 'trust', '--no-locale')
    with (data / 'postgresql.conf').open('a') as config:
        config.write(f"\nlisten_addresses=''\nunix_socket_directories='{root}'\nshared_preload_libraries='pg_iroh'\npg_iroh.helper_path='{HELPER}'\npg_iroh.enabled=on\npg_iroh.key_file='{key}'\npg_iroh.peer_policy_file='{policy}'\npg_iroh.udp_address='127.0.0.1:0'\npg_iroh.relay_timeout_ms=50\npg_iroh.relay_urls='{RELAYS}'\n")
    log = root / 'log'
    pg('pg_ctl', '-D', data, '-l', log, 'start')
    for _ in range(100):
        output = log.read_text()
        if 'could not register with configured relay map' in output:
            break
        time.sleep(.05)
    assert f'relay_urls={RELAYS} ' in output, output
    emitted = [line.split(' url=')[1] for line in output.splitlines() if line.startswith('configured_relay')]
    assert set(emitted) == set(RELAYS.split(',')), output
    assert 'server_ready' not in output, output
    pg('pg_ctl', '-D', data, '-m', 'fast', 'stop')
    with (data / 'postgresql.conf').open('a') as config:
        config.write(f"\npg_iroh.relay_urls='{RELAYS},'\n")
    log.unlink()
    pg('pg_ctl', '-D', data, '-l', log, 'start')
    for _ in range(100):
        output = log.read_text()
        if 'each relay URL' in output:
            break
        time.sleep(.05)
    assert 'each relay URL' in output and 'configured_relay' not in output and 'server_ready' not in output, output
    print('PASS: CLI default/single/list maps, missing/outside home rejection, malformed lists; PG18 GUC -> supervisor -> helper map and invalid-list startup rejection. No relay registration or failover claimed.')
finally:
    if (root / 'data').exists():
        pg('pg_ctl', '-D', root / 'data', '-m', 'immediate', 'stop', ok=False)
    shutil.rmtree(root)
