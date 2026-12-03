#!/usr/bin/env python3
"""CLI signal lifetime and explicit standalone reload mode (Linux)."""
import argparse
import hashlib
import json
from pathlib import Path
import signal
import subprocess
import tempfile
import time


def wait_for(fn):
    end = time.monotonic() + 5
    while not fn():
        assert time.monotonic() < end, 'signal readiness deadline exceeded'
        time.sleep(.01)


def test(binary):
    with tempfile.TemporaryDirectory(prefix='pg-iroh-reload-signal-') as tmp:
        root = Path(tmp)
        key = root / 'key'
        peer = subprocess.check_output([binary, 'keygen', str(key)], text=True).strip()
        policy = root / 'policy'
        policy.write_text(peer + '\n')
        cases = []
        for mode, allowed in [('serve-file', str(policy)), ('serve', peer)]:
            output = root / (mode + '.log')
            with output.open('w') as stream:
                # Matches the supervisor child mask, including pending signal before exec.
                previous = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGHUP})
                try:
                    process = subprocess.Popen([binary, mode, str(key), '127.0.0.1:0', allowed,
                                                '127.0.0.1:9', '127.0.0.2', '--relay-urls', 'direct'],
                                               stdout=stream, stderr=stream)
                    process.send_signal(signal.SIGHUP)
                finally:
                    signal.pthread_sigmask(signal.SIG_SETMASK, previous)
                try:
                    wait_for(lambda: 'server_ready' in output.read_text())
                    expected = 'policy_reload success' if mode == 'serve-file' else 'policy_reload ignored mode=serve'
                    wait_for(lambda: expected in output.read_text())
                    assert process.poll() is None
                    cases.append(mode + '_pending_startup_hup_survives')
                    if mode == 'serve-file':
                        for invalid in ('invalid\n', peer[:20]):
                            time.sleep(1.05)
                            old_failures = output.read_text().count('policy_reload failed')
                            policy.write_text(invalid)
                            process.send_signal(signal.SIGHUP)
                            wait_for(lambda: output.read_text().count('policy_reload failed') > old_failures)
                            assert process.poll() is None
                        policy.write_text(peer + '\n')
                        old = output.read_text().count('policy_reload success')
                        process.send_signal(signal.SIGHUP)
                        wait_for(lambda: output.read_text().count('policy_reload success') > old)
                        cases.append('standalone_file_reload_failure_and_recovery')
                finally:
                    process.terminate()
                    process.wait(timeout=5)
        print(json.dumps({'status': 'passed', 'cases': cases,
                          'helper_sha256': hashlib.sha256(Path(binary).read_bytes()).hexdigest()}))


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Run without Python optimization: acceptance checks require assertions')
    parser = argparse.ArgumentParser()
    parser.add_argument('binary')
    test(parser.parse_args().binary)
