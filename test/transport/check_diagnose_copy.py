#!/usr/bin/env python3
"""Source-only mocked checks: no containers, builds, network or timed transfers."""
import subprocess
from datetime import datetime, timedelta
import tempfile
from pathlib import Path
from unittest.mock import patch
import diagnose_copy as diagnostic


class FakeLab:
    def __init__(self):
        self.calls = []

    def sql(self, query):
        self.calls.append(query)
        return '16384'

    def inside(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        if args[0] == 'tunnel' and args[-1] == 'copy payload from stdin':
            raise subprocess.TimeoutExpired(args, 120)
        return subprocess.CompletedProcess(args, 0, stdout=b'fixture', stderr=b'')

    def psql(self, *args):
        return ['tunnel', *args]


def main():
    # Fixture generation/identity check only; no transfer or throughput test.
    data = diagnostic.fixture()
    assert len(data) == 16880794 and data.count(b'\n') == 16384
    lab = FakeLab()
    upload = {'setup': {}, '_started': diagnostic.time.monotonic()}
    diagnostic.transfer(lab, 'from', b'fixture', upload)
    assert upload['transfer']['status'] == 'timeout'
    assert upload['transfer']['deadline_seconds'] == 120
    for field in ('started_utc', 'finished_utc'):
        assert datetime.fromisoformat(upload['transfer'][field]).utcoffset() == timedelta(0)
    download = {'setup': {}, '_started': diagnostic.time.monotonic()}
    diagnostic.transfer(lab, 'to', b'fixture', download)
    assert download['transfer']['status'] == 'passed'
    assert download['verification']['status'] == 'passed'
    # Local seed and verification precede the tunneled download.
    tunnel = next(i for i, call in enumerate(lab.calls) if isinstance(call, tuple) and call[0] == ('tunnel', '-c', diagnostic.EXPORT))
    assert any(isinstance(call, tuple) and call[0][0] == 'psql' and call[0][-1] == 'copy payload from stdin' for call in lab.calls[:tunnel])
    with tempfile.TemporaryDirectory() as directory:
        lab.logs = Path(directory)
        (lab.logs / 'client.log').write_text('connected path=ip:127.0.0.1:7432\n')
        assert diagnostic.paths(lab, 'direct') == ['ip:127.0.0.1:7432']
        lab.default_map = {'https://public.invalid/'}
        try:
            diagnostic.paths(lab, 'default')
        except ValueError:
            pass
        else:
            raise AssertionError('silent direct fallback accepted')
        (lab.logs / 'client.log').write_text(
            'connected path=relay:https://public.invalid/\n'
            'path_sample connection=1 path=relay elapsed_ms=1000 rtt_us=10000\n')
        assert diagnostic.paths(lab, 'default') == ['relay:https://public.invalid/']
        for bad in (
            'connected path=relay:https://public.invalid/\npath_sample connection=1 path=direct\n',
            'connected path=relay:https://public.invalid/\npath_rtt path=ip:127.0.0.1:7432\n',
            'path_sample connection=1 path=relay\n',
            'connected path=relay:https://public.invalid/\npath_sample connection=1 path=unknown\n',
        ):
            (lab.logs / 'client.log').write_text(bad)
            try:
                diagnostic.paths(lab, 'default')
            except ValueError:
                pass
            else:
                raise AssertionError('missing URI, class mismatch or fallback accepted')
    with patch.object(diagnostic.protocol.Lab, 'run', return_value='off') as base:
        wrapper = object.__new__(diagnostic.DiagnosticLab)
        wrapper.observer = False
        assert wrapper.run('mock') == 'off'
        base.assert_called_once()
    print('PASS: fixture identity, independent timeout/download, local preload, path guard, observer off')


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Run without Python optimization; assertions are required')
    main()
