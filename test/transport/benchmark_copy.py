#!/usr/bin/env python3
"""Full COPY sweep through a bounded fixture-owned UDP delay proxy.

Run the entire phase under /tmp/pg-iroh-heavy-build.lock, with no concurrent build.
The proxy must be compiled from udp_delay.c; it is never installed in production.
"""
import argparse
import hashlib
import json
import os
import statistics
import sys
from pathlib import Path
import time
from test_protocol import Lab, BIN, PODMAN

class Benchmark(Lab):
    def __init__(self, delay, window, proxy):
        super().__init__(None)
        self.delay, self.window, self.proxy = delay, window, Path(proxy).resolve()
        self.proxy_process = None

    def helper_options(self):
        args = list(super().helper_options())
        for option in ('--stream-receive-window', '--receive-window', '--send-window'):
            args[args.index(option)+1] = str(self.window)
        return tuple(args)

    def run(self, *args, **kwargs):
        if args[:2] == (PODMAN, 'run'):
            args = (*args[:2], '-v', f'{self.proxy}:/tmp/udp-delay:ro', '-v', f'{self.proxy.parent / "proxy-only.so"}:/tmp/proxy-only.so:ro', *args[2:])
        return super().run(*args, **kwargs)

    def start(self, label, *args):
        if BIN in args and 'forward' in args:
            if self.proxy_process is None:
                self.proxy_process, _ = super().start('udp-delay', '/tmp/udp-delay', str(self.delay))
                time.sleep(.2)
            args = ('env', 'LD_PRELOAD=/tmp/proxy-only.so', *tuple('127.0.0.1:7433' if a == '127.0.0.1:7432' else a for a in args))
        return super().start(label, *args)

    def fault_tests(self, keys, server, server_log, client, client_log):
        data = b''.join(f'{i}\t{hashlib.sha256(str(i).encode()).hexdigest()*16}\n'.encode() for i in range(16384))
        assert len(data) == 16880794
        self.sql('create table payload (id integer primary key, body text not null)')
        outcomes = []
        for direction in ('from', 'to'):
            if direction == 'to':
                # Seed independently outside the timed tunnel even after FROM failure.
                self.sql('truncate payload')
                self.inside('psql', '-XAtqw', '-U', 'postgres', '-c', 'copy payload from stdin', input=data)
                assert self.sql('select count(*) from payload') == '16384'
            started = time.monotonic()
            result = {'direction': direction, 'deadline_seconds': 120}
            try:
                query = 'copy payload from stdin' if direction == 'from' else 'copy (select * from payload order by id) to stdout'
                response = self.inside(*self.psql('-c', query), **({'input': data} if direction == 'from' else {}))
                if direction == 'to':
                    assert response.stdout == data
                else:
                    assert self.sql('select count(*) from payload') == '16384'
                result['status'] = 'PASS'
            except Exception as error:
                result.update(status='FAIL', error=repr(error))
            result['seconds_inclusive_podman_psql'] = time.monotonic()-started
            if result['status'] == 'PASS':
                result['bytes_per_second_inclusive'] = len(data)/result['seconds_inclusive_podman_psql']
            outcomes.append(result)
        assert self.proxy_process.poll() is None, 'proxy failed; see log (overflow/flow bound)'
        paths = [line for line in client_log.read_text().splitlines() if line.startswith(('connected ', 'path_rtt '))]
        connected = [line for line in paths if line.startswith('connected ')]
        rtts = [int(line.rsplit('rtt_us=', 1)[1]) / 1000 for line in paths if line.startswith('path_rtt ')]
        assert connected and rtts, ('missing connection or measured RTT evidence', paths)
        assert all('ip:127.0.0.1:7433' in line for line in paths), paths
        measured_median = statistics.median(rtts)
        # Timer/coalescing/host scheduling are not isolated here. Require a
        # substantial delay floor and reject pathological scheduling stalls.
        lower, upper = 1.5 * self.delay, 1000 + 10 * self.delay
        assert all(rtt > 0 for rtt in rtts) and lower <= measured_median <= upper, (rtts, lower, upper)
        memory = self.inside('sh', '-ec', 'for p in /proc/[0-9]*; do if [ "$(cat "$p/comm" 2>/dev/null)" = pg-iroh ]; then echo "$p"; sed -n "/^VmRSS:/p; /^VmHWM:/p" "$p/status"; fi; done').stdout.decode()
        peaks = [int(line.split()[1]) for line in memory.splitlines() if line.startswith('VmHWM:')]
        assert len(peaks) >= 2 and max(peaks) <= 262144, memory
        return dict(measured_rtt_median_ms=measured_median, measured_rtt_acceptance_ms=[lower, upper], helper_hwm_limit_kib=262144, helper_hwm_kib=peaks, outcomes=outcomes, rows=16384, bytes_each_way=len(data), sha256=hashlib.sha256(data).hexdigest(),
                    simulated_one_way_delay_ms=self.delay, simulated_rtt_ms=2*self.delay,
                    window_bytes=self.window, path_samples=paths, helper_memory_after_copy=memory,
                    proxy_bound='8 flows, 4096 packets of at most 2048 bytes; overflow aborts',
                    timing_scope='includes podman exec, psql start, TLS/SCRAM setup and COPY; not isolated wire throughput')

if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--binary', required=True)
    p.add_argument('--proxy', required=True)
    p.add_argument('--output', required=True)
    p.add_argument('--delay-ms', type=int, choices=[0, 10, 40], required=True)
    p.add_argument('--window', type=int, choices=[262144, 1048576, 4194304], required=True)
    a = p.parse_args()
    os.environ['PG_IROH_TRANSPORT_BINARY'] = str(Path(a.binary).resolve())
    lab = Benchmark(a.delay_ms, a.window, a.proxy)
    result = dict(inherited_harness_sha256=hashlib.sha256(Path(__file__).with_name('test_protocol.py').read_bytes()).hexdigest(), harness_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), proxy_sha256=hashlib.sha256(Path(a.proxy).read_bytes()).hexdigest(), shim_sha256=hashlib.sha256((Path(a.proxy).parent / 'proxy-only.so').read_bytes()).hexdigest(), binary_sha256=hashlib.sha256(Path(a.binary).read_bytes()).hexdigest(), logs=str(lab.logs))
    try:
        result['result'] = lab.test()
    except Exception as error:
        result.update(status='FAIL', error=repr(error))
    finally:
        try:
            lab.cleanup()
        except Exception as error:
            result['cleanup_error'] = repr(error)
        Path(a.output).write_text(json.dumps(result, indent=2)+'\n')

    sys.exit(0 if 'cleanup_error' not in result and 'result' in result and all(item['status'] == 'PASS' for item in result['result']['outcomes']) else 1)
