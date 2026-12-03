#!/usr/bin/env python3
"""Bounded helper-generation probe in a fresh offline package fixture."""
import argparse
import json
import shlex
import threading
import time
from pathlib import Path

import run as soak


def probe(out, inside, sql, evidence):
    began = time.monotonic()
    result = {'status': 'failed', 'workload': 'fresh tunneled psql sessions: SELECT pg_sleep(0.5), 1',
              'samples': [], 'traffic': [], 'missing_measurements': [],
              'helper_sha256': inside('sha256sum', soak.fixture.BIN).stdout.decode().split()[0]}
    stop = threading.Event()
    def stamp():
        return time.monotonic() - began
    def sample():
        rows = inside('sh', '-ec', 'wanted=client\n' + soak.PROC + '\nsu postgres -s /bin/sh -c ' + shlex.quote('wanted=server\n' + soak.PROC)).stdout.decode().splitlines()
        helpers = []
        for row in rows:
            role, pid, ticks, rss, fd = row.split()
            helpers.append(dict(role=role, pid=int(pid), start_ticks=int(ticks), rss_kib=int(rss), fd=int(fd)))
        postmaster = inside('sh', '-ec', "awk '{print $1, $22}' /proc/1/stat").stdout.decode().strip()
        entry = dict(elapsed_s=stamp(), helpers=helpers, postmaster_pid_start_ticks=postmaster)
        result['samples'].append(entry)
        if sorted(h['role'] for h in helpers) != ['client', 'server']:
            result['missing_measurements'].append(dict(elapsed_s=stamp(), reason='missing or ambiguous helper', sample=entry))
        return entry
    def traffic():
        while not stop.is_set():
            start = stamp()
            try:
                reply = sql('SELECT pg_sleep(0.5), 1 /* generation_probe */', tunnel=True, check=False)
                result['traffic'].append(dict(start_s=start, end_s=stamp(), returncode=reply.returncode,
                                              stdout=reply.stdout.decode(), stderr=reply.stderr.decode()))
            except Exception as error:
                result['traffic'].append(dict(start_s=start, end_s=stamp(), exception=str(error)))
            stop.wait(.1)
    worker = threading.Thread(target=traffic)
    try:
        old = sample()
        assert sorted(h['role'] for h in old['helpers']) == ['client', 'server']
        worker.start()
        deadline = time.monotonic() + 10
        while not any(t.get('returncode') == 0 for t in result['traffic']):
            if time.monotonic() > deadline:
                raise RuntimeError('no successful pre-fault workload')
            time.sleep(.1)
        # Observe an active tunneled query before killing only this fixture's helper.
        soak.fixture.wait(lambda: sql("SELECT count(*) FROM pg_stat_activity WHERE pid <> pg_backend_pid() AND state='active' AND query LIKE '%generation_probe%'").stdout.strip() != b'0', seconds=10)
        result['active_workload_observed_s'] = stamp()
        server = next(h for h in old['helpers'] if h['role'] == 'server')
        result['fault'] = dict(signal='SIGKILL', elapsed_s=stamp(), target=server)
        # Recheck starttime as the owning user immediately before signaling.
        kill = f'test "$(awk \'{{print $22}}\' /proc/{server["pid"]}/stat)" = {server["start_ticks"]} && kill -9 {server["pid"]}'
        inside('su', 'postgres', '-s', '/bin/sh', '-c', kill)
        deadline = time.monotonic() + 20
        new = None
        while time.monotonic() < deadline:
            current = sample()
            assert current['postmaster_pid_start_ticks'] == old['postmaster_pid_start_ticks'], 'postmaster changed'
            candidates = [h for h in current['helpers'] if h['role'] == 'server']
            if len(candidates) == 1 and (candidates[0]['pid'], candidates[0]['start_ticks']) != (server['pid'], server['start_ticks']):
                if new is None:
                    new = current
                if any(t.get('returncode') == 0 and t['start_s'] > new['elapsed_s'] for t in result['traffic']):
                    break
            time.sleep(.2)
        assert new is not None, 'new server generation not sampled'
        assert any(t.get('returncode') == 0 and t['start_s'] > new['elapsed_s'] for t in result['traffic']), 'no new successful traffic'
        result['old_generation'] = server
        result['new_generation'] = next(h for h in new['helpers'] if h['role'] == 'server')
        result['postmaster_unchanged'] = True
        result['status'] = 'passed'
    finally:
        stop.set()
        if worker.ident is not None:
            worker.join()
        result['elapsed_s'] = stamp()
        result['observed_failed_sessions'] = sum(t.get('returncode', -1) != 0 for t in result['traffic'])
        (out / 'restart.json').write_text(json.dumps(result, indent=2) + '\n')


def main():
    if not __debug__:
        raise SystemExit('Run without python -O')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--disposable-image', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    soak.fixture.IMAGE = args.disposable_image
    soak.fixture.RESULT = args.output / 'fixture.json'
    soak.fixture.run_case('direct', lambda inside, sql, evidence: probe(args.output, inside, sql, evidence))


if __name__ == '__main__':
    main()
