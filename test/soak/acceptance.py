#!/usr/bin/env python3
"""Serial, disposable sustained traffic and fault acceptance. Never attaches to services."""
import argparse
import hashlib
import json
import os
import signal
import sys
import threading
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'test/transport'))
from test_faults import FaultLab, Client
from test_protocol import BIN, PODMAN, UDP
from run import percentile

LIMITS = dict(p95_ms=1000, p99_ms=2000, steady_errors=0, rss_kib=262144,
              fd=128, growth_rss_kib=32768, growth_fd=16, recovery_s=35)


class Acceptance(FaultLab):
    def __init__(self, args):
        super().__init__('us-west-1' if args.datum_relay else None)
        self.args = args
        self.began = time.monotonic()
        self.baselines = {}
        self.pause_load = threading.Event()
        self.load_lock = threading.Lock()
        self.load_port = '6432'
        self.phase = 'fault'
        self.pidfiles = ['/tmp/server.pid','/tmp/client.pid']
        self.fault_resource_errors = []
        # Bind the measurements to the oracle, launch, gate and percentile code too.
        # Those modules are imported or copied into the fixture during a run.
        self.source_paths = [
            *sorted((ROOT/'transport/src').glob('*.rs')),
            ROOT/'transport/Cargo.toml', ROOT/'transport/Cargo.lock', Path(__file__),
            ROOT/'test/soak/run.py',
            ROOT/'test/transport/test_protocol.py',
            ROOT/'test/transport/test_faults.py',
            ROOT/'test/transport/fault_gate.py',
        ]
        self.source_hashes = {str(path.relative_to(ROOT)):hashlib.sha256(path.read_bytes()).hexdigest() for path in self.source_paths}
        self.source_commit = self.run('git','-C',str(ROOT),'rev-parse','HEAD').stdout.decode().strip()

    def resources(self, check_growth=True):
        script = r'''for f in "$@"; do
 p=$(cat "$f"); test "$(readlink /proc/$p/exe)" = /usr/local/bin/pg-iroh
 a=$(awk '{print $22}' /proc/$p/stat)
 r=$(awk '/VmRSS:/ {print $2}' /proc/$p/status)
 n=$(ls /proc/$p/fd | wc -l)
 test "$a" = "$(awk '{print $22}' /proc/$p/stat)"
 echo "$f $p $a $r $n"
done'''
        rows = self.inside('sh', '-ec', script, 'resources', *self.pidfiles).stdout.decode().splitlines()
        assert len(rows) == 2, 'missing resource measurement'
        samples = []
        for row in rows:
            role, pid, generation, rss, fd = row.split()
            rss, fd = int(rss), int(fd)
            assert 0 < rss <= LIMITS['rss_kib'] and 0 < fd <= LIMITS['fd'], row
            key = (role, pid, generation)
            baseline = self.baselines.setdefault(key, (rss, fd))
            if check_growth:
                assert rss-baseline[0] <= LIMITS['growth_rss_kib'], row
                assert fd-baseline[1] <= LIMITS['growth_fd'], row
            samples.append(dict(role=role, pid=int(pid), start_ticks=int(generation), rss_kib=rss, fd=fd))
        return dict(elapsed_s=time.monotonic()-self.began, helpers=samples)

    def sustained(self):
        self.inside('sh', '-ec', 'printf "SELECT 1;\\n" > /tmp/soak.sql')
        env, conn = self.pgargs()
        remaining = self.args.duration
        with (self.logs/'traffic.jsonl').open('w') as traffic, (self.logs/'resources.jsonl').open('w') as resources:
            index = 0
            while remaining:
                seconds = min(30, remaining)
                errors = []
                stop = threading.Event()
                def sample():
                    while not stop.is_set():
                        try:
                            resources.write(json.dumps(self.resources())+'\n'); resources.flush()
                        except Exception as error:
                            errors.append(str(error)); return
                        stop.wait(5)
                worker = threading.Thread(target=sample)
                worker.start()
                prefix = f'/tmp/soak-{index}'
                start = time.monotonic()
                try:
                    reply = self.inside(*env, 'pgbench', '-n', '-c', '2', '-j', '1', '-R', str(self.args.rate),
                                        '-T', str(seconds), '-l', '--log-prefix', prefix,
                                        '-f', '/tmp/soak.sql', conn, check=False)
                finally:
                    stop.set(); worker.join()
                (self.logs/f'pgbench-{index}.txt').write_bytes(reply.stdout+reply.stderr)
                raw = self.inside('sh', '-ec', 'cat "$1".*', 'sh', prefix).stdout
                (self.logs/f'pgbench-{index}.log').write_bytes(raw)
                latencies, failed = [], 0
                for line in raw.decode().splitlines():
                    fields = line.split()
                    assert len(fields) >= 6, 'malformed traffic row'
                    if fields[2] == 'failed': failed += 1
                    else: latencies.append(float(fields[2])/1000)
                assert latencies, 'missing latency measurements'
                latencies.sort()
                row = dict(start_s=start-self.began, end_s=time.monotonic()-self.began,
                           requested_s=seconds, completed=len(latencies), errors=failed,
                           latency_ms={str(q):percentile(latencies,q/100) for q in (50,95,99)})
                traffic.write(json.dumps(row)+'\n'); traffic.flush()
                assert reply.returncode == 0 and failed == 0, 'steady traffic failure'
                assert row['latency_ms']['95'] <= LIMITS['p95_ms'] and row['latency_ms']['99'] <= LIMITS['p99_ms'], row
                assert not errors, errors
                remaining -= seconds; index += 1

    def fault_tests(self, keys, server, server_log, client, client_log):
        self.sustained()
        stop = threading.Event()
        def load():
            with (self.logs/'fault-traffic.jsonl').open('w') as stream:
                while not stop.is_set():
                    if self.pause_load.is_set():
                        stop.wait(.1); continue
                    began = time.monotonic()
                    try:
                        with self.load_lock:
                            if self.pause_load.is_set(): continue
                            phase = self.phase
                            reply = self.inside(*self.psql('-c','select 1',port=self.load_port),check=False)
                        row = dict(returncode=reply.returncode, phase=phase)
                    except Exception as error:
                        row = dict(exception=str(error))
                    ended = time.monotonic()
                    try:
                        row['resources'] = self.resources(check_growth=False)
                    except AssertionError as error:
                        self.fault_resource_errors.append(str(error))
                        row['resource_violation'] = str(error)
                    except Exception as error:
                        row['resources_missing'] = str(error)
                        if self.phase not in ('helper_kill','postgres_restart'):
                            self.fault_resource_errors.append(str(error))
                    row.update(start_s=began-self.began,end_s=ended-self.began, latency_ms=(ended-began)*1000)
                    stream.write(json.dumps(row)+'\n'); stream.flush()
                    stop.wait(.1)
        worker = threading.Thread(target=load)
        worker.start()
        try:
            result = self.exercises(keys,server,server_log,client,client_log)
            return result
        finally:
            stop.set(); worker.join()
            assert not self.fault_resource_errors, self.fault_resource_errors

    def exercises(self, keys, server, server_log, client, client_log):
        # Small local socket storm includes clients which drip only a startup byte.
        # Socket count is bounded; no shared network state is changed.
        script = """import socket,time,json
sockets=[]
refused=0
try:
 for i in range(72):
  try:
   s=socket.create_connection(('127.0.0.1',6432),timeout=2)
   sockets.append(s)
   s.sendall(b'\\x00')
  except OSError:refused+=1
 open('/tmp/storm.ready','w').close()
 time.sleep(11)
 for s in sockets:
  s.settimeout(.02)
  try:
   if s.recv(1)==b'':refused+=1
  except socket.timeout:pass
  except OSError:refused+=1
 print(json.dumps(dict(opened=len(sockets),refused=refused,hold_s=11)))
finally:
 for s in sockets:s.close()
"""
        storm_started = time.monotonic()
        self.phase = 'storm_slow_startup'
        replies = []
        storm_errors = []
        def storm_run():
            try: replies.append(self.inside('python3','-c',script))
            except Exception as error: storm_errors.append(str(error))
        storm_worker = threading.Thread(target=storm_run)
        storm_worker.start()
        try:
            self.wait_for(lambda:self.inside('test','-f','/tmp/storm.ready',check=False).returncode == 0,seconds=30)
            storm_during = self.resources(check_growth=False)
        finally:
            storm_worker.join()
        assert not storm_errors, storm_errors
        storm_counts = json.loads(replies[0].stdout)
        assert storm_counts['refused'] > 0, 'no admission rejection observed'
        storm_resources = self.resources()
        self.phase = 'storm_recovery'
        self.wait_for(lambda:self.inside(*self.psql('-c','select 1'),check=False).returncode == 0, seconds=35)
        self.phase = 'slow_reader'
        self.run(PODMAN,'cp',str(ROOT/'test/transport/fault_gate.py'),self.name+':/tmp/fault_gate.py')
        self.gate('slow-reader',6546,'127.0.0.1',6432)
        slow = Client(self,'slow_reader',6546)
        try:
            hold = self.control('slow-reader','hold')
            slow.send("select repeat('x',1024) from generate_series(1,65536)", 'SLOW_READER_DONE')
            blocked = self.wait_for(lambda: state if (state:=self.control('slow-reader','status'))['snapshot'][-1]['queued'][1] == 65536 else None,seconds=15)
            current = blocked['snapshot'][-1]
            assert current['delivered'][1] == hold['snapshot'][-1]['delivered'][1]
            self.wait_for(lambda:self.sql(f"select wait_event from pg_stat_activity where pid={int(slow.pid)}") == 'ClientWrite',seconds=15)
            assert 'SLOW_READER_DONE' not in slow.path.read_text()
            slow_resources = self.resources(check_growth=False)
            self.control('slow-reader','sever')
            slow.failed(timeout=35)
        finally:
            slow.close()
        self.phase = 'slow_reader_recovery'
        self.wait_for(lambda:self.inside(*self.psql('-c','select 1'),check=False).returncode == 0,seconds=35)
        # Terminate only the exact fixture server and explicitly relaunch standalone.
        pid = self.inside('cat','/tmp/server.pid').stdout.decode().strip()
        ticks = self.inside('sh','-ec',f"awk '{{print $22}}' /proc/{int(pid)}/stat").stdout.decode().strip()
        self.phase = 'helper_kill'
        killed = time.monotonic()
        self.inside('sh','-ec',f"test \"$(awk '{{print $22}}' /proc/{int(pid)}/stat)\" = {int(ticks)} && kill -9 {int(pid)}")
        server.wait(timeout=10)
        self.pidfiles[0] = '/tmp/replacement-server.pid'
        server, server_log = self.start('replacement-server',BIN,'serve','/tmp/server.key',UDP,keys['allowed'],'127.0.0.1:5432','127.0.0.2')
        self.wait_for(lambda:'server_ready' in server_log.read_text(),server,seconds=20)
        self.wait_for(lambda:self.inside(*self.psql('-c','select 1'),check=False).returncode == 0,server,seconds=20)
        helper_recovery = time.monotonic()-killed
        assert helper_recovery <= 20
        # Existing independent observer + directional hold oracle runs unmodified.
        self.pause_load.set()
        with self.load_lock: pass
        # Wait for the previous finite read-only session to finish before exact dial accounting.
        self.wait_for(lambda:self.sql("select count(*) from pg_stat_activity where client_addr='127.0.0.2'") == '0',seconds=35)
        result = super().fault_tests(keys, server, server_log, client, client_log)
        self.load_port = '6432'
        self.phase = 'postgres_restart'
        self.pause_load.clear()
        restart_started = time.monotonic()
        self.run(PODMAN,'restart','--time','5',self.name)
        self.wait_for(lambda:self.inside('pg_isready','-q','-U','postgres',check=False).returncode == 0,seconds=35)
        pg_server, pg_server_log = self.start('pg-restart-server',BIN,'serve','/tmp/server.key',UDP,keys['allowed'],'127.0.0.1:5432','127.0.0.2')
        self.wait_for(lambda:'server_ready' in pg_server_log.read_text(),pg_server,seconds=20)
        self.pidfiles = ['/tmp/pg-restart-server.pid','/tmp/pg-restart-client.pid']
        pg_client, pg_client_log = self.start('pg-restart-client',BIN,'forward','/tmp/allowed.key','127.0.0.1:6432',keys['server'],UDP)
        self.wait_for(lambda:self.inside(*self.psql('-c','select 1'),check=False).returncode == 0,pg_server,pg_client,seconds=35)
        restart_recovery = time.monotonic()-restart_started
        assert restart_recovery <= 35
        result['runner_start_monotonic_s'] = self.began
        result['helper_kill_started_s'] = killed-self.began
        result['storm_started_s'] = storm_started-self.began
        result['postgres_restart_started_s'] = restart_started-self.began
        result['postgres_container_restart_recovery_s'] = restart_recovery
        result['helper_kill_recovery_s'] = helper_recovery
        result['storm_sockets'] = 72
        result['slow_reader'] = dict(hold=hold, blocked=blocked, resources=slow_resources, maximum_result_payload_bytes=67108864)
        result['storm_counts'] = storm_counts
        result['storm_resources_during'] = storm_during
        result['storm_resources_after_release'] = storm_resources
        result['offered_rate_tps'] = self.args.rate
        result['sustained_requested_s'] = self.args.duration
        result['full_duration'] = self.args.duration >= 86400
        result['thresholds'] = LIMITS
        result['source_commit'] = self.source_commit
        result['source_hashes'] = self.source_hashes
        assert self.source_hashes == {str(path.relative_to(ROOT)):hashlib.sha256(path.read_bytes()).hexdigest() for path in self.source_paths}, 'source files changed during validation'
        result['elapsed_s'] = time.monotonic()-self.began
        return result

    def relay_faults(self, keys, direct, begin, gone, alive):
        result = super().relay_faults(keys, direct, begin, gone, alive)
        # The inherited gate is exclusive to this fixture's forwarder. No host routes change.
        windows = []
        self.pidfiles[1] = '/tmp/gated-relay.pid'
        self.load_port = '6435'
        self.phase = 'relay_blackhole'
        self.pause_load.clear()
        for seconds in (5, 15, 60):
            self.inside(*self.psql('-c', 'select 1', port='6435'))
            before = self.control('egress', 'status')
            assert any(not x['closed'] and min(x['delivered']) > 0 for x in before['snapshot'])
            self.phase = f'relay_blackhole_{seconds}s'
            outage = self.control('egress', 'blackhole')
            attempts = []
            start = time.monotonic()
            while time.monotonic()-start < seconds:
                reply = self.inside(*self.psql('-c', 'select 1', port='6435'), check=False)
                attempts.append(dict(elapsed_s=time.monotonic()-start, returncode=reply.returncode))
                time.sleep(min(.2, max(0, seconds-(time.monotonic()-start))))
            restore = self.control('egress', 'restore')
            self.phase = 'relay_recovery'
            restored = time.monotonic()
            self.wait_for(lambda:self.inside(*self.psql('-c','select 1',port='6435'),check=False).returncode == 0, seconds=35)
            recovery = time.monotonic()-restored
            assert recovery <= LIMITS['recovery_s']
            prior = {x['id']:x['delivered'] for x in outage['snapshot']}
            assert all(x['delivered'] == prior.get(x['id'],[0,0]) for x in restore['snapshot']), 'bytes forwarded during blackhole'
            actual = (restore['ns']-outage['ns'])/1e9
            assert actual >= seconds
            alive()
            windows.append(dict(requested_s=seconds, actual_s=actual, overshoot_s=actual-seconds, outage=outage, restore=restore,
                                attempts=attempts, recovery_s=recovery))
        self.pause_load.set()
        with self.load_lock: pass
        result['sustained_outages'] = windows
        return result


def main():
    if not __debug__: raise SystemExit('assertions required')
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--duration', type=int, required=True)
    p.add_argument('--rate',type=int,default=100,help='offered TPS,1..100; recorded separately from achieved throughput')
    p.add_argument('--disposable-image', required=True)
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument('--direct', action='store_true')
    mode.add_argument('--datum-relay', action='store_true')
    args = p.parse_args()
    if args.duration <= 0: p.error('duration must be positive')
    if not 1 <= args.rate <= 100: p.error('rate must be1..100 TPS')
    os.environ['PG_IROH_TRANSPORT_IMAGE'] = args.disposable_image
    for sig in (signal.SIGTERM,signal.SIGINT):
        signal.signal(sig, lambda signum,_:signal.default_int_handler(signum,None))
    lab = Acceptance(args)
    print('Artifacts: '+str(lab.logs),flush=True)
    (lab.logs/'contract.json').write_text(json.dumps(dict(thresholds=LIMITS, duration=args.duration, offered_rate_tps=args.rate, mode='datum' if args.datum_relay else 'direct'),indent=2)+'\n')
    try:
        result = lab.test()
        (lab.logs/'acceptance.json').write_text(json.dumps(result,indent=2)+'\n')
    except BaseException as error:
        (lab.logs/'failure.json').write_text(json.dumps(dict(error=str(error), traceback=traceback.format_exc(), elapsed_s=time.monotonic()-lab.began),indent=2)+'\n')
        raise
    finally:
        lab.cleanup()

if __name__ == '__main__': main()
