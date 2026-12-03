#!/usr/bin/env python3
"""Diagnostic wrapper: original protocol fixture/deadlines, external COPY observations."""
import argparse
import hashlib
import json
import subprocess
import threading
import time
from pathlib import Path
import test_protocol as protocol

class ObservedLab(protocol.Lab):
    def run(self, *args, **kwargs):
        number = self.commands + 1
        started = time.monotonic()
        copy = any('copy payload from stdin' == arg or 'copy (select * from payload order by id) to stdout' == arg for arg in args)
        stop = threading.Event()
        samples = []
        def observe():
            while not stop.is_set():
                before = time.monotonic()
                query = "select json_build_object('progress',(select json_agg(p) from (select command,type,bytes_processed,tuples_processed from pg_stat_progress_copy) p),'activity',(select json_agg(a) from (select state,wait_event_type,wait_event,query from pg_stat_activity where query like 'copy %') a))"
                try:
                    result = subprocess.run([protocol.PODMAN, 'exec', self.name, 'psql', '-XAtqw', '-U', 'postgres', '-c', query], capture_output=True, timeout=3)
                    samples.append({'elapsed_seconds': time.monotonic()-started, 'observer_seconds': time.monotonic()-before, 'exit':result.returncode, 'output':result.stdout.decode()})
                except subprocess.TimeoutExpired:
                    samples.append({'elapsed_seconds':time.monotonic()-started,'observer_timeout':True})
                stop.wait(2)
        thread = threading.Thread(target=observe)
        if copy:
            thread.start()
        outcome = 'error'
        output_bytes = None
        try:
            result = super().run(*args, **kwargs)
            outcome = result.returncode
            output_bytes = len(result.stdout)
            return result
        finally:
            elapsed = time.monotonic()-started
            stop.set()
            if copy:
                thread.join()
            record = {'command_number':number,'elapsed_seconds':elapsed,'outcome':outcome,'copy':copy,'input_bytes':len(kwargs.get('input') or b''),'output_bytes':output_bytes,'samples':samples}
            with (self.logs/'timings.jsonl').open('a') as out:
                out.write(json.dumps(record)+'\n')

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('mode', choices=['default','direct','datum'])
    args=parser.parse_args()
    lab=ObservedLab('us-west-1' if args.mode=='datum' else None, default_relay=args.mode=='default')
    print(lab.logs, flush=True)
    evidence={'recorded_at_utc':protocol.datetime.now(protocol.timezone.utc).isoformat(),'mode':args.mode,'rows':16384,'deadline_seconds':120,'status':'FAIL','harness_sha256':hashlib.sha256(Path(protocol.__file__).read_bytes()).hexdigest()}
    started=time.monotonic()
    try:
        evidence['result']=lab.test()
        evidence['status']='PASS'
    except Exception as error:
        evidence['error']=repr(error)
    finally:
        evidence['elapsed_seconds']=time.monotonic()-started
        lab.cleanup()
        (lab.logs/'observed-results.json').write_text(json.dumps(evidence,indent=2)+'\n')
        print(json.dumps(evidence),flush=True)
    return 0 if evidence['status']=='PASS' else 1

if __name__=='__main__':
    raise SystemExit(main())
