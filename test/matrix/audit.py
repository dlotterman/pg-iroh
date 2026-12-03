#!/usr/bin/env python3
"""Read-only audit of completed matrix evidence; does not rerun protocol tests."""
import argparse
import hashlib
import json
from pathlib import Path
import time

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('platform',type=Path)
parser.add_argument('output',type=Path)
args=parser.parse_args();started=time.monotonic();records=[]
for cell in json.loads((args.platform/'results.json').read_text()):
    directory=args.platform/cell['version']
    result=json.loads((directory/'runtime/result.json').read_text())
    fixture_hashes={name:hashlib.sha256((directory/name).read_bytes()).hexdigest()==digest
                    for name,digest in cell.get('fixture_sha256',{}).items()}
    logs={name:(directory/'runtime'/name).is_file() and (directory/'runtime'/name).stat().st_size>0
          for name in ('server.log','forward.log')}
    # Failure actions (e.g. bad authentication) are intentional; elapsed bounds
    # apply independently of return status.
    bounds=all(action['elapsed']<action['bound'] for action in result['actions'])
    records.append({'version':cell['version'],'cell_status':cell['status'],'runtime_status':result['status'],
                    'runtime_json_parsed':True,'expected_logs_present':logs,'fixture_hash_matches':fixture_hashes,
                    'all_action_bounds_met':bounds,'runtime_total_bound_met':result['elapsed']<result['total_bound'],
                    'final_shutdown_logged':'database system is shut down' in (directory/'runtime/server.log').read_text(),
                    'helper_absence_recorded':result['cleanup_no_helper'],
                    'explicit_postmaster_cleanup_assertion':result.get('cleanup_confirmed'),
                    'postmaster_cleanup_limitation':None if 'cleanup_confirmed' in result else
                    'Original fixture did not explicitly assert postmaster PID/start absence or PID-file absence; shutdown logs and final owned-container removal retained. No retroactive assertion.'})
cleanup=json.loads((args.platform/'cleanup.json').read_text())
report={'records':records,'owned_container_cleanup':cleanup,'elapsed':time.monotonic()-started,'bound':30,
        'mutated_completed_results':False,'protocol_tests_rerun':False}
args.output.write_text(json.dumps(report,indent=2)+'\n')
assert report['elapsed']<30 and cleanup['absent']
assert len(records)==5 and all(r['cell_status']=='passed' and r['runtime_status']=='passed' and
    all(r['expected_logs_present'].values()) and all(r['fixture_hash_matches'].values()) and
    r['all_action_bounds_met'] and r['runtime_total_bound_met'] and r['final_shutdown_logged'] and
    r['helper_absence_recorded'] and r['explicit_postmaster_cleanup_assertion'] in (None,True) for r in records)
