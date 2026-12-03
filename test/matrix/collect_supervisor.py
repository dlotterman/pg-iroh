#!/usr/bin/env python3
"""Audit a complete fresh supervisor attempt and publish hashes plus lossy excerpts.

Full logs, binaries, source trees and dependencies remain in ignored test-results.
This never substitutes an earlier checkpoint for raw proof.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil

from recover_supervisor import digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('inputs', type=Path)
    parser.add_argument('attempt', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    inputs, attempt, out = args.inputs.resolve(), args.attempt.resolve(), args.output.resolve()
    result = json.loads((attempt/'result.json').read_text())
    manifest = json.loads((inputs/'fresh-inputs.json').read_text())
    prep = json.loads((inputs/'preparation.json').read_text())
    assert prep['status'] == result['status'] == 'passed'
    assert prep['container_absent'] and result['container_absent']
    assert result['provenance_mode'] == manifest['mode'] == 'fresh-inputs'
    assert result['input_manifest_sha256'] == digest(inputs/'fresh-inputs.json')
    assert {c['version'] for c in result['cells']} == {'15.20','16.16','17.12','18.7','19.0'}
    assert len(result['cells']) == 5
    assert all(a['rc'] == 0 and a['elapsed'] < a['bound'] for a in result['actions'] if a['log'] not in ('deps-first.log','container-absence.log'))
    assert result['elapsed'] < result['total_bound'] == 3300
    assertions = []
    for path, expected in result['source_sha256'].items():
        assert digest(attempt/'snapshot'/path) == expected, path
    for cell in result['cells']:
        version = cell['version']
        assert cell['status'] == 'passed' and cell['elapsed'] < cell['total_bound'] == 600
        assert cell['retained_files_sha256'] == manifest['prefixes'][version]
        assert cell['postgres_sha256'] == manifest['prefixes'][version]['bin/postgres']
        assert cell['shim_sha256'] == digest(attempt/f'{version}-pg_iroh.so')
        artifact_lines = (attempt/f'{version}-artifacts.log').read_text().splitlines()
        assert artifact_lines[0].split()[0] == cell['shim_sha256']
        assert artifact_lines[1].split()[0] == cell['postgres_sha256']
        stats = (attempt/f'{version}-stats.log').read_text()
        assert '13 malformed/delayed/replay cases' in stats and 'passed' in stats
        generation = json.loads((attempt/f'{version}-generation.log').read_text().splitlines()[-1])
        assert generation['passed'] and generation['all_owned_reaped']
        assert len(generation['cycles']) == 8
        wait = (attempt/f'{version}-wait_event.log').read_text()
        expected = 'PgIrohSupervisorMain' if int(version.split('.')[0]) >= 17 else 'Extension'
        assert expected in wait and 'no database attachment' in wait and 'passed' in wait
        for suite in ('stats','generation','wait_event'):
            assert (attempt/f'{version}-{suite}-cleanup.log').read_text().strip() == 'no owned fixture processes or postmaster PID files'
        snapshots = generation.pop('snapshots')
        generation['snapshot_count'] = len(snapshots)
        generation['snapshots_sha256'] = hashlib.sha256(json.dumps(snapshots,sort_keys=True).encode()).hexdigest()
        generation['lossy_snapshot_samples'] = snapshots[:1]+snapshots[-1:]
        assertions.append({'version':version,'stats_13_cases':True,'generation_cycles':8,'all_owned_reaped':True,
                           'wait_expected':expected,'no_database_attachment':True,'three_cleanup_oracles':True,
                           'generation':generation})
    out.mkdir(parents=True,exist_ok=False)
    shutil.copyfile(inputs/'fresh-inputs.json',out/'inputs.json')
    shutil.copyfile(inputs/'preparation.json',out/'preparation.json')
    history = []
    for previous in sorted(inputs.glob('preparation-attempt-*/preparation.json')):
        history.append({'path':str(previous.relative_to(inputs)), 'sha256':digest(previous),
                        'record':json.loads(previous.read_text())})
    (out/'preparation-history.json').write_text(json.dumps(history,indent=2)+'\n')
    for cell in result['cells']:
        del cell['retained_files_sha256']
        cell['prefix_inventory'] = f"inputs.json:prefixes:{cell['version']}"
    (out/'result.json').write_text(json.dumps(result,indent=2)+'\n')
    (out/'assertions.json').write_text(json.dumps(assertions,indent=2)+'\n')
    raw = {str(p.relative_to(attempt)):digest(p) for p in sorted(attempt.rglob('*')) if p.is_file()}
    (out/'raw-sha256.json').write_text(json.dumps(raw,indent=2)+'\n')
    for version in manifest['prefixes']:
        for suite in ('stats','wait_event'):
            lines = (attempt/f'{version}-{suite}.log').read_text().splitlines()
            (out/f'{version}-{suite}-excerpt.txt').write_text('LOSSY EXCERPT; full raw retained locally, hash in raw-sha256.json\n'+'\n'.join(lines[-4:])+'\n')
    (out/'evidence-limits.json').write_text(json.dumps({
        'mode':'fresh-inputs','historical_attempts_1_to_5_raw_missing':True,
        'checkpoint_pg19_partial_is_historical_report_only':True,
        'historical_binary_equivalence_claimed':False,'real_transport_qualified':False,
        'platform':'Ubuntu24.04 x86-64 glibc, pinned base image',
        'raw_attempt_path':str(attempt),'raw_inputs_path':str(inputs),
        'raw_attempt_result_sha256':digest(attempt/'result.json'),
        'fresh_input_manifest_sha256':digest(inputs/'fresh-inputs.json'),
        'preparation_driver_sha256':prep['driver_sha256'],
        'collector_sha256':digest(Path(__file__)),
        'scope_exclusions':['musl','FreeBSD','pg_upgrade','live helper replacement','release signing','old soak'],
    },indent=2)+'\n')

if __name__ == '__main__':
    main()
