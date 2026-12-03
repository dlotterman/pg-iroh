#!/usr/bin/env python3
"""Independent full-fixture COPY diagnostics; not historical acceptance evidence."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import re
import subprocess
import time
from pathlib import Path

import test_protocol as protocol
from observe_copy import ObservedLab

ROWS = 16384
BYTES = 16880794
EXPORT = 'copy (select * from payload order by id) to stdout'


def fixture():
    data = b''.join(f'{i}\t{hashlib.sha256(str(i).encode()).hexdigest() * 16}\n'.encode()
                    for i in range(ROWS))
    if len(data) != BYTES:
        raise ValueError('full fixture size changed')
    return data


def measured(record, name, operation):
    """Keep errors as evidence, allowing the independent direction to run."""
    result = record[name] = {'status': 'failed', 'started_utc': datetime.now(timezone.utc).isoformat()}
    started = time.monotonic()
    try:
        value = operation()
        result['status'] = 'passed'
        return value
    except subprocess.TimeoutExpired as error:
        result.update(status='timeout', deadline_seconds=error.timeout)
    except Exception as error:
        result['error'] = repr(error)
    finally:
        result['seconds'] = time.monotonic() - started
        result['finished_utc'] = datetime.now(timezone.utc).isoformat()


def paths(lab, mode):
    lines = (lab.logs / 'client.log').read_text().splitlines()
    # These records carry full selected URIs. path_sample carries only a class.
    routes = [line for line in lines if line.startswith(('connected ', 'path_rtt '))]
    selected = sorted(set(path for line in routes for path in re.findall(r' path=(\S+)', line)))
    expected_class = 'direct' if mode == 'direct' else 'relay'
    for line in lines:
        if line.startswith('path_sample '):
            kind = re.search(r' path=(direct|relay)(?: |$)', line)
            if kind is None or kind[1] != expected_class:
                raise ValueError('unexpected selected path class')
    if not selected:
        raise ValueError('selected path unavailable')
    if mode == 'default':
        valid = all(p.startswith('relay:') and p[6:] in lab.default_map for p in selected)
    elif mode == 'datum':
        valid = all(p == 'relay:' + lab.relay for p in selected)
    else:
        valid = all(p.startswith('ip:') for p in selected)
    if not valid:
        raise ValueError(f'unexpected selected path: {selected}')
    return selected


class DiagnosticLab(ObservedLab):
    def __init__(self, mode, observer):
        super().__init__('us-west-1' if mode == 'datum' else None,
                         default_relay=mode == 'default', payload_rows=ROWS)
        self.observer = observer

    def run(self, *args, **kwargs):
        if self.observer:
            return super().run(*args, **kwargs)
        return protocol.Lab.run(self, *args, **kwargs)


def transfer(lab, direction, data, record):
    # Separate tables/containers per direction. Local seed is outside timed tunnel.
    lab.sql('create table payload (id integer primary key, body text not null)')
    if direction == 'to':
        lab.inside('psql', '-XAtqw', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres',
                   '-d', 'postgres', '-c', 'copy payload from stdin', input=data)
        verify_local(lab, data)
        record['local_preload'] = {'verified': True, 'rows': ROWS, 'bytes': len(data),
                                   'sha256': hashlib.sha256(data).hexdigest()}
    record['setup']['status'] = 'passed'
    record['setup']['seconds'] = time.monotonic() - record.pop('_started')

    def copy():
        if direction == 'from':
            lab.inside(*lab.psql('-c', 'copy payload from stdin'), input=data)
        else:
            output = lab.inside(*lab.psql('-c', EXPORT)).stdout
            if output != data:
                raise ValueError('tunnel COPY TO bytes/hash mismatch')
    measured(record, 'transfer', copy)
    # Verification is explicitly excluded from transfer time, even after failure.
    if record['transfer']['status'] == 'passed':
        measured(record, 'verification', lambda: verify_local(lab, data))
    return record


def verify_local(lab, data):
    count = lab.sql('select count(*) from payload')
    output = lab.inside('psql', '-XAtqw', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres',
                        '-d', 'postgres', '-c', EXPORT).stdout
    if count != str(ROWS) or output != data:
        raise ValueError('local fixture count/bytes/hash mismatch')


def run_direction(mode, observer, direction, data):
    lab = DiagnosticLab(mode, observer)
    record = {'direction': direction, 'logs': str(lab.logs),
              'setup': {'status': 'failed'}, 'transfer': {'status': 'not_attempted'},
              '_started': time.monotonic()}
    def ready(*unused):
        record['identities'] = {
            # Format at the engine boundary so raw logs also exclude environment/secrets.
            'container_identity': json.loads(lab.run(
                protocol.PODMAN, 'inspect', '--format',
                '{"container_id":{{json .ID}},"image_id":{{json .Image}}}',
                lab.name).stdout),
            'helper_sha256': lab.inside('sha256sum', protocol.BIN).stdout.decode().strip(),
            'helper_path': protocol.BIN,
        }
        return transfer(lab, direction, data, record)
    lab.fault_tests = ready
    try:
        lab.test()
    except Exception as error:
        record['setup']['error'] = repr(error)
        if record['setup']['status'] != 'passed':
            record['setup']['status'] = 'timeout' if isinstance(error, subprocess.TimeoutExpired) else 'failed'
    finally:
        if '_started' in record:
            record['setup']['seconds'] = time.monotonic() - record.pop('_started')
        measured(record, 'selected_path_validation', lambda: record.update(selected_paths=paths(lab, mode)))
        measured(record, 'cleanup', lab.cleanup)
        (lab.logs / 'diagnostic-direction.json').write_text(json.dumps(record, indent=2) + '\n')
    return record


def source_identities():
    root = Path(protocol.__file__).resolve().parents[2]
    files = [Path(__file__), Path(protocol.__file__), Path(__file__).with_name('observe_copy.py')]
    for crate in (root / 'transport', root / 'test/transport'):
        files.extend(p for pattern in ('Cargo.toml', 'Cargo.lock', 'src/*.rs') for p in crate.glob(pattern))
    return {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest() for p in files}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['direct', 'default', 'datum'])
    parser.add_argument('--observer', choices=['on', 'off'], required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if protocol.BIN != '/usr/local/bin/pg-iroh':
        parser.error('requires the Lab API and the pg-iroh helper contract')
    # Exclusive creation protects previous evidence, including failed runs.
    with args.output.open('x') as output:
        data = fixture()
        result = {'diagnostic_only': True, 'historical_acceptance': False,
                  'mode': args.mode, 'observer': args.observer, 'rows': ROWS, 'bytes': BYTES,
                  'sha256': hashlib.sha256(data).hexdigest(), 'copy_deadline_seconds': 120,
                  'source_sha256': source_identities(), 'directions': []}
        for direction in ('from', 'to'):
            result['directions'].append(run_direction(args.mode, args.observer == 'on', direction, data))
            output.seek(0)
            json.dump(result, output, indent=2)
            output.write('\n')
            output.truncate()
            output.flush()
    return 0 if all(d['transfer']['status'] == 'passed' and d.get('verification', {}).get('status') == 'passed'
                    and d['selected_path_validation']['status'] == 'passed' and d['cleanup']['status'] == 'passed'
                    for d in result['directions']) else 1


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Run without Python optimization; underlying protocol assertions are required')
    raise SystemExit(main())
