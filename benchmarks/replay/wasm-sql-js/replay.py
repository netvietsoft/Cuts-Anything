from argparse import ArgumentParser
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
from statistics import median
from time import perf_counter, sleep
import json
import os
import re
import shutil
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'aarch64-whole'))
from http_mcp import Client, server

SQL_JS_HASH = '0734155c83e493983d1f2ff5b09a4fab6e35a32e9449c7e4e545756439f62d73'
IMPORTS, DEFINED = 38, 1883
CLIENTS, JOBS, SWEEP_JOBS, SLICE, PAGE = 4, 5, 4, 32, 128
STATUSES = ('complete', 'partial', 'failed', 'unsupported')
COMPLETE = {'v1': 1563, 'v2': 1660, 'v3': 1883}
BULK_AND_BRANCH = {'memory.copy': 235, 'memory.fill': 179, 'br_table': 4}
LONG_TABLE_SIZES = {(245, 285): 79, (485, 676): 344, (808, 18): 115, (955, 314): 185}
V2_PINS_SHA256 = '6f23eedfd3e6f5c606007354aa19110cb63e6976b81b252134aeb8bb0de92e62'
V2_ROWS_SHA256 = '441491c90e451e3dea4f637d727c5d97bd4e36fdc15d199ac7614f459f1b0348'
V2_SWEEP_ID = '1555fb2a9b7b8ff047dd04c30d216f519e3bed24c322b060e42322ebeefec78c'
HEADER = re.compile(r'^[a-f0-9]+ func\[(\d+)\]')
INSTRUCTION = re.compile(r'^\s+([a-f0-9]+):\s+((?:[a-f0-9]{2}\s+)+)\|\s*(.*)$')


def canonical(value):
    return json.dumps(value, separators=(',', ':'), sort_keys=True).encode()


def digest(value):
    return sha256(canonical(value)).hexdigest()


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def oracle(objdump, image, raw):
    output = subprocess.check_output([str(objdump), '-d', str(image)], text=True)
    operators = {}
    upgrades = {}
    long_tables = {}
    upgrade_counts = Counter()
    body = None
    for line in output.splitlines():
        if header := HEADER.match(line):
            body = int(header[1])
            assert body not in operators, body
            operators[body] = []
        elif match := INSTRUCTION.match(line):
            assert body is not None, line
            start, data, text = int(match[1], 16), bytes.fromhex(match[2]), match[3]
            assert raw[start:start + len(data)] == data, (body, line)
            if text.startswith('local['):
                assert not operators[body], (body, line)
            elif text:
                mnemonic, *operands = text.split()
                index = len(operators[body])
                operators[body].append((start, data, mnemonic))
                renderer = modeled_upgrade(mnemonic, operands)
                if renderer is not None:
                    upgrades.setdefault(body, {})[index] = renderer
                    upgrade_counts[mnemonic] += 1
                    if mnemonic == 'br_table':
                        depths = list(map(int, operands))
                        long_tables[body, index] = depths
            else:
                previous, first_bytes, name = operators[body][-1]
                assert previous + len(first_bytes) == start, (body, line)
                operators[body][-1] = previous, first_bytes + data, name
        elif line.lstrip()[:1].isalnum() and '|' in line:
            raise AssertionError(('unparsed disassembly line', line))
    assert list(operators) == list(range(IMPORTS, IMPORTS + DEFINED))
    for body, entries in operators.items():
        assert entries and entries[-1][2] == 'end', body
        assert all(a[0] + len(a[1]) == b[0] for a, b in zip(entries, entries[1:])), body
    assert dict(upgrade_counts) == BULK_AND_BRANCH, upgrade_counts
    assert {key: len(depths) - 1 for key, depths in long_tables.items()} == LONG_TABLE_SIZES
    return operators, upgrades, long_tables


def modeled_upgrade(mnemonic, operands):
    if mnemonic == 'memory.copy':
        destination, source = map(int, operands)
        return (f'memory_copy(memory[{destination}], memory[{source}], '
                'top(2), top(1), top(0)); pop_n(3);')
    if mnemonic == 'memory.fill':
        memory, = map(int, operands)
        return f'memory_fill(memory[{memory}], top(2), top(1), top(0)); pop_n(3);'
    if mnemonic == 'br_table' and len(operands) > 65:
        targets = ', '.join(operands[:-1])
        return f'branch_table_depths(pop(), [{targets}], {operands[-1]});'
    return None


def paginate(client, tool, field, **identity):
    offset = 0
    while offset is not None:
        page = client.call(tool, **identity, offset=offset, limit=PAGE)
        entries = page[field]
        assert page['offset'] == offset and len(entries) <= PAGE, page
        assert page['next_offset'] in (None, offset + len(entries)), page
        assert page['next_offset'] is None or entries, page
        yield page
        offset = page['next_offset']


def read_sweep(port, identity):
    with Client(port) as client:
        progress = client.call('wasm_sweep_progress', **identity)
        rows = [
            row for page in paginate(client, 'read_wasm_sweep', 'entries', **identity)
            for row in page['entries']
        ]
    assert len(rows) == IMPORTS + DEFINED == progress['function_count']
    assert progress['imported_function_count'] == IMPORTS
    assert progress['pending'] == 0
    counts = Counter()
    for index, row in enumerate(rows):
        assert row['function_index'] == index and row['imported'] == (index < IMPORTS), row
        result = row['result']
        counts[result['status']] += 1
        if index < IMPORTS:
            assert result['status'] == 'unsupported' and not result['artifact_id'], row
        if result['status'] in ('complete', 'partial'):
            assert result['artifact_id'], row
    assert all(counts[status] == progress[status] for status in STATUSES), progress
    return progress, rows


def sweep(port, identity, expected):
    def worker(_):
        processed = 0
        with Client(port) as client:
            deadline = perf_counter() + 180
            while perf_counter() < deadline:
                state = client.call('run_wasm_sweep_slice', **identity, max_functions=SLICE)
                assert 0 <= state['processed_this_call'] <= SLICE, state
                processed += state['processed_this_call']
                if not state['pending']:
                    return processed
                if not state['processed_this_call']:
                    sleep(0.01)
        raise TimeoutError(f"sweep did not finish: {identity}")

    with ThreadPoolExecutor(CLIENTS) as pool:
        processed = list(pool.map(worker, range(CLIENTS)))
    assert sum(processed) == expected, processed
    return processed


def read_pins(port, binary, rows, operators, upgrades=None):
    def worker(worker_index):
        records = {}
        with Client(port) as client:
            for row in rows[worker_index::CLIENTS]:
                index = row['function_index']
                pin = row['result']['artifact_id']
                if not pin:
                    continue
                expected = operators[index]
                upgraded = upgrades.get(index, {}) if upgrades else {}
                count = 0
                inlined = 0
                unmodeled = []
                metadata = None
                lines = sha256()
                for page in paginate(client, 'read_wasm_decompilation', 'lines',
                                     binary_id=binary, index=index, artifact_id=pin):
                    if metadata is None:
                        metadata = page['artifact']
                        assert metadata['index'] == index and metadata['artifact_id'] == pin
                        assert metadata['status'] == row['result']['status']
                        assert metadata['operator_count'] == len(expected), (index, metadata)
                        assert metadata['function_body_validated'], (index, metadata)
                    assert page['artifact'] == metadata
                    assert page['offset'] == count
                    for line in page['lines']:
                        assert line['operator_index'] == count, (index, line)
                        start, data, name = expected[count]
                        assert line['source'] == {'byte_offset': start, 'byte_size': len(data)}, (
                            index, count, line, expected[count])
                        if line['bytes'] is not None:
                            assert bytes.fromhex(line['bytes']) == data, (index, count, line)
                            inlined += 1
                        if not line['modeled']:
                            unmodeled.append((count, name))
                        if count in upgraded:
                            assert line['modeled'] and line['text'] == upgraded[count], (
                                index, count, line, upgraded[count])
                        count += 1
                    lines.update(canonical(page['lines']))
                assert count == len(expected), (index, count, len(expected))
                assert len(unmodeled) == metadata['unmodeled_operator_count'], (index, metadata)
                records[index] = dict(artifact=metadata, lines_sha256=lines.hexdigest(),
                                      inline_bytes_count=inlined, unmodeled=unmodeled)
        return records

    with ThreadPoolExecutor(CLIENTS) as pool:
        return dict(sorted(item for records in pool.map(worker, range(CLIENTS))
                           for item in records.items()))


def run_trial(root, source, executable, label, profile, iteration, cpus, operators, upgrades, reopen):
    work = root / f'{label}-{iteration}'
    imports = work / 'imports'
    imports.mkdir(parents=True)
    image = imports / source.name
    store = work / 'store'
    shutil.copyfile(source, image)
    timing = work / 'server.time'
    with server(executable, image, store, timing, cpus, JOBS, SWEEP_JOBS) as (port, command, _):
        with Client(port) as client:
            binary = client.call('import_artifact', path=image.name)['binary_id']
            assert binary == SQL_JS_HASH
            started = perf_counter()
            prepared = client.call('prepare_wasm_sweep', binary_id=binary)
        assert prepared['pending'] == DEFINED, prepared
        identity = dict(binary_id=binary, sweep_id=prepared['sweep_id'])
        processed = sweep(port, identity, DEFINED)
        progress, rows = read_sweep(port, identity)
        sweep_wall = perf_counter() - started
        pins = read_pins(port, binary, rows, operators, upgrades)
        wall = perf_counter() - started
    server_wall, user, system, memory = timing.read_text().splitlines()[-1].split()
    sizes = [file.stat() for file in store.rglob('*') if file.is_file()]
    write_json(work / 'rows.json', rows)
    write_json(work / 'pins.json', pins)
    if reopen:
        image.rename(work / 'offline-original.wasm')
        snapshot = store / 'objects' / binary[:2] / binary / 'input.bin'
        snapshot.rename(work / 'offline-snapshot.wasm')
        assert not image.exists() and not snapshot.exists()
        with server(executable, image, store, work / 'restart.time', cpus,
                    JOBS, SWEEP_JOBS) as (port, _, _):
            assert read_sweep(port, identity) == (progress, rows)
            assert read_pins(port, binary, rows, operators, upgrades) == pins
            with Client(port) as client:
                assert client.call('run_wasm_sweep_slice', **identity,
                                   max_functions=SLICE)['processed_this_call'] == 0
    report = dict(label=label, profile=profile, round=iteration, command=command, processed_by_client=processed,
                  sweep_wall_s=sweep_wall, sweep_and_pins_wall_s=wall,
                  server_wall_s=float(server_wall), server_user_s=float(user),
                  server_system_s=float(system), peak_server_rss_kib=int(memory),
                  retained_logical_bytes=sum(stat.st_size for stat in sizes),
                  retained_allocated_file_bytes=sum(stat.st_blocks * 512 for stat in sizes),
                  retained_files=len(sizes), progress=progress, rows_sha256=digest(rows),
                  pins_sha256=digest(pins), verified_pins=len(pins), offline_reopened=reopen,
                  verified_operators=sum(pin['artifact']['operator_count'] for pin in pins.values()),
                  verified_inline_byte_fields=sum(pin['inline_bytes_count'] for pin in pins.values()),
                  unmodeled_operators=dict(Counter(name for pin in pins.values()
                                                  for _, name in pin['unmodeled'])),
                  row_diagnostics=dict(Counter(row['result']['error'] for row in rows
                                               if row['result']['error'])),
                  rows_without_pin=[row for row in rows[IMPORTS:]
                                    if not row['result']['artifact_id']])
    assert progress['complete'] == COMPLETE[profile], progress
    assert progress['partial'] == DEFINED - COMPLETE[profile] and progress['unsupported'] == IMPORTS
    assert len(pins) == DEFINED
    if profile == 'v2':
        assert progress['sweep_id'] == V2_SWEEP_ID
        assert report['rows_sha256'] == V2_ROWS_SHA256 and report['pins_sha256'] == V2_PINS_SHA256
    if profile == 'v3':
        assert not report['unmodeled_operators']
        report['verified_upgrade_lines'] = sum(len(function) for function in upgrades.values())
    print(json.dumps(report), flush=True)
    return report, rows, pins


def compare(baseline_rows, baseline_pins, candidate_rows, candidate_pins, profiles='v1-v2'):
    assert len(baseline_rows) == len(candidate_rows) == IMPORTS + DEFINED
    assert baseline_pins.keys() == candidate_pins.keys()
    changed = []
    gained = Counter()
    for index, (before, after) in enumerate(zip(baseline_rows, candidate_rows)):
        old_pin = baseline_pins.get(index)
        new_pin = candidate_pins.get(index)
        if before == after:
            assert old_pin == new_pin, index
            continue
        assert old_pin and new_pin, (index, before, after)
        old_artifact = old_pin['artifact']
        new_artifact = new_pin['artifact']
        assert old_artifact.keys() == new_artifact.keys(), index
        variable_fields = {'artifact_id', 'status', 'diagnostic', 'unmodeled_operator_count'}
        assert all(old_artifact[field] == new_artifact[field]
                   for field in old_artifact.keys() - variable_fields), index
        old_unmodeled = set(old_pin['unmodeled'])
        new_unmodeled = set(new_pin['unmodeled'])
        assert new_unmodeled < old_unmodeled, index
        added = old_unmodeled - new_unmodeled
        if profiles == 'v2-v3':
            assert before['result']['status'] == 'partial' and after['result']['status'] == 'complete'
            assert all(name in BULK_AND_BRANCH for _, name in added), (index, added)
        else:
            assert all(re.search(r'(?:^|[._])f(?:32|64)(?:[._]|$)', name)
                       for _, name in added), (index, added)
        changed.append(index)
        gained.update(name for _, name in added)
    if profiles == 'v2-v3':
        assert dict(gained) == BULK_AND_BRANCH and len(changed) == 223, (gained, changed)
    return dict(unchanged_rows=len(baseline_rows) - len(changed), changed_body_indices=changed,
                unchanged_pins=len(baseline_pins) - len(changed), changed_pins=len(changed),
                gained_operators=dict(gained))


def resume_legacy(root, source, baseline, candidate, cpus, operators, old, current=None, upgrades=None):
    work = root / 'legacy-resume'
    imports = work / 'imports'
    imports.mkdir(parents=True)
    image = imports / source.name
    shutil.copyfile(source, image)
    store = work / 'store'
    with server(baseline, image, store, work / 'baseline.time', cpus, JOBS, SWEEP_JOBS) as (port, _, _):
        with Client(port) as client:
            binary = client.call('import_artifact', path=image.name)['binary_id']
            prepared = client.call('prepare_wasm_sweep', binary_id=binary)
            identity = dict(binary_id=binary, sweep_id=prepared['sweep_id'])
            step = client.call('run_wasm_sweep_slice', **identity, max_functions=SLICE)
            assert step['processed_this_call'] == SLICE and step['pending'] == DEFINED - SLICE
    with server(candidate, image, store, work / 'candidate.time', cpus, JOBS, SWEEP_JOBS) as (port, _, _):
        with Client(port) as client:
            reopened = client.call('wasm_sweep_progress', **identity)
            assert reopened['pending'] == step['pending'], reopened
        processed = sweep(port, identity, DEFINED - SLICE)
        progress, rows = read_sweep(port, identity)
        assert progress == old[0]['progress'] and rows == old[1]
        pins = read_pins(port, binary, rows, operators)
        assert pins == old[2]
        if current is not None:
            with Client(port) as client:
                new_plan = client.call('prepare_wasm_sweep', binary_id=binary)
                assert new_plan['sweep_id'] != prepared['sweep_id'] and new_plan['pending'] == DEFINED
            new_identity = dict(binary_id=binary, sweep_id=new_plan['sweep_id'])
            sweep(port, new_identity, DEFINED)
            assert read_sweep(port, new_identity) == (current[0]['progress'], current[1])
    report = dict(legacy_sweep_id=prepared['sweep_id'], processed_before_restart=SLICE,
                processed_by_candidate=processed, terminal_progress=progress,
                rows_sha256=digest(rows), pins_sha256=digest(pins))
    if current is not None:
        image.rename(work / 'offline-original.wasm')
        snapshot = store / 'objects' / binary[:2] / binary / 'input.bin'
        snapshot.rename(work / 'offline-snapshot.wasm')
        with server(candidate, image, store, work / 'offline.time', cpus, JOBS, SWEEP_JOBS) as (port, _, _):
            assert read_sweep(port, identity) == (progress, rows)
            assert read_pins(port, binary, rows, operators) == pins
            assert read_sweep(port, new_identity) == (current[0]['progress'], current[1])
            assert read_pins(port, binary, current[1], operators, upgrades) == current[2]
        report['coexisting_sweep_id'] = new_identity['sweep_id']
        report['both_plans_reopened_offline'] = True
    return report


def main():
    parser = ArgumentParser(description='Replay durable sql.js Wasm sweeps over loopback HTTP MCP')
    parser.add_argument('output', type=Path)
    parser.add_argument('--image', type=Path, required=True)
    parser.add_argument('--objdump', type=Path, required=True)
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--candidate', type=Path)
    parser.add_argument('--profiles', choices=('v1-v2', 'v2-v3'), default='v1-v2')
    parser.add_argument('--rounds', type=int, default=4)
    parser.add_argument('--cpu', default='20,22,24,26')
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error('--rounds must be positive')
    root, image, objdump, baseline = (path.resolve() for path in
                                       (args.output, args.image, args.objdump, args.baseline))
    previous, latest = args.profiles.split('-')
    builds = [('baseline', previous, baseline)]
    if args.candidate:
        builds.append(('candidate', latest, args.candidate.resolve()))
    raw = image.read_bytes()
    assert sha256(raw).hexdigest() == SQL_JS_HASH
    operators, upgrades, long_tables = oracle(objdump, image, raw)
    root.mkdir()
    report = dict(
        binary_sha256=SQL_JS_HASH, source_bytes=len(raw), imported_functions=IMPORTS,
        defined_functions=DEFINED, wabt_operator_count=sum(map(len, operators.values())),
        wabt_version=subprocess.check_output([str(objdump), '--version'], text=True).strip(),
        server_cpus=args.cpu, client_cpus=sorted(os.sched_getaffinity(0)),
        kernel=subprocess.check_output(['uname', '-sr'], text=True).strip(),
        filesystem=subprocess.check_output(['findmnt', '-T', str(root), '-no', 'FSTYPE'],
                                           text=True).strip(),
        clients=CLIENTS, jobs=JOBS, sweep_jobs=SWEEP_JOBS, slice_functions=SLICE, page_lines=PAGE,
        builds={label: dict(profile=profile, path=str(path), sha256=sha256(path.read_bytes()).hexdigest())
                for label, profile, path in builds},
        trials=[],
    )
    reference = {}
    for iteration in range(1, args.rounds + 1):
        order = builds if iteration % 2 else list(reversed(builds))
        for label, profile, executable in order:
            record, rows, pins = run_trial(root, image, executable, label, profile, iteration, args.cpu,
                                           operators, upgrades if profile == 'v3' else None,
                                           reopen=iteration == 1)
            if label in reference:
                assert reference[label][1:] == (rows, pins), (label, iteration)
            else:
                reference[label] = record, rows, pins
            report['trials'].append(record)
            write_json(root / 'report.json', report)
    report['medians'] = {}
    for label, _, _ in builds:
        trials = [trial for trial in report['trials'] if trial['label'] == label]
        medians = {key: median(trial[key] for trial in trials) for key in (
            'sweep_wall_s', 'sweep_and_pins_wall_s', 'peak_server_rss_kib', 'retained_logical_bytes',
            'retained_allocated_file_bytes')}
        medians['server_cpu_s'] = median(trial['server_user_s'] + trial['server_system_s']
                                       for trial in trials)
        report['medians'][label] = medians
    if args.candidate:
        old, current = reference['baseline'], reference['candidate']
        assert old[0]['progress']['sweep_id'] != current[0]['progress']['sweep_id']
        report['comparison'] = compare(*old[1:], *current[1:], profiles=args.profiles)
        report['legacy_resume'] = resume_legacy(root, image, baseline, builds[1][2],
                                                args.cpu, operators, old,
                                                current if latest == 'v3' else None, upgrades)
        if latest == 'v3':
            report['long_branch_tables'] = [
                dict(function_index=body, operator_index=index, relative_targets=depths[:-1],
                     default_relative_target=depths[-1])
                for (body, index), depths in sorted(long_tables.items())
            ]
    write_json(root / 'report.json', report)


if __name__ == '__main__':
    main()
