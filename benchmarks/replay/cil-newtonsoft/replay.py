from argparse import ArgumentParser
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
from statistics import median
from time import perf_counter, sleep
import json
import re
import shutil
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'aarch64-whole'))
from http_mcp import Client, server

IMAGE_SHA = '8c1dd5c184b4e2e7ead06971ff3ebcb46783be972292d1deb1061744369b4d80'
CLIENTS, JOBS, SWEEP_JOBS, SLICE, ROWS, LINES = 4, 5, 4, 32, 128, 64
STATUSES = ('complete', 'partial', 'unsupported', 'failed')


def canonical(value):
    return json.dumps(value, separators=(',', ':'), sort_keys=True).encode()


def digest(value):
    return sha256(canonical(value)).hexdigest()


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def pages(client, tool, field, limit, **identity):
    offset = 0
    while offset is not None:
        page = client.call(tool, **identity, offset=offset, limit=limit)
        items = page[field]
        assert page['offset'] == offset and len(items) <= limit, page
        next_offset = page['next_offset']
        assert next_offset is None or (items and next_offset == offset + len(items)), page
        yield page
        offset = next_offset


def finish_sweep(port, identity, pending):
    def worker(_):
        processed = 0
        with Client(port) as client:
            deadline = perf_counter() + 180
            while perf_counter() < deadline:
                progress = client.call('run_cil_sweep_slice', **identity, max_methods=SLICE)
                count = progress['processed_this_call']
                assert 0 <= count <= SLICE, progress
                processed += count
                if not progress['pending']:
                    return processed
                if not count:
                    sleep(0.01)
        raise TimeoutError(f'CIL sweep did not finish: {identity}')

    with ThreadPoolExecutor(CLIENTS) as pool:
        counts = list(pool.map(worker, range(CLIENTS)))
    assert sum(counts) == pending, counts
    return counts


def read_sweep(port, identity):
    with Client(port) as client:
        progress = client.call('cil_sweep_progress', **identity)
        rows = [row for page in pages(client, 'read_cil_sweep', 'entries', ROWS, **identity)
                for row in page['entries']]
    assert len(rows) == progress['method_count'] and progress['pending'] == 0
    counts = Counter()
    for index, row in enumerate(rows, 1):
        assert row['token'] == 0x06000000 | index and row['result'], row
        status = row['result']['status']
        counts['unsupported' if status == 'absent' else status] += 1
        if status in ('complete', 'partial', 'absent'):
            assert row['result']['artifact_id'], row
    assert all(counts[status] == progress[status] for status in STATUSES), progress
    return progress, rows


def read_pins(port, rows, raw, methods):
    def worker(worker_index):
        records = {}
        with Client(port) as client:
            for row in rows[worker_index::CLIENTS]:
                token = row['token']
                pin = row['result']['artifact_id']
                if not pin:
                    continue
                artifact = None
                listing = []
                for page in pages(client, 'read_cil_decompilation', 'lines', LINES,
                                  binary_id=IMAGE_SHA, token=hex(token), artifact_id=pin):
                    if artifact is None:
                        artifact = page['artifact']
                        assert artifact['artifact_id'] == pin and artifact['token'] == token
                        assert artifact['binary_id'] == IMAGE_SHA and artifact['input_size'] == len(raw)
                        assert artifact['status'] == row['result']['status'], row
                    assert page['artifact'] == artifact and page['offset'] == len(listing)
                    listing.extend(page['lines'])
                assert len(listing) == artifact['line_count'], artifact
                source = artifact['source']
                if methods is not None:
                    verify_method(methods[token], artifact, listing, raw)
                offset = 0
                for line in listing:
                    assert line['il_offset'] == offset
                    assert line['file_offset'] == source['code_file_offset'] + offset
                    start, size = line['file_offset'], line['size']
                    assert 0 < size and start + size <= len(raw), (token, line)
                    data = raw[start:start + size]
                    assert line['bytes_hex'] == data.hex(), (token, line)
                    opcode = 0xfe00 | data[1] if data[0] == 0xfe else data[0]
                    assert line['opcode'] == opcode, (token, line)
                    offset += size
                assert offset == artifact['decoded_bytes'], artifact
                assert not listing or offset == source['code_size'], artifact
                records[token] = dict(artifact=artifact, lines=listing)
        return records

    with ThreadPoolExecutor(CLIENTS) as pool:
        return dict(sorted(item for records in pool.map(worker, range(CLIENTS))
                           for item in records.items()))


def verify_method(method, artifact, listing, raw):
    source = artifact['source']
    assert source and source['method_rva'] == method['rva'], (method, source)
    assert source['method_name'] == method['name'], (method, source)
    body = method['body']
    if body is None:
        assert artifact['status'] == 'absent' and not listing, artifact
        return
    assert source['method_file_offset'] == body['file_offset'], (method, source)
    assert source['code_file_offset'] == body['code_file_offset'], (method, source)
    code = bytes.fromhex(body['code_hex'])
    header = bytes.fromhex(body['header_hex'])
    assert raw[body['file_offset']:body['code_file_offset']] == header
    assert raw[body['code_file_offset']:body['code_file_offset'] + len(code)] == code
    assert source['code_size'] == len(code) == artifact['decoded_bytes']
    assert source['max_stack'] == body['max_stack']
    assert source['initializes_locals'] == body['locals_initialized']
    assert len(listing) == len(body['instructions']), artifact
    for line, instruction in zip(listing, body['instructions']):
        assert line['il_offset'] == instruction['offset'], (method['token'], line, instruction)
        assert line['mnemonic'] == instruction['opcode'], (method['token'], line, instruction)
        assert line['bytes_hex'] == instruction['bytes'], (method['token'], line, instruction)


def verify_exceptions(port, methods):
    """Verify observed exception metadata through the CIL inspection endpoint."""
    fields = dict(kind='kind', try_offset='try_il_offset', try_length='try_length',
                  handler_offset='handler_il_offset', handler_length='handler_length',
                  filter_offset='filter_il_offset', catch_token='catch_type_token')
    counts = Counter()
    methods_checked = 0
    with Client(port) as client:
        for token, method in methods.items():
            body = method['body']
            if body is None or not body['exception_regions']:
                continue
            report = client.call('read_cil_instructions', binary_id=IMAGE_SHA, token=hex(token),
                                 offset=0, limit=1)
            actual = report['page']['method']['body']
            assert actual['exception_regions_status'] == 'complete', (token, actual)
            assert actual['local_signature_token'] == body['local_signature_token']
            regions = [{key: region[value] for key, value in fields.items()}
                       for region in actual['exception_regions']]
            assert regions == body['exception_regions'], (token, regions, body)
            methods_checked += 1
            counts.update(region['kind'] for region in regions)
    return dict(methods=methods_checked, clauses=dict(counts))


def summarize(rows, pins):
    diagnostics = Counter()
    opaque = Counter()
    diagnostic_opcodes = Counter()
    instruction_diagnostic = re.compile(r'^IL_[0-9a-f]+: (\S+): (.*)$')
    for pin in pins.values():
        for line in pin['lines']:
            if ': opaque cil.' in line['text']:
                reason = line['text'].rsplit(' /* ', 1)[-1].removesuffix(' */')
                opaque[reason, line['mnemonic']] += 1
        for diagnostic in pin['artifact']['diagnostics']:
            if match := instruction_diagnostic.match(diagnostic):
                diagnostic_opcodes[match[2], match[1]] += 1
            else:
                diagnostics[re.sub(r'^IL_[0-9a-f]+: ', '', diagnostic)] += 1
    return dict(row_statuses=dict(Counter(row['result']['status'] for row in rows)),
                diagnostics=dict(diagnostics),
                diagnostic_opcodes=[(a, b, n) for (a, b), n in sorted(diagnostic_opcodes.items())],
                opaque_opcodes=[(a, b, n) for (a, b), n in sorted(opaque.items())],
                verified_pins=len(pins),
                verified_lines=sum(len(pin['lines']) for pin in pins.values()),
                verified_code_bytes=sum(pin['artifact']['decoded_bytes'] for pin in pins.values()))


def run_trial(work, source, executable, cpus, raw, methods, reopen):
    imports = work / 'imports'
    imports.mkdir(parents=True)
    image = imports / source.name
    store = work / 'store'
    shutil.copyfile(source, image)
    timing = work / 'server.time'
    with server(executable, image, store, timing, cpus, JOBS, SWEEP_JOBS) as (port, command, _):
        started = perf_counter()
        with Client(port) as client:
            binary = client.call('import_artifact', path=image.name)['binary_id']
            assert binary == IMAGE_SHA
            imported = perf_counter()
            prepared = client.call('prepare_cil_sweep', binary_id=binary)
        prepared_at = perf_counter()
        assert prepared['method_count'] == prepared['pending'], prepared
        identity = dict(binary_id=binary, sweep_id=prepared['sweep_id'])
        processed = finish_sweep(port, identity, prepared['pending'])
        finished = perf_counter()
        progress, rows = read_sweep(port, identity)
        paged = perf_counter()
        pins = read_pins(port, rows, raw, methods)
        pinned = perf_counter()
    if methods is not None:
        assert [row['token'] for row in rows] == list(methods)
        assert len(pins) == len(methods)
    wall, user, system, memory = timing.read_text().splitlines()[-1].split()
    sizes = [file.stat() for file in store.rglob('*') if file.is_file()]
    write_json(work / 'rows.json', rows)
    write_json(work / 'pins.json', pins)
    offline_wall = None
    exceptions = None
    if reopen:
        if methods is not None:
            with server(executable, image, store, work / 'exception-inspection.time', cpus,
                        JOBS, SWEEP_JOBS) as (port, _, _):
                exceptions = verify_exceptions(port, methods)
        image.rename(work / 'offline-original.dll')
        snapshot = store / 'objects' / binary[:2] / binary / 'input.bin'
        snapshot.rename(work / 'offline-snapshot.dll')
        assert not image.exists() and not snapshot.exists()
        with server(executable, image, store, work / 'restart.time', cpus, JOBS,
                    SWEEP_JOBS) as (port, _, _):
            offline = perf_counter()
            assert read_sweep(port, identity) == (progress, rows)
            assert read_pins(port, rows, raw, methods) == pins
            assert finish_sweep(port, identity, 0) == [0] * CLIENTS
            offline_wall = perf_counter() - offline
    report = dict(command=command, progress=progress, processed_by_client=processed,
                  import_s=imported - started, prepare_s=prepared_at - imported,
                  sweep_s=finished - prepared_at, sweep_page_s=paged - finished,
                  pin_page_s=pinned - paged, offline_page_and_idle_slice_s=offline_wall,
                  server_wall_s=float(wall), server_user_s=float(user),
                  server_system_s=float(system), peak_server_rss_kib=int(memory),
                  retained_logical_bytes=sum(stat.st_size for stat in sizes),
                  retained_allocated_file_bytes=sum(stat.st_blocks * 512 for stat in sizes),
                  retained_files=len(sizes), rows_sha256=digest(rows), pins_sha256=digest(pins),
                  independent_oracle=methods is not None,
                  exception_metadata_verified=exceptions, **summarize(rows, pins))
    write_json(work / 'summary.json', report)
    print(json.dumps({key: value for key, value in report.items() if key != 'opaque_opcodes'}),
          flush=True)
    return report


def resume_legacy(work, source, baseline, candidate, cpus, raw, methods, expected):
    imports = work / 'imports'
    imports.mkdir(parents=True)
    image = imports / source.name
    store = work / 'store'
    shutil.copyfile(source, image)
    with server(baseline, image, store, work / 'setup.time', cpus, JOBS,
                SWEEP_JOBS) as (port, _, _):
        with Client(port) as client:
            binary = client.call('import_artifact', path=image.name)['binary_id']
            prepared = client.call('prepare_cil_sweep', binary_id=binary)
            identity = dict(binary_id=binary, sweep_id=prepared['sweep_id'])
            state = client.call('run_cil_sweep_slice', **identity, max_methods=SLICE)
            assert state['processed_this_call'] == SLICE and state['pending'] > 0
    assert prepared['sweep_id'] == expected['progress']['sweep_id']
    with server(candidate, image, store, work / 'resume.time', cpus, JOBS,
                SWEEP_JOBS) as (port, _, _):
        with Client(port) as client:
            resumed = client.call('cil_sweep_progress', **identity)
            assert resumed['pending'] == state['pending']
        processed = finish_sweep(port, identity, resumed['pending'])
        progress, rows = read_sweep(port, identity)
        pins = read_pins(port, rows, raw, methods)
    assert progress == expected['progress']
    assert digest(rows) == expected['rows_sha256']
    assert digest(pins) == expected['pins_sha256']
    image.rename(work / 'offline-original.dll')
    snapshot = store / 'objects' / binary[:2] / binary / 'input.bin'
    snapshot.rename(work / 'offline-snapshot.dll')
    with server(candidate, image, store, work / 'restart.time', cpus, JOBS,
                SWEEP_JOBS) as (port, _, _):
        assert read_sweep(port, identity) == (progress, rows)
        assert read_pins(port, rows, raw, methods) == pins
        assert finish_sweep(port, identity, 0) == [0] * CLIENTS
    write_json(work / 'summary.json', dict(identity=identity, prepared=prepared,
               baseline_slice=state, processed_by_client=processed, progress=progress,
               rows_sha256=digest(rows), pins_sha256=digest(pins), offline_reopened=True))


def compare_first_pair(output):
    before_path, after_path = (output / f'{label}-1' for label in ('baseline', 'candidate'))
    before_rows = json.loads((before_path / 'rows.json').read_text())
    after_rows = json.loads((after_path / 'rows.json').read_text())
    before_pins = json.loads((before_path / 'pins.json').read_text())
    after_pins = json.loads((after_path / 'pins.json').read_text())
    assert [row['token'] for row in before_rows] == [row['token'] for row in after_rows]
    assert before_pins.keys() == after_pins.keys()
    statuses = Counter()
    changed_lines = 0
    changed_methods = []
    instruction_fields = ('il_offset', 'file_offset', 'size', 'opcode', 'mnemonic', 'bytes_hex')
    for before_row, after_row in zip(before_rows, after_rows):
        statuses[before_row['result']['status'], after_row['result']['status']] += 1
        token = str(before_row['token'])
        if token not in before_pins:
            continue
        before, after = before_pins[token], after_pins[token]
        assert before['artifact']['decoded_bytes'] == after['artifact']['decoded_bytes'], token
        assert len(before['lines']) == len(after['lines']), token
        count = 0
        for left, right in zip(before['lines'], after['lines']):
            assert all(left[key] == right[key] for key in instruction_fields), (token, left, right)
            count += left != right
        if count:
            changed_methods.append(int(token))
            changed_lines += count
    write_json(output / 'comparison.json',
               dict(status_transitions=[(a, b, n) for (a, b), n in sorted(statuses.items())],
                    changed_instruction_count=changed_lines, changed_method_tokens=changed_methods,
                    instruction_geometry_preserved=True))


def main():
    parser = ArgumentParser(description='Replay the public managed PE CIL sweep over HTTP MCP')
    parser.add_argument('--image', type=Path, required=True)
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--candidate', type=Path)
    parser.add_argument('--oracle', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--cpus', default='0-7')
    parser.add_argument('--rounds', type=int, default=1)
    parser.add_argument('--reopen', action='store_true')
    parser.add_argument('--legacy-resume', action='store_true')
    args = parser.parse_args()
    raw = args.image.read_bytes()
    assert sha256(raw).hexdigest() == IMAGE_SHA, args.image
    methods = None
    if args.oracle:
        oracle = json.loads(args.oracle.read_text())
        assert oracle['schema'] == 'cuts.cil.oracle.v1' and oracle['input_sha256'] == IMAGE_SHA
        entries = oracle['methods']
        methods = {method['token']: method for method in entries}
        assert len(methods) == len(entries)
    if args.rounds < 1 or (args.legacy_resume and not args.candidate):
        parser.error('use positive rounds and specify a candidate for legacy resume')
    trials = {}
    for iteration in range(1, args.rounds + 1):
        profiles = [('baseline', args.baseline)]
        if args.candidate:
            profiles.append(('candidate', args.candidate))
        if iteration % 2 == 0:
            profiles.reverse()
        for label, executable in profiles:
            work = args.output / f'{label}-{iteration}'
            trial = run_trial(work, args.image, executable, args.cpus, raw, methods,
                              args.reopen and iteration == 1)
            series = trials.setdefault(label, [])
            if series:
                for key in ('rows_sha256', 'pins_sha256', 'progress'):
                    assert series[0][key] == trial[key], (label, key)
            series.append(trial)
    if args.legacy_resume:
        resume_legacy(args.output / 'legacy-resume', args.image, args.baseline, args.candidate,
                      args.cpus, raw, methods, trials['baseline'][0])
    if args.candidate:
        compare_first_pair(args.output)
    metrics = ('import_s', 'prepare_s', 'sweep_s', 'sweep_page_s', 'pin_page_s',
               'server_wall_s', 'server_user_s', 'server_system_s', 'peak_server_rss_kib',
               'retained_logical_bytes', 'retained_allocated_file_bytes', 'retained_files')
    write_json(args.output / 'summary.json',
               {label: dict(rounds=len(series), progress=series[0]['progress'],
                            rows_sha256=series[0]['rows_sha256'], pins_sha256=series[0]['pins_sha256'],
                            medians={key: median(trial[key] for trial in series) for key in metrics})
                for label, series in trials.items()})


if __name__ == '__main__':
    main()
