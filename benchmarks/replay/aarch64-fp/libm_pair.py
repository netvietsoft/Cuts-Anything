"""Compare saved lifts on a pinned Apple Libm fileset member."""

from argparse import ArgumentParser
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import shutil
from statistics import median
import struct
import sys
from time import perf_counter, sleep

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'aarch64-whole'))
from http_mcp import Client, server
from capture import artifact, pages, resource_values

INPUT_SHA256 = 'b9dd1cdf46a499b43fbd2a304ee0da2a2311bfbde5f7bc7bd1cf1e3b9c4b8142'


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def save(path, value):
    path.write_bytes(encoded(value) + b'\n')


def number(value):
    return int(value, 0) if isinstance(value, str) else value


def stage_image(source, destination):
    if source.stat().st_dev == destination.parent.stat().st_dev:
        os.link(source, destination)
    else:
        shutil.copyfile(source, destination)


def prepare(client, view):
    return client.call(
        'prepare_sweep', binary_id=view, max_candidates=1000,
        max_instructions=250000, max_scan_bytes=0,
    )


def load_commands(source, at):
    source.seek(at)
    magic, cpu, subtype, kind, count, size, *_ = struct.unpack('<8I', source.read(32))
    assert magic == 0xfeedfacf and cpu == 0x0100000c
    cursor = at + 32
    commands = []
    for _ in range(count):
        source.seek(cursor)
        command, length = struct.unpack('<II', source.read(8))
        assert length >= 8 and cursor + length <= at + 32 + size
        payload = source.read(length - 8)
        assert len(payload) == length - 8
        commands.append((command, payload))
        cursor += length
    return kind, subtype, commands


def verify_geometry(image):
    with image.open('rb') as source:
        assert file_digest(source, 'sha256').hexdigest() == INPUT_SHA256
        kind, subtype, commands = load_commands(source, 0)
        assert kind == 12 and subtype & 0xff == 2
        for command, payload in commands:
            if command == 0x80000035:  # LC_FILESET_ENTRY
                _, header, name_offset, _ = struct.unpack_from('<QQII', payload)
                if payload[name_offset - 8:].split(b'\x00', 1)[0] == b'com.apple.kec.Libm':
                    break
        else:
            raise AssertionError('missing Libm fileset entry')
        _, _, commands = load_commands(source, header)
        segments = []
        starts_command = None
        for command, payload in commands:
            if command == 0x19:  # LC_SEGMENT_64
                name, va, vm_size, offset, stored, _, protection = struct.unpack_from('<16s4Q2I', payload)
                segments.append(dict(name=name.rstrip(b'\x00').decode(), address=va,
                                     vm_size=vm_size, file_offset=offset, stored_size=stored,
                                     protection=protection))
            if command == 0x26:  # LC_FUNCTION_STARTS
                starts_command = struct.unpack('<II', payload)
        executable, = [segment for segment in segments if segment['protection'] & 4]
        text, = [segment for segment in segments if segment['name'] == '__TEXT']
        assert starts_command
        source.seek(starts_command[0])
        deltas = source.read(starts_command[1])

    function_starts = []
    address = text['address']
    delta = shift = 0
    for part in deltas:
        delta |= (part & 127) << shift
        if part & 128:
            shift += 7
            continue
        if delta == 0:
            break
        address += delta
        assert executable['address'] <= address < executable['address'] + executable['stored_size']
        function_starts.append(address)
        delta = shift = 0
    assert len(function_starts) == 55
    return segments, executable, function_starts, starts_command


def inspect_rows(image, executable, starts, rows):
    counts = Counter()
    source_rows = set()
    exact_families = Counter()
    residual_families = Counter()
    complete_entries = []
    with image.open('rb') as source:
        for row in rows:
            if row['result']['status'] == 'complete':
                complete_entries.append(row['candidate']['address'])
            graph = {number(i['address']): i for block in row['blocks'] for i in block['instructions']}
            ir = {i['address']: i for block in row['ir']['document']['blocks'] for i in block['instructions']}
            assert graph.keys() == ir.keys()
            for address, item in graph.items():
                offset = executable['file_offset'] + address - executable['address']
                assert executable['file_offset'] <= offset
                assert offset + item['size'] <= executable['file_offset'] + executable['stored_size']
                source.seek(offset)
                observed = source.read(item['size']).hex()
                assert observed == item['bytes'] == ir[address]['bytes']
                source_rows.add((address, offset, item['size'], observed))
                lift = ir[address]['status']
                counts[lift] += 1
                families = exact_families if lift == 'exact' else residual_families
                families[item['text'].partition(' ')[0]] += 1
    addresses = {number(row['candidate']['address']) for row in rows}
    assert len(addresses) == len(rows) and set(starts) <= addresses
    return dict(
        status_counts=counts, exact_mnemonics=exact_families, residual_mnemonics=residual_families,
        complete_entries=complete_entries, independently_verified_function_starts=len(starts),
        other_candidates=len(addresses) - len(starts), distinct_source_tuples=len(source_rows),
        source_tuples_sha256=sha256(encoded(sorted(source_rows))).hexdigest(),
    )


def run_slices(port, identity, slice_limit=16):
    def worker(_):
        count = 0
        with Client(port) as client:
            while True:
                state = client.call('run_sweep_slice', **identity, max_candidates=slice_limit)
                count += state['processed_this_call']
                if not state['pending']:
                    return count
                if not state['processed_this_call']:
                    sleep(.003)

    with ThreadPoolExecutor(3) as pool:
        return list(pool.map(worker, range(3)))


def take_inputs_offline(work, image, store, binary, view):
    offline = work / 'offline'
    offline.mkdir()
    image.rename(offline / image.name)
    for artifact_id in (binary, view):
        snapshot = store / 'objects' / artifact_id[:2] / artifact_id / 'input.bin'
        snapshot.rename(offline / (artifact_id + '.bin'))


def trial(args, executable, starts, label, engine, round_number):
    work = args.output / f'{label}-{round_number}'
    imported = work / 'input'
    imported.mkdir(parents=True)
    image = imported / 'libm-collection.macho'
    stage_image(args.image, image)
    store = work / 'store'
    start = perf_counter()
    with server(engine, image, store, work / 'resources', args.cpu, 4, 3) as (port, argv, _):
        with Client(port) as client:
            binary = client.call('import_artifact', path=image.name)['binary_id']
            assert binary == INPUT_SHA256
            after_import = perf_counter()
            selected = client.call('select_fileset_image', binary_id=binary, ordinal=1)
            assert selected['fileset_view']['ordinal'] == 1
            view = selected['binary_id']
            preparation = prepare(client, view)
            identity = dict(binary_id=view, sweep_id=preparation['sweep_id'])
        after_discovery = perf_counter()
        counts = run_slices(port, identity, args.slice_limit)
        after_sweep = perf_counter()
        with Client(port) as client:
            progress = client.call('sweep_progress', **identity)
            entries = list(pages(client, 'read_sweep_page', 'entries', **identity))
            ranges = list(pages(client, 'read_sweep_ranges', 'ranges', **identity))
            assert len(entries) == sum(counts) == progress['candidate_count'] == 59
            assert progress['pending'] == progress['failed'] == progress['unsupported'] == 0
            rows = [artifact(client, view, entry) for entry in entries]
        output = work / 'artifacts.json'
        save(output, rows)
        after_export = perf_counter()

    take_inputs_offline(work, image, store, binary, view)
    retained = sum(path.stat().st_size for path in store.rglob('*') if path.is_file())
    with server(engine, image, store, work / 'restart-time', args.cpu, 4, 3) as (port, _, _):
        with Client(port) as client:
            assert client.call('sweep_progress', **identity) == progress
            assert list(pages(client, 'read_sweep_page', 'entries', **identity)) == entries
            assert list(pages(client, 'read_sweep_ranges', 'ranges', **identity)) == ranges

        def verify(client_index):
            with Client(port) as client:
                for index in range(client_index, len(entries), 4):
                    assert artifact(client, view, entries[index]) == rows[index]

        with ThreadPoolExecutor(4) as pool:
            list(pool.map(verify, range(4)))

    proof = inspect_rows(args.image, executable, starts, rows)
    report = dict(
        label=label, round=round_number, engine_sha256=sha256(engine.read_bytes()).hexdigest(),
        slice_limit=args.slice_limit,
        mcp_command=argv, input_sha256=binary, view=view, progress=progress,
        unexplored_ranges=ranges, candidates=entries, proof=proof,
        time_after_import_s=after_import - start,
        time_discovery_after_import_s=after_discovery - after_import,
        time_stored_s=after_sweep - start, time_sweep_after_discovery_s=after_sweep - after_discovery,
        time_exported_s=after_export - start, stored_result_bytes=retained,
        output_sha256=sha256(output.read_bytes()).hexdigest(),
        engine_resources=resource_values(work / 'resources'),
        restart_resources=resource_values(work / 'restart-time'), offline_reopened=len(rows),
    )
    save(work / 'report.json', report)
    if round_number == 1:
        os.link(output, args.output / f'{label}-artifacts.json')
    print(label, round_number, progress['complete'], dict(proof['status_counts']),
          report['time_stored_s'], flush=True)
    return report


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--image', type=Path, required=True)
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--current', type=Path, required=True)
    parser.add_argument('--cpu', default='20,22,24,26')
    parser.add_argument('--rounds', type=int, default=3)
    parser.add_argument('--slice-limit', type=int, default=16)
    parser.add_argument('--identical-output', action='store_true',
                        help='require exactly the same saved export from both builds')
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error('--rounds must be positive')
    if not 1 <= args.slice_limit <= 32:
        parser.error('--slice-limit must be 1..32')
    args.output = args.output.resolve()
    args.output.mkdir()
    geometry, executable, starts, metadata_range = verify_geometry(args.image)
    trials = []
    builds = [('baseline', args.baseline.resolve()), ('current', args.current.resolve())]
    for round_number in range(1, args.rounds + 1):
        order = builds if round_number % 2 else reversed(builds)
        for label, engine in order:
            trials.append(trial(args, executable, starts, label, engine, round_number))
        save(args.output / 'measurements.json', trials)

    assert len({row['proof']['source_tuples_sha256'] for row in trials}) == 1
    assert len({tuple(entry['result']['graph_artifact_id'] for entry in row['candidates'])
                for row in trials}) == 1
    assert all(row['unexplored_ranges'] == trials[0]['unexplored_ranges'] for row in trials)
    if args.identical_output:
        assert len({row['output_sha256'] for row in trials}) == 1
    metrics = ('time_after_import_s', 'time_stored_s', 'time_sweep_after_discovery_s',
               'time_exported_s', 'stored_result_bytes')
    summary = {}
    for label, _ in builds:
        rows = [row for row in trials if row['label'] == label]
        assert len({row['output_sha256'] for row in rows}) == 1
        summary[label] = {key: median(row[key] for row in rows) for key in metrics}
    save(args.output / 'summary.json',
         dict(input_sha256=INPUT_SHA256, segments=geometry, function_starts=starts,
              function_starts_source_range=metadata_range, summary=summary))
    print(summary, flush=True)


if __name__ == '__main__':
    main()
