"""Compare pinned PS5 results before and after adding addressed previews."""

from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import shutil
import sys

from oracle import PF_X, file_offset, program_headers, verify_fixture

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'aarch64-fp'))
from libm_pair import artifact, Client, pages, resource_values, run_slices, server


def trial(engine, work, args, data, witness):
    imports = work / 'input'
    imports.mkdir(parents=True)
    specimen = imports / 'specimen.elf'
    shutil.copyfile(args.input, specimen)
    store = work / 'store'
    stats = work / 'server.time'
    with server(engine, specimen, store, stats, args.cpu, 4, 3) as (port, _, _):
        with Client(port) as client:
            binary = client.call('import_artifact', path=specimen.name)['binary_id']
            assert binary == witness['sha256']
            prepared = client.call('prepare_sweep', binary_id=binary)
            identity = dict(binary_id=binary, sweep_id=prepared['sweep_id'])
        counts = run_slices(port, identity)
        with Client(port) as client:
            progress = client.call('sweep_progress', **identity)
            entries = list(pages(client, 'read_sweep_page', 'entries', **identity))
            ranges = list(pages(client, 'read_sweep_ranges', 'ranges', **identity))
            rows = [artifact(client, binary, entry) for entry in entries]
        assert len(entries) == sum(counts) == progress['candidate_count']
        assert progress['pending'] == progress['failed'] == progress['unsupported'] == 0

    headers = program_headers(data)
    verified = 0
    for row in rows:
        for block in row['blocks']:
            for instruction in block['instructions']:
                address, size = int(instruction['address'], 0), instruction['size']
                offset = file_offset(data, headers, address, size, PF_X)
                assert data[offset:offset + size].hex() == instruction['bytes']
                verified += 1

    specimen.rename(work / 'offline-source.elf')
    snapshot = store / 'objects' / binary[:2] / binary / 'input.bin'
    snapshot.rename(work / 'offline-snapshot.elf')
    with server(engine, specimen, store, work / 'restart.time', args.cpu, 4, 3) as (port, _, _):
        with Client(port) as client:
            assert client.call('sweep_progress', **identity) == progress
            assert list(pages(client, 'read_sweep_ranges', 'ranges', **identity)) == ranges

        def reopen(index):
            with Client(port) as client:
                for offset in range(index, len(entries), 4):
                    assert artifact(client, binary, entries[offset]) == rows[offset]

        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(reopen, range(4)))

    encoded = json.dumps(rows, sort_keys=True, separators=(',', ':')).encode()
    return dict(
        engine_sha256=sha256(engine.read_bytes()).hexdigest(),
        output_sha256=sha256(encoded).hexdigest(), progress=progress, entries=entries,
        unexplored_ranges=ranges, original_instruction_rows=verified, offline_reopened=len(rows),
        engine_resources=resource_values(stats),
    )


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    for key in ('input', 'baseline', 'current'):
        parser.add_argument('--' + key, type=Path, required=True)
    parser.add_argument('--cpu', default='20,22,24,26')
    args = parser.parse_args()
    witness = verify_fixture(args.input)
    data = args.input.read_bytes()
    args.output.mkdir()
    reports = {label: trial(getattr(args, label).resolve(), args.output.resolve() / label,
                            args, data, witness)
               for label in ('baseline', 'current')}
    path = args.output / 'measurements.json'
    path.write_text(json.dumps(reports, indent=2) + '\n')
    old, new = reports.values()
    assert old['output_sha256'] == new['output_sha256']
    assert old['progress'] == new['progress'] and old['unexplored_ranges'] == new['unexplored_ranges']
    print(json.dumps(dict(progress=new['progress'], offline_reopened=new['offline_reopened'],
                          original_instruction_rows=new['original_instruction_rows'])))


if __name__ == '__main__':
    main()
