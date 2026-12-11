from argparse import ArgumentParser
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import shutil
import struct
import sys
from time import perf_counter, sleep

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'aarch64-whole'))
from http_mcp import Client, server

parser = ArgumentParser(description='Compare durable native sweeps on symbol-restored BusyBox ARMHF')
parser.add_argument('output', type=Path)
parser.add_argument('--original', type=Path, required=True)
parser.add_argument('--symbol-restored', type=Path, required=True)
parser.add_argument('--baseline', type=Path, required=True)
parser.add_argument('--candidate', type=Path, required=True)
parser.add_argument('--baseline-label', default='v40')
parser.add_argument('--candidate-label', default='paired')
parser.add_argument('--rounds', type=int, default=3)
parser.add_argument('--cpu', default='20,22,24,26')
args = parser.parse_args()
root = args.output.resolve()
root.mkdir()
src = args.symbol_restored.resolve()
original = args.original.read_bytes()
baseline, candidate = args.baseline.resolve(), args.candidate.resolve()
expected_binary = '70deb3ff619ad5acbe2feb5d1bc12cc7c25f9ee1a4d6f7bc71aeebc5191eedf4'
assert sha256(src.read_bytes()).hexdigest() == expected_binary
assert sha256(original).hexdigest() == '9b89dbebc390b4b9174a449df18b422892387bf35717a63cf1e0aef5b4e8dcfe'

headers = struct.unpack_from('<I', original, 28)[0]
stride, count = struct.unpack_from('<HH', original, 42)
executable = []
for at in range(headers, headers + stride * count, stride):
    kind, offset, address, _, size, _, flags, _ = struct.unpack_from('<8I', original, at)
    if kind == 1 and flags & 1:
        executable.append((offset, address, size))

def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()

def result_file(path, value):
    path.write_text(json.dumps(value, indent=2) + '\n')

def pinned(client, binary, row):
    result = row['result']
    keys = dict(binary_id=binary, address=row['candidate']['address'], limit=1)
    graph = client.call('read_function', **keys, artifact_id=result['graph_artifact_id'])
    lines = client.call('read_decompilation', **keys, artifact_id=result['decompilation_artifact_id'])
    assert graph['artifact_id'] == result['graph_artifact_id']
    assert lines['artifact_id'] == result['decompilation_artifact_id']
    count = 0
    for block in graph['blocks']:
        for inst in block['instructions']:
            address, width = int(inst['address'],16), inst['size']
            offset, = (off + address - va for off, va, size in executable if va <= address and address+width <= va+size)
            assert original[offset:offset+width].hex() == inst['bytes']
            count += 1
    return sha256(encoded((graph, lines))).hexdigest(), count

def pages(client, name, field, **kwargs):
    entries, offset = [], 0
    while offset is not None:
        page = client.call(name, **kwargs, offset=offset, limit=128)
        entries.extend(page[field])
        offset = page['next_offset']
    return entries

def trial(label, binary_exe, n):
    work = root / (label + '-' + str(n))
    imports = work / 'imports'
    imports.mkdir(parents=True)
    image = imports / 'busybox.elf'
    shutil.copyfile(src,image)
    store = work / 'store'
    cpu, jobs, slices = args.cpu, 4, 3
    with server(binary_exe, image, store, work/'time', cpu, jobs, slices) as (port,argv,_):
        with Client(port) as client:
            binary = client.call('import_artifact', path=image.name)['binary_id']
            assert binary == expected_binary
            start = perf_counter()
            initial = client.call('prepare_sweep', binary_id=binary, max_candidates=8192,
                                  max_instructions=250000,max_scan_bytes=0)
            identity = dict(binary_id=binary,sweep_id=initial['sweep_id'])
        def sweep(_):
            count = 0
            with Client(port) as client:
                while True:
                    step = client.call('run_sweep_slice', **identity, max_candidates=32)
                    count += step['processed_this_call']
                    if not step['pending']:
                        return count
                    if not step['processed_this_call']:
                        sleep(.015)
        with ThreadPoolExecutor(max_workers=3) as pool:
            clients = list(pool.map(sweep, range(3)))
        with Client(port) as client:
            progress = client.call('sweep_progress', **identity)
            rows = pages(client,'read_sweep_page','entries',**identity)
            ranges = pages(client,'read_sweep_ranges','ranges',**identity)
            wall = perf_counter() - start
        assert len(rows) == sum(clients) == 4221
        assert len({row['candidate']['address'] for row in rows}) == 4221
        assert (progress['complete'], progress['partial'], progress['failed'],
                progress['unsupported'], progress['pending']) == (227,3994,0,0,0)
    size = sum(path.stat().st_size for path in store.rglob('*') if path.is_file())
    wall_process, cpu_user, cpu_system, rss = (work/'time').read_text().splitlines()[-1].split()
    image.rename(work/'offline-source.elf')
    snapshot = store/'objects'/binary[:2]/binary/'input.bin'
    snapshot.rename(work/'offline-snapshot.elf')
    with server(binary_exe, image, store, work/'restart-time', cpu, jobs, slices) as (port,_,_):
        with Client(port) as client:
            assert client.call('sweep_progress', **identity) == progress
            assert pages(client,'read_sweep_page','entries',**identity) == rows
            assert pages(client,'read_sweep_ranges','ranges',**identity) == ranges
        def read_part(index):
            with Client(port) as client:
                return [(i,pinned(client,binary,rows[i])) for i in range(index,len(rows),4)]
        with ThreadPoolExecutor(max_workers=4) as pool:
            offline = sorted(v for subset in pool.map(read_part,range(4)) for v in subset)
    report = dict(round=n,build=label,command=argv,binary_sha256=binary,
        engine_sha256=sha256(binary_exe.read_bytes()).hexdigest(), preparation_and_sweep_s=wall,
        server_wall_s=float(wall_process),server_user_s=float(cpu_user),server_system_s=float(cpu_system),
        peak_server_rss_kib=int(rss),retained_bytes=size,processed_by_client=clients,
        progress=progress, executable_ranges=ranges, result_rows_sha256=sha256(encoded(rows)).hexdigest(),
        reopened_graph_and_pseudocode_first_pages=len(offline),
        reopened_page_pairs_sha256=sha256(encoded(offline)).hexdigest(),
        reopened_original_instruction_rows=sum(item[1][1] for item in offline))
    result_file(work/'report.json',report)
    (work/'rows.json').write_bytes(encoded(rows))
    print(json.dumps({k:report[k] for k in ('build','round','preparation_and_sweep_s',
                    'reopened_graph_and_pseudocode_first_pages','result_rows_sha256')}),flush=True)
    return report

trials = []
for n in range(1, args.rounds + 1):
    builds = [(args.baseline_label,baseline),(args.candidate_label,candidate)]
    if n%2==0:
        builds.reverse()
    for label,binary_exe in builds:
        trials.append(trial(label,binary_exe,n))
    assert len({(t['result_rows_sha256'],t['reopened_page_pairs_sha256']) for t in trials}) == 1, 'output divergence'
    result_file(root/'report.json',trials)

