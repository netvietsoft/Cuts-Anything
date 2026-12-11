import base64
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import math
import os
from pathlib import Path
import shutil
import subprocess
import sys
from threading import Barrier
from time import perf_counter

from http_mcp import Client, server

source_hash = 'd8242f045ffd937600f036c6f61808019e481e4fa55a29065c2d7b8662e927fc'


def dump(path, data):
    with path.open('w') as f:
        json.dump(data, f, separators=(',', ':'), sort_keys=True)
        f.write('\n')
        f.flush()
        os.fsync(f.fileno())


def pages(client, name, field, **kwargs):
    offset = 0
    # Pseudocode lines with their tokens: each token cites the instructions
    # it was derived from (the provenance document resolves the citations),
    # which is how the scorer accounts for every instruction of a line that
    # condenses several.
    if name == 'read_decompilation':
        kwargs['tokens'] = True
    while offset is not None:
        page = client.call(name, **kwargs, offset=offset, limit=16 if name == 'read_function' else 128)
        yield from page[field]
        offset = page['next_offset']


def document(client, kwargs, kind):
    offset, raw, metadata = 0, bytearray(), None
    while offset is not None:
        page = client.call('read_semantic_document', **kwargs, document=kind, offset=offset, limit=65536)
        assert page['artifact_id'] == kwargs['artifact_id']
        page_metadata = (page['document_sha256'], page['document_bytes'], page['schema_version'])
        assert metadata is None or page_metadata == metadata
        metadata = page_metadata
        assert offset == page['offset'] == len(raw)
        raw.extend(base64.b64decode(page['data_base64'], validate=True))
        offset = page['next_offset']
    assert len(raw) == metadata[1] and sha256(raw).hexdigest() == metadata[0]
    return dict(document=json.loads(raw), sha256=metadata[0], bytes=metadata[1], schema_version=metadata[2])


def artifact(client, binary, entry, read_source=False):
    candidate, result = entry['candidate'], entry['result']
    keys = dict(binary_id=binary, address=candidate['address'])
    row = dict(candidate=candidate, result=result)
    if artifact_id := result['graph_artifact_id']:
        row['blocks'] = list(pages(client, 'read_function', 'blocks', **keys, artifact_id=artifact_id))
    if read_source:
        row['observed'] = [client.call('read_native_bytes', binary_id=binary, address=block['start'], length=sum(insn['size'] for insn in block['instructions'])) for block in row['blocks']]
    if artifact_id := result['decompilation_artifact_id']:
        pinned = dict(keys, artifact_id=artifact_id)
        row.update(lines=list(pages(client, 'read_decompilation', 'lines', **pinned)),
                   ir=document(client, pinned, 'ir'), ssa=document(client, pinned, 'ssa'))
    return row


def resource_values(path):
    wall, user, system, rss = map(float, path.read_text().splitlines()[-1].split())
    return dict(process_wall_s=wall, user_s=user, system_s=system, peak_rss_kib=int(rss))


def cold(trial, cpu, source, exe):
    trial.mkdir()
    input_dir = trial / 'input'
    input_dir.mkdir()
    image = input_dir / source.name
    shutil.copyfile(source, image)
    assert sha256(image.read_bytes()).hexdigest() == source_hash
    exe.read_bytes()
    store = trial / 'store'
    resources = trial / 'cold.time'
    report = {}
    start = perf_counter()
    with server(exe, image, store, resources, cpu, 1, 1) as (port, argv, _):
        with Client(port) as client:
            binary = client.call('import_artifact', path=image.name)['binary_id']
            assert binary == source_hash
            progress = client.call('prepare_sweep', binary_id=binary)
            identity = dict(binary_id=binary, sweep_id=progress['sweep_id'])
            report['inventory_s'] = perf_counter() - start
            report['argv'] = argv
            prior = progress
            slices = [1]
            while progress['pending']:
                progress = client.call('run_sweep_slice', **identity, max_candidates=slices[-1])
                assert progress['pending'] < prior['pending'], progress
                if 'first_read_s' not in report:
                    first = client.call('read_sweep_page', **identity, limit=1)['entries'][0]
                    candidate = first['candidate']
                    result = first['result']
                    entry = candidate['address']
                    lines = list(pages(client, 'read_decompilation', 'lines', binary_id=binary,
                                       address=entry, artifact_id=result['decompilation_artifact_id']))
                    observed = client.call('read_native_bytes', binary_id=binary,
                                           address=entry, length=4)
                    report['first_read_s'] = perf_counter() - start
                    report['first_entry'] = entry
                    report['first_status'] = result['status']
                    dump(trial / 'first.json', dict(candidate=candidate, result=result, lines=lines,
                                                     observed=observed))
                    slices.append(32)
                prior = progress
            report['stored_s'] = perf_counter() - start
            progress = client.call('sweep_progress', **identity)
            entries = list(pages(client, 'read_sweep_page', 'entries', **identity))
            assert len(entries) == progress['candidate_count']
            ranges = list(pages(client, 'read_sweep_ranges', 'ranges', **identity))
            rows = [artifact(client, binary, entry, read_source=True) for entry in entries]
            export = trial / 'export.json'
            dump(export, dict(rows=rows, ranges=ranges, progress=progress))
            report['stored_export_s'] = perf_counter() - start
            report['statuses'] = dict(Counter(entry['result']['status'] for entry in entries))
            report['normalized_sha256'] = sha256(export.read_bytes()).hexdigest()
            report['normalized_bytes'] = export.stat().st_size
    report.update(resource_values(resources))
    report['native_bytes'] = sum(path.stat().st_size for path in store.rglob('*') if path.is_file())
    report['retained_bytes'] = report['native_bytes'] + report['normalized_bytes']
    report['cpu_affinity'] = cpu
    dump(trial / 'cold.json', report)
    print(json.dumps(report, sort_keys=True), flush=True)


def latency(values):
    ordered = sorted(values)
    return {f'p{p}_ms': ordered[math.ceil(len(values) * p / 100) - 1] * 1000 for p in (50, 95, 99)}


def warm_pseudocode_reads(port, binary, rows):
    report = {}
    for clients in (1, 4, 8):
        barrier = Barrier(clients, timeout=15)

        def session(seed):
            timings = []
            with Client(port) as client:
                barrier.wait()
                for idx in range(128):
                    row = rows[(17 * idx + 23 * seed) % len(rows)]
                    start = perf_counter()
                    actual = list(pages(
                        client, 'read_decompilation', 'lines', binary_id=binary,
                        address=row['candidate']['address'],
                        artifact_id=row['result']['decompilation_artifact_id'],
                    ))
                    timings.append(perf_counter() - start)
                    assert actual == row['lines']
            return timings

        start = perf_counter()
        with ThreadPoolExecutor(max_workers=clients) as pool:
            timings = [value for batch in pool.map(session, range(clients)) for value in batch]
        report[str(clients)] = dict(requests=len(timings), wall_s=perf_counter() - start,
                                    **latency(timings))
    return report


def reopened(trial, affinity, jobs, source, exe):
    source_copy = trial / 'input' / source.name
    offline = trial / 'offline' / source.name
    offline.parent.mkdir(exist_ok=True)
    if source_copy.exists():
        source_copy.rename(offline)
    retained = json.loads((trial / 'export.json').read_text())
    progress, old = retained['progress'], retained['rows']
    identity = {k: progress[k] for k in ('binary_id', 'sweep_id')}
    snapshot = trial / 'store' / 'objects' / identity['binary_id'][:2] / identity['binary_id'] / 'input.bin'
    if snapshot.exists():
        snapshot.rename(offline.parent / 'snapshot.elf')
    resources = trial / 'restart.time'
    report = {}
    with server(exe, source_copy, trial / 'store', resources, affinity, jobs, 1) as (port, argv, _):
        report['argv'] = argv
        with Client(port) as client:
            loaded = client.call('sweep_progress', **identity)
            progress.pop('processed_this_call', None)
            assert loaded == progress, {k:(loaded.get(k),progress[k]) for k in progress if loaded.get(k) != progress[k]}
            assert list(pages(client, 'read_sweep_ranges', 'ranges', **identity)) == retained['ranges']
            entries = list(pages(client, 'read_sweep_page', 'entries', **identity))
            assert len(entries) == len(old)
            for index, entry in enumerate(entries):
                assert artifact(client, identity['binary_id'], entry) == {k:v for k,v in old[index].items() if k != 'observed'}, entry
            report['reopened_graph_pseudocode_ir_ssa'] = len(entries)
        report.update(warm_pseudocode_reads(port, identity['binary_id'], old))
    report.update(resource_values(resources))
    dump(trial / 'restart.json', report)
    print(json.dumps(report, sort_keys=True), flush=True)


if __name__ == '__main__':
    mode, trial_name, affinity, *args = sys.argv[1:]
    root = Path(os.environ['CUTS_BENCH_WORK']).resolve()
    root.mkdir(parents=True, exist_ok=True)
    source = Path(os.environ.get('CUTS_BENCH_INPUT', root / 'corpus-aarch64.elf')).resolve()
    exe = Path(os.environ['CUTS_MCP']).resolve()
    trial = root / trial_name
    if mode == 'cold':
        cold(trial, affinity, source, exe)
    else:
        reopened(trial, affinity, int(args[0]), source, exe)





