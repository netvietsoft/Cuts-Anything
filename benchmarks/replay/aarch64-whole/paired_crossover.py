from argparse import ArgumentParser
import base64
from collections import Counter
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import select
import shutil
from statistics import median
import subprocess
import sys
from time import perf_counter

from http_mcp import Client, server
from capture import artifact, dump, pages, resource_values, source_hash


class Stdio:
    def __init__(self, process):
        self.process = process
        self.id = 0

    def send(self, method, params=None, notify=False):
        payload = {'jsonrpc': '2.0', 'method': method}
        if params is not None:
            payload['params'] = params
        if not notify:
            self.id += 1
            payload['id'] = self.id
        self.process.stdin.write(json.dumps(payload) + '\n')
        self.process.stdin.flush()
        if notify:
            return
        ready, _, _ = select.select([self.process.stdout], [], [], 90)
        assert ready, (method, 'MCP stdio timeout')
        raw = self.process.stdout.readline()
        assert raw, (method, 'MCP stdio EOF', self.process.poll())
        reply = json.loads(raw)
        assert reply.get('id') == self.id and 'error' not in reply, reply
        return reply['result']

    def __enter__(self):
        initialized = self.send('initialize', {
            'protocolVersion': '2025-03-26', 'capabilities': {},
            'clientInfo': {'name': 'cuts-real-artifact-speed-bench', 'version': '1'},
        })
        assert initialized['protocolVersion'] == '2025-03-26'
        self.send('notifications/initialized', notify=True)
        return self

    def __exit__(self, *_):
        pass

    def call(self, tool, **args):
        result = self.send('tools/call', {'name': tool, 'arguments': args})
        assert not result.get('isError'), (tool, result.get('content'))
        return result['structuredContent']


@contextmanager
def open_server(transport, exe, image, store, time_path, cpu):
    if transport == 'http':
        with server(exe, image, store, time_path, cpu, 1, 1) as (port, argv, _):
            yield Client(port), argv
        return
    argv = ['/usr/bin/time', '-o', str(time_path), '-f', '%e %U %S %M',
            'taskset', '-c', cpu, str(exe), '--jobs', '1',
            '--store', str(store), '--import-root', str(image.parent), '--sweep-jobs', '1']
    with (image.parent.parent / 'stderr.log').open('w') as stderr:
        with subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=stderr, text=True) as process:
            try:
                yield Stdio(process), argv
            finally:
                process.stdin.close()
                try:
                    process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    child, = Path(f'/proc/{process.pid}/task/{process.pid}/children').read_text().split()
                    os.kill(int(child), 9)
                    process.wait(timeout=15)
                assert process.returncode == 0, (process.returncode, stderr.name)


def validate_first(first, image):
    address = 0x2101c4
    assert first['candidate']['address'] == hex(address), first
    assert first['result']['status'] == 'complete', first
    observed = first['observed']
    source_offset = observed['file_offset']
    if isinstance(source_offset, str):
        source_offset = int(source_offset, 0)
    observed_bytes = base64.b64decode(observed['data_base64'], validate=True)
    instruction = image.read_bytes()[source_offset:source_offset+4]
    assert source_offset == 0x1c4
    assert observed_bytes == instruction == bytes.fromhex('00000014')
    text = '\n'.join(line['text'] for line in first['lines'])
    assert re.search(rf'(?m)^L_{address:x}:\s+goto L_{address:x};$', text), first


def trial(exe, identity, transport, mode, cpu, target, sequence, source):
    target.mkdir()
    (target / 'input').mkdir()
    image = target / 'input' / source.name
    shutil.copyfile(source, image)
    assert sha256(image.read_bytes()).hexdigest() == source_hash
    exe.read_bytes()
    timings = {}
    store, time_path = target / 'store', target / 'child.time'
    start = perf_counter()

    def mark(name):
        timings[name] = (perf_counter() - start) * 1000

    with open_server(transport, exe, image, store, time_path, cpu) as (connection, argv):
        mark('spawn_or_listener')
        with connection as client:
            mark('initialized')
            binary = client.call('import_artifact', path=image.name)['binary_id']
            mark('imported')
            assert binary == source_hash
            progress = client.call('prepare_sweep', binary_id=binary)
            mark('inventory')
            assert progress['candidate_count'] == progress['pending'] == 97, progress
            sweep = dict(binary_id=binary, sweep_id=progress['sweep_id'])
            progress = client.call('run_sweep_slice', **sweep, max_candidates=1)
            mark('first_slice')
            assert progress['pending'] == 96, progress
            first = client.call('read_sweep_page', **sweep, limit=1)['entries'][0]
            mark('first_page')
            candidate, result = first['candidate'], first['result']
            lines = list(pages(client, 'read_decompilation', 'lines', binary_id=binary,
                               address=candidate['address'], artifact_id=result['decompilation_artifact_id']))
            mark('first_decompilation')
            observed = client.call('read_native_bytes', binary_id=binary,
                                   address=candidate['address'], length=4)
            mark('first_answer')
            first.update(lines=lines, observed=observed)
            if mode == 'whole':
                for _ in range(3):
                    prior = progress['pending']
                    progress = client.call('run_sweep_slice', **sweep, max_candidates=32)
                    assert progress['pending'] == prior - 32, progress
                mark('stored')
                progress = client.call('sweep_progress', **sweep)
                entries = list(pages(client, 'read_sweep_page', 'entries', **sweep))
                ranges = list(pages(client, 'read_sweep_ranges', 'ranges', **sweep))
                rows = [artifact(client, binary, entry, read_source=True) for entry in entries]
                export = target / 'export.json'
                dump(export, dict(rows=rows, ranges=ranges, progress=progress))
                mark('stored_export')
                assert len(entries) == 97
                assert len({x['candidate']['address'] for x in entries}) == 97
                assert all(row['blocks'] and row['lines'] and row['ir'] and row['ssa'] for row in rows)
                assert rows[0]['blocks'][0]['successors'] == [candidate['address']]
                statuses = dict(Counter(entry['result']['status'] for entry in entries))
                normalized_sha256 = sha256(export.read_bytes()).hexdigest()
        report = dict(identity=identity, transport=transport, mode=mode, sequence=sequence,
                      argv=argv, timings_ms=timings)
        if mode == 'whole':
            report.update(statuses=statuses, normalized_sha256=normalized_sha256,
                          normalized_bytes=export.stat().st_size)
    mark('process_exit')
    validate_first(first, image)
    dump(target / 'first.json', first)
    report['first_sha256'] = sha256((target / 'first.json').read_bytes()).hexdigest()
    report['resources'] = resource_values(time_path)
    report['native_bytes'] = sum(p.stat().st_size for p in store.rglob('*') if p.is_file())
    dump(target / 'report.json', report)
    return report


def main():
    parser = ArgumentParser(description='Cold process and fresh store MCP crossover')
    parser.add_argument('output', type=Path)
    parser.add_argument('--input', type=Path, required=True)
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--candidate', type=Path)
    parser.add_argument('--cpu', default='12')
    parser.add_argument('--first-rounds', type=int, default=24)
    parser.add_argument('--whole-rounds', type=int, default=8)
    args = parser.parse_args()
    source = args.input.resolve()
    os.sched_setaffinity(0, {int(args.cpu)})
    args.output.mkdir(parents=True)
    variants = [(name, exe.resolve(), transport)
                for name, exe in [('baseline', args.baseline), ('candidate', args.candidate)] if exe
                for transport in ['http', 'stdio']]
    assert len(variants) in {2, 4}
    n = len(variants)
    orders = [[0, 1], [1, 0]] if n == 2 else [[0, 1, 3, 2], [1, 2, 0, 3], [2, 3, 1, 0], [3, 0, 2, 1]]
    dump(args.output / 'config.json', dict(source=str(source), source_sha256=source_hash,
         variants=[dict(identity=name, path=str(exe), transport=transport,
                        sha256=sha256(exe.read_bytes()).hexdigest(), bytes=exe.stat().st_size)
                   for name, exe, transport in variants], orders=orders, cpu=args.cpu,
         first_rounds=args.first_rounds, whole_rounds=args.whole_rounds,
         kernel=os.uname().release, python=sys.version,
         storage=subprocess.check_output(['findmnt', '-n', '-o', 'SOURCE,FSTYPE,OPTIONS', '--target', str(args.output)], text=True).strip(),
         cold_definition='fresh process and empty store; OS executable and input page cache warm',
         cpu_siblings=Path(f'/sys/devices/system/cpu/cpu{args.cpu}/topology/thread_siblings_list').read_text().strip()))
    measurements = []
    for mode, rounds in [('first', args.first_rounds), ('whole', args.whole_rounds)]:
        for index in range(rounds):
            for order, variant in enumerate(orders[index % len(orders)]):
                identity, exe, transport = variants[variant]
                target = args.output / f'{mode}-{index+1:03}-{order+1}-{identity}-{transport}'
                report = trial(exe, identity, transport, mode, args.cpu, target, index+1, source)
                measurements.append(report)
                print(json.dumps(report, sort_keys=True), flush=True)
    dump(args.output / 'measurements.json', measurements)
    summaries = {}
    for mode in ('first', 'whole'):
        selected = [r for r in measurements if r['mode'] == mode]
        if not selected:
            continue
        summary = {}
        for identity, _, transport in variants:
            rows = [r for r in selected if (r['identity'], r['transport']) == (identity, transport)]
            durations = {}
            events = list(rows[0]['timings_ms'])
            for key in events:
                values = [r['timings_ms'][key] for r in rows]
                durations[key] = dict(median=median(values), minimum=min(values), maximum=max(values))
            for start, stop in zip(events, events[1:]):
                values = [r['timings_ms'][stop] - r['timings_ms'][start] for r in rows]
                durations[f'{start}_to_{stop}'] = dict(median=median(values), minimum=min(values), maximum=max(values))
            summary[f'{identity}-{transport}'] = dict(rounds=len(rows), durations_ms=durations,
                first_sha256=sorted({r['first_sha256'] for r in rows}),
                export_sha256=sorted({r['normalized_sha256'] for r in rows if 'normalized_sha256' in r}),
                median_child_resources={k: median(r['resources'][k] for r in rows) for k in rows[0]['resources']},
                median_native_bytes=median(r['native_bytes'] for r in rows))
        pairs = [('baseline-http', 'baseline-stdio')]
        if args.candidate:
            pairs += [('candidate-http', 'candidate-stdio'), ('baseline-http', 'candidate-http'),
                      ('baseline-stdio', 'candidate-stdio')]
        indexed = {(r['sequence'], r['identity']+'-'+r['transport']): r['timings_ms'] for r in selected}
        identical_first = {r['first_sha256'] for r in selected}
        identical_export = {r['normalized_sha256'] for r in selected if 'normalized_sha256' in r}
        summary['output_identity'] = dict(first_answer_equal=len(identical_first) == 1,
             whole_export_equal=len(identical_export) == 1 if identical_export else None)
        for left, right in pairs:
            differences = {}
            for key in events:
                values = [indexed[i, right][key] - indexed[i, left][key] for i in range(1, len(selected)//len(variants)+1)]
                ratios = [indexed[i, right][key] / indexed[i, left][key] for i in range(1, len(selected)//len(variants)+1)]
                differences[key] = dict(median=median(values), minimum=min(values), maximum=max(values),
                                        median_paired_ratio=median(ratios),
                                        faster_rounds=sum(value < 0 for value in values), samples=values)
            summary[f'{right}_minus_{left}'] = differences
        summaries[mode] = summary
    dump(args.output / 'summary.json', summaries)
    for variant in json.loads((args.output / 'config.json').read_text())['variants']:
        assert sha256(Path(variant['path']).read_bytes()).hexdigest() == variant['sha256'], variant


if __name__ == '__main__':
    main()
