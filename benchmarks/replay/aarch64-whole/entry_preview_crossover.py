"""Compare warm-cache MCP first answers for the fixed AArch64 ELF."""

from argparse import ArgumentParser
import base64
from itertools import permutations
import json
import os
from pathlib import Path
import re
from resource import RUSAGE_CHILDREN, getrusage
import shutil
from statistics import median
import subprocess
import sys
from time import perf_counter

from capture import dump, resource_values, source_hash
from paired_crossover import open_server, trial
from peer_first_crossover import borer_trial, digest, first_observation
from replay_gates import verify


ENGINES = ('preview', 'durable', 'borer')


def preview_trial(exe, cpu, target, sequence, source):
    target.mkdir()
    (target / 'input').mkdir()
    image = target / 'input' / 'specimen.elf'
    shutil.copyfile(source, image)
    assert digest(image) == source_hash
    exe.read_bytes()
    timings = {}
    store, time_path = target / 'store', target / 'child.time'
    request = dict(name='preview_native_entry', arguments=dict(path=image.name))
    start = perf_counter()

    def mark(event):
        timings[event] = (perf_counter() - start) * 1000

    reply = None
    try:
        with open_server('stdio', exe, image, store, time_path, cpu) as (connection, argv):
            mark('spawn_or_listener')
            with connection as client:
                mark('initialized')
                reply = client.send('tools/call', request)
                mark('first_answer')
                store_at_answer = file_bytes(store)
    finally:
        if reply is not None:
            dump(target / 'mcp-replies.json', {request['name']: reply})
    assert not reply.get('isError'), reply
    first_path = target / 'first.json'
    dump(first_path, reply['structuredContent'])
    return dict(identity='preview', transport='stdio', mode='first', sequence=sequence,
                argv=argv, request=request, timings_ms=timings, first_sha256=digest(first_path),
                resources=resource_values(time_path), native_bytes=file_bytes(store),
                native_bytes_at_answer=store_at_answer)


def preview_observation(raw, oracle, image):
    assert raw['status'] == 'complete', raw
    assert raw['storage'] == 'transient' and raw['analysis_scope'] == 'native_image_entry', raw
    assert not raw['output_truncated'], raw
    assert raw['artifact_sha256'] == oracle['sha256'], raw
    assert raw['size'] == image.stat().st_size, raw
    assert not any(raw.get(key) for key in ('artifact_id', 'graph_artifact_id',
                                            'decompilation_artifact_id', 'sweep_id')), raw
    address = oracle['entry']
    routine = oracle['routines'][address]
    instruction, = routine['instructions']
    offset, width = instruction['file_offset'], instruction['size']
    original = image.read_bytes()[offset:offset + width]
    assert routine['name'] == '_start' and width == routine['size'] == 4
    assert original.hex() == instruction['bytes'] and instruction['mnemonic'] == 'b'
    assert routine['self_loop'] == dict(source=address, target=address, successors=[address])
    candidate = raw['candidate']
    assert (candidate['address'], candidate['name']) == (address, routine['name']), raw
    source, = [item for item in raw['observed'] if item['address'] == address]
    assert source['size'] == width, raw
    found = base64.b64decode(source['data_base64'], validate=True)
    found_offset = source['file_offset']
    assert (int(found_offset, 0) if isinstance(found_offset, str) else found_offset) == offset
    assert found == original, raw
    label = 'L_' + address[2:]
    code = '\n'.join(line['text'] for line in raw['lines'])
    assert re.search(rf'(?m)^{label}:\s+goto {label};$', code), raw
    return dict(address=address, name=candidate['name'], self_loop=True, branch_target=address,
                bytes=found.hex(), width=len(found))


def file_bytes(directory):
    return sum(path.stat().st_size for path in directory.rglob('*') if path.is_file())


def stats(samples):
    return dict(median=median(samples), minimum=min(samples), maximum=max(samples))


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    for key in ('input', 'oracle', 'cuts', 'borer', 'bench'):
        parser.add_argument('--' + key, type=Path, required=True)
    parser.add_argument('--durable-cuts', type=Path,
                        help='use a separate release for the durable route (defaults to --cuts)')
    parser.add_argument('--cpu', type=int, default=12)
    parser.add_argument('--rounds', type=int, default=24)
    args = parser.parse_args()
    orders = list(permutations(ENGINES))
    if args.rounds < len(orders) or args.rounds % len(orders):
        parser.error('--rounds must be a positive multiple of six to balance triplet order')
    source, output, oracle_path = (path.resolve() for path in (args.input, args.output, args.oracle))
    oracle = json.loads(oracle_path.read_text())
    oracle_sha256 = digest(oracle_path)
    assert digest(source) == oracle['sha256'] == source_hash
    os.sched_setaffinity(0, {args.cpu})
    output.mkdir(parents=True)
    paths = dict(preview=args.cuts.resolve(), durable=(args.durable_cuts or args.cuts).resolve(),
                 borer=args.borer.resolve(), bench=args.bench.resolve())
    releases = {key: dict(path=str(path), sha256=digest(path), bytes=path.stat().st_size)
                for key, path in paths.items()}
    for key in ENGINES:
        releases[key]['version'] = subprocess.check_output(
            [paths[key], '--version'], text=True, timeout=15).strip()
    storage = subprocess.check_output(
        ['findmnt', '-n', '-o', 'SOURCE,FSTYPE,OPTIONS', '--target', str(output)],
        text=True).strip()
    assert storage.split()[1] == 'ext4', storage
    results = Path(__file__).resolve().parents[2] / 'results' / 'aarch64-whole-v1'
    topology = Path(f'/sys/devices/system/cpu/cpu{args.cpu}/topology/thread_siblings_list')
    dump(output / 'config.json', dict(
        source=str(source), source_sha256=source_hash, oracle_sha256=oracle_sha256,
        oracle=str(oracle_path), rounds=args.rounds, orders=orders, cpu=args.cpu, releases=releases,
        kernel=os.uname().release, python=sys.version, storage=storage,
        cpu_siblings=topology.read_text().strip(),
        timing='Elapsed milliseconds from just before spawning GNU time/taskset with a fresh stdio '
               'MCP process until decoding the response containing the final required evidence. '
               'Input staging, executable/input page-cache warming, evidence scoring and process '
               'exit are outside the timer.',
        cpu_measurement='Python getrusage(RUSAGE_CHILDREN) deltas report summed user and system '
                        'CPU for reaped descendants at microsecond reporting resolution. '
                        'They include the launch wrapper and child process exit. Sampling occurs '
                        'outside first-answer timing. GNU time reports lifetime peak RSS and '
                        'retains its timing fields at 0.01 s resolution.',
        routes=dict(preview='One preview_native_entry tool call after MCP initialization. '
                            'The reply contains entry pseudocode and its original source bytes.',
                    durable='Fresh store, artifact import and candidate inventory, one persisted '
                            'sweep result, then paged pseudocode and source-byte retrieval.',
                    borer='Fresh XDG directories, binary load, inventory, decompilation and '
                          'byte-bearing disassembly.'),
        storage_measurement='File lengths after process exit. For Cuts Anything, the store directory. '
                            'For Borer, the dedicated cache/config/data directories. The preview '
                            'also measures file lengths immediately after timing ends.'))
    reports, captures = [], []
    for sequence in range(1, args.rounds + 1):
        for position, engine in enumerate(orders[(sequence - 1) % len(orders)], start=1):
            target = output / f'{sequence:03}-{position}-{engine}'
            cpu, exe = str(args.cpu), paths[engine]
            usage_before = getrusage(RUSAGE_CHILDREN)
            if engine == 'preview':
                report = preview_trial(exe, cpu, target, sequence, source)
            elif engine == 'durable':
                report = trial(exe, engine, 'stdio', 'first', cpu, target, sequence, source)
            else:
                report = borer_trial(exe, cpu, target, sequence, source)
                report['native_bytes'] = sum(file_bytes(target / directory)
                                             for directory in ('cache', 'config', 'data'))
            usage_after = getrusage(RUSAGE_CHILDREN)
            user = usage_after.ru_utime - usage_before.ru_utime
            system = usage_after.ru_stime - usage_before.ru_stime
            report['resources'].update(children_user_s=round(user, 6),
                                       children_system_s=round(system, 6),
                                       children_cpu_s=round(user + system, 6))
            raw = json.loads((target / 'first.json').read_text())
            first = (preview_observation(raw, oracle, source) if engine == 'preview' else
                     first_observation('cuts' if engine == 'durable' else engine, raw, oracle, source))
            capture = dict(engine=engine, trial=sequence, first=first,
                           tool_version=releases[engine]['version'])
            captures.append(capture)
            dump(target / 'observation.json', capture)
            reports.append(dict(report, order=position, evidence_directory=target.name))
            print(json.dumps(reports[-1], sort_keys=True), flush=True)

    gates = verify(paths['bench'], source, results, captures, 'first')
    dump(output / 'gates.json', gates)
    outcomes = {(row['engine'], row['trial']): row for row in gates['trials']}
    for report in reports:
        report['qualification'] = outcomes[(report['identity'], report['sequence'])]
        dump(output / report['evidence_directory'] / 'report.json', report)
    dump(output / 'measurements.json', reports)
    assert len(outcomes) == len(reports) and all(row['qualifies'] for row in outcomes.values())
    assert digest(source) == source_hash
    assert digest(oracle_path) == oracle_sha256
    assert all(digest(paths[key]) == release['sha256'] for key, release in releases.items())

    samples = {}
    summaries = {}
    for engine in ENGINES:
        rows = [report for report in reports if report['identity'] == engine]
        samples[engine] = [row['timings_ms']['first_answer'] for row in rows]
        summaries[engine] = dict(
            first_answer_ms=stats(samples[engine]),
            native_bytes=stats([row['native_bytes'] for row in rows]),
            resources={key: stats([row['resources'][key] for row in rows])
                       for key in rows[0]['resources']})
        if engine == 'preview':
            summaries[engine]['native_bytes_at_answer'] = stats(
                [row['native_bytes_at_answer'] for row in rows])
    paired = {}
    for engine in ('durable', 'borer'):
        pairs = list(zip(samples[engine], samples['preview'], strict=True))
        differences = [baseline - preview for baseline, preview in pairs]
        paired[f'{engine}_minus_preview_ms'] = dict(
            **stats(differences), samples=differences,
            median_paired_speedup=median(baseline / preview for baseline, preview in pairs),
            preview_faster_rounds=sum(value > 0 for value in differences))
    dump(output / 'summary.json', dict(qualified_rounds=args.rounds, engines=summaries, paired=paired))


if __name__ == '__main__':
    main()
