"""Compare two ways of saving the AArch64 entry answer over MCP stdio."""

from argparse import ArgumentParser
import base64
from itertools import permutations
import json
import os
from pathlib import Path
import re
import shutil
from statistics import median
import subprocess
import sys
from time import perf_counter

REPLAY = Path(__file__).resolve().parents[1] / 'aarch64-whole'
sys.path.insert(0, str(REPLAY))

from capture import artifact, dump, pages, resource_values, source_hash
from paired_crossover import open_server
from peer_first_crossover import borer_trial, digest, first_observation
from replay_gates import verify


CALLS = dict(sweep=('import_artifact', 'prepare_sweep', 'run_sweep_slice',
                    'read_sweep_page', 'read_decompilation', 'read_native_bytes'),
             direct=('preview_native_entry', 'decompile'),
             entry=('decompile',),
             borer=('load_binary', 'functions', 'decompile', 'disassemble_function'))
PIN_KEYS = ('graph_artifact_id', 'decompilation_artifact_id')


class JsonCalls:
    def __init__(self, connection):
        self.connection = connection
        self.tools = []

    def call(self, tool, **args):
        self.tools.append(tool)
        reply = self.connection.send('tools/call', dict(name=tool, arguments=args))
        assert not reply.get('isError'), (tool, reply)
        if 'structuredContent' in reply:
            return reply['structuredContent']
        return json.loads(reply['content'][0]['text'])


def sweep_answer(client, image, mark):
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
    first, = client.call('read_sweep_page', **sweep, limit=1)['entries']
    mark('first_page')
    address = first['candidate']['address']
    result = first['result']
    lines = list(pages(client, 'read_decompilation', 'lines', binary_id=binary,
                       address=address, artifact_id=result['decompilation_artifact_id']))
    mark('first_decompilation')
    observed = client.call('read_native_bytes', binary_id=binary, address=address, length=4)
    mark('first_answer')
    return dict(candidate=first['candidate'], result=result, lines=lines, observed=observed)


def direct_answer(client, image, mark):
    preview = client.call('preview_native_entry', path=image.name)
    mark('entry_preview')
    candidate = preview['candidate']
    answer = client.call('decompile', path=image.name, address=candidate['address'],
                         assume_entry=True, with_evidence=True)
    mark('first_answer')
    assert preview['storage'] == 'transient' and preview['analysis_scope'] == 'native_image_entry'
    assert preview['status'] == 'complete' and not preview['output_truncated'], preview
    assert preview['artifact_sha256'] == source_hash
    source, = preview['observed']
    return pinned_answer(candidate, source, answer, replies=dict(preview=preview, decompile=answer))


def entry_answer(client, image, mark):
    answer = client.call('decompile', path=image.name, entry=True, compact_evidence=True)
    mark('first_answer')
    candidate = answer['image_entry']
    assert answer['address_match'] == candidate['confidence'] == 'image_entry', answer
    assert candidate['instruction_status'] == 'complete', candidate
    assert any(row['kind'] == 'image_entry' for row in candidate['evidence']), candidate
    instruction = candidate['instruction']
    assert instruction['source_index'] == 0 and instruction['size'] == 4, instruction
    source = dict(instruction, data_base64=base64.b64encode(bytes.fromhex(instruction['bytes'])).decode())
    return pinned_answer(candidate, source, answer, replies=dict(decompile=answer))


def pinned_answer(candidate, source, answer, replies):
    assert answer['status'] == answer['graph']['status'] == 'complete', answer
    assert answer['complete_text'] and answer['address'] == candidate['address'], answer
    assert answer['binary_id'] == source_hash
    meta = answer['decompilation']
    pins = dict(status=meta['status'], graph_artifact_id=meta['graph_artifact_id'],
                decompilation_artifact_id=meta['artifact_id'])
    return dict(candidate=candidate, result=pins, lines=answer['lines'],
                observed=dict(source, binary_id=answer['binary_id']), replies=replies)


def answer_text(lines, address):
    code = '\n'.join(line['text'] for line in lines)
    label = 'L_' + address[2:]
    assert (re.search(rf'(?m)^{label}:\s+goto {label};$', code)
            or re.search(r'(?m)^\s+while \(true\) \{\s*\}$', code)), code
    return code


def reopen(exe, cpu, target, image, store, first, oracle):
    offline = target / 'offline'
    offline.mkdir()
    image.rename(offline / image.name)
    snapshot = store / 'objects' / source_hash[:2] / source_hash / 'input.bin'
    snapshot.rename(offline / 'snapshot.bin')
    # Use a different scratch import root so the timing server's stderr is retained.
    reopen_image = target / 'restart' / 'input' / image.name
    reopen_image.parent.mkdir(parents=True)
    with open_server('stdio', exe, reopen_image, store, target / 'restart.time', cpu) as (conn, _):
        with conn as connection:
            saved = artifact(JsonCalls(connection), source_hash, first)
    address = oracle['entry']
    block, = saved['blocks']
    insn, = block['instructions']
    assert block['start'] == insn['address'] == address, saved
    assert block['successors'] == insn['successors'] == [address], saved
    assert insn['flow'] == 'branch' and insn['size'] == 4, saved
    original = oracle['routines'][address]['instructions'][0]['bytes']
    assert insn['bytes'] == original, saved
    assert answer_text(saved['lines'], address) == answer_text(first['lines'], address), saved
    assert not image.exists() and not snapshot.exists() and not reopen_image.exists()
    dump(target / 'restart.json', saved)
    return {key: saved[key]['sha256'] for key in ('ir', 'ssa')}


def durable_trial(exe, variant, cpu, target, sequence, source, oracle):
    image = target / 'input' / source.name
    image.parent.mkdir(parents=True)
    shutil.copyfile(source, image)
    assert digest(image) == source_hash
    exe.read_bytes()
    timings = {}
    store, time_path = target / 'store', target / 'child.time'
    start = perf_counter()

    def mark(event):
        timings[event] = (perf_counter() - start) * 1000

    with open_server('stdio', exe, image, store, time_path, cpu) as (connection, argv):
        mark('spawn_or_listener')
        with connection as conn:
            mark('initialized')
            client = JsonCalls(conn)
            route = {'sweep': sweep_answer, 'direct': direct_answer, 'entry': entry_answer}[variant]
            first = route(client, image, mark)
    assert tuple(client.tools) == CALLS[variant], client.tools
    assert first['result']['status'] == 'complete', first
    pins = {pin: first['result'][pin] for pin in PIN_KEYS}
    assert all(re.fullmatch(r'[0-9a-f]{64}', pin) for pin in pins.values()), first
    original, = oracle['routines'][oracle['entry']]['instructions']
    observed = first['observed']
    offset = int(str(observed['file_offset']), 0)
    assert observed['binary_id'] == oracle['sha256'] and observed['address'] == oracle['entry']
    assert offset == original['file_offset'], observed
    found = base64.b64decode(observed['data_base64'], validate=True)
    assert len(found) == original['size'] == 4 and found.hex() == original['bytes']
    assert found == image.read_bytes()[offset:offset + len(found)]
    address, name = first['candidate']['address'], first['candidate']['name']
    assert address == oracle['entry'] and name == oracle['routines'][address]['name'] == '_start'
    assert oracle['routines'][address]['self_loop'] == dict(source=address, target=address,
                                                          successors=[address])
    dump(target / 'first.json', first)
    ir_ssa = reopen(exe, cpu, target, image, store, first, oracle)
    observation = dict(address=address, name=name, self_loop=True, branch_target=address,
                       bytes=found.hex(), width=len(found))
    report = dict(identity=variant, sequence=sequence, argv=argv, timings_ms=timings,
                  resources=resource_values(time_path), pins=ir_ssa | pins,
                  offline_reopened=True)
    return report, observation


def stats(samples):
    return dict(median=median(samples), minimum=min(samples), maximum=max(samples))


def paired_stats(baseline, candidate):
    pairs = list(zip(baseline, candidate, strict=True))
    deltas = [prior - current for prior, current in pairs]
    return dict(baseline_minus_candidate_ms=dict(**stats(deltas), samples=deltas),
                median_paired_speedup=median(prior / current for prior, current in pairs),
                candidate_faster_rounds=sum(delta > 0 for delta in deltas))


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    for key in ('input', 'oracle', 'cuts', 'bench'):
        parser.add_argument('--' + key, type=Path, required=True)
    parser.add_argument('--entry-cuts', type=Path, help='enable the saved image-entry route with this build')
    parser.add_argument('--borer', type=Path, help='optional transient reference route')
    parser.add_argument('--cpu', type=int, default=12)
    parser.add_argument('--rounds', type=int, default=24)
    args = parser.parse_args()
    variants = ['sweep', 'direct']
    if args.entry_cuts:
        variants.append('entry')
    if args.borer:
        variants.append('borer')
    orders = list(permutations(variants))
    if args.rounds < len(orders) or args.rounds % len(orders):
        parser.error(f'--rounds must be a positive multiple of {len(orders)}')

    output, source, oracle_path = (p.resolve() for p in (args.output, args.input, args.oracle))
    oracle = json.loads(oracle_path.read_text())
    oracle_sha = digest(oracle_path)
    assert digest(source) == oracle['sha256'] == source_hash
    os.sched_setaffinity(0, {args.cpu})
    output.mkdir(parents=True)
    storage = subprocess.check_output(
        ['findmnt', '-n', '-o', 'SOURCE,FSTYPE,OPTIONS', '--target', str(output)], text=True).strip()
    assert storage.split()[1] == 'ext4', storage
    paths = {k: getattr(args, k).resolve() for k in ('cuts', 'entry_cuts', 'bench', 'borer')
             if getattr(args, k)}
    releases = {key: dict(path=str(path), sha256=digest(path), bytes=path.stat().st_size)
                for key, path in paths.items()}
    for key in paths.keys() - {'bench'}:
        releases[key]['version'] = subprocess.check_output(
            [paths[key], '--version'], text=True, timeout=15).strip()
    topology = Path(f'/sys/devices/system/cpu/cpu{args.cpu}/topology/thread_siblings_list')
    dump(output / 'config.json', dict(
        input=str(source), input_sha256=source_hash, oracle=str(oracle_path), oracle_sha256=oracle_sha,
        releases=releases, cpu=args.cpu, cpu_siblings=topology.read_text().strip(), storage=storage,
        kernel=os.uname().release, rounds=args.rounds, orders=orders,
        tool_calls={variant: CALLS[variant] for variant in variants},
        timing='Fresh store and MCP stdio process with warm OS caches. Time begins before spawning '
               'GNU time/taskset and ends after decoding the last reply needed for the answer. '
               'Restart, process exit, and verification are outside the timer.'))
    reports, captures = [], []
    cpu = str(args.cpu)
    for sequence in range(1, args.rounds + 1):
        for index, variant in enumerate(orders[(sequence - 1) % len(orders)], start=1):
            target = output / f'{sequence:03}-{index}-{variant}'
            engine = {'entry': 'entry_cuts', 'borer': 'borer'}.get(variant, 'cuts')
            if variant == 'borer':
                report = borer_trial(paths['borer'], cpu, target, sequence, source)
                first = first_observation(variant, json.loads((target / 'first.json').read_text()),
                                          oracle, source)
                calls = json.loads((target / 'mcp-replies.json').read_text())
                assert set(calls) == set(CALLS[variant]), calls
                report['offline_reopened'] = None
            else:
                report, first = durable_trial(paths[engine], variant, cpu, target, sequence,
                                              source, oracle)
            capture = dict(engine=variant, trial=sequence, first=first,
                           tool_version=releases[engine]['version'])
            captures.append(capture)
            dump(target / 'observation.json', capture)
            reports.append(dict(report, order=index, evidence_directory=target.name,
                                tool_calls=len(CALLS[variant])))
    results = REPLAY.parents[1] / 'results' / 'aarch64-whole-v1'
    gates = verify(paths['bench'], source, results, captures, 'first')
    dump(output / 'gates.json', gates)
    outcomes = {(row['engine'], row['trial']): row for row in gates['trials']}
    assert len(outcomes) == len(reports) and all(row['qualifies'] for row in outcomes.values())
    assert len({json.dumps(row['first'], sort_keys=True) for row in captures}) == 1
    for report in reports:
        report['qualification'] = outcomes[(report['identity'], report['sequence'])]
        dump(output / report['evidence_directory'] / 'report.json', report)
    dump(output / 'measurements.json', reports)
    assert digest(source) == source_hash and digest(oracle_path) == oracle_sha
    assert all(digest(paths[key]) == row['sha256'] for key, row in releases.items())

    samples, summary = {}, {}
    for variant in variants:
        rows = [row for row in reports if row['identity'] == variant]
        samples[variant] = [row['timings_ms']['first_answer'] for row in rows]
        summary[variant] = dict(first_answer_ms=stats(samples[variant]),
                                tool_calls=len(CALLS[variant]))
        if variant != 'borer':
            pins = {json.dumps(row['pins'], sort_keys=True) for row in rows}
            assert len(pins) == 1 and all(row['offline_reopened'] for row in rows), rows
            summary[variant].update(offline_reopened=len(rows), pins=rows[0]['pins'])
    paired = {'sweep_direct': paired_stats(samples['sweep'], samples['direct'])}
    if args.entry_cuts:
        for baseline in ('sweep', 'direct'):
            paired[f'{baseline}_entry'] = paired_stats(samples[baseline], samples['entry'])
        if releases['entry_cuts']['sha256'] == releases['cuts']['sha256']:
            assert summary['entry']['pins'] == summary['direct']['pins']
    dump(output / 'summary.json', dict(
        qualified_rounds=args.rounds, variants=summary, paired_durable=paired))
    print((output / 'summary.json').read_text(), end='')


if __name__ == '__main__':
    main()
