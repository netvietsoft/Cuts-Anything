"""Alternate paired Cuts Anything/Borer stdio MCP first answers on the fixed AArch64 ELF."""

from argparse import ArgumentParser
import base64
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
from statistics import median
import subprocess
import sys
from time import perf_counter

from capture import dump, resource_values, source_hash
from paired_crossover import Stdio, open_server, trial
from replay_gates import verify


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def borer_call(client, replies, tool, **arguments):
    result = client.send('tools/call', dict(name=tool, arguments=arguments))
    replies[tool] = result
    assert not result.get('isError'), result
    evidence = result.get('structuredContent') or result['content'][0]['text']
    assert isinstance(evidence, str), result
    return evidence


def stage_input(exe, target, source):
    target.mkdir()
    (target / 'input').mkdir()
    image = target / 'input' / source.name
    shutil.copyfile(source, image)
    assert digest(image) == source_hash
    exe.read_bytes()
    return image


def preview_trial(exe, cpu, target, sequence, source):
    image = stage_input(exe, target, source)
    store, time_path = target / 'store', target / 'child.time'
    timings = {}
    replies = {}
    start = perf_counter()

    def mark(event):
        timings[event] = (perf_counter() - start) * 1000

    try:
        with open_server('stdio', exe, image, store, time_path, cpu) as (connection, argv):
            mark('spawn_or_listener')
            with connection as client:
                mark('initialized')
                reply = client.send('tools/call', dict(
                    name='preview_native_entry', arguments=dict(path=image.name)))
                replies['preview_native_entry'] = reply
                assert not reply.get('isError'), reply
                answer = reply.get('structuredContent')
                if answer is None:
                    answer = json.loads(reply['content'][0]['text'])
                mark('first_answer')
                assert not any(path.is_file() for path in store.rglob('*')), store
    finally:
        dump(target / 'mcp-replies.json', replies)

    assert not any(path.is_file() for path in store.rglob('*')), store
    first_path = target / 'first.json'
    dump(first_path, answer)
    return dict(identity='cuts', transport='stdio', mode='preview', sequence=sequence,
                argv=argv, timings_ms=timings, first_sha256=digest(first_path),
                resources=resource_values(time_path), tools=list(replies))


def borer_trial(exe, cpu, target, sequence, source, *, transient=False):
    image = stage_input(exe, target, source)
    env = os.environ | dict(BORER_NO_UPDATE_CHECK='1',
                            XDG_CACHE_HOME=str(target / 'cache'),
                            XDG_CONFIG_HOME=str(target / 'config'),
                            XDG_DATA_HOME=str(target / 'data'))
    time_path = target / 'child.time'
    argv = ['/usr/bin/time', '-o', str(time_path), '-f', '%e %U %S %M',
            'taskset', '-c', cpu, str(exe)]
    timings = {}
    replies = {}
    start = perf_counter()

    def mark(event):
        timings[event] = (perf_counter() - start) * 1000

    with (target / 'stderr.log').open('w') as stderr:
        with subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=stderr, text=True, cwd=target, env=env,
                              start_new_session=True) as process:
            try:
                mark('spawn_or_listener')
                with Stdio(process) as client:
                    mark('initialized')
                    opened = borer_call(client, replies, 'load_binary', path=str(image))
                    mark('imported')
                    if transient:
                        entry = re.search(r'\bentry:[ \t]+(0x[0-9a-f]+)\b', opened)
                        assert entry, opened
                        address = entry[1]
                    else:
                        inventory = borer_call(client, replies, 'functions', limit=300)
                        mark('inventory')
                        entries = re.findall(r'(?m)^(0x[0-9a-f]+) ', inventory)
                        address = entries[0]
                    code = borer_call(client, replies, 'decompile', address=address)
                    mark('first_decompilation')
                    if transient:
                        disassembly = borer_call(client, replies, 'disassemble',
                                                 address=address, count=1, bytes=True)
                    else:
                        disassembly = borer_call(client, replies, 'disassemble_function',
                                                 address=address, bytes=True)
                    mark('first_answer')
            finally:
                process.stdin.close()
                try:
                    process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, 9)
                    process.wait(timeout=15)
                dump(target / 'mcp-replies.json', replies)
            assert process.returncode == 0, (process.returncode, stderr.name)
    first_path = target / 'first.json'
    answer = dict(opened=opened, address=address, code=code, disassembly=disassembly)
    if not transient:
        answer['inventory'] = inventory
    dump(first_path, answer)
    report = dict(identity='borer', transport='stdio', mode='first', sequence=sequence,
                  argv=argv, timings_ms=timings, first_sha256=digest(first_path),
                  resources=resource_values(time_path),
                  settings={key: env[key] for key in ('BORER_NO_UPDATE_CHECK', 'XDG_CACHE_HOME',
                                                      'XDG_CONFIG_HOME', 'XDG_DATA_HOME')})
    if transient:
        report.update(mode='preview', tools=list(replies))
    return report


def first_observation(engine, raw, oracle, image, *, transient=False):
    address = oracle['entry']
    routine = oracle['routines'][address]
    instruction, = routine['instructions']
    offset = instruction['file_offset']
    width = instruction['size']
    original = image.read_bytes()[offset:offset + width]
    assert routine['name'] == '_start' and width == routine['size'] == 4
    assert original.hex() == instruction['bytes'] and instruction['mnemonic'] == 'b'
    assert routine['self_loop'] == dict(source=address, target=address, successors=[address])
    if engine == 'cuts':
        candidate = raw['candidate']
        if transient:
            assert raw['status'] == raw['graph_status'] == raw['decompilation_status'] == 'complete'
            assert raw['storage'] == 'transient' and raw['analysis_scope'] == 'native_image_entry'
            assert not raw['output_truncated'] and raw['size'] == image.stat().st_size
            assert raw['artifact_sha256'] == oracle['sha256']
            assert candidate['confidence'] == 'image_entry' and any(
                row['kind'] == 'image_entry' for row in candidate['evidence'])
            assert not any(raw.get(key) for key in ('artifact_id', 'graph_artifact_id',
                                                   'decompilation_artifact_id', 'sweep_id'))
            source, = raw['observed']
            assert source['source_index'] == 0 and source['size'] == width
        else:
            source = raw['observed']
            assert source['binary_id'] == oracle['sha256']
        found_address, name = candidate['address'], candidate['name']
        found = base64.b64decode(source['data_base64'], validate=True)
        assert source['address'] == address
        found_offset = source['file_offset']
        assert (int(found_offset, 0) if isinstance(found_offset, str) else found_offset) == offset
        label = 'L_' + address[2:]
        text = '\n'.join(line['text'] for line in raw['lines'])
        assert (re.search(rf'(?m)^{label}:\s+goto {label};$', text)
                or transient and re.search(r'(?m)^\s+while \(true\) \{\s*\}$', text)), raw
        branch_target = address
    else:
        header = re.search(r'(?m)^// (\w+) @ (0x[0-9a-f]+): 1 instructions, 1 blocks$',
                           raw['code'])
        assert header, raw['code']
        name, found_address = header.groups()
        assert raw['address'] == found_address
        if not transient:
            rows = re.findall(r'(?m)^(0x[0-9a-f]+) (\d+) \d+ \d+ \d+ \d+ sym (\w+)$',
                              raw['inventory'])
            assert len(rows) == oracle['routine_count'] == 97
            assert {row[0] for row in rows} == set(oracle['routines'])
            assert rows[0] == (found_address, str(width), name)
        assert re.search(rf'\bentry:\s+{address}\b', raw['opened'])
        assert re.search(rf'\bsha256 {oracle["sha256"]}\b', raw['opened'])
        assert re.search(r'(?m)^while \(1\) \{\s*\}$', raw['code'])
        match = re.search(rf'(?m)^{address}\s+((?:[0-9a-f]{{2}}\s+){{4}})b\s+(0x[0-9a-f]+)\b',
                          raw['disassembly'])
        assert match, raw['disassembly']
        found = bytes.fromhex(match[1])
        branch_target = match[2]
    assert (found_address, name, branch_target, found) == (address, routine['name'], address, original)
    return dict(address=found_address, name=name, self_loop=True, branch_target=branch_target,
                bytes=found.hex(), width=len(found))


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    for key in ('input', 'oracle', 'cuts', 'borer', 'bench'):
        parser.add_argument('--' + key, type=Path, required=True)
    parser.add_argument('--cpu', type=int, default=12)
    parser.add_argument('--rounds', type=int, default=24)
    parser.add_argument('--transient-entry', action='store_true',
                        help='require only the transient header-entry answer from both engines')
    args = parser.parse_args()
    if args.rounds < 2 or args.rounds % 2:
        parser.error('--rounds must be a positive even number for balanced ordering')
    source, output, oracle_path = (p.resolve() for p in (args.input, args.output, args.oracle))
    oracle = json.loads(oracle_path.read_text())
    oracle_sha256 = digest(oracle_path)
    assert digest(source) == oracle['sha256'] == source_hash
    os.sched_setaffinity(0, {args.cpu})
    output.mkdir(parents=True)
    paths = {key: getattr(args, key).resolve() for key in ('cuts', 'borer', 'bench')}
    releases = {key: dict(path=str(path), sha256=digest(path), bytes=path.stat().st_size)
                for key, path in paths.items()}
    for key in ('cuts', 'borer'):
        releases[key]['version'] = subprocess.check_output(
            [paths[key], '--version'], text=True, timeout=15).strip()
    results = Path(__file__).resolve().parents[2] / 'results' / 'aarch64-whole-v1'
    orders = [('cuts', 'borer'), ('borer', 'cuts')]
    storage = subprocess.check_output(
        ['findmnt', '-n', '-o', 'SOURCE,FSTYPE,OPTIONS', '--target', str(output)],
        text=True).strip()
    if args.transient_entry and storage.split()[1] != 'ext4':
        parser.error('the transient comparison requires a fresh output directory on local ext4')
    config = dict(source=str(source), source_sha256=source_hash,
         oracle_sha256=oracle_sha256, oracle=str(oracle_path), rounds=args.rounds,
         orders=orders, cpu=args.cpu, releases=releases, kernel=os.uname().release,
         python=sys.version, storage=storage,
         cpu_siblings=Path(f'/sys/devices/system/cpu/cpu{args.cpu}/topology/thread_siblings_list').read_text().strip(),
         timing='GNU time/taskset stdio spawn to decoded first decompilation and source-byte evidence. '
                'Input staging, file warming, evidence verification and process exit are outside the first-answer timer. ')
    if args.transient_entry:
        config.update(transient_entry=True, routes=dict(
            cuts='preview_native_entry', borer='load_binary, decompile, disassemble(count=1)'))
        config['timing'] += 'Both engines start fresh with a separate Cuts Anything store or separate Borer XDG directories.'
    else:
        config['timing'] += (
            'Cuts Anything prepares an inventory in a fresh store, persists the first sweep result and reads it back. '
            'Borer uses fresh XDG directories, retrieves the full inventory in one tool reply and returns the '
            'first decompilation and byte-bearing disassembly. Both use a fresh process.')
    dump(output / 'config.json', config)
    reports, captures, failures = [], [], []
    for sequence in range(1, args.rounds + 1):
        for order, engine in enumerate(orders[(sequence - 1) % 2], start=1):
            target = output / f'{sequence:03}-{order}-{engine}'
            cpu, exe = str(args.cpu), paths[engine]
            try:
                if engine == 'borer':
                    report = borer_trial(exe, cpu, target, sequence, source,
                                         transient=args.transient_entry)
                elif args.transient_entry:
                    report = preview_trial(exe, cpu, target, sequence, source)
                else:
                    report = trial(exe, engine, 'stdio', 'first', cpu, target, sequence, source)
                reports.append(dict(report, order=order, evidence_directory=target.name))
                raw = json.loads((target / 'first.json').read_text())
                first = first_observation(engine, raw, oracle, source, transient=args.transient_entry)
                capture = dict(engine=engine, trial=sequence, first=first,
                               tool_version=releases[engine]['version'])
                captures.append(capture)
                dump(target / 'observation.json', capture)
                print(json.dumps(reports[-1], sort_keys=True), flush=True)
            except (AssertionError, IndexError, KeyError, OSError, ValueError, subprocess.SubprocessError) as error:
                if not args.transient_entry:
                    raise
                target.mkdir(exist_ok=True)
                failure = dict(engine=engine, trial=sequence, evidence_directory=target.name,
                               error=f'{type(error).__name__}: {error}')
                failures.append(failure)
                dump(target / 'failure.json', failure)
    try:
        gates = verify(paths['bench'], source, results, captures, 'first') if captures else {'trials': []}
    except (AssertionError, OSError, ValueError, subprocess.SubprocessError) as error:
        if not args.transient_entry:
            raise
        gates = {'trials': []}
        failures.append(dict(engine='qualification', error=f'{type(error).__name__}: {error}'))
    dump(output / 'gates.json', gates)
    outcomes = {(row['engine'], row['trial']): row for row in gates['trials']}
    for report in reports:
        outcome = outcomes.get((report['identity'], report['sequence']))
        report['qualification'] = outcome
        dump(output / report['evidence_directory'] / 'report.json', report)
    dump(output / 'measurements.json', reports)
    valid = len(outcomes) == 2 * args.rounds and all(row['qualifies'] for row in outcomes.values())
    pinned = (digest(source) == source_hash and digest(oracle_path) == oracle_sha256
              and all(digest(paths[key]) == release['sha256'] for key, release in releases.items()))
    if args.transient_entry and (failures or not valid or not pinned):
        dump(output / 'summary.json', dict(status='unranked', requested_rounds=args.rounds,
             qualified_trials=sum(row['qualifies'] for row in outcomes.values()), failures=failures,
             pins_verified=pinned))
        return 1
    assert valid and pinned

    samples = {engine: [r['timings_ms']['first_answer'] for r in reports if r['identity'] == engine]
               for engine in ('cuts', 'borer')}
    differences = [b - z for z, b in zip(samples['cuts'], samples['borer'], strict=True)]
    summary = dict(
        qualified_rounds=args.rounds, first_answer_ms={engine: dict(median=median(values),
            minimum=min(values), maximum=max(values)) for engine, values in samples.items()},
        borer_minus_cuts_ms=dict(samples=differences, median=median(differences),
                                  minimum=min(differences), maximum=max(differences)))
    if args.transient_entry:
        summary['cuts_faster_rounds'] = sum(value > 0 for value in differences)
        summary['mcp_calls'] = {}
        summary['median_initialized_ms'] = {}
        summary['median_request_ms'] = {}
        for engine in samples:
            rows = [report for report in reports if report['identity'] == engine]
            summary['mcp_calls'][engine] = sorted({len(row['tools']) for row in rows})
            summary['median_initialized_ms'][engine] = median(
                row['timings_ms']['initialized'] for row in rows)
            summary['median_request_ms'][engine] = median(
                row['timings_ms']['first_answer'] - row['timings_ms']['initialized'] for row in rows)
    dump(output / 'summary.json', summary)


if __name__ == '__main__':
    raise SystemExit(main())
