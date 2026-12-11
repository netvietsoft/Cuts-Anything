"""Replay the same known PS5 leaf through qualified first-answer paths."""

from argparse import ArgumentParser
import base64
from itertools import permutations
import json
import os
from pathlib import Path
import re
import resource
import shutil
from statistics import median
import subprocess
import sys
from tempfile import mkdtemp
from time import perf_counter

from oracle import NEGATIVE_CONTROL_RETURN, create_negative_control, inspect_leaf, verify_fixture
from peers import RELEASES, digest, peer_trial
from paired_crossover import Stdio


ROUTES = ('cuts', 'borer', 'kuna')


def save(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + '\n')


def number(value):
    return int(value, 0) if isinstance(value, str) else value


def observation(witness):
    keys = ('address', 'file_offset', 'bytes', 'return_value', 'size')
    return {key: witness[key] for key in keys}


def observe_cuts(result, witness, input_size):
    assert result['status'] == result['graph_status'] == result['decompilation_status'] == 'complete'
    assert result['artifact_sha256'] == witness['sha256'] and result['size'] == input_size
    assert result['storage'] == 'transient' and result['analysis_scope'] == 'native_requested_address'
    assert 'candidate' not in result and 'binary_id' not in result and 'artifact_id' not in result
    assert not result['output_truncated']
    assert result['coverage']['recorded_instructions'] == result['coverage']['rendered_exact'] == 2
    observed = result['observed']
    source_lines = [line for line in result['lines'] if line['source'] is not None]
    for raw, line, expected in zip(observed, source_lines, witness['instructions'], strict=True):
        source = line['source']
        assert number(raw['address']) == number(source['address']) == expected['address']
        assert raw['file_offset'] == expected['file_offset'] and raw['source_index'] == 0
        assert raw['size'] == source['size'] == expected['size']
        assert base64.b64decode(raw['data_base64'], validate=True).hex() == source['bytes'] == expected['bytes']
    lea, ret = (line['text'].strip() for line in source_lines)
    assigned = re.fullmatch(r'(d\d+) = u64\(wrap64\((0x[0-9a-f]+)\)\);', lea)
    assert assigned, lea
    assert ret == f'return_to_caller(0); /* rax = {assigned[1]} at return */', ret
    return dict(
        address=number(result['requested_address']), file_offset=observed[0]['file_offset'],
        bytes=''.join(line['source']['bytes'] for line in source_lines),
        return_value=number(assigned[2]), size=sum(row['size'] for row in observed),
    )


def given_cuts(executable, image, work, witness):
    work.mkdir()
    command = [executable, '--store', work / 'store', '--import-root', image.parent, '--jobs', '1']
    with (work / 'stderr.log').open('w+') as stderr:
        start = perf_counter()
        with subprocess.Popen(command, cwd=work, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=stderr, text=True) as child:
            try:
                with Stdio(child) as client:
                    reply = client.send('tools/call', {
                        'name': 'preview_native_function',
                        'arguments': {'path': image.name, 'address': hex(witness['address'])},
                    })
                    elapsed = (perf_counter() - start) * 1000
            finally:
                child.stdin.close()
                try:
                    child.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=15)
        stderr.seek(0)
        trial = dict(engine='cuts', elapsed_ms=elapsed, raw=reply,
                     stderr=stderr.read(), exit_status=child.returncode)
    try:
        assert child.returncode == 0 and not reply.get('isError'), reply
        value = observe_cuts(reply['structuredContent'], witness, image.stat().st_size)
        assert value == observation(witness), value
    except (AssertionError, KeyError, TypeError, ValueError) as error:
        trial.update(status='rejected', reason=str(error))
    else:
        trial.update(status='accepted', observation=value)
    return trial


def run_ghidra(executable, java_home, image, work, witness):
    work.mkdir()
    project = work / 'project'
    project.mkdir()
    command = [
        'timeout', '120s', str(executable), str(project), 'selected',
        '-import', str(image), '-max-cpu', '1', '-scriptPath', str(Path(__file__).resolve().parent),
        '-postScript', 'SelectedPreview.java',
    ]
    rows, lines = [], []
    completion = None
    elapsed = None
    decoder = json.JSONDecoder()
    environment = os.environ | {'JAVA_HOME': str(java_home)}
    start = perf_counter()
    with subprocess.Popen(command, cwd=work, env=environment, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True) as child:
        for line in child.stdout:
            lines.append(line)
            if 'PS5_PREVIEW_INSTRUCTION {' in line:
                rows.append(decoder.raw_decode(line.split('PS5_PREVIEW_INSTRUCTION ', 1)[1])[0])
            if 'PS5_PREVIEW_COMPLETE {' in line and completion is None:
                completion = decoder.raw_decode(line.split('PS5_PREVIEW_COMPLETE ', 1)[1])[0]
                elapsed = (perf_counter() - start) * 1000
        exit_status = child.wait(timeout=15)
    total = (perf_counter() - start) * 1000
    trial = dict(engine='ghidra', elapsed_ms=elapsed, process_wall_ms=total, raw={
        'command': command, 'instruction_rows': rows, 'completion': completion,
        'exit_status': exit_status, 'stdout': ''.join(lines),
    })
    try:
        assert exit_status == 0 and completion is not None
        assert number(completion['entry']) == witness['address']
        target, = re.findall(r'(?m)^\s*return (0x[0-9a-f]+);\s*$', completion['pseudocode'])
        for actual, expected in zip(rows, witness['instructions'], strict=True):
            size = number(actual['size'])
            offset = expected['file_offset']
            assert number(actual['address']) == expected['address'] and size == expected['size']
            assert actual['bytes'] == expected['bytes']
            assert list(map(number, actual['file_offsets'])) == list(range(offset, offset + size))
        value = dict(address=number(completion['entry']), file_offset=number(rows[0]['file_offsets'][0]),
                     bytes=''.join(row['bytes'] for row in rows), return_value=number(target),
                     size=sum(number(row['size']) for row in rows))
        assert value == observation(witness), value
    except (AssertionError, KeyError, TypeError, ValueError) as error:
        trial.update(status='rejected', reason=str(error) or 'Ghidra answer or exit failed')
    else:
        trial.update(status='accepted', observation=value)
    return trial


def worker(route, executable, java_home, image, work, witness_file):
    witness = json.loads(witness_file.read_bytes())
    for item in ('cache', 'config', 'data'):
        os.environ['XDG_' + item.upper() + '_HOME'] = str(work / item)
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    if route == 'cuts':
        trial = given_cuts(executable, image, work, witness)
    elif route == 'ghidra':
        trial = run_ghidra(executable, java_home, image, work, witness)
    else:
        trial = peer_trial(route, executable, image, work, witness)
        if trial['status'] == 'accepted':
            trial['observation']['size'] = len(bytes.fromhex(trial['observation']['bytes']))
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    trial['resources'] = dict(
        user_s=after.ru_utime - before.ru_utime, system_s=after.ru_stime - before.ru_stime,
        peak_child_rss_kib=after.ru_maxrss,
    )
    trial['retained_native_bytes'] = sum(
        p.stat().st_size for part in ('cache', 'config', 'data', 'project', 'store')
        for p in (work / part).rglob('*') if p.is_file()
    )
    print(json.dumps(trial))


def run_trial(args, route, root, image, witness, witness_file):
    path = getattr(args, route)
    path.read_bytes()
    assert digest(image) == witness['sha256']
    work = root / 'work'
    if work.exists():
        work = Path(mkdtemp(prefix='retry-', dir=root)) / 'work'
    command = [
        sys.executable, str(Path(__file__).resolve()), '_worker', route, str(path),
        str(args.java_home or '.'), str(image), str(work), str(witness_file),
    ]
    completed = subprocess.run(command, capture_output=True, text=True, timeout=160)
    if completed.returncode:
        save(root / 'worker-failure.json', dict(
            command=command, exit_status=completed.returncode,
            stdout=completed.stdout, stderr=completed.stderr,
        ))
        completed.check_returncode()
    trial = json.loads(completed.stdout)
    save(root / 'report.json', trial)
    return trial


def qualification(args, root, source, witness, trials):
    want = observation(witness)
    checks = dict(
        function_discovery={'/first/address': want['address'], '/first/size': want['size']},
        semantic_correctness={'/first/return_value': want['return_value']},
        source_evidence={'/first/file_offset': want['file_offset'], '/first/bytes': want['bytes']},
        coverage={'/first/size': want['size']},
    )
    gate = root / 'first-gate.json'
    save(gate, checks)
    commands = []
    for index, row in enumerate(trials):
        name = f"{row['engine']}-{index:03}"
        path = root / row['trial'] / 'observation.json'
        save(path, {'first': row.get('observation') if row['status'] == 'accepted' else None})
        commands.append(dict(name=name, version=row['engine'], workers=1,
                             settings='Replay of the independently normalized selected-leaf answer',
                             argv=['/usr/bin/cat', str(path)]))
    case = root / 'gate-case.json'
    save(case, dict(
        name='PS5 selected leaf', workload='first',
        host_conditions='Qualification replay only. Engine measurements are recorded separately.',
        input=dict(path=str(source), sha256=witness['sha256']),
        oracle=dict(path=str(gate), sha256=digest(gate)), commands=commands,
    ))
    result = subprocess.run([args.bench, case, '--cache', 'cold', '--trials', '1'],
                            check=True, capture_output=True, text=True)
    score = json.loads(result.stdout)
    assert len(trials) == len(score['trials'])
    expected = {command['name']: trial['status'] == 'accepted'
                for command, trial in zip(commands, trials, strict=True)}
    assert all(row['qualification']['qualifies'] == expected[row['command']] for row in score['trials'])
    save(root / 'qualification.json', score)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--input', type=Path, required=True)
    for key in (*ROUTES, 'bench'):
        parser.add_argument('--' + key, type=Path, required=True)
    parser.add_argument('--ghidra', type=Path)
    parser.add_argument('--java-home', type=Path)
    parser.add_argument('--ghidra-rounds', type=int, default=3)
    parser.add_argument('--rounds', type=int, default=24)
    parser.add_argument('--cpu', type=int, default=12)
    parser.add_argument('--resume', action='store_true',
                        help='reuse matching completed trial records and fill missing trials')
    args = parser.parse_args()
    if args.rounds < 6 or args.rounds % 6:
        parser.error('--rounds must be a positive multiple of six')
    if args.ghidra and not args.java_home:
        parser.error('--ghidra requires --java-home')
    os.sched_setaffinity(0, {args.cpu})
    source = args.input.resolve()
    witness = verify_fixture(source)
    root = args.output.resolve()
    root.mkdir(exist_ok=args.resume)
    release_ids = {}
    for key in (*ROUTES, 'bench', 'ghidra', 'java_home'):
        path = getattr(args, key)
        if path:
            path = path.resolve()
            setattr(args, key, path)
            if path.is_file():
                release_ids[key] = dict(path=str(path), sha256=digest(path))
    for key, expected in RELEASES.items():
        assert release_ids[key]['sha256'] == expected
    for key in ROUTES:
        release_ids[key]['version'] = subprocess.check_output(
            [getattr(args, key), '--version'], text=True, timeout=15,
        ).strip()
    if args.ghidra:
        ghidra_meta = args.ghidra.parent.parent / 'Ghidra' / 'application.properties'
        release_ids['ghidra']['version'] = next(
            line.split('=', 1)[1] for line in ghidra_meta.read_text().splitlines()
            if line.startswith('application.version=')
        )
        release_ids['ghidra']['java_release'] = (args.java_home / 'release').read_text()
    witness_path = root / 'oracle.json'
    config = dict(
        source_sha256=witness['sha256'], releases=release_ids, cpu=args.cpu,
        storage=subprocess.check_output(['findmnt', '-n', '-o', 'FSTYPE', '--target', root],
                                        text=True).strip(),
        timing='Fresh process launch through final evidence response. Source staging and scoring excluded.',
        resource_scope='Descendant user and system CPU and maximum child RSS through process exit.',
        rounds=args.rounds, ghidra_rounds=args.ghidra_rounds if args.ghidra else 0,
    )
    if args.resume:
        assert json.loads(witness_path.read_bytes()) == witness
        assert json.loads((root / 'config.json').read_bytes()) == config
    else:
        save(witness_path, witness)
        save(root / 'config.json', config)
    trials = []
    orders = list(permutations(ROUTES))
    rounds = [('fast', i, orders[(i - 1) % len(orders)]) for i in range(1, args.rounds + 1)]
    if args.ghidra:
        rounds.extend(('ghidra', i, ('ghidra', 'cuts') if i % 2 else ('cuts', 'ghidra'))
                      for i in range(1, args.ghidra_rounds + 1))
    for cohort, sequence, order in rounds:
        for route in order:
            work = root / f'{cohort}-{sequence:03}-{route}'
            work.mkdir(exist_ok=args.resume)
            image = work / 'specimen.elf'
            if not image.exists():
                shutil.copyfile(source, image)
            report = work / 'report.json'
            if args.resume and report.exists():
                assert digest(image) == witness['sha256']
                result = json.loads(report.read_bytes())
                assert result['engine'] == route
            else:
                result = run_trial(args, route, work, image, witness, witness_path)
            row = {key: value for key, value in result.items() if key != 'raw'}
            trials.append(dict(row, cohort=cohort, trial=work.name, round=sequence))
            save(root / 'measurements.json', trials)
        print(cohort, sequence, [(r['engine'], r['elapsed_ms'], r['status'])
                                 for r in trials[-len(order):]], flush=True)
    qualification(args, root, source, witness, trials)
    control = root / 'negative-control'
    control.mkdir(exist_ok=args.resume)
    mutant = control / 'specimen.elf'
    changed_path = control / 'oracle.json'
    if args.resume and mutant.exists():
        changed = inspect_leaf(mutant.read_bytes(), NEGATIVE_CONTROL_RETURN)
        if changed_path.exists():
            assert json.loads(changed_path.read_bytes()) == changed
    else:
        changed = create_negative_control(source, mutant)
    save(changed_path, changed)
    control_report = control / 'report.json'
    if args.resume and control_report.exists():
        control_trial = json.loads(control_report.read_bytes())
        assert control_trial['raw']['structuredContent']['artifact_sha256'] == changed['sha256']
    else:
        control_trial = run_trial(args, 'cuts', control, mutant, changed, changed_path)
    assert control_trial['status'] == 'accepted'
    assert control_trial['observation'] == observation(changed)
    summary = {}
    for cohort, _, order in rounds:
        for route in order:
            rows = [r for r in trials if r['cohort'] == cohort and r['engine'] == route]
            accepted = [r for r in rows if r['status'] == 'accepted']
            summary[f'{cohort}-{route}'] = dict(
                qualified=len(accepted), trials=len(rows),
                median_ms=median(r['elapsed_ms'] for r in accepted) if accepted else None,
                median_cpu_s=median(r['resources']['user_s'] + r['resources']['system_s']
                                    for r in accepted) if accepted else None,
                median_peak_rss_kib=median(r['resources']['peak_child_rss_kib']
                                           for r in accepted) if accepted else None,
                median_retained_native_bytes=median(r['retained_native_bytes']
                                                    for r in accepted) if accepted else None,
            )
    save(root / 'summary.json', summary)
    assert digest(source) == witness['sha256']


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == '_worker':
        worker(sys.argv[2], *map(Path, sys.argv[3:]))
    else:
        main()
