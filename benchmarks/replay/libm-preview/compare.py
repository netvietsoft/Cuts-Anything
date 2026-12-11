"""Compare cold selected-function answers from the same Apple fileset bytes."""

from argparse import ArgumentParser
import base64
from hashlib import file_digest
import json
import os
from pathlib import Path
import re
import resource
import shutil
from statistics import median
import subprocess
import sys
from time import perf_counter

from oracle import verify_fixture
from peers import peer_trial, verify_kuna

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'aarch64-whole'))
from paired_crossover import Stdio


FIELDS = ('address', 'file_offset', 'bytes', 'size', 'return_value')


def digest(path):
    with path.open('rb') as stream:
        return file_digest(stream, 'sha256').hexdigest()


def save(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + '\n')


def stage(source, destination):
    if source.stat().st_dev == destination.parent.stat().st_dev:
        os.link(source, destination)
    else:
        shutil.copyfile(source, destination)


def number(value):
    return int(value, 0) if isinstance(value, str) else value


def observe_preview(value, witness, artifact_id, storage):
    assert value['status'] == value['graph_status'] == value['decompilation_status'] == 'complete'
    assert value['storage'] == storage and value['artifact_sha256'] == artifact_id
    assert value['analysis_scope'] == 'native_requested_address' and not value['output_truncated']
    assert 'candidate' not in value and 'artifact_id' not in value and 'binary_id' not in value
    assert value['selection'] == {'kind': 'macho_fileset', 'ordinal': witness['fileset_ordinal']}
    backing, = value['sources']
    assert backing['sha256'] == witness['sha256'] and backing['source_index'] == 0
    assert backing['size'] >= witness['file_offset'] + witness['size']
    if storage == 'transient':
        assert value['size'] == backing['size']
    coverage = value['coverage']
    assert coverage['recorded_instructions'] == coverage['rendered_exact'] == 3
    observed = value['observed']
    lines = [line for line in value['lines'] if line['source'] is not None]
    for raw, line, item in zip(observed, lines, witness['instructions'], strict=True):
        source = line['source']
        assert isinstance(source['address'], str), source
        assert number(raw['address']) == number(source['address']) == number(item['address'])
        assert raw['size'] == source['size'] == len(bytes.fromhex(item['bytes']))
        assert raw['file_offset'] == item['file_offset'] and raw['source_index'] == 0
        assert base64.b64decode(raw['data_base64'], validate=True).hex() == source['bytes'] == item['bytes']
    bti, mov, ret = (line['text'].strip() for line in lines)
    assert bti == 'a64_bti_c();', bti
    assignment = re.fullmatch(r'(d\d+) = zext64\(u32\((0x[0-9a-f]+)\)\);', mov)
    assert assignment, mov
    assert re.fullmatch(rf'return_to_address\(d\d+\); /\* x0 = {assignment[1]} at return \*/', ret), ret
    return dict(
        address=number(value['requested_address']), file_offset=observed[0]['file_offset'],
        bytes=''.join(line['source']['bytes'] for line in lines),
        size=sum(row['size'] for row in observed), return_value=number(assignment[2]),
    )


def capture_cuts(engine, image, work, witness):
    work.mkdir()
    command = [str(engine), '--store', str(work / 'store'), '--import-root', str(image.parent),
               '--jobs', '1']
    with (work / 'stderr.log').open('w+') as stderr:
        start = perf_counter()
        with subprocess.Popen(command, cwd=work, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=stderr, text=True) as child:
            try:
                with Stdio(child) as client:
                    reply = client.send('tools/call', {
                        'name': 'preview_native_function',
                        'arguments': dict(path=image.name, address=hex(witness['address']),
                                          fileset_ordinal=witness['fileset_ordinal']),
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
        result = observe_preview(reply['structuredContent'], witness, witness['sha256'], 'transient')
        assert result == {key: witness[key] for key in FIELDS}
    except (AssertionError, KeyError, TypeError, ValueError) as error:
        trial.update(status='rejected', reason=str(error))
    else:
        trial.update(status='accepted', observation=result)
    return trial


def worker(route, exe, image, work, source_oracle):
    for item in ('cache', 'config', 'data'):
        os.environ['XDG_' + item.upper() + '_HOME'] = str(work / item)
    witness = json.loads(source_oracle.read_bytes())
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    capture = capture_cuts if route == 'cuts' else peer_trial
    trial = capture(exe, image, work, witness)
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    trial['resources'] = dict(
        user_s=after.ru_utime - before.ru_utime,
        system_s=after.ru_stime - before.ru_stime,
        peak_child_rss_kib=after.ru_maxrss,
    )
    trial['retained_native_bytes'] = sum(
        p.stat().st_size for part in ('cache', 'config', 'data', 'store')
        for p in (work / part).rglob('*') if p.is_file()
    )
    print(json.dumps(trial))


def qualify(args, root, source, witness, rows):
    gate = root / 'first-gate.json'
    save(gate, dict(
        function_discovery={'/first/address': witness['address'], '/first/size': witness['size']},
        semantic_correctness={'/first/return_value': witness['return_value']},
        source_evidence={'/first/file_offset': witness['file_offset'], '/first/bytes': witness['bytes']},
        coverage={'/first/size': witness['size']},
    ))
    commands, outcome = [], {}
    for row in rows:
        name = row['trial']
        record = root / name / 'observation.json'
        save(record, {'first': row.get('observation')})
        commands.append(dict(name=name, version=row['engine'], workers=1,
                             settings='Replay of independently validated selected function evidence',
                             argv=['/usr/bin/cat', str(record)]))
        outcome[name] = row['status'] == 'accepted'
    case = root / 'gate-case.json'
    save(case, dict(
        name='Apple Libm selected support function', workload='first',
        host_conditions='Qualification replay only. Peer measurements are recorded separately.',
        input=dict(path=str(source), sha256=witness['sha256']),
        oracle=dict(path=str(gate), sha256=digest(gate)), commands=commands,
    ))
    result = subprocess.run([args.bench, case, '--cache', 'cold', '--trials', '1'],
                            check=True, capture_output=True, text=True)
    score = json.loads(result.stdout)
    assert len(rows) == len(score['trials'])
    assert all(row['qualification']['qualifies'] == outcome[row['command']] for row in score['trials'])
    save(root / 'qualification.json', score)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    for key in ('input', 'cuts', 'kuna', 'bench'):
        parser.add_argument('--' + key, type=Path, required=True)
    parser.add_argument('--cpu', type=int, default=12)
    parser.add_argument('--rounds', type=int, default=24)
    args = parser.parse_args()
    if args.rounds < 2 or args.rounds % 2:
        parser.error('--rounds must be a positive multiple of two')
    os.sched_setaffinity(0, {args.cpu})
    source, root = args.input.resolve(), args.output.resolve()
    args.bench = args.bench.resolve()
    engines = {key: getattr(args, key).resolve() for key in ('cuts', 'kuna')}
    witness = verify_fixture(source)
    root.mkdir()
    oracle = root / 'oracle.json'
    save(oracle, witness)
    save(root / 'config.json', dict(
        source_sha256=witness['sha256'], cpu=args.cpu, rounds=args.rounds,
        storage=subprocess.check_output(['findmnt', '-n', '-o', 'FSTYPE', '--target', root],
                                        text=True).strip(),
        timing='Cold process launch to the final decoded answer. Input staging, warming, and scoring excluded.',
        resource_scope='Waited descendants through exit. Cuts Anything uses one stdio session and Kuna two CLI processes.',
        kuna=verify_kuna(engines['kuna']),
        cuts=dict(path=str(engines['cuts']), sha256=digest(engines['cuts'])),
        bench_sha256=digest(args.bench),
    ))
    measurements = []
    for sequence in range(1, args.rounds + 1):
        order = tuple(engines) if sequence % 2 else tuple(reversed(engines))
        for route in order:
            name = f'{sequence:03}-{route}'
            scratch = root / name
            scratch.mkdir()
            image = scratch / 'collection.macho'
            stage(source, image)
            assert digest(image) == witness['sha256']
            digest(engines[route])
            completed = subprocess.run([
                sys.executable, str(Path(__file__).resolve()), '_worker', route, str(engines[route]),
                str(image), str(scratch / 'work'), str(oracle),
            ], capture_output=True, text=True, timeout=160)
            if completed.returncode:
                save(scratch / 'worker-failure.json', dict(exit_status=completed.returncode,
                     stdout=completed.stdout, stderr=completed.stderr))
                completed.check_returncode()
            trial = json.loads(completed.stdout)
            save(scratch / 'report.json', trial)
            row = {key: value for key, value in trial.items() if key != 'raw'}
            measurements.append(dict(row, trial=name, round=sequence))
        save(root / 'measurements.json', measurements)
        print(sequence, [(r['engine'], r['elapsed_ms'], r['status']) for r in measurements[-2:]],
              flush=True)
    qualify(args, root, source, witness, measurements)
    summary = {}
    for route in engines:
        valid = [row for row in measurements if row['engine'] == route and row['status'] == 'accepted']
        if valid:
            summary[route] = dict(
                qualified=len(valid), trials=args.rounds,
                median_ms=median(row['elapsed_ms'] for row in valid),
                median_cpu_s=median(row['resources']['user_s'] + row['resources']['system_s']
                                    for row in valid),
                median_peak_rss_kib=median(row['resources']['peak_child_rss_kib'] for row in valid),
                median_retained_native_bytes=median(row['retained_native_bytes'] for row in valid),
            )
        else:
            summary[route] = dict(qualified=0, trials=args.rounds)
    save(root / 'summary.json', summary)
    assert digest(source) == witness['sha256']


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == '_worker':
        worker(sys.argv[2], *map(Path, sys.argv[3:]))
    else:
        main()
