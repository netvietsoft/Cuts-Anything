"""Qualify AArch64 crossover captures and compare every paired store."""

from argparse import ArgumentParser
from collections import defaultdict
from hashlib import file_digest
import json
from pathlib import Path
from subprocess import CalledProcessError
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'aarch64-whole'))
from peer_first_crossover import first_observation
from replay_gates import verify


def read_json(path):
    return json.loads(path.read_text(encoding='utf-8'))


def digest(path):
    with path.open('rb') as stream:
        return file_digest(stream, 'sha256').hexdigest()


def compare_stores(baseline, candidate):
    baseline_paths = {path.relative_to(baseline) for path in baseline.rglob('*')}
    candidate_paths = {path.relative_to(candidate) for path in candidate.rglob('*')}
    assert baseline_paths and baseline_paths == candidate_paths, (
        baseline, candidate, sorted(baseline_paths ^ candidate_paths))
    counts = dict(files=0, directories=0, symlinks=0, file_bytes=0)
    for path in sorted(baseline_paths):
        left, right = baseline / path, candidate / path
        if left.is_symlink() or right.is_symlink():
            assert left.is_symlink() and right.is_symlink(), (left, right)
            assert left.readlink() == right.readlink(), (left, right)
            counts['symlinks'] += 1
        elif left.is_dir() or right.is_dir():
            assert left.is_dir() and right.is_dir(), (left, right)
            counts['directories'] += 1
        else:
            assert left.is_file() and right.is_file(), (left, right)
            size = left.stat().st_size
            assert size == right.stat().st_size, (left, right)
            with left.open('rb') as left_stream, right.open('rb') as right_stream:
                while chunk := left_stream.read(1024 * 1024):
                    assert chunk == right_stream.read(len(chunk)), (left, right)
                assert not right_stream.read(1), (left, right)
            counts['files'] += 1
            counts['file_bytes'] += size
    return counts


def verify_captures(crossover, image, oracle, bench, gates):
    config = read_json(crossover / 'config.json')
    assert digest(image) == oracle['sha256'] == config['source_sha256']
    variants = {(row['identity'], row['transport']): row['sha256'] for row in config['variants']}
    transports = ('http', 'stdio')
    identities = ('baseline', 'candidate')
    assert set(variants) == {(identity, transport) for identity in identities for transport in transports}
    first, whole = [], []
    first_hashes, whole_hashes = set(), set()
    pairs = defaultdict(dict)
    observed_variants = set()
    for record in read_json(crossover / 'measurements.json'):
        mode, number = record['mode'], record['sequence']
        identity, transport = record['identity'], record['transport']
        version = variants[identity, transport]
        trial, = crossover.glob(f'{mode}-{number:03}-*-{identity}-{transport}')
        assert record == read_json(trial / 'report.json'), trial
        pair = pairs[mode, number, transport]
        assert identity not in pair, trial
        pair[identity] = trial / 'store'

        first_path = trial / 'first.json'
        first_hash = digest(first_path)
        assert first_hash == record['first_sha256'], trial
        first_hashes.add(first_hash)
        first.append(dict(tool=f'{mode}-{identity}-{transport}', trial=number,
                          first=first_observation('cuts', read_json(first_path), oracle, image),
                          tool_version=version))
        if mode == 'whole':
            assert record['statuses'] == {'complete': oracle['routine_count']}, trial
            whole_hash = digest(trial / 'export.json')
            assert whole_hash == record['normalized_sha256'], trial
            whole_hashes.add(whole_hash)
            observation_path = trial / 'observation.json'
            if observation_path.exists():
                observation = read_json(observation_path)
                assert not observation['issues'], observation_path
                assert (identity, transport) not in observed_variants, observation_path
                observed_variants.add((identity, transport))
                whole.append(dict(observation, tool=f'{identity}-{transport}', trial=number,
                                  tool_version=version))

    assert len(first_hashes) == len(whole_hashes) == 1
    assert observed_variants == set(variants)
    assert set(pairs) == {
        (mode, number, transport)
        for mode in ('first', 'whole')
        for number in range(1, config[f'{mode}_rounds'] + 1)
        for transport in transports
    }
    store_pairs = []
    for (mode, number, transport), pair in sorted(pairs.items()):
        assert set(pair) == set(identities), (mode, number, transport)
        counts = compare_stores(pair['baseline'], pair['candidate'])
        store_pairs.append(dict(mode=mode, round=number, transport=transport,
                                baseline=str(pair['baseline'].relative_to(crossover)),
                                candidate=str(pair['candidate'].relative_to(crossover)), **counts))

    qualifications = {}
    for workload, captures in (('first', first), ('whole', whole)):
        result = verify(bench, image, gates, captures, workload)
        assert {(row['engine'], row['trial']) for row in result['trials']} == {
            (row['tool'], row['trial']) for row in captures}
        assert len(result['trials']) == len(captures)
        assert all(row['qualifies'] and row['execution_ok'] for row in result['trials']), result
        qualifications[workload] = result
    first_hash, = first_hashes
    whole_hash, = whole_hashes
    return dict(input_sha256=oracle['sha256'], bench_sha256=digest(bench),
                first_sha256=first_hash, whole_sha256=whole_hash,
                store_pairs=store_pairs, qualification=qualifications)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('crossover', type=Path, help='Output of paired_crossover.py and verify_crossover.py')
    parser.add_argument('--input', type=Path, required=True)
    parser.add_argument('--oracle', type=Path, required=True)
    parser.add_argument('--bench', type=Path, required=True)
    parser.add_argument('--gates', type=Path, required=True)
    args = parser.parse_args()
    try:
        report = verify_captures(args.crossover.resolve(), args.input.resolve(), read_json(args.oracle),
                                 args.bench.resolve(), args.gates.resolve())
    except CalledProcessError as error:
        parser.exit(error.returncode, f'{error.stderr or error}\n')
    output = args.crossover / 'elf-verification.json'
    output.write_text(json.dumps(report, sort_keys=True, indent=2) + '\n', encoding='utf-8')
    print(output)


if __name__ == '__main__':
    main()
