from argparse import ArgumentParser
import json
import os
from pathlib import Path
import subprocess
import sys

REPLAY = Path(__file__).resolve().parent

def main():
    parser = ArgumentParser()
    parser.add_argument('output', type=Path)
    parser.add_argument('--oracle', type=Path, required=True)
    parser.add_argument('--reopen-cpu', default='24')
    args = parser.parse_args()
    run = lambda *parts, env=None: subprocess.run(parts, env=env, check=True)
    read = lambda path: json.loads(path.read_text())
    config = read(args.output / 'config.json')
    measurements = read(args.output / 'measurements.json')
    summary = read(args.output / 'summary.json')
    checks = {}
    for variant in config['variants']:
        identity, transport = variant['identity'], variant['transport']
        key = f'{identity}-{transport}'
        whole = [r for r in measurements
                 if r['identity'] == identity and r['transport'] == transport and r['mode'] == 'whole']
        if not whole:
            continue
        assert len(summary['whole'][key]['first_sha256']) == len(summary['whole'][key]['export_sha256']) == 1
        assert all(r['statuses'] == {'complete': 97} for r in whole)
        trial, = args.output.glob(f'whole-001-*-{key}')
        env = dict(os.environ, CUTS_BENCH_WORK=str(args.output.resolve()),
                   CUTS_BENCH_INPUT=config['source'], CUTS_MCP=variant['path'],
                   PYTHONDONTWRITEBYTECODE='1')
        run(sys.executable, str(REPLAY / 'capture.py'), 'reopen', trial.name,
            args.reopen_cpu, '1', env=env)
        run(sys.executable, str(REPLAY / 'score.py'), str(trial / 'export.json'), str(args.oracle),
            str(trial / 'restart.json'), str(trial / 'observation.json'), env=env)
        observation = read(trial / 'observation.json')
        assert not observation['issues']
        assert len(observation['function_discovery']['discovered']) == 97
        assert not observation['function_discovery']['missed'] and not observation['function_discovery']['extra']
        semantics, coverage = observation['semantic_correctness'], observation['coverage']
        assert semantics['vectors_passed'] == semantics['vectors_total'] == 3936
        assert semantics['self_loop'] and coverage['durable_reopened'] == 97
        assert coverage['executable_bytes'] == coverage['accounted_executable_bytes'] == 1008
        assert not coverage['unexplored_ranges']
        checks[key] = {k: observation[k] for k in ('semantic_correctness', 'coverage', 'source_evidence')}
    (args.output / 'verification.json').write_text(json.dumps(checks, sort_keys=True, indent=2) + '\n')

if __name__ == '__main__':
    main()
