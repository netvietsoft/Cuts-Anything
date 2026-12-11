"""Measure checked, paged MCP retrieval with the Libm inputs offline."""

from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path

from libm_pair import save
from capture import resource_values, warm_pseudocode_reads
from http_mcp import server


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--pair', type=Path, required=True)
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--current', type=Path, required=True)
    parser.add_argument('--cpu', default='20,22,24,26')
    args = parser.parse_args()
    args.output.mkdir()
    builds = {'baseline': args.baseline.resolve(), 'current': args.current.resolve()}
    engine_ids = {label: sha256(path.read_bytes()).hexdigest() for label, path in builds.items()}
    results = []
    for trial in json.loads((args.pair / 'measurements.json').read_bytes()):
        label = trial['label']
        name = f"{label}-{trial['round']}"
        assert trial['engine_sha256'] == engine_ids[label]
        work = args.pair / name
        capture = (work / 'artifacts.json').read_bytes()
        assert sha256(capture).hexdigest() == trial['output_sha256']
        rows = json.loads(capture)
        store = work / 'store'
        binary = trial['view']
        image = work / 'input' / 'libm-collection.macho'
        assert not image.exists()
        for artifact_id in (binary, trial['input_sha256']):
            assert not (store / 'objects' / artifact_id[:2] / artifact_id / 'input.bin').exists()
        resources_path = args.output / f'{name}.time'
        with server(builds[label], image, store, resources_path, args.cpu, 4, 3) as (port, _, _):
            # Prefill with the same checked retrieval workload before timing.
            warm_pseudocode_reads(port, binary, rows)
            retrieval = warm_pseudocode_reads(port, binary, rows)
        data = dict(
            label=label, round=trial['round'], engine_sha256=engine_ids[label], cpu=args.cpu,
            capture_sha256=trial['output_sha256'], retrieval=retrieval,
            engine_resources=resource_values(resources_path),
        )
        results.append(data)
        print(json.dumps(data), flush=True)
    save(args.output / 'measurements.json', results)


if __name__ == '__main__':
    main()
