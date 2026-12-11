"""Measure repeated, independently verified native entry previews over HTTP MCP."""

from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
from hashlib import file_digest
import json
from pathlib import Path
import shutil
from threading import Barrier
from time import perf_counter

from capture import dump, latency, resource_values, source_hash
from entry_preview_crossover import preview_observation
from http_mcp import Client, server


CLIENT_COUNTS = (1, 4, 8, 16)
REQUESTS_PER_CLIENT = 64


def run_trial(args, work, oracle):
    imports = work / 'input'
    imports.mkdir(parents=True)
    specimen = imports / 'specimen.elf'
    shutil.copyfile(args.input, specimen)
    store = work / 'store'
    times = work / 'server.time'
    with server(args.engine, specimen, store, times, args.cpu, 4, 3) as (port, _, _):
        with Client(port) as client:
            expected = client.call('preview_native_entry', path=specimen.name)
            observation = preview_observation(expected, oracle, specimen)
        report = {}
        for count in CLIENT_COUNTS:
            barrier = Barrier(count, timeout=30)

            def session(_):
                timings = []
                with Client(port) as client:
                    barrier.wait()
                    for _ in range(REQUESTS_PER_CLIENT):
                        start = perf_counter()
                        result = client.call('preview_native_entry', path=specimen.name)
                        timings.append(perf_counter() - start)
                        assert result == expected
                return timings

            start = perf_counter()
            with ThreadPoolExecutor(max_workers=count) as pool:
                values = [time for group in pool.map(session, range(count)) for time in group]
            report[str(count)] = dict(
                requests=len(values), wall_s=perf_counter() - start,
                samples_ms=[value * 1000 for value in values], **latency(values),
            )
            assert not any(path.is_file() for path in store.rglob('*'))
    return dict(latency=report, witness=observation, resources=resource_values(times),
                retained_store_files=sum(path.is_file() for path in store.rglob('*')))


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    for key in ('engine', 'input', 'oracle'):
        parser.add_argument('--' + key, type=Path, required=True)
    parser.add_argument('--cpu', default='20,22,24,26')
    parser.add_argument('--rounds', type=int, default=3)
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error('--rounds must be positive')
    args.output.mkdir()
    args.engine = args.engine.resolve()
    with args.input.open('rb') as source, args.engine.open('rb') as engine:
        assert file_digest(source, 'sha256').hexdigest() == source_hash
        engine_sha256 = file_digest(engine, 'sha256').hexdigest()
    oracle = json.loads(args.oracle.read_bytes())
    assert oracle['sha256'] == source_hash
    trials = [run_trial(args, args.output.resolve() / f'trial-{index}', oracle)
              for index in range(1, args.rounds + 1)]
    dump(args.output / 'measurements.json', dict(
        input_sha256=source_hash, engine_sha256=engine_sha256, server_cpu=args.cpu,
        workers=4, requests_per_client=REQUESTS_PER_CLIENT, trials=trials,
    ))


if __name__ == '__main__':
    main()
