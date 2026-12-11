"""Verify simultaneous HTTP previews before and after a same-path byte change."""

from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import shutil
from threading import Barrier
from time import perf_counter

from compare import observe_cuts, observation, save
from oracle import create_negative_control, verify_fixture
from capture import latency, resource_values
from http_mcp import Client, server
from peers import digest


CLIENTS = 8
REQUESTS_PER_CLIENT = 64


def concurrent(port, specimen, witness):
    target = {'path': specimen.name, 'address': hex(witness['address'])}
    with Client(port) as client:
        expected = client.call('preview_native_function', **target)
    assert observe_cuts(expected, witness, specimen.stat().st_size) == observation(witness)
    ready = Barrier(CLIENTS, timeout=30)

    def session(_):
        samples = []
        with Client(port) as client:
            ready.wait()
            for _ in range(REQUESTS_PER_CLIENT):
                start = perf_counter()
                result = client.call('preview_native_function', **target)
                samples.append(perf_counter() - start)
                assert result == expected
        return samples

    with ThreadPoolExecutor(max_workers=CLIENTS) as pool:
        timings = [value for batch in pool.map(session, range(CLIENTS)) for value in batch]
    return dict(
        witness=witness, reply=expected, clients=CLIENTS, requests=len(timings),
        samples_ms=[value * 1000 for value in timings], **latency(timings),
    )


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--input', type=Path, required=True)
    parser.add_argument('--engine', type=Path, required=True)
    parser.add_argument('--cpu', default='20,22,24,26')
    args = parser.parse_args()
    source = args.input.resolve()
    witness = verify_fixture(source)
    engine = args.engine.resolve()
    work = args.output.resolve()
    imports = work / 'input'
    imports.mkdir(parents=True)
    specimen = imports / 'specimen.elf'
    shutil.copyfile(source, specimen)
    store = work / 'store'
    stats_path = work / 'server.time'
    with server(engine, specimen, store, stats_path, args.cpu, 4, 3) as (port, _, _):
        with Client(port) as client:
            header = client.call('preview_native_entry', path=specimen.name)
            assert header['status'] == 'unsupported' and header['artifact_sha256'] == witness['sha256']
        original = concurrent(port, specimen, witness)
        mutation = work / 'new-input'
        changed = create_negative_control(source, mutation)
        mutation.replace(specimen)
        replaced = concurrent(port, specimen, changed)
        assert original['witness']['sha256'] != replaced['witness']['sha256']
        assert original['witness']['return_value'] != replaced['witness']['return_value']
    retained = sum(p.stat().st_size for p in store.rglob('*') if p.is_file())
    assert not any(p.is_file() for p in store.rglob('*'))
    assert digest(source) == witness['sha256']
    report = dict(
        engine_sha256=digest(engine), cpu=args.cpu, jobs=4, header_preview=header,
        original=original, replaced=replaced, retained_store_bytes=retained,
        resources=resource_values(stats_path),
    )
    save(work / 'measurements.json', report)
    print(json.dumps({label: phase['p95_ms'] for label, phase
                      in [('original', original), ('replaced', replaced)]}))


if __name__ == '__main__':
    main()
