"""Verify selected Libm preview provenance, concurrency, and dependency loss."""

from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier
from time import perf_counter

from compare import FIELDS, digest, observe_preview, save, stage
from oracle import verify_fixture
from capture import latency, resource_values
from http_mcp import Client, server


COUNTS = (1, 4, 8, 16)
PER_CLIENT = 64


def request(client, **target):
    return client.call('preview_native_function', **target)


def inventory(store):
    return {str(path.relative_to(store)): digest(path)
            for path in store.rglob('*') if path.is_file()}


def read_batch(port, target, expected, clients):
    ready = Barrier(clients, timeout=30)

    def session(_):
        timings = []
        with Client(port) as client:
            ready.wait()
            for _ in range(PER_CLIENT):
                start = perf_counter()
                got = request(client, **target)
                timings.append(perf_counter() - start)
                assert got == expected
        return timings

    with ThreadPoolExecutor(max_workers=clients) as pool:
        values = [value for batch in pool.map(session, range(clients)) for value in batch]
    return dict(requests=len(values), samples_ms=[value * 1000 for value in values],
                **latency(values))


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--input', type=Path, required=True)
    parser.add_argument('--engine', type=Path, required=True)
    parser.add_argument('--cpu', default='20,22,24,26')
    args = parser.parse_args()
    source, engine, work = (value.resolve() for value in (args.input, args.engine, args.output))
    witness = verify_fixture(source)
    wanted = {key: witness[key] for key in FIELDS}
    imports = work / 'input'
    imports.mkdir(parents=True)
    specimen = imports / 'collection.macho'
    stage(source, specimen)
    store = work / 'store'
    resources_path = work / 'server.time'
    address = hex(witness['address'])
    with server(engine, specimen, store, resources_path, args.cpu, 4, 3) as (port, _, _):
        with Client(port) as client:
            transient = request(client, path=specimen.name, fileset_ordinal=witness['fileset_ordinal'],
                                address=address)
            assert observe_preview(transient, witness, witness['sha256'], 'transient') == wanted
            assert not inventory(store)
            parent = client.call('import_artifact', path=specimen.name)['binary_id']
            assert parent == witness['sha256']
            descriptor = client.call('select_fileset_image', binary_id=parent,
                                     ordinal=witness['fileset_ordinal'])['binary_id']
            target = dict(binary_id=descriptor, address=address)
            before = inventory(store)
            selected = request(client, **target)
            assert observe_preview(selected, witness, descriptor, 'snapshot') == wanted
            for key in ('sources', 'selection', 'observed', 'lines', 'coverage'):
                assert selected[key] == transient[key]
            assert selected['artifact_sha256'] != transient['artifact_sha256']
            assert selected['size'] < selected['sources'][0]['size']
            outside = request(client, binary_id=descriptor,
                              address=hex(witness['segment']['address'] + witness['segment']['file_size']))
            assert outside['status'] == 'unsupported' and not outside['observed']
        measurements = {str(count): read_batch(port, target, selected, count) for count in COUNTS}
        assert inventory(store) == before
    assert inventory(store) == before

    specimen.rename(work / 'offline-collection.macho')
    with server(engine, specimen, store, work / 'restart.time', args.cpu, 4, 3) as (port, _, _):
        with Client(port) as client:
            start = perf_counter()
            assert request(client, **target) == selected
            restart_ms = (perf_counter() - start) * 1000
    assert inventory(store) == before
    parent_path = store / 'objects' / parent[:2] / parent / 'input.bin'
    parent_path.rename(work / 'offline-snapshot.macho')
    with server(engine, specimen, store, work / 'missing.time', args.cpu, 4, 3) as (port, _, _):
        with Client(port) as client:
            failed = client.send('tools/call', {'name': 'preview_native_function', 'arguments': target})[0]
            failure = failed['structuredContent']
            assert failure['status'] == 'failed' and not failure.get('observed')
    assert digest(source) == witness['sha256']
    save(work / 'measurements.json', dict(
        engine_sha256=digest(engine), cpu=args.cpu, transient=transient, selected=selected,
        requests=measurements, resources=resource_values(resources_path),
        no_new_store_files=True, outside=outside, same_answer_after_restart_ms=restart_ms,
        required_parent_missing=failure,
    ))
    print({count: sample['p95_ms'] for count, sample in measurements.items()})


if __name__ == '__main__':
    main()
