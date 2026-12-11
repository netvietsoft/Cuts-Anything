"""Replay the same-engine Libm sweep scheduling comparison."""

from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
from hashlib import file_digest, sha256
from pathlib import Path
from statistics import median
from time import perf_counter, sleep

from libm_pair import (
    INPUT_SHA256, Client, artifact, encoded, inspect_rows, pages, prepare, save,
    server, stage_image, take_inputs_offline, verify_geometry,
)


SLICE_LIMITS = (16, 20)
CLIENTS = 3
WORKERS = 4


def run_slices(port, identity, slice_limit):
    def worker(_):
        count = 0
        with Client(port) as client:
            while True:
                state = client.call('run_sweep_slice', **identity, max_candidates=slice_limit)
                count += state['processed_this_call']
                if not state['pending']:
                    return count
                if not state['processed_this_call']:
                    sleep(.003)

    with ThreadPoolExecutor(CLIENTS) as pool:
        return list(pool.map(worker, range(CLIENTS)))


def read_inventory(client, identity):
    return dict(
        progress=client.call('sweep_progress', **identity),
        candidates=list(pages(client, 'read_sweep_page', 'entries', **identity)),
        unexplored_ranges=list(pages(client, 'read_sweep_ranges', 'ranges', **identity)),
    )


def trial(args, work, slice_limit, export=False):
    work.mkdir()
    image = work / 'libm.macho'
    stage_image(args.image, image)
    store = work / 'store'
    resources = work / 'resources'
    start = perf_counter()
    with server(args.engine, image, store, resources, args.cpu, WORKERS, CLIENTS) as (port, _, _):
        with Client(port) as client:
            binary = client.call('import_artifact', path=image.name)['binary_id']
            assert binary == INPUT_SHA256
            view = client.call('select_fileset_image', binary_id=binary, ordinal=1)['binary_id']
            identity = dict(binary_id=view, sweep_id=prepare(client, view)['sweep_id'])
        after_discovery = perf_counter()
        counts = run_slices(port, identity, slice_limit)
        after_sweep = perf_counter()
        with Client(port) as client:
            inventory = read_inventory(client, identity)
            progress = inventory['progress']
            assert progress['pending'] == progress['failed'] == progress['unsupported'] == 0
            assert sum(counts) == len(inventory['candidates']) == progress['candidate_count'] == 59
            if export:
                rows = [artifact(client, view, entry) for entry in inventory['candidates']]

    if not export:
        elapsed, user, system, rss = resources.read_text().split()
        return dict(
            slice_limit=slice_limit, client_candidate_counts=counts,
            time_stored_s=after_sweep - start,
            time_sweep_after_discovery_s=after_sweep - after_discovery,
            server_elapsed_s=float(elapsed), server_user_s=float(user),
            server_system_s=float(system), server_peak_rss_kib=int(rss),
        ), inventory

    output = work / 'artifacts.json'
    save(output, rows)
    take_inputs_offline(work, image, store, binary, view)
    with server(args.engine, image, store, work / 'restart-resources',
                args.cpu, WORKERS, CLIENTS) as (port, _, _):
        with Client(port) as client:
            assert read_inventory(client, identity) == inventory

        def verify(worker):
            with Client(port) as client:
                for index in range(worker, len(rows), WORKERS):
                    assert artifact(client, view, inventory['candidates'][index]) == rows[index]

        with ThreadPoolExecutor(WORKERS) as pool:
            list(pool.map(verify, range(WORKERS)))
    proof = inspect_rows(args.image, args.executable, args.starts, rows)
    return dict(
        slice_limit=slice_limit, offline_reopened=len(rows),
        output_sha256=sha256(output.read_bytes()).hexdigest(),
        source_tuples_sha256=proof['source_tuples_sha256'],
        instruction_status_counts=dict(proof['status_counts']),
        distinct_source_tuples=proof['distinct_source_tuples'],
        independently_verified_function_starts=proof['independently_verified_function_starts'],
    ), inventory


def summarize(trials):
    metrics = ('time_stored_s', 'time_sweep_after_discovery_s')
    by_limit = {
        limit: [row for row in trials if row['slice_limit'] == limit]
        for limit in SLICE_LIMITS
    }
    baseline, balanced = (by_limit[limit] for limit in SLICE_LIMITS)
    return dict(
        medians={str(limit): {key: median(row[key] for row in group) for key in metrics}
                 for limit, group in by_limit.items()},
        faster_pairs={key: sum(new[key] < old[key] for old, new in
                               zip(baseline, balanced, strict=True)) for key in metrics},
    )


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path, help='a fresh directory on ext4 for durable timings')
    parser.add_argument('--image', type=Path, required=True)
    parser.add_argument('--engine', type=Path, required=True)
    parser.add_argument('--cpu', default='20,22,24,26')
    parser.add_argument('--rounds', type=int, default=8)
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error('--rounds must be positive')
    args.output = args.output.resolve()
    args.image = args.image.resolve()
    args.engine = args.engine.resolve()
    _, args.executable, args.starts, _ = verify_geometry(args.image)
    with args.engine.open('rb') as engine:
        engine_sha256 = file_digest(engine, 'sha256').hexdigest()
    args.output.mkdir()

    trials = []
    baseline_inventory = None
    for pair in range(1, args.rounds + 1):
        limits = SLICE_LIMITS if pair % 2 else reversed(SLICE_LIMITS)
        for limit in limits:
            row, inventory = trial(args, args.output / f'pair-{pair}-{limit}', limit)
            trials.append(dict(pair=pair, **row))
            if baseline_inventory is None:
                baseline_inventory = inventory
            assert inventory == baseline_inventory
        save(args.output / 'measurements.json', trials)

    proofs = []
    for limit in SLICE_LIMITS:
        proof, inventory = trial(args, args.output / f'offline-{limit}', limit, export=True)
        assert inventory == baseline_inventory
        proofs.append(proof)
    assert proofs[0] == dict(proofs[1], slice_limit=SLICE_LIMITS[0])
    save(args.output / 'sweep-scheduling.json', dict(
        input_sha256=INPUT_SHA256, engine_sha256=engine_sha256,
        conditions=dict(cpu_affinity=args.cpu, workers=WORKERS, sweep_workers=CLIENTS,
                        concurrent_clients=CLIENTS),
        trials=trials, summary=summarize(trials),
        inventory_sha256=sha256(encoded(baseline_inventory)).hexdigest(),
        offline_proof=proofs,
    ))


if __name__ == '__main__':
    main()
