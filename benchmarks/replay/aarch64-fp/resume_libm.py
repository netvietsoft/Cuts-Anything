"""Resume an earlier Libm plan on the newer server and reopen both sets of pins."""

from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path

from libm_pair import INPUT_SHA256, prepare, run_slices, stage_image, take_inputs_offline
from capture import artifact, pages
from http_mcp import Client, server


def artifacts(client, identity):
    entries = pages(client, 'read_sweep_page', 'entries', **identity)
    return [artifact(client, identity['binary_id'], entry) for entry in entries if entry['result']]


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--pair', type=Path, required=True)
    parser.add_argument('--image', type=Path, required=True)
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--current', type=Path, required=True)
    parser.add_argument('--cpu', default='20,22,24,26')
    args = parser.parse_args()
    work = args.output.resolve()
    image = work / 'input' / 'libm-collection.macho'
    image.parent.mkdir(parents=True)
    stage_image(args.image, image)
    store = work / 'store'
    baseline = args.baseline.resolve()
    current = args.current.resolve()
    baseline_rows = json.loads((args.pair / 'baseline-artifacts.json').read_bytes())
    current_rows = json.loads((args.pair / 'current-artifacts.json').read_bytes())
    baseline_schema, = {row['ir']['schema_version'] for row in baseline_rows}
    current_schema, = {row['ir']['schema_version'] for row in current_rows}
    assert baseline_schema < current_schema

    with server(baseline, image, store, work / 'baseline.time', args.cpu, 4, 3) as (port, _, _):
        with Client(port) as client:
            binary = client.call('import_artifact', path=image.name)['binary_id']
            assert binary == INPUT_SHA256
            view = client.call('select_fileset_image', binary_id=binary, ordinal=1)['binary_id']
            previous = dict(binary_id=view, sweep_id=prepare(client, view)['sweep_id'])
            done = client.call('run_sweep_slice', **previous, max_candidates=16)
            before = artifacts(client, previous)
            assert len(before) == 16 and done['pending'] == 43

    with server(current, image, store, work / 'current.time', args.cpu, 4, 3) as (port, _, _):
        with Client(port) as client:
            assert client.call('sweep_progress', **previous)['pending'] == 43
            assert artifacts(client, previous) == before
        remaining = run_slices(port, previous)
        assert sum(remaining) == 43
        with Client(port) as client:
            durable_old = artifacts(client, previous)
            assert durable_old == baseline_rows
            assert durable_old[:16] == before
            next_plan = prepare(client, view)
            fresh = dict(binary_id=view, sweep_id=next_plan['sweep_id'])
            assert fresh != previous and next_plan['pending'] == 59
        assert sum(run_slices(port, fresh)) == 59
        with Client(port) as client:
            durable_new = artifacts(client, fresh)
            assert durable_new == current_rows
            for old, new in zip(durable_old, durable_new, strict=True):
                assert old['result']['graph_artifact_id'] == new['result']['graph_artifact_id']
                assert old['result']['decompilation_artifact_id'] != new['result']['decompilation_artifact_id']

    take_inputs_offline(work, image, store, binary, view)
    with server(current, image, store, work / 'restarted.time', args.cpu, 4, 3) as (port, _, _):
        def reopen(item):
            identity, expected = item
            with Client(port) as client:
                assert artifacts(client, identity) == expected
                return len(expected)

        with ThreadPoolExecutor(2) as pool:
            reopened = list(pool.map(reopen, [(previous, durable_old), (fresh, durable_new)]))
    report = dict(
        image_sha256=binary, member_id=view, old_plan=previous['sweep_id'], new_plan=fresh['sweep_id'],
        pinned_before_upgrade=len(before), legacy_pending_completed=sum(remaining),
        legacy_matches_uninterrupted_baseline=True, new_matches_uninterrupted_build=True,
        graph_pins_shared=len(durable_old), new_semantic_ids=len(durable_new), offline_reopened_by_plan=reopened,
    )
    (work / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report))


if __name__ == '__main__':
    main()
