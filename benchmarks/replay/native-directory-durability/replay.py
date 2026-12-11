"""Check native sweep acknowledgement at real Linux directory-sync boundaries."""

from argparse import ArgumentParser
from base64 import b64decode
from contextlib import contextmanager
from errno import EIO
from hashlib import file_digest
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import subprocess
import sys
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'aarch64-whole'))
from capture import artifact, pages, source_hash
from http_mcp import Client


class Sync(NamedTuple):
    kind: str
    error: int
    injected: bool
    path: str


def file_hash(path):
    with path.open('rb') as stream:
        return file_digest(stream, 'sha256').hexdigest()


def file_identity(path):
    metadata = path.stat()
    return (metadata.st_ino, metadata.st_mtime_ns, file_hash(path))


def syncs(log):
    events = []
    for line in log.read_text().splitlines():
        kind, error, injected, name = line.split('\t', 3)
        events.append(Sync(kind, int(error), bool(int(injected)), name))
    return events


def require_injection(events, target):
    assert [event for event in events if event.error] == [Sync('d', EIO, True, str(target))], events


def sync_index(events, target):
    expected = Sync('d', 0, False, str(target))
    assert expected in events, (expected, events)
    return events.index(expected)


@contextmanager
def server(exe, image, store, library=None, log=None, target=None):
    command = [str(exe), '--jobs', '2', '--sweep-jobs', '1', '--listen', '127.0.0.1:0',
               '--store', str(store), '--import-root', str(image.parent)]
    env = os.environ.copy()
    if library:
        log.touch(exist_ok=False)
        env.update(LD_PRELOAD=str(library), CUTS_REPLAY_SYNC_ROOT=str(store),
                   CUTS_REPLAY_SYNC_LOG=str(log), CUTS_REPLAY_SYNC_FAIL=str(target or ''))
    with subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                          text=True, env=env) as process:
        try:
            assert select.select([process.stderr], [], [], 15)[0], 'MCP server startup timed out'
            line = process.stderr.readline()
            match = re.search(r'http://127\.0\.0\.1:(\d+)/mcp', line)
            assert match, (line, process.poll())
            with Client(int(match[1])) as client:
                yield client
        finally:
            if process.poll() is None:
                process.send_signal(signal.SIGINT)
                try:
                    process.communicate(timeout=15)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.communicate(timeout=15)


def tool_result(client, tool, **arguments):
    result, _ = client.send('tools/call', {'name': tool, 'arguments': arguments})
    return result.get('isError', False), result['structuredContent']


def failed_io(client, tool, **arguments):
    failed, body = tool_result(client, tool, **arguments)
    assert failed and body['status'] == 'failed', (tool, failed, body)
    assert 'syncing directory' in body['message'] and 'os error 5' in body['message'], body
    return body


def batches(directory):
    files = sorted(directory.iterdir())
    assert all(path.name.startswith('batch-') and path.suffix == '.batch' for path in files), files
    return {path.name: file_identity(path) for path in files}


def packs(directory):
    paths = sorted(directory.rglob('*.pack'))
    assert paths and all(path.is_file() and not path.is_symlink() for path in paths), paths
    return {path.relative_to(directory): file_hash(path) for path in paths}


def check_corruption(root, exe, image, store, function, identity):
    reports = {}
    for kind, name in [('graph', 'manifest-*.pack'), ('semantic', 'decompilation-*.pack')]:
        clone = root / f'{kind}-corruption-store'
        shutil.copytree(store, clone, symlinks=True)
        pack, = (clone / function).glob(name)
        # The first byte is in the payload, before the manifest and footer.
        with pack.open('r+b') as stream:
            byte = stream.read(1)
            stream.seek(0)
            stream.write(bytes([byte[0] ^ 1]))
        with server(exe, image, clone) as client:
            failed, body = tool_result(client, 'run_sweep_slice', **identity, max_candidates=1)
            if failed:
                diagnostic = body['message']
            else:
                assert body['complete'] == 0 and body['failed'] == 1, body
                result = client.call('read_sweep_page', **identity, limit=1)['entries'][0]['result']
                assert result['status'] == 'failed', result
                diagnostic = result['error']
            assert 'SHA-256' in diagnostic, (kind, diagnostic)
        reports[kind] = dict(pack=str(pack.relative_to(clone)), diagnostic=diagnostic,
                             tool_failed=failed)
    return reports


def verify_offline(exe, image, store, identity, reference, original_bytes):
    assert not image.exists()
    seen = set()
    with server(exe, image, store) as client:
        assert client.call('sweep_progress', **identity) == reference['progress']
        assert list(pages(client, 'read_sweep_ranges', 'ranges', **identity)) == reference['ranges']
        entries = list(pages(client, 'read_sweep_page', 'entries', **identity))
        integrity = list(pages(client, 'read_sweep_integrity', 'entries', **identity))
        assert [row['index'] for row in integrity] == list(range(len(entries)))
        assert all(row['integrity'] == 'verified' for row in integrity), integrity
        for entry, expected in zip(entries, reference['rows'], strict=True):
            actual = artifact(client, identity['binary_id'], entry)
            assert actual == {key: value for key, value in expected.items() if key != 'observed'}, entry
            for block, observed in zip(actual['blocks'], expected['observed'], strict=True):
                assert block['start'] == observed['address']
                payload = bytes.fromhex(''.join(insn['bytes'] for insn in block['instructions']))
                offset = observed['file_offset']
                assert original_bytes[offset:offset + len(payload)] == payload
                assert b64decode(observed['data_base64'], validate=True) == payload
                seen.update(range(offset, offset + len(payload)))
    assert len(seen) == reference['progress']['decoded_bytes']
    return dict(verified_rows=len(entries), verified_source_bytes=len(seen))


def replay(root, exe, source, reference_export, reference_store):
    filesystem = subprocess.check_output(
        ['findmnt', '-T', str(root.parent), '-n', '-o', 'FSTYPE'], text=True,
    ).strip()
    assert filesystem == 'ext4', (root.parent, filesystem)
    root.mkdir()
    image = root / 'input' / 'corpus-aarch64.elf'
    image.parent.mkdir()
    shutil.copyfile(source, image)
    original_bytes = image.read_bytes()
    assert file_hash(image) == source_hash
    reference = json.loads(reference_export.read_text())
    binary = reference['progress']['binary_id']
    sweep_id = reference['progress']['sweep_id']
    count = reference['progress']['candidate_count']
    assert binary == source_hash and count == 97 and reference['progress']['complete'] == count
    identity = dict(binary_id=binary, sweep_id=sweep_id)

    library = root / 'fsync_fault.so'
    subprocess.run(['cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-shared', '-fPIC',
                    '-o', str(library), str(Path(__file__).with_name('fsync_fault.c'))], check=True)
    store = root / 'store'
    sweep = Path('sweeps') / binary / sweep_id
    manifest = store / sweep / 'manifest.json'
    results = sweep / 'results'
    object_path = Path('objects') / binary[:2] / binary
    functions = object_path / 'functions'
    first = reference['rows'][0]
    function = functions / f"{int(first['candidate']['address'], 16):016x}"

    @contextmanager
    def audit(name, target=None):
        log = root / f'{name}.fsync.tsv'
        with server(exe, image, store, library, log, target) as client:
            yield client, log

    with audit('prepare-eio', 'sweeps') as (client, log):
        assert client.call('import_artifact', path=image.name)['binary_id'] == binary
        assert not manifest.exists()
        prepare_error = failed_io(client, 'prepare_sweep', binary_id=binary)
        require_injection(syncs(log), 'sweeps')
        linked_manifest = file_identity(manifest)
        assert json.loads(manifest.read_text())['sweep_id'] == sweep_id

    with audit('prepare-retry') as (client, log):
        prepared = client.call('prepare_sweep', binary_id=binary)
        assert prepared['sweep_id'] == sweep_id and prepared['pending'] == count, prepared
        assert file_identity(manifest) == linked_manifest
        sync_index(syncs(log), 'sweeps')
        assert not batches(store / results)

    with audit('functions-eio', functions) as (client, log):
        parent_error = failed_io(client, 'run_sweep_slice', **identity, max_candidates=1)
        require_injection(syncs(log), functions)
        assert not batches(store / results)
        assert client.call('sweep_progress', **identity)['pending'] == count
        orphan_packs = {path: file_identity(store / function / path)
                        for path in packs(store / function)}
        assert len(orphan_packs) == 2, orphan_packs
        for path, (_, _, digest) in orphan_packs.items():
            assert file_hash(reference_store / function / path) == digest

    corruption = check_corruption(root, exe, image, store, function, identity)
    with audit('address-eio', function) as (client, log):
        address_error = failed_io(client, 'run_sweep_slice', **identity, max_candidates=1)
        require_injection(syncs(log), function)
        assert not batches(store / results)
        assert client.call('sweep_progress', **identity)['pending'] == count

    with audit('address-retry') as (client, log):
        first_progress = client.call('run_sweep_slice', **identity, max_candidates=1)
        assert first_progress['processed_this_call'] == 1 and first_progress['pending'] == count - 1
        assert all(file_identity(store / function / path) == stamp for path, stamp in orphan_packs.items())
        events = syncs(log)
        address_sync = sync_index(events, function)
        parent_sync = sync_index(events, functions)
        result_sync = sync_index(events, results)
        staged_batch, = [i for i, event in enumerate(events) if event.kind == 'f'
                         and event.path.startswith(f'{results}/.sweep-batch-')]
        assert address_sync < parent_sync < staged_batch < result_sync, events
        assert not any(event.kind == 'f' and event.path.startswith(f'{function}/.graph.') for event in events)
        assert not any(event.kind == 'f' and event.path.startswith(f'{function}/.semantics-') for event in events)
        initial_batches = batches(store / results)
        assert len(initial_batches) == 1
        for pending in [64, 32]:
            progress = client.call('run_sweep_slice', **identity, max_candidates=32)
            assert progress['processed_this_call'] == 32 and progress['pending'] == pending, progress
        prior_batches = batches(store / results)
        assert len(prior_batches) == 3 and prior_batches.items() >= initial_batches.items()

    with audit('results-eio', results) as (client, log):
        results_error = failed_io(client, 'run_sweep_slice', **identity, max_candidates=32)
        events = syncs(log)
        require_injection(events, results)
        staged_batch, = [event for event in events if event.kind == 'f'
                         and event.path.startswith(f'{results}/.sweep-batch-')]
        assert events.index(staged_batch) < events.index(Sync('d', EIO, True, str(results)))
        linked_batches = batches(store / results)
        assert len(linked_batches) == 4 and linked_batches.items() >= prior_batches.items()

    with audit('results-zero-eio', results) as (client, log):
        zero_error = failed_io(client, 'run_sweep_slice', **identity, max_candidates=32)
        events = syncs(log)
        require_injection(events, results)
        assert all(event.kind == 'd' for event in events), events
        assert batches(store / results) == linked_batches

    with audit('results-zero-retry') as (client, log):
        final = client.call('run_sweep_slice', **identity, max_candidates=32)
        assert final.pop('processed_this_call') == 0 and final == reference['progress'], final
        events = syncs(log)
        sync_index(events, results)
        assert all(event.kind == 'd' and event.error == 0 for event in events), events
        assert batches(store / results) == linked_batches

    observed_indices = []
    for batch in linked_batches:
        path = store / results / batch
        assert file_hash(path) == path.stem.rsplit('-', 1)[-1]
        observed_indices.extend(index for index, _ in json.loads(path.read_text()))
    assert sorted(observed_indices) == list(range(count))

    image.rename(root / 'original-offline.elf')
    snapshot = store / object_path / 'input.bin'
    snapshot.rename(root / 'snapshot-offline.elf')
    assert not snapshot.exists()
    actual_packs = packs(store / functions)
    assert len(actual_packs) == count * 2 and actual_packs == packs(reference_store / functions)
    offline = verify_offline(exe, image, store, identity, reference, original_bytes)

    return dict(filesystem=filesystem, input_sha256=binary, engine_sha256=file_hash(exe),
                reference_export_sha256=file_hash(reference_export), sweep=final, offline=offline,
                prepare=dict(error=prepare_error, linked_manifest_sha256=linked_manifest[2]),
                functions=dict(error=parent_error, address=first['candidate']['address'],
                               orphan_packs_sha256={str(p): stamp[2] for p, stamp in orphan_packs.items()},
                               corruption_probes=corruption, cached_address_error=address_error),
                results=dict(error=results_error, zero_processed_error=zero_error,
                             processed_on_clean_retry=0, batches=len(linked_batches), unique_rows=count),
                packs_matching_reference=len(actual_packs))


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path, help='New scratch directory on ext4')
    parser.add_argument('--input', type=Path, required=True)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--reference-export', type=Path, required=True)
    parser.add_argument('--reference-store', type=Path, required=True)
    args = parser.parse_args()
    root = args.output.resolve()
    report = replay(root, args.candidate.resolve(strict=True), args.input.resolve(strict=True),
                    args.reference_export.resolve(strict=True), args.reference_store.resolve(strict=True))
    output = root / 'report.json'
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(output)


if __name__ == '__main__':
    main()
