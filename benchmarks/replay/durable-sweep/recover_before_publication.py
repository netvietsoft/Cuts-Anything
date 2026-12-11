"""Replay a process kill while private native function packs are syncing."""

from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
from fcntl import LOCK_EX, LOCK_NB, flock
from hashlib import file_digest
import http.client
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import subprocess
import sys
from time import perf_counter, sleep

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'aarch64-whole'))
from capture import artifact, pages, source_hash
from http_mcp import Client, server


def file_hash(path):
    with path.open('rb') as stream:
        return file_digest(stream, 'sha256').hexdigest()


def trace_checkpoint(root, function, overlap):
    """Return both traces and staged paths once the selected syncs are observed."""
    graph_pattern = rf'\S+ fsync\(\d+<({re.escape(str(function))}/\.graph\.[^>]+\.tmp)>'
    semantic_pattern = rf'\S+ fsync\(\d+<({re.escape(str(function))}/\.semantics-[^>]+\.tmp)>'
    pending = {}
    for trace in root.glob('fsync.*'):
        lines = trace.read_text().splitlines()
        if not lines:
            continue
        graph_match = re.fullmatch(graph_pattern, lines[-1])
        if overlap:
            for kind, match in (
                ('graph', graph_match), ('semantic', re.fullmatch(semantic_pattern, lines[-1])),
            ):
                if match:
                    pending[kind] = (trace, Path(match[1]))
            continue
        if not graph_match:
            continue
        semantic_match = next(
            (match for line in reversed(lines[:-1]) if (match := re.fullmatch(
                semantic_pattern + r'\) = 0 \(DELAYED\) <[^>]+>',
                line,
            ))),
            None,
        )
        if semantic_match:
            return (trace, Path(graph_match[1])), (trace, Path(semantic_match[1]))
    if pending.keys() == {'graph', 'semantic'}:
        assert pending['graph'][0] != pending['semantic'][0]
        return pending['graph'], pending['semantic']
    return None


def complete_slice(port, identity, maximum):
    with Client(port) as client:
        return client.call('run_sweep_slice', **identity, max_candidates=maximum)


def interrupted_slice(port, identity, maximum):
    try:
        return complete_slice(port, identity, maximum)
    except (OSError, EOFError, http.client.HTTPException):
        return None


def result_files(results):
    return {path.name: file_hash(path) for path in results.iterdir() if path.is_file()}


def function_path(store, binary, entry):
    address = int(entry['candidate']['address'], 16)
    return store / 'objects' / binary[:2] / binary / 'functions' / f'{address:016x}'


def require_staged(function, semantic, graph):
    assert set(function.iterdir()) == {semantic, graph}, function
    assert all(path.is_file() and path.stat().st_size > 0 for path in (semantic, graph))


def require_interrupted_fsync(trace, staged):
    assert re.search(rf'fsync\(\d+<{re.escape(str(staged))}>\) = \?', trace.read_text())


def require_slice_claims(claims, maximum):
    # This fresh sweep has already acknowledged candidate zero.
    assert {path.name for path in claims.iterdir()} == {
        f'{index}.lock' for index in range(maximum + 1)
    }
    for index in range(1, maximum + 1):
        with (claims / f'{index}.lock').open('r+b') as claim:
            try:
                flock(claim, LOCK_EX | LOCK_NB)
            except BlockingIOError:
                continue
            raise AssertionError(f'candidate {index} was unclaimed at the checkpoint')


def interrupt(args, root, exe, image, store):
    delay = '2s' if args.overlap else '1s'
    command = [
        'taskset', '-c', args.first_cpus, args.strace, '--kill-on-exit',
        '-qq', '-ff', '-ttt', '-T', '-yy',
        '-e', 'trace=fsync', '-e', f'inject=fsync:delay_enter={delay}', '-o', str(root / 'fsync'),
        str(exe), '--jobs', '2', '--sweep-jobs', '1', '--listen', '127.0.0.1:0',
        '--store', str(store), '--import-root', str(image.parent),
    ]
    with subprocess.Popen(command, stderr=subprocess.PIPE, text=True) as tracer:
        child = None
        try:
            assert select.select([tracer.stderr], [], [], 15)[0], 'server startup timed out'
            line = tracer.stderr.readline()
            match = re.search(r'http://127\.0\.0\.1:(\d+)/mcp', line)
            assert match, (line, tracer.poll())
            port = int(match[1])
            children = Path(f'/proc/{tracer.pid}/task/{tracer.pid}/children').read_text()
            owned_pid, = map(int, children.split())
            assert Path(os.readlink(f'/proc/{owned_pid}/exe')).resolve() == exe
            child = owned_pid
            with Client(port) as client:
                binary = client.call('import_artifact', path=image.name)['binary_id']
                progress = client.call('prepare_sweep', binary_id=binary)
                identity = dict(binary_id=binary, sweep_id=progress['sweep_id'])
                assert client.call('run_sweep_slice', **identity, max_candidates=1)['pending'] == 96
                initial = client.call('read_sweep_page', **identity, limit=3)['entries']
            assert initial[0]['result'] and all(row['result'] is None for row in initial[1:])
            results = store / 'sweeps' / binary / identity['sweep_id'] / 'results'
            initial_files = result_files(results)
            assert len(initial_files) == 1
            function = function_path(store, binary, initial[1])
            assert not function.exists()
            with ThreadPoolExecutor(1) as workers:
                pending = workers.submit(interrupted_slice, port, identity, args.interrupt_candidates)
                deadline = perf_counter() + 15
                try:
                    while not (checkpoint := trace_checkpoint(root, function, args.overlap)):
                        assert not pending.done(), 'slice returned before the checkpoint'
                        assert perf_counter() < deadline, 'timed out waiting for the checkpoint'
                        sleep(.002)
                    (graph_trace, graph), (semantic_trace, semantic) = checkpoint
                    require_staged(function, semantic, graph)
                    assert result_files(results) == initial_files
                    if args.interrupt_candidates > 1:
                        require_slice_claims(results.parent / 'claims', args.interrupt_candidates)
                finally:
                    os.kill(child, signal.SIGKILL)
                    child = None
                assert pending.result(timeout=10) is None
                assert tracer.wait(timeout=10) == -signal.SIGKILL
            require_interrupted_fsync(graph_trace, graph)
            if args.overlap:
                require_interrupted_fsync(semantic_trace, semantic)
            require_staged(function, semantic, graph)
            assert result_files(results) == initial_files
            staged_hashes = dict(semantic=file_hash(semantic), graph=file_hash(graph))
            return identity, initial, staged_hashes, graph_trace.name, semantic_trace.name
        finally:
            if tracer.poll() is None:
                if child is not None:
                    os.kill(child, signal.SIGKILL)
                else:
                    tracer.kill()
                tracer.wait(timeout=10)


def resume(args, root, exe, image, store, identity, initial):
    def agent(port):
        processed = 0
        with Client(port) as client:
            while True:
                update = client.call('run_sweep_slice', **identity, max_candidates=8)
                processed += update['processed_this_call']
                if not update['pending']:
                    return processed
                if not update['processed_this_call']:
                    sleep(.005)

    with server(exe, image, store, root / 'server-1.time', args.first_cpus, 3, 2) as (port1, _, _):
        with server(exe, image, store, root / 'server-2.time', args.second_cpus, 3, 2) as (port2, _, _):
            for port in (port1, port2):
                with Client(port) as client:
                    assert client.call('sweep_progress', **identity)['pending'] == 96
                    assert client.call('read_sweep_page', **identity, limit=3)['entries'] == initial
            with ThreadPoolExecutor(4) as workers:
                counts = list(workers.map(agent, (port1, port2, port1, port2)))
            assert sum(counts) == 96
            with Client(port1) as client:
                progress = client.call('sweep_progress', **identity)
                assert progress['complete'] == 97 and progress['failed'] == 0
                entries = list(pages(client, 'read_sweep_page', 'entries', **identity))
                assert entries[0] == initial[0]
    return progress, entries, counts


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--input', type=Path, required=True)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--reference-export', type=Path, required=True)
    parser.add_argument('--strace', default='/usr/bin/strace')
    parser.add_argument('--first-cpus', default='8,10')
    parser.add_argument('--second-cpus', default='12,14')
    parser.add_argument('--overlap', action='store_true',
                        help='require both private pack fsyncs to be pending on separate threads')
    parser.add_argument('--interrupt-candidates', type=int, default=1,
                        help='candidate budget for the interrupted slice (1–32, default: 1)')
    args = parser.parse_args()
    if not 1 <= args.interrupt_candidates <= 32:
        parser.error('--interrupt-candidates must be between 1 and 32')
    root = args.output.resolve()
    root.mkdir()
    image = root / 'input' / 'corpus-aarch64.elf'
    image.parent.mkdir()
    shutil.copyfile(args.input, image)
    assert file_hash(image) == source_hash
    store = root / 'store'
    exe = args.candidate.resolve()
    identity, initial, staged_hashes, graph_trace, semantic_trace = interrupt(
        args, root, exe, image, store,
    )
    progress, entries, counts = resume(args, root, exe, image, store, identity, initial)
    binary = identity['binary_id']
    checkpoint = entries[1]
    function = function_path(store, binary, checkpoint)
    result = checkpoint['result']
    assert file_hash(function / f"manifest-{result['graph_artifact_id']}.pack") == staged_hashes['graph']
    assert file_hash(function / f"decompilation-{result['decompilation_artifact_id']}.pack") == staged_hashes['semantic']

    image.rename(root / 'original-offline.elf')
    (store / 'objects' / binary[:2] / binary / 'input.bin').rename(root / 'snapshot-offline.elf')
    reference = json.loads(args.reference_export.read_text())
    with server(exe, image, store, root / 'reopen.time', args.first_cpus, 3, 2) as (port, _, _):
        with Client(port) as client:
            assert client.call('sweep_progress', **identity) == reference['progress']
            assert list(pages(client, 'read_sweep_ranges', 'ranges', **identity)) == reference['ranges']
            for entry, expected in zip(entries, reference['rows'], strict=True):
                assert artifact(client, binary, entry) == {
                    key: value for key, value in expected.items() if key != 'observed'
                }
    report = dict(
        binary_sha256=binary, engine_sha256=file_hash(exe),
        checkpoint_address=checkpoint['candidate']['address'],
        checkpoint='semantic fsync completed, graph fsync delayed before either name was published',
        checkpoint_trace=graph_trace, killed_owned_server='SIGKILL',
        acknowledged_before_interruption=1, pending_after_restart=96,
        two_servers=2, concurrent_clients=4, processed_by_client=counts,
        staged_and_rebuilt_pack_sha256=staged_hashes,
        reopened_graph_pseudocode_ir_ssa=len(entries),
        rows_and_semantic_content_match_baseline=True, sweep=progress,
    )
    if args.overlap:
        report.update(
            checkpoint='both private pack fsyncs delayed on separate threads',
            checkpoint_trace=dict(graph=graph_trace, semantic=semantic_trace),
        )
    if args.interrupt_candidates > 1:
        report['interrupted_slice_claims_held'] = args.interrupt_candidates
    (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report))


if __name__ == '__main__':
    main()
