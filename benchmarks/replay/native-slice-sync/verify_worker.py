from argparse import ArgumentParser
from hashlib import file_digest
from pathlib import Path
import json
import os
import re
import select
import signal
import subprocess
import sys

parser = ArgumentParser(description='Verify one graph sync thread serves one fresh native sweep slice')
parser.add_argument('output', type=Path)
parser.add_argument('candidate', type=Path)
parser.add_argument('image', type=Path)
parser.add_argument('--strace', default='strace')
parser.add_argument('--cpus', default='8,10')
parser.add_argument('--rows', type=int, default=32)
args = parser.parse_args()
if not 2 <= args.rows <= 32:
    parser.error('--rows must be between 2 and 32')
args.output.mkdir()
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'aarch64-whole'))
from capture import source_hash
from http_mcp import Client

with args.image.open('rb') as source:
    assert file_digest(source, 'sha256').hexdigest() == source_hash

command = [
    'taskset', '-c', args.cpus, args.strace, '--kill-on-exit', '-qq',
    '-ff', '-ttt', '-yy', '-e', 'trace=fsync', '-o', str(args.output / 'fsync'),
    str(args.candidate), '--jobs', '2', '--sweep-jobs', '1', '--listen', '127.0.0.1:0',
    '--store', str(args.output / 'store'), '--import-root', str(args.image.parent),
]
with subprocess.Popen(command, stderr=subprocess.PIPE, text=True) as tracer:
    child = None
    try:
        assert select.select([tracer.stderr], [], [], 15)[0], 'server startup timed out'
        line = tracer.stderr.readline()
        port = re.search(r'http://127\.0\.0\.1:(\d+)/mcp', line)
        assert port, (line, tracer.poll())
        owned_pid, = map(int, Path(f'/proc/{tracer.pid}/task/{tracer.pid}/children').read_text().split())
        assert Path(os.readlink(f'/proc/{owned_pid}/exe')).resolve() == args.candidate.resolve()
        child = owned_pid
        with Client(int(port[1])) as client:
            binary = client.call('import_artifact', path=args.image.name)['binary_id']
            assert binary == source_hash
            progress = client.call('prepare_sweep', binary_id=binary)
            identity = dict(binary_id=binary, sweep_id=progress['sweep_id'])
            assert progress['pending'] == 97
            progress = client.call('run_sweep_slice', **identity, max_candidates=args.rows)
            assert progress['processed_this_call'] == args.rows and progress['failed'] == 0
            assert progress['pending'] == 97 - args.rows
            entries = client.call('read_sweep_page', **identity, limit=args.rows)['entries']
            expected = {int(row['candidate']['address'], 16) for row in entries}
            assert len(expected) == args.rows and all(row['result'] for row in entries)
    finally:
        if tracer.poll() is None:
            if child is None:
                tracer.kill()
            else:
                os.kill(child, signal.SIGINT)
            tracer.communicate(timeout=15)

def sync_calls(pattern):
    calls = {}
    for trace in args.output.glob('fsync.*'):
        for match in re.finditer(pattern, trace.read_text(), re.MULTILINE):
            address = int(match[1], 16)
            assert address not in calls
            calls[address] = trace.suffix[1:]
    return calls

graphs = sync_calls(r'^.+ fsync\(\d+<[^>]+/functions/([0-9a-f]+)/\.graph\.[^>]+\.tmp>\) += 0$')
semantics = sync_calls(r'^.+ fsync\(\d+<[^>]+/functions/([0-9a-f]+)/\.semantics-[^>]+\.tmp>\) += 0$')
assert graphs.keys() == semantics.keys() == expected, (len(graphs), len(semantics), len(expected))
graph_threads, semantic_threads = set(graphs.values()), set(semantics.values())
assert len(graph_threads) == len(semantic_threads) == 1, (graph_threads, semantic_threads)
assert graph_threads.isdisjoint(semantic_threads)
report = dict(binary_sha256=binary, rows=len(expected), distinct_threads={
    'graph': sorted(graph_threads), 'semantic': sorted(semantic_threads),
})
(args.output / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
print(report)
