from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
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
from time import perf_counter,sleep

parser = ArgumentParser(description='Kill a native sweep between publication of its two packs')
parser.add_argument('output', type=Path)
parser.add_argument('--input', type=Path, required=True)
parser.add_argument('--candidate', type=Path, required=True)
parser.add_argument('--reference-export', type=Path, required=True)
parser.add_argument('--strace', default='/usr/bin/strace')
parser.add_argument('--first-cpus', default='20,22')
parser.add_argument('--second-cpus', default='24,26')
args = parser.parse_args()
root = args.output.resolve()
root.mkdir()
image = root / 'input' / 'corpus-aarch64.elf'
image.parent.mkdir()
shutil.copyfile(args.input, image)
store = root / 'store'
exe = args.candidate.resolve()
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'aarch64-whole'))
from http_mcp import Client, server
from capture import artifact, pages, source_hash

assert sha256(image.read_bytes()).hexdigest() == source_hash
argv = ['taskset', '-c', args.first_cpus, args.strace, '-qq', '-ff', '-ttt', '-T',
        '-e', 'trace=rename', '-e', 'inject=rename:delay_enter=800ms',
        '-o', str(root/'rename'), str(exe), '--jobs', '2', '--sweep-jobs', '1',
        '--listen', '127.0.0.1:0',
        '--store',str(store),'--import-root',str(image.parent)]
with subprocess.Popen(argv,stderr=subprocess.PIPE,text=True) as tracer:
    pid = None
    try:
        assert select.select([tracer.stderr], [], [], 15)[0]
        port=int(re.search(r'http://127\.0\.0\.1:([0-9]+)/mcp',tracer.stderr.readline())[1])
        children=Path(f'/proc/{tracer.pid}/task/{tracer.pid}/children').read_text().split()
        pid,=map(int,children)
        assert Path(os.readlink(f'/proc/{pid}/exe')).resolve() == exe
        with Client(port) as client:
            binary=client.call('import_artifact', path=image.name)['binary_id']
            progress=client.call('prepare_sweep', binary_id=binary)
            identity=dict(binary_id=binary,sweep_id=progress['sweep_id'])
            assert client.call('run_sweep_slice', **identity, max_candidates=1)['pending']==96
            committed=client.call('read_sweep_page', **identity, limit=3)['entries']
        assert committed[0]['result'] and committed[1]['result'] is None
        address=committed[1]['candidate']['address']
        fn=store/'objects'/binary[:2]/binary/'functions'/f'{int(address,16):016x}'

        def interrupted():
            try:
                with Client(port) as client:
                    return client.call('run_sweep_slice', **identity, max_candidates=32)
            except (OSError,EOFError,http.client.HTTPException):
                return None

        with ThreadPoolExecutor(1) as workers:
            pending=workers.submit(interrupted)
            stop=perf_counter()+5
            while not list(fn.glob('decompilation-*.pack')):
                assert not pending.done() and perf_counter()<stop
                sleep(.001)
            assert not list(fn.glob('manifest-*.pack'))
            assert not list(fn.glob('semantic-cache-*'))
            assert list(fn.glob('.graph.*.tmp'))
            orphan, = fn.glob('decompilation-*.pack')
            orphan_hash=sha256(orphan.read_bytes()).hexdigest()
            os.kill(pid,signal.SIGKILL)
            pid=None
            assert pending.result(timeout=6) is None
            assert tracer.wait(timeout=6)!=0
    finally:
        if pid is not None and tracer.poll() is None:
            os.kill(pid,signal.SIGKILL)
            tracer.wait(timeout=10)

with server(exe,image,store,root/'server-1.time',args.first_cpus,3,2) as (port1,_,_):
    with server(exe,image,store,root/'server-2.time',args.second_cpus,3,2) as (port2,_,_):
        with Client(port1) as client:
            assert client.call('sweep_progress', **identity)['pending']==96
            assert client.call('read_sweep_page', **identity, limit=3)['entries']==committed
        def agent(port):
            processed=0
            with Client(port) as client:
                while True:
                    update=client.call('run_sweep_slice',**identity,max_candidates=8)
                    processed+=update['processed_this_call']
                    if not update['pending']:
                        return processed
                    if not update['processed_this_call']:
                        sleep(.005)
        with ThreadPoolExecutor(4) as workers:
            counts=list(workers.map(agent,(port1,port2,port1,port2)))
        assert sum(counts)==96
        with Client(port1) as client:
            progress=client.call('sweep_progress',**identity)
            assert progress['complete']==97 and progress['failed']==0
            entries=list(pages(client,'read_sweep_page','entries',**identity))
            assert entries[0]==committed[0]
            assert entries[1]['result']['decompilation_artifact_id'] in orphan.name
            assert sha256(orphan.read_bytes()).hexdigest()==orphan_hash

image.rename(root/'original-offline.elf')
(store/'objects'/binary[:2]/binary/'input.bin').rename(root/'snapshot-offline.elf')
reference=json.loads(args.reference_export.read_text())
with server(exe,image,store,root/'reopen.time',args.first_cpus,3,2) as (port,_,_):
    with Client(port) as client:
        assert client.call('sweep_progress',**identity)==reference['progress']
        assert list(pages(client,'read_sweep_ranges','ranges',**identity))==reference['ranges']
        for i,entry in enumerate(entries):
            actual=artifact(client,binary,entry)
            assert actual == {key: value for key,value in reference['rows'][i].items() if key!='observed'}
report=dict(binary_sha256=binary,engine_sha256=sha256(exe.read_bytes()).hexdigest(),checkpoint_address=address,
            checkpoint='semantic pack linked, graph name and hint unpublished',killed_owned_server='SIGKILL',
            acknowledged_before_interruption=1,pending_after_restart=96,two_servers=2,concurrent_clients=4,
            processed_by_client=counts,orphan_verified_and_reused=True,reopened_graph_pseudocode_ir_ssa=97,
            rows_and_semantic_content_match_baseline=True,sweep=progress)
(root/'report.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report))

