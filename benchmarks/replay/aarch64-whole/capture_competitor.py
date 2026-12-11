import argparse, json, os, re, subprocess, time, resource, hashlib
from pathlib import Path
from competitor_mcp import MCP
base = Path.cwd()
specimen = Path(os.environ['SPECIMEN']).resolve()
digest = 'd8242f045ffd937600f036c6f61808019e481e4fa55a29065c2d7b8662e927fc'
assert hashlib.sha256(specimen.read_bytes()).hexdigest() == digest
p = argparse.ArgumentParser()
p.add_argument('engine')
p.add_argument('out', type=Path)
args = p.parse_args()
e = args.engine
out = args.out.resolve()
out.mkdir()
os.environ.update(BORER_NO_UPDATE_CHECK='1', XDG_CACHE_HOME=str(out / 'cache'), XDG_CONFIG_HOME=str(out / 'config'), XDG_DATA_HOME=str(out / 'data'), GHIDRA_INSTALL_DIR=os.environ.get('GHIDRA_INSTALL_DIR', ''), JAVA_HOME=os.environ.get('JAVA_HOME', ''), BENCH_MCP_ERR=str(out / 'mcp.err'))

def save(name, x):
    (out / name).write_text(json.dumps(x, indent=2) + '\n')

def size(folder):
    return sum((f.stat().st_size for f in folder.rglob('*') if f.is_file()))

def invoke(exe, *xs):
    return subprocess.check_output([exe, *map(str, xs)], text=True)

def parse(r):
    if r.get('isError'):
        raise RuntimeError(r['content'])
    return r.get('structuredContent') or r['content'][0]['text']

def rea(t, **kw):
    x = parse(m.call(t, **kw))
    x = json.loads(x) if isinstance(x, str) else x
    return x.get('normalized_result', x.get('result', x))

def bor(t, **kw):
    return parse(m.call(t, **kw))
start = time.perf_counter()
elapsed = lambda: time.perf_counter() - start
K = os.environ.get('KUNA_BIN', 'kuna')
B = os.environ.get('BORER_BIN', 'borer')
if e == 'kuna':
    inventory = invoke(K, 'functions', specimen, '--jobs', 1, '--json')
    names = json.loads(inventory)['functions']
    entry = names[0]['address_hex']
    discover = elapsed()
    first_code = invoke(K, 'decompile', specimen, entry, '--addr', '--json')
    first_bytes = invoke(K, 'read', specimen, entry, '--addr', '--bytes', 4, '--json')
    first = elapsed()
    project = out / 'project'
    native_log = invoke(K, 'decompile-project', specimen, '-o', project)
    native = elapsed()
    native_size = size(project)
    all_code = invoke(K, 'decompile-all', specimen, '--json')
    save('evidence.json', dict(inventory=json.loads(inventory), first_code=json.loads(first_code), first_bytes=json.loads(first_bytes), all_code=json.loads(all_code), native_log=native_log))
    evidence = elapsed()
elif e == 'borer':
    m = MCP(e)
    try:
        opened = bor('load_binary', path=str(specimen))
        inventory = bor('functions', limit=300)
        entries = re.findall('(?m)^(0x[0-9a-f]+) ', inventory)
        assert len(entries) == len(set(entries)) and entries
        discover = elapsed()
        entry = entries[0]
        first_code = bor('decompile', address=entry)
        first_bytes = bor('disassemble_function', address=entry, bytes=True)
        first = elapsed()
        index_log = invoke(B, 'index', specimen)
        export_log = invoke(B, 'export', specimen, '--c', out / 'retained.c', '--library')
        native = elapsed()
        native_size = (out / 'retained.c').stat().st_size + size(out / 'cache')
        ranges = bor('binary_info')
        rows = []
        for addr in entries:
            rows.append(dict(address=addr, body=bor('function', address=addr), disassembly=bor('disassemble_function', address=addr, bytes=True)))
        save('evidence.json', dict(opened=opened, inventory=inventory, ranges=ranges, first_code=first_code, first_bytes=first_bytes, index_log=index_log, export_log=export_log, rows=rows))
        evidence = elapsed()
    finally:
        m.close()
elif e == 'rea':
    m = MCP(e)
    try:
        opened = rea('open_binary', path=str(specimen), provider_id='ghidra')
        assert opened['sha256'] == digest
        inventory = rea('list_procedures', detail='complete')
        discover = elapsed()
        entry = inventory[0]['address']
        first_code = rea('procedure_pseudo_code', procedure='ram:' + entry, detail='complete')
        first_bytes = rea('read_bytes', address='ram:' + entry, length=4)
        first = elapsed()
        native_log = rea('decompile_all', output_directory=str(out / 'native'), layout='address')
        native = elapsed()
        native_size = size(out / 'native')
        ranges = rea('list_segments')
        rows = []
        for it in inventory:
            addr = 'ram:' + it['address']
            row = dict(inventory=it)
            try:
                insn = rea('read_function_instructions', procedure=addr)
                row['body'] = insn
                row['ranges'] = []
                for s in insn['procedure']['body']['ranges']:
                    x = 'ram:' + s['start']
                    row['ranges'].append(dict(bytes=rea('read_bytes', address=x, length=int(s['end'], 16) - int(s['start'], 16) + 1), offset=rea('address_to_file_offset', address=x)))
            except RuntimeError as ex:
                row['error'] = str(ex)
            rows.append(row)
        save('evidence.json', dict(opened=opened, inventory=inventory, ranges=ranges, first_code=first_code, first_bytes=first_bytes, native_log=native_log, rows=rows))
        evidence = elapsed()
    finally:
        m.close()
print(dict(engine=e, discover_s=discover, first_s=first, native_s=native, evidence_s=evidence, native_bytes=native_size, evidence_bytes=(out / 'evidence.json').stat().st_size, child_maxrss_kib=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss, process_exit_s=elapsed()), flush=True)
