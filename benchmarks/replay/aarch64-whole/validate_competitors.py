import json, re, hashlib, os, sys
from pathlib import Path
base = Path.cwd()
oracle = json.loads(Path(os.environ['ORACLE']).read_text())
routines = oracle['routines']
trial = sys.argv[1] if len(sys.argv) > 1 else 'probe'
results = {}
for engine in ('kuna', 'borer', 'rea'):
    root = base / engine / trial
    instructions_tuples = []
    code_tuples = []
    ev = json.loads((root / 'evidence.json').read_text())
    if engine == 'kuna':
        native = root / 'project'
        assembly = (native / 'corpus-aarch64.elf.asm').read_text()
        chunks = re.split('(?m)^(\\w+):\\s+; (0x[0-9a-f]+)\\n', assembly)
        asm = dict(zip(chunks[2::3], chunks[3::3]))
        inv = {r['address_hex']: r for r in ev['inventory']['functions']}
        all_code = {r['address_hex']: r for r in ev['all_code']['functions']}
        segment = ev['first_bytes']['provenance'][0]['segment']
        region = (int(segment['start_hex'], 16), segment['file_offset'], segment['file_size'])
        assert segment['permissions'] == 'r-x'
        assert set(inv) == set(all_code) == set(routines) and set(inv) <= set(asm)
        start = ev['first_code']['functions'][0]
        assert (start['name'], start['address_hex'], start['size']) == ('_start', '0x2101c4', 4)
        assert re.search('while\\(\\s*true\\s*\\)', start['code'])
        assert (ev['first_bytes']['hex'], ev['first_bytes']['provenance'][0]['file_offset']) == ('00000014', 452)
        assert set(re.findall('(?m)^// Function: \\w+ @ (0x[0-9a-f]+)$', (native / 'corpus-aarch64.elf.c').read_text())) == set(inv)
    elif engine == 'borer':
        rows = {r['address']: r for r in ev['rows']}
        start, size, fileoff, filesize = [int(x, 16) for x in re.search('(?m)^\\s+\\.text\\s+(0x[\\da-f]+)\\s+(0x[\\da-f]+)\\s+(0x[\\da-f]+)\\s+(0x[\\da-f]+)\\s+r-x', ev['ranges']).groups()]
        assert filesize == size
        region = (start, fileoff, filesize)
        assert set(rows) == set(routines)
        assert {l.split()[6] for l in ev['inventory'].splitlines() if l.startswith('0x')} == {'sym'}
        assert re.search('// _start @ 0x2101c4:[\\s\\S]*while \\(1\\) \\{\\s*\\}', ev['first_code'])
        assert re.search('(?m)^0x2101c4\\s+00 00 00 14\\s+b 0x2101c4', ev['first_bytes'])
        borer_code = {a: b.strip() for a, b in zip(*(lambda chunks: (chunks[1::2], chunks[2::2]))(re.split('(?m)^// \\w+ @ (0x[\\da-f]+): \\d+ instructions, \\d+ blocks\\n', (root / 'retained.c').read_text())))}
        assert set(re.findall('(?m)^// \\w+ @ (0x[0-9a-f]+): \\d+ instructions, \\d+ blocks$', (root / 'retained.c').read_text())) == set(rows)
    else:
        native = root / 'native'
        rows = {r['inventory']['address']: r for r in ev['rows']}
        idx = json.loads((native / 'decompile-index.json').read_text())
        assert ev['inventory'][0]['address'] == '0x2101c4' and ev['inventory'][0]['value'] == '_start'
        assert re.search('void _start\\(void\\)[\\s\\S]*while\\( true \\)', ev['first_code'])
        assert ev['first_bytes']['complete'] and ev['first_bytes']['bytes_hex'] == '00000014'
        idx_by_addr = {r['address']: r for r in idx['functions']}
        assert idx['target_sha256'] == oracle['sha256']
        assert set((r['address'] for r in idx['functions'])) == set(rows) == set(routines)
        for r in idx['functions']:
            assert r['status'] == 'written' and hashlib.sha256((native / r['relative_path']).read_bytes()).hexdigest() == r['sha256']
        assert {r['inventory']['symbol']['source'] for r in rows.values()} == {'imported'}
        assert sum((seg['executable'] for seg in ev['ranges'])) == 1
        seg = next((seg for seg in ev['ranges'] if seg['executable']))
        region = (int(seg['start'], 16), rows[seg['start']]['ranges'][0]['offset']['file_offset'], int(seg['end'], 16) - int(seg['start'], 16))
    assert list(region) == [int(oracle['executable_segments'][0]['address'], 16), oracle['executable_segments'][0]['file_offset'], oracle['executable_segments'][0]['size']]
    for addr, ref in routines.items():
        if engine == 'kuna':
            length = inv[addr]['size']
            assert all_code[addr]['error'] is None and all_code[addr]['code']
            instructions = [(int(a, 16), b.replace(' ', '')) for a, b in re.findall('(?m)^\\s*([0-9a-f]+): ((?:[0-9a-f]{2} ){4})', asm[addr])]
            offset = region[1] + int(addr, 16) - region[0]
        elif engine == 'borer':
            h = re.search('(?m)^range:\\s+(0x[\\da-f]+)\\.\\.(0x[\\da-f]+) \\((\\d+) bytes\\)', rows[addr]['body'])
            length = int(h[3])
            assert h[1] == addr
            assert int(h[2], 16) - int(addr, 16) == length
            instructions = [(int(a, 16), b.replace(' ', '')) for a, b in re.findall('(?m)^(0x[\\da-f]+)  ((?:[0-9a-f]{2} ){4})', rows[addr]['disassembly'])]
            offset = region[1] + int(addr, 16) - region[0]
        else:
            r = rows[addr]
            assert 'error' not in r
            length = r['body']['procedure']['body']['total_bytes']
            assert len(r['ranges']) == 1
            b = r['ranges'][0]['bytes']
            assert b['complete'] and b['address'] == addr
            instructions = [(int(line.split(':', 1)[0], 16), b['bytes_hex'][i * 8:i * 8 + 8]) for i, line in enumerate(r['body']['instructions'])]
            offset = r['ranges'][0]['offset']['file_offset']
        assert length == ref['size'] and offset == ref['file_offset'], (engine, addr, length, offset, ref)
        if engine == 'kuna':
            code = all_code[addr]['code']
        elif engine == 'borer':
            code = borer_code[addr]
        else:
            code = (native / idx_by_addr[addr]['relative_path']).read_text().split('// pseudocode: provider-specific; not original source\n', 1)[1].strip()
        code_tuples.append([addr, code])
        for i, (a, b) in enumerate(instructions):
            instructions_tuples.append([hex(a), offset + i * 4, 4, b])
        assert instructions == [(int(i['address'], 16), i['bytes']) for i in ref['instructions']], (engine, addr, instructions, ref)
    canonical = lambda items: hashlib.sha256(json.dumps(sorted(items, key=lambda item: int(item[0], 16)), separators=(',', ':')).encode()).hexdigest()
    instructions_sha = canonical(instructions_tuples)
    assert instructions_sha == '0ad7a5e7b5a320881872814b039aea50f340b9a47d42a7e7fd31e562bb2366fa'
    results[engine] = dict(exact_bodies=97, exact_instruction_addresses_and_bytes=252, exact_file_offsets=True, exact_executable_bytes=1008, first_answer_verified=True, first_answer_address='0x2101c4', first_answer_name='_start', first_answer_bytes='00000014', instruction_tuple_sha256=instructions_sha, candidate_code_sha256=canonical(code_tuples))
print(json.dumps(results, indent=2))
