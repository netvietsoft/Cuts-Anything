import hashlib, json, re, sys
from pathlib import Path
base = Path.cwd()
trial = sys.argv[1] if len(sys.argv) > 1 else 'probe'

def score_input(engine, raw):
    normalized, notes, omitted = ({}, {}, [])
    for addr, name, src in raw:
        m = re.fullmatch('\\s*(unsigned long|unsigned int|uint32_t|int|void) ' + re.escape(name) + '\\(([^\\n]*)\\)\\s*(\\{[\\s\\S]*?\\n\\})\\s*', src)
        assert m, (addr, name, src)
        result, signature, body = m.groups()
        raw_hash = hashlib.sha256(src.encode()).hexdigest()
        if name == '_start':
            notes[addr] = dict(name=name, raw_sha256=raw_hash, self_loop=bool(re.fullmatch('\\{\\s*while\\(\\s*(?:true|1)\\s*\\)\\s*\\{\\s*\\}\\s*\\}', body.replace('while (', 'while('))))
            continue
        names = ['a0', 'a1', 'a2'] if engine == 'kuna' else ['a1', 'a2', 'a3']
        aliases = ['unsigned ' + names[0], 'unsigned ' + names[1], 'volatile unsigned *' + names[2]]
        reason = ['bind inferred argument ordinals to the original 32-bit unsigned / volatile pointer ABI']
        if signature not in ('', 'void'):
            for i, p in enumerate(signature.split(',')):
                m = re.fullmatch('\\s*(int|unsigned int|unsigned long|uint64_t|uint32_t)\\s+(\\*?)' + names[i], p)
                assert m and (i == 2) == bool(m[2]), (addr, name, p)
                if m[1] in ('uint64_t', 'unsigned long') and i != 2 and re.search('\\b' + names[i] + '\\b', body):
                    body = re.sub('\\b' + names[i] + '\\b', '((uint64_t)' + names[i] + ')', body)
                    reason.append('zero-extend a 32-bit ABI argument for emitted 64-bit expressions')
                if m[1] == 'int':
                    reason.append('represent emitted int arithmetic and/or memory access with unsigned 32-bit modulo operations')
        if engine == 'borer' and '*(uint32_t*)' in body:
            body = body.replace('*(uint32_t*)', '*')
            reason.append('remove cast that would discard volatility from the unchanged 32-bit pointee')
        if result == 'void':
            assert 'return' not in body
            body = body[:-1] + '  return 0; /* harness placeholder; omitted return receives no credit */\n}'
            omitted.append(addr)
            reason.append('return absent; adapt void for the harness and score memory alone')
        source = f'unsigned candidate_{name}({', '.join(aliases)})\n{body}\n'
        normalized[addr] = source
        notes[addr] = dict(name=name, raw_sha256=raw_hash, normalized_sha256=hashlib.sha256(source.encode()).hexdigest(), adaptations=reason)
    for filename, data in [('normalized.json', normalized), ('return-omitted.json', omitted), ('adaptations.json', notes)]:
        (base / engine / filename).write_text(json.dumps(data, indent=2) + '\n')
kuna = (base / 'kuna' / trial / 'project/corpus-aarch64.elf.c').read_text()
borer = (base / 'borer' / trial / 'retained.c').read_text()
for engine, pattern, src in [('kuna', '(?m)^// Function: (\\w+) @ (0x[\\da-f]+)\\n', kuna), ('borer', '(?m)^// (\\w+) @ (0x[\\da-f]+): \\d+ instructions, \\d+ blocks\\n', borer)]:
    chunks = re.split(pattern, src)
    score_input(engine, [(addr, name, body) for name, addr, body in zip(chunks[1::3], chunks[2::3], chunks[3::3])])
rea = base / 'rea/stripped-native'
rea.mkdir(exist_ok=True)
for f in (base / 'rea' / trial / 'native/functions').glob('*.c'):
    (rea / f.name[2:]).write_text(f.read_text().split('// pseudocode: provider-specific; not original source\n', 1)[1])
