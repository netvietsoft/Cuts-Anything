import argparse
import hashlib
import json
from pathlib import Path
import re

from oracle import routines

p = argparse.ArgumentParser()
p.add_argument('export', type=Path)
p.add_argument('output', type=Path)
args = p.parse_args()
args.output.mkdir(exist_ok=True, parents=True)

normalized, notes, omitted = {}, {}, []
params = ('unsigned param_1', 'unsigned param_2', 'volatile unsigned *param_3')
allowed_types = {'undefined8', 'int', 'uint', 'ulong', 'void'}
for addr, routine in routines.items():
    path = args.export / (addr[2:] + '.c')
    if not path.is_file():
        continue
    src = path.read_text()
    name = routine['name']
    raw_digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if name == '_start':
        structural_match = bool(re.fullmatch(r'\s*void _start\(void\)\s*\{\s*do\s*\{\s*/\*[^*]*\*/\s*\}\s*while\(\s*true\s*\);\s*\}\s*', src))
        notes[addr] = dict(name=name, raw_sha256=raw_digest, self_loop=structural_match)
        continue
    matched = re.fullmatch(r'\s*(\w+) ' + re.escape(name) + r'\(([^\n]*)\)\s*(\{[\s\S]*\})\s*', src)
    if not matched:
        notes[addr] = dict(name=name, raw_sha256=raw_digest, rejected='unrecognized function declaration')
        continue
    return_type, signature, body = matched.groups()
    assert return_type in allowed_types
    if signature != 'void':
        for i, param in enumerate(signature.split(','), 1):
            match = re.fullmatch(r'\s*(undefined8|int|uint|ulong)\s+(\*?)param_' + str(i), param)
            assert match and (bool(match[2]) == (i == 3)), (name, param)
    reason = ['bind ordinal inferred parameters to original integer/volatile-pointer ABI, keeping expressions and branches']
    if return_type == 'int' or re.search(r'\bint\b', signature):
        reason.append('reinterpret the signed int arithmetic and indirect cell as unsigned 32-bit modulo bit-vector operations')
    if 'ulong' in signature:
        # Keep original ulong for effective expression semantics; its incoming w0 value is zero-extended.
        body = re.sub(r'\bparam_1\b', '(uint64_t)param_1', body)
        reason.append('zero-extend incoming w0 to preserve the ulong expression')
    if return_type == 'void':
        assert len(re.findall(r'\breturn;', body)) == 1
        body = re.sub(r'\breturn;', 'return 0; /* harness placeholder; omitted return receives no credit */', body)
        omitted.append(addr)
        reason.append('return absent in output; adapt void for the harness while scoring memory alone')
    proto = f'unsigned candidate_{name}({", ".join(params)})'
    normalized[addr] = proto + '\n' + body + '\n'
    notes[addr] = dict(name=name, raw_sha256=raw_digest, normalized_sha256=hashlib.sha256(normalized[addr].encode()).hexdigest(), adaptations=reason)
for filename, result in [('normalized.json',normalized), ('return-omitted.json',omitted), ('adaptations.json',notes)]:
    (args.output / filename).write_text(json.dumps(result, indent=2) + '\n')
print(f'Normalized {len(normalized)} routines, with {len(omitted)} omitted returns')

