from pathlib import Path
import hashlib
import json
import os
import random
import re
import struct
import subprocess

source = Path(__file__).resolve().parent
work = Path(os.environ['CUTS_BENCH_WORK']).resolve()
work.mkdir(parents=True, exist_ok=True)
binary = work / 'corpus-aarch64.elf'
qemu = os.environ.get('QEMU_AARCH64', 'qemu-aarch64')

def run(*argv):
    return subprocess.check_output(argv, cwd=work, timeout=30)

build = ['clang', '--target=aarch64-linux-gnu', '-fuse-ld=lld',
         '-fno-unwind-tables', '-fno-asynchronous-unwind-tables', '-nostdlib',
         '-no-pie', '-O2', str(source / 'fixture.c'), '-o', str(binary)]
if not binary.exists():
    run(*build)
data = binary.read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == 'd8242f045ffd937600f036c6f61808019e481e4fa55a29065c2d7b8662e927fc'

def image_metadata(image):
    assert image[:8] == b'\x7fELF\x02\x01\x01\x00'
    assert struct.unpack_from('<HH', image, 16) == (2, 183)
    entry, phoff = struct.unpack_from('<QQ', image, 24)
    entsize, count = struct.unpack_from('<HH', image, 54)
    segments = []
    for i in range(count):
        ptype, flags, offset, addr, _, size, memsz, _ = struct.unpack_from('<IIQQQQQQ', image, phoff + i * entsize)
        if ptype == 1 and flags & 1:
            assert size == memsz and size > 0
            segments.append((addr, offset, size))
    assert len(segments) == 1
    return entry, segments[0]


def symbols(text):
    for addr, size, name in re.findall(r'^ *\d+: ([0-9a-f]+) +(\d+) +FUNC +GLOBAL +DEFAULT +\d+ +(\w+)$', text, re.M):
        yield int(addr, 16), int(size), name


entry, (start, file_start, exec_size) = image_metadata(data)
dis = run('llvm-objdump', '-d', str(binary)).decode()
(work / 'llvm-objdump.txt').write_text(dis)
elf = run('readelf', '-W', '-l', '-S', '-s', str(binary)).decode()
(work / 'readelf.txt').write_text(elf)
instructions = {}
for addr, word, mnemonic, operands in re.findall(r'^ *([0-9a-f]+): ([0-9a-f]{8})\s+([a-z][a-z0-9.]*)([^\n]*)$', dis, re.M):
    addr = int(addr, 16)
    offset = file_start + addr - start
    raw = data[offset:offset + 4]
    assert int.from_bytes(raw, 'little') == int(word, 16) and addr not in instructions
    instructions[addr] = dict(address=hex(addr), file_offset=offset, size=4, bytes=raw.hex(), mnemonic=mnemonic, operands=operands.strip())
assert sorted(instructions) == list(range(start, start + exec_size, 4))
routines = {}
names = {}
assembly = ['.text', '.p2align 2']
for addr, size, name in sorted(symbols(elf)):
    offset = file_start + addr - start
    assert size > 0 and size % 4 == 0
    names[name] = hex(addr)
    routines[hex(addr)] = dict(name=name, address=hex(addr), file_offset=offset, size=size, instructions=[instructions[i] for i in range(addr, addr + size, 4)], vectors=[])
    sym = 'original_' + name
    assembly.extend([f'.global {sym}', f'.type {sym}, %function', sym + ':', f'.incbin "{binary}", {offset}, {size}', f'.size {sym}, .-{sym}'])
assert len(names) == len(routines) == 97
assert sorted(int(i['address'], 16) for r in routines.values() for i in r['instructions']) == sorted(instructions)
assert entry == start == int(names['_start'], 16)
loop = routines[names['_start']]
assert loop['size'] == 4 and loop['instructions'][0]['bytes'] == '00000014' and loop['instructions'][0]['mnemonic'] == 'b'
loop['self_loop'] = dict(source=loop['address'], target=loop['address'], successors=[loop['address']])
assert all(r['instructions'][-1]['bytes'] == 'c0035fd6' for r in routines.values() if r is not loop)
(work / 'original.S').write_text('\n'.join(assembly) + '\n')

mask = (1 << 32) - 1
rng = random.Random(20261119)
cases = []
for r in routines.values():
    name = r['name']
    if r is loop:
        continue
    kind, index = re.fullmatch(r'bench_([a-z]+)_(\d\d)', name).groups()
    idx = int(index)
    k = 39 + 2 * idx
    inputs = [(0, 0, 0), (1, mask, mask), (mask, 1, 1), (0x80000000, 0xaaaaaaaa, 0x55555555),
              (0x7fffffff, 0x55555555, 0x80000000), (mask - k + 1, 42, mask - k + 1),
              (k - 1, 0x12345678, 0xffffffff), (k, 0xdeadbeef, 0x12345678), (k + 1, 42, 0xdeadbeef)]
    inputs += [tuple(rng.getrandbits(32) for _ in range(3)) for _ in range(32)]
    for x, y, p in inputs:
        ret = {'constant': k, 'add': x + k, 'xor': x ^ k, 'multiply': x * (2053 + 2 * idx),
               'shift': x >> idx, 'choose': y if x < k else x, 'load': p + k, 'store': x}[kind]
        mem = x + k if kind == 'store' else p
        v = dict(x=x, y=y, initial_memory=p, returned=ret & mask, final_memory=mem & mask)
        r['vectors'].append(v)
        cases.append((name, v))


def make_driver(prefix, subset=None):
    selected = (set(names) if subset is None else set(subset)) - {'_start'}
    vectors = [(name, v) for name, v in cases if name in selected]
    lines = ['typedef unsigned int u32;', 'typedef unsigned long u64;', 'typedef u32 (*fn)(u32,u32,volatile u32 *);']
    lines += [f'extern u32 {prefix}{n}(u32,u32,volatile u32 *);' for n in sorted(selected)]
    lines += ['struct input {fn call; u32 x,y,p;};', 'struct output {u32 ret,p,head,tail;};',
              'static const struct input entries[] = {']
    lines += [f"{{{prefix}{n}, {v['x']}u, {v['y']}u, {v['initial_memory']}u}}," for n, v in vectors]
    lines += ['};',
              'static struct output outputs[sizeof(entries) / sizeof(entries[0])];',
              '__attribute__((noreturn)) void entrypoint(void) {',
              '  for (u64 i = 0; i < sizeof(entries) / sizeof(entries[0]); ++i) {',
              '    volatile u32 guarded[3] = {0x13579bdfu, entries[i].p, 0x2468ace0u};',
              '    outputs[i].ret = entries[i].call(entries[i].x, entries[i].y, &guarded[1]);',
              '    outputs[i].p = guarded[1];',
              '    outputs[i].head = guarded[0];',
              '    outputs[i].tail = guarded[2];',
              '  }',
              '  register u64 n __asm__("x8") = 64;',
              '  register u64 fd __asm__("x0") = 1;',
              '  register const void *p __asm__("x1") = outputs;',
              '  register u64 size __asm__("x2") = sizeof(outputs);',
              '  __asm__ volatile("svc #0" : "+r"(fd) : "r"(n), "r"(p), "r"(size) : "memory");',
              '  n = 93;',
              '  fd = (fd == size) ? 0 : 1;',
              '  __asm__ volatile("svc #0" : : "r"(n), "r"(fd) : "memory");',
              '  __builtin_unreachable();',
              '}']
    return '\n'.join(lines) + '\n', vectors


def verify(output, vectors):
    matches = {}
    assert len(output) == 16 * len(vectors), (len(output), len(vectors))
    for (name, exp), (r, p, h, t) in zip(vectors, struct.iter_unpack('<IIII', output), strict=True):
        match = matches.setdefault(name, dict(passed=0, passed_return=0, passed_memory=0, failures=[]))
        match['passed_return'] += r == exp['returned']
        match['passed_memory'] += (p, h, t) == (exp['final_memory'], 0x13579bdf, 0x2468ace0)
        if (r, p, h, t) == (exp['returned'], exp['final_memory'], 0x13579bdf, 0x2468ace0):
            match['passed'] += 1
        else:
            match['failures'].append(dict(expected=exp, returned=r, final_memory=p, head=h, tail=t))
    return matches


flags = ['clang', '--target=aarch64-linux-gnu', '-fuse-ld=lld', '-nostdlib', '-static', '-fno-builtin',
         '-fno-stack-protector', '-Wall', '-Wextra', '-Wl,-e,entrypoint']
driver, vectors = make_driver('original_')
(work / 'original-driver.c').write_text(driver)
cmd = [*flags, '-O2', 'original.S', 'original-driver.c', '-o', 'original-wrapper.elf']
run(*cmd)
wrapper = (work / 'original-wrapper.elf').read_bytes()
_, (wrapped, wrapped_offset, wrapped_size) = image_metadata(wrapper)
verified = set()
for addr, size, sym in symbols(run('readelf', '-W', '-s', 'original-wrapper.elf').decode()):
    if not sym.startswith('original_'):
        continue
    name = sym.removeprefix('original_')
    r = routines[names[name]]
    assert r['size'] == size and wrapped <= addr and addr + size <= wrapped + wrapped_size
    f = r['file_offset']
    o = wrapped_offset + addr - wrapped
    assert wrapper[o:o+size] == data[f:f+size]
    verified.add(name)
assert verified == set(names)
output = run(qemu, 'original-wrapper.elf')
(work / 'original-output.bin').write_bytes(output)
results = verify(output, vectors)
assert len(results) == 96 and all(r['passed'] == 41 and not r['failures'] for r in results.values()), results
report = dict(sha256=digest, input_bytes=len(data), executable_segments=[dict(address=hex(start), file_offset=file_start, size=exec_size)],
              entry=hex(entry), executable_instruction_count=len(instructions), executable_padding_bytes=0,
              routine_count=97, return_routine_count=96, vectors_per_return_routine=41, behavior_vectors=len(vectors),
              build_recipe=build, compiled_file_sha256=digest, wrapper_recipe=cmd, wrapper_sha256=hashlib.sha256(wrapper).hexdigest(),
              verified_wrapper_routine_count=len(verified), qemu=run(qemu,'--version').decode().splitlines()[0],
              clang=run('clang','--version').decode().splitlines()[0],
              behavior_output_sha256=hashlib.sha256(output).hexdigest(), routines=routines)
(work / 'oracle.json').write_text(json.dumps(report, indent=2) + '\n')
if __name__ == '__main__':
    print(json.dumps({k: v for k, v in report.items() if k != 'routines'}, indent=2))

