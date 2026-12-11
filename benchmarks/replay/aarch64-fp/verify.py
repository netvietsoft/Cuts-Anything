#!/usr/bin/env python3
"""Replay saved AArch64 scalar floating-point lifts against original machine bytes."""

import argparse
import json
import re
import shutil
import struct
import subprocess
from pathlib import Path

from capture_signaling import capture_signaling
from ir_replay import load_replay, source_address


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path, help="Saved Apple libm graph, IR and SSA capture JSON")
    parser.add_argument("output", type=Path, help="Directory for the generated fixtures and ELF programs")
    parser.add_argument("--engine", required=True, help="Path to the current cuts CLI")
    parser.add_argument("--qemu", default="qemu-aarch64", help="AArch64 QEMU user emulator")
    parser.add_argument("--clang", default="clang-18", help="Clang assembler driver")
    parser.add_argument("--lld", default="ld.lld-18", help="LLD linker")
    parser.add_argument("--objdump", default="llvm-objdump-18", help="LLVM disassembler")
    args = parser.parse_args()
    binaries = {}
    for name in ("engine", "qemu", "clang", "lld", "objdump"):
        resolved = shutil.which(getattr(args, name))
        if not resolved:
            parser.error(f"--{name} executable not found: {getattr(args, name)}")
        binaries[name] = str(Path(resolved).absolute())
    if not args.capture.is_file():
        parser.error(f"capture JSON not found: {args.capture}")

    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=True)
    engine, qemu, clang, lld, objdump = (binaries[name] for name in ("engine", "qemu", "clang", "lld", "objdump"))
    for binary in (engine, qemu, clang, lld, objdump):
        version = subprocess.check_output([binary, "--version"], text=True).splitlines()[0]
        print(version)

    def assemble(source, executable):
        subprocess.run(
            [clang, "--target=aarch64-linux-gnu", "-march=armv8.3-a", f"--ld-path={lld}",
             "-nostdlib", "-static", "-o", executable, source],
            check=True,
        )

    captures = json.loads(args.capture.read_text())
    signaling = capture_signaling(root, engine, objdump, assemble)
    replay(captures, signaling, root, assemble, objdump, qemu)


def replay(captures, signaling, root, assemble, objdump, qemu):
    regenerated, unique_words = load_replay([*captures, *signaling])
    records = {}
    for function in captures:
        for block in function['blocks']:
            for instruction in block['instructions']:
                records[source_address(instruction['address'])] = instruction

    synth = {}
    for function in signaling:
        for block in function['blocks']:
            for instruction in block['instructions']:
                if instruction['text'].startswith('fcmpe'):
                    synth[instruction['text']] = {**instruction,'address': hex(instruction['address'])}

    def source_word(instruction):
        word = int.from_bytes(bytes.fromhex(instruction["bytes"]), "little")
        return f".inst 0x{word:08x}"


    def double(value):
        return int.from_bytes(struct.pack('<d', value), 'little')

    def single(value):
        return int.from_bytes(struct.pack('<f', value), 'little')

    # Initial registers, result extraction, expected 64-bit result, expected NZCV, expected FPSR, FPCR.
    cases = []
    def add(label, offset, inputs, output, expected, nzcv=0, fpsr=0, fpcr=0):
        address = 0xfffffe0007f98000 + offset
        cases.append((label, records[address], inputs, output, expected, nzcv << 28, fpsr, fpcr))

    add('add_d',0x204,{'d0':double(1.5),'d1':double(2.25)},'d2',double(3.75))
    add('add_s',0x3868,{'s1':single(1.25)},'s1',single(2.5))
    add('sub_d',0x208,{'d2':double(1.5),'d1':double(2.25)},'d1',double(-0.75))
    add('sub_s',0xdc0,{'s2':single(1.5),'s0':single(2.25)},'s0',single(-0.75))
    add('mul_d',0x234,{'d1':double(1.5),'d0':double(-2.0)},'d0',double(-3))
    add('mul_s',0x260,{'s0':single(-1.5)},'s0',single(2.25))
    add('div_d',0x1974,{'d0':double(1),'d1':double(-0.0)},'d0',double(float('-inf')),fpsr=2)
    add('div_s',0x17a4,{'s1':single(1),'s0':single(3)},'s0',0x3eaaaaab,fpsr=0x10)
    add('div_s_round_zero',0x17a4,{'s1':single(1),'s0':single(3)},'s0',0x3eaaaaaa,fpsr=0x10,fpcr=3<<22)
    add('add_d_fz',0x204,{'d0':1,'d1':0},'d2',0,fpsr=0x80,fpcr=1<<24)
    add('add_d_dn',0x204,{'d0':0xfff8000000000042,'d1':double(1)},'d2',0x7ff8000000000000,fpcr=1<<25)
    add('mad_d_fused',0x1c4,{'d0':double(1+2**-27),'d1':double(1-2**-27),'d2':double(-1)},'d0',double(-2**-54))
    add('mad_s_fused',0x1d4,{'s0':single(1+2**-13),'s1':single(1-2**-13),'s2':single(-1)},'s0',single(-2**-26))
    add('msub_d_fused',0x374,{'d0':double(1+2**-27),'d3':double(1-2**-27),'d1':double(1)},'d1',double(2**-54))
    add('msub_s',0x27f0,{'s0':single(2),'s1':single(3)},'s0',single(-4))
    add('nmsub_d',0x2c4,{'d3':double(2),'d0':double(3),'d1':double(1)},'d0',double(5))
    add('abs_s',0xccc,{'s0':0x80000000},'s0',0)
    add('abs_d',0x29f0,{'d0':0xfff8000000000123},'d1',0x7ff8000000000123)
    add('neg_s',0x1010,{'s0':0x7f800123},'s1',0xff800123)
    for label, val, bits, flags in [('lt',-1,8,0),('eq',-0.0,6,0),('gt',1,2,0),('qnan',float('nan'),3,0),('snan',None,3,1)]:
        add('cmp_s_0_'+label,0x248,{'s0':single(val) if val is not None else 0x7f800123},'xzr',0,bits,flags)
        add('cmp_d_0_'+label,0x420,{'d0':double(val) if val is not None else 0x7ff0000000000123},'xzr',0,bits,flags)
    add('cmp_s_reg',0x19c,{'s0':single(2)},'xzr',0,6)
    add('cmp_d_reg',0x2a00,{'d1':double(-1),'d2':double(2)},'xzr',0,8)
    add('mov_w_s',0x1ec,{'x0':0xffffffffffffffff,'s0':0xff800042},'x0',0xff800042)
    add('mov_x_d',0x20c,{'d2':0xfff0000000042424},'x1',0xfff0000000042424)
    add('mov_d_x',0x230,{'x1':0xfff0000000042424},'d3',0xfff0000000042424)
    add('mov_s_w',0x25c,{'x1':0xffffffffff800042},'s0',0xff800042)
    add('mov_d_imm',0x3e8,{},'d1',double(1))
    add('mov_s_imm',0x159c,{},'s2',single(1))
    add('mov_s_s',0x17b0,{'s1':0xff800042},'s0',0xff800042)
    add('mov_d_zr',0x1970,{'d1':double(1)},'d1',0)
    add('mov_s_zr',0x22d4,{'s1':single(1)},'s1',0)
    add('mov_d_d',0x30d8,{'d0':0xfff0000000042424},'d7',0xfff0000000042424)

    add('whole_mad_d',0x1c4,{'d0':double(1+2**-27),'d1':double(1-2**-27),'d2':double(-1)},'d0',double(-2**-54))
    add('whole_mad_s',0x1d4,{'s0':single(1+2**-13),'s1':single(1-2**-13),'s2':single(-1)},'s0',single(-2**-26))
    add('whole_sqrt_d',0x3704,{'d0':double(4)},'d0',double(2))
    add('whole_sqrt_s',0x36f4,{'s0':single(-0.0)},'s0',single(-0.0))

    add('convert_s_d',0x1fc,{'s0':single(-0.0)},'d0',double(-0.0))
    add('convert_d_s',0x23c,{'d0':double(1+2**-24)},'s0',single(1),fpsr=0x10)
    add('select_d_true',0x2fa8,{'d17':double(-0.0),'d0':double(4)},'d1',double(-0.0),nzcv=8)
    add('select_d_false',0x2fa8,{'d17':double(-0.0),'d0':double(4)},'d1',double(4))
    add('div_preserve_fpsr',0x17a4,{'s1':single(1),'s0':single(3)},'s0',0x3eaaaaab,fpsr=0x11)

    cases.append(('signaling_reg_qnan', synth['fcmpe d0, d1'], {'d0':0x7ff8000000000042,'d1':double(1)}, 'xzr', 0, 0x30000000, 1, 0))
    cases.append(('signaling_zero_qnan', synth['fcmpe s0, #0.0'], {'s0':0x7fc00042}, 'xzr', 0, 0x30000000, 1, 0))

    program = ['.text','.globl _start','_start:']
    functions = []
    for label, instruction, inputs, output, expected, nzcv, fpsr, fpcr in cases:
        status_in = 1 if label == 'div_preserve_fpsr' else 0
        flags_in = nzcv if label.startswith('select_d') else 0
        program += [f'ldr x8, ={fpcr:#x}','msr fpcr, x8',
                    f'ldr x8, ={status_in:#x}','msr fpsr, x8',
                    f'ldr x8, ={flags_in:#x}','msr nzcv, x8']
        for register, value in inputs.items():
            if register[0] == 'x':
                program += [f'ldr {register}, ={value:#x}']
            else:
                program += [f'ldr x8, ={value:#x}',f'fmov {register}, '+('w8' if register[0] == 's' else 'x8')]
        is_vector = output[0] in 'sd'
        if is_vector:
            program += ['mov x8, #0x5123', f'ins v{output[1:]}.d[1], x8']
        program += [f'bl test_{label}']
        program += [f'fmov x9, d{output[1:]}' if is_vector else f'mov x9, {output}']
        program += [f'umov x12, v{output[1:]}.d[1]' if is_vector else 'mov x12, xzr']
        program += ['mrs x10, nzcv','mrs x11, fpsr','stp x9, x10, [sp, #-32]!','stp x11, x12, [sp, #16]',
                    'mov x0, #1', 'mov x1, sp','mov x2, #32','mov x8, #64','svc #0','add sp, sp, #32']
        if label.startswith('whole_'):
            address = source_address(instruction['address'])
            body = [records[i] for i in range(address-4,address+8,4)]
            functions += [
                f'test_{label}:',
                *[source_word(i) for i in body],
                f'check_{label}:',
                source_word(body[0]),
                regenerated[address],
                source_word(body[2]),
            ]
            continue
        functions += [f'test_{label}:', source_word(instruction),
                      'ret', f'check_{label}:',
                      regenerated[source_address(instruction['address'])], 'ret']
    for word, asm in unique_words.items():
        functions += [f'check_word_{word}:', asm]
    program += ['mov x0, #0','mov x8, #93','svc #0','.ltorg',*functions]
    (root/'oracle.s').write_text('\n'.join(program)+'\n')
    assemble(root/'oracle.s', root/'oracle')
    disassembly = subprocess.check_output([objdump,'-d',root/'oracle'],text=True)
    decoded = {name: re.findall(r'^ *[0-9a-f]+:\s+([0-9a-f]{8})', body, re.MULTILINE)
               for name, body in re.findall(r'<((?:test|check)_\w+)>:\n((?: *[0-9a-f]+:\s+[0-9a-f]{8}[^\n]*\n)+)',disassembly)}
    def execute(executable):
        return subprocess.check_output([qemu,'-cpu','max',executable])

    out = execute(root/'oracle')
    assert len(out) == 32 * len(cases)
    def word_bytes(words):
        return ''.join(int(word,16).to_bytes(4,'little').hex() for word in words)
    for word, asm in unique_words.items():
        assert word_bytes(decoded[f'check_word_{word}']) == word, (word, asm, decoded[f'check_word_{word}'])
    alternate = [re.sub(r'bl test_(\w+)',r'bl check_\1',line) for line in program]
    (root/'oracle_replay.s').write_text('\n'.join(alternate)+'\n')
    assemble(root/'oracle_replay.s', root/'oracle_replay')
    assert execute(root/'oracle_replay') == out, 'QEMU records differ between original and replay'
    print(f'Assembled {len(unique_words)} distinct IR instruction words and independently replayed {len(cases)} cases')
    for case, actual in zip(cases,struct.iter_unpack('<QQQQ',out)):
        label, instruction, inputs, output, expected, nzcv, fpsr, fpcr = case
        equivalent = word_bytes(decoded[f'check_{label}'])
        embedded = word_bytes(decoded[f'test_{label}'])
        if label.startswith('whole_'):
            address = source_address(instruction['address'])
            expected_bytes = ''.join(records[i]['bytes'] for i in range(address-4,address+8,4))
        else:
            expected_bytes = instruction['bytes'] + 'c0035fd6'
        assert embedded == equivalent == expected_bytes, (label, embedded,equivalent,instruction)
        assert actual == (expected, nzcv, fpsr, 0), (label, tuple(map(hex,actual)),tuple(map(hex,(expected,nzcv,fpsr,0))))
        print(label, instruction['address'], instruction['bytes'], instruction['text'], *map(hex,actual))
    print(f'{len(cases)} cases passed with independently assembled byte matches')



if __name__ == "__main__":
    main()
