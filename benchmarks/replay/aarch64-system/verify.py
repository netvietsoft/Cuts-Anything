#!/usr/bin/env python3
"""Check cuts's IR schema 47 A64 lifts against real execution.

For every case (one or more instruction words, see CASES) this builds a small
static AArch64 Linux ELF with clang and ld.lld. Each case has several input
vectors; per vector the ELF holds a function that loads x0-x27 and q0-q31
from a data block, runs the case's words, and stores x0-x27 and q0-q31 to an
output block. `_start` calls every function and writes the output blocks to
stdout.

* native: the ELF runs under qemu-aarch64 (-cpu max); its stdout holds the
  real register state after each vector.
* model: `cuts emulate-until <elf> <function> --until <its ret>` runs cuts's
  lifted IR of the same function (the emulator evaluates IR schema 47) and
  shows the output block.

Both sides start from the same bytes, so a difference is a difference between
the model and the processor. Every word is also disassembled by llvm-objdump
(independent decoder) and printed with the result. The names of the system
registers cuts knows (src/aarch64_system_ir.rs) are compared with
llvm-objdump's names for the same encodings.

usage: verify.py WORK --cuts CUTS --qemu QEMU [--seed N] [--vectors N]
                 [--source SRC_DIR]
Writes WORK/summary.json and prints one line per case.
"""
import argparse
import json
import os
import random
import re
import subprocess
import sys

X_REGS = 28  # x0-x27 are loaded and stored; x28 holds the block address
DATA = X_REGS * 8 + 32 * 16  # 736 bytes per register block
SCRATCH = 0x400  # offset of a scratch area inside the input block (memory tests)
BLOCK = 0x800  # bytes reserved per input block (registers, then scratch)

# (name, [words], note). Words were hand-encoded; llvm-objdump's text is
# printed beside each result.
CASES = [
    # Barriers and hints: no register changes.
    ("dmb ish", [0xD5033BBF], ""),
    ("dmb ishld", [0xD50339BF], ""),
    ("dmb st", [0xD5033EBF], ""),
    ("dsb sy", [0xD5033F9F], ""),
    ("dsb nsh", [0xD503379F], ""),
    ("isb", [0xD5033FDF], ""),
    ("sb", [0xD50330FF], ""),
    ("clrex", [0xD5033F5F], ""),
    ("ssbb", [0xD503309F], ""),
    ("pssbb", [0xD503349F], ""),
    ("yield", [0xD503203F], ""),
    ("wfe", [0xD503205F], ""),
    ("sev", [0xD503209F], ""),
    ("sevl", [0xD50320BF], ""),
    ("csdb", [0xD503229F], ""),
    ("hint #0x7f", [0xD5032FFF], ""),
    # The EL0 thread register: a write read back.
    ("msr tpidr_el0; mrs tpidr_el0", [0xD51BD040, 0xD53BD041], ""),
    # Integer gaps.
    ("stlur/ldapur", [0x91100383, 0xD9008061, 0xD9408064, 0x19C08065, 0x99808066], ""),
    ("stlurh/ldapurh", [0x91100383, 0x59002062, 0x59402067], ""),
    ("ldrsb/ldrsh register offset", [0x91100383, 0xD28000A2, 0x38A26864, 0x38E26865,
                                     0x78A27866, 0x38A2C867, 0xB8A2D868], ""),
    ("stnp/ldnp", [0x91100383, 0xA8020460, 0xA8421464], ""),
    ("prfm", [0x91100383, 0xF9800060], ""),
    ("ldr literal", [0x58000044], ""),
    ("crc32b", [0x1AC24020], ""),
    ("crc32h", [0x1AC24420], ""),
    ("crc32w", [0x1AC24820], ""),
    ("crc32x", [0x9AC24C20], ""),
    ("crc32cb", [0x1AC25020], ""),
    ("crc32ch", [0x1AC25420], ""),
    ("crc32cw", [0x1AC25820], ""),
    ("crc32cx", [0x9AC25C20], ""),
    ("gmi", [0x9AC21420], ""),
    # Advanced SIMD.
    ("cmeq 16b", [0x6E218C06], ""),
    ("cmeq 4s #0", [0x4EA09806], ""),
    ("cmhi 16b", [0x6E213406], ""),
    ("cmhi 8b", [0x2E213406], ""),
    ("cmhi 2d", [0x6EE13406], ""),
    ("cmhs 16b", [0x6E213C06], ""),
    ("cmgt 16b", [0x4E213406], ""),
    ("cmge 16b", [0x4E213C06], ""),
    ("cmtst 16b", [0x4E218C06], ""),
    ("cmle 8h #0", [0x6E609806], ""),
    ("cmlt 2s #0", [0x0EA0A806], ""),
    ("cmgt 16b #0", [0x4E208806], ""),
    ("tbl 1", [0x4E010006], ""),
    ("tbl 2", [0x4E022006], ""),
    ("tbl 4", [0x4E046006], ""),
    ("tbl 8b", [0x0E010006], ""),
    ("tbx 1", [0x4E011006], ""),
    ("ext 16b #3", [0x6E011806], ""),
    ("ext 8b #5", [0x2E012806], ""),
    ("cnt 16b", [0x4E205806], ""),
    ("addv b", [0x4E31B806], ""),
    ("addv h", [0x4E71B806], ""),
    ("addv s", [0x4EB1B806], ""),
    ("uaddlv h 16b", [0x6E303806], ""),
    ("saddlv s 8h", [0x4E703806], ""),
    ("umaxv b", [0x6E30A806], ""),
    ("uminv h 4h", [0x2E71A806], ""),
    ("smaxv s", [0x4EB0A806], ""),
    ("sminv b 8b", [0x0E31A806], ""),
    ("ushr 2d #8", [0x6F780406], ""),
    ("sshr 4s #3", [0x4F3D0406], ""),
    ("sshr 2d #64", [0x4F400406], ""),
    ("usra 8h #4", [0x6F1C1406], ""),
    ("ssra 8h #6", [0x4F1A1406], ""),
    ("sri 4s #20", [0x6F2C4406], ""),
    ("sli 8h #3", [0x6F135406], ""),
    ("ushll 8h #3", [0x2F0BA406], ""),
    ("sshll2 4s #0", [0x4F10A406], ""),
    ("shll 8h", [0x2E213806], ""),
    ("shll2 4s", [0x6E613806], ""),
    ("shrn 8b #3", [0x0F0D8406], ""),
    ("shrn2 16b #5", [0x4F0B8406], ""),
    ("xtn 4h", [0x0E612806], ""),
    ("xtn2 4s", [0x4EA12806], ""),
    ("rev64 16b", [0x4E200806], ""),
    ("rev64 4s", [0x4EA00806], ""),
    ("rev32 8h", [0x6E600806], ""),
    ("rev16 16b", [0x4E201806], ""),
    ("uaddlp 8h", [0x6E202806], ""),
    ("saddlp 2s", [0x0E602806], ""),
    ("uadalp 4s", [0x6E606806], ""),
    ("sadalp 2d", [0x4EA06806], ""),
    ("zip1 16b", [0x4E013806], ""),
    ("zip2 8h", [0x4E417806], ""),
    ("uzp1 4s", [0x4E811806], ""),
    ("uzp2 2d", [0x4EC15806], ""),
    ("trn1 8b", [0x0E012806], ""),
    ("trn2 4h", [0x0E416806], ""),
    ("pmull 8h", [0x0E21E006], ""),
    ("pmull2 1q", [0x4EE1E006], ""),
    ("ushl 4s", [0x6EA14406], ""),
    ("sshl 8h", [0x4E614406], ""),
    ("sshl 2d", [0x4EE14406], ""),
    ("uaddw 8h", [0x2E211006], ""),
    ("saddw2 2d", [0x4EA11006], ""),
    ("neg 16b", [0x6E20B806], ""),
    ("abs 8h", [0x4E60B806], ""),
    ("abs 2d", [0x4EE0B806], ""),
    ("smov x b[5]", [0x4E0B2C06], ""),
    ("smov w h[3]", [0x0E0E2C06], ""),
    ("smov x s[1]", [0x4E0C2C06], ""),
    ("eor3", [0xCE010806], ""),
    ("bcax", [0xCE210806], ""),
    ("rax1", [0xCE618C06], ""),
    ("xar #13", [0xCE813406], ""),
]

EDGE64 = [0, 1, 0x7F, 0x80, 0xFF, 0x7FFF, 0x8000, 0xFFFF, 0x7FFFFFFF, 0x80000000,
          0xFFFFFFFF, 0x7FFFFFFFFFFFFFFF, 0x8000000000000000, 0xFFFFFFFFFFFFFFFF]


def inputs(rng, vector):
    """x0-x27 and v0-v31 for one input vector."""
    if vector == 0:
        xs = [EDGE64[i % len(EDGE64)] for i in range(X_REGS)]
        vs = [int.from_bytes(bytes((i * 17 + b * 29) & 0xFF for b in range(16)), "little")
              for i in range(32)]
    else:
        xs = [rng.getrandbits(64) for _ in range(X_REGS)]
        # Lane values that make compares, table indices and shifts interesting.
        vs = []
        for _ in range(32):
            raw = bytes(rng.choice([0, 1, 2, 0x0F, 0x10, 0x3F, 0x40, 0x7F, 0x80, 0xFF,
                                    rng.getrandbits(8), rng.getrandbits(8) & 0x1F])
                        for _ in range(16))
            vs.append(int.from_bytes(raw, "little"))
    return xs, vs


def block_bytes(xs, vs):
    out = b"".join(x.to_bytes(8, "little") for x in xs)
    out += b"".join(v.to_bytes(16, "little") for v in vs)
    return out.ljust(BLOCK, b"\0")


def ldr_x(rt, rn, offset):
    return 0xF9400000 | ((offset // 8) << 10) | (rn << 5) | rt


def str_x(rt, rn, offset):
    return 0xF9000000 | ((offset // 8) << 10) | (rn << 5) | rt


def ldr_q(rt, rn, offset):
    return 0x3DC00000 | ((offset // 16) << 10) | (rn << 5) | rt


def str_q(rt, rn, offset):
    return 0x3D800000 | ((offset // 16) << 10) | (rn << 5) | rt


def program(words, vectors):
    """Assembly source of one case: f_<v> functions, input and output blocks."""
    lines = [".text", ".globl _start", "_start:"]
    for v in range(vectors):
        lines.append(f"    bl f_{v}")
    lines += [
        "    mov x0, #1",
        "    adrp x1, out_0", "    add x1, x1, :lo12:out_0",
        f"    mov x2, #{vectors * DATA}",
        "    mov x8, #64", "    svc #0",
        "    mov x0, #0", "    mov x8, #93", "    svc #0",
    ]
    for v in range(vectors):
        lines += [f".p2align 4", f".globl f_{v}", f"f_{v}:",
                  f"    adrp x28, in_{v}", f"    add x28, x28, :lo12:in_{v}"]
        lines += [f"    .inst 0x{ldr_x(r, 28, r * 8):08x}" for r in range(X_REGS)]
        lines += [f"    .inst 0x{ldr_q(r, 28, X_REGS * 8 + r * 16):08x}" for r in range(32)]
        lines += [f"    .inst 0x{w:08x}" for w in words]
        lines += [f"    adrp x28, out_{v}", f"    add x28, x28, :lo12:out_{v}"]
        lines += [f"    .inst 0x{str_x(r, 28, r * 8):08x}" for r in range(X_REGS)]
        lines += [f"    .inst 0x{str_q(r, 28, X_REGS * 8 + r * 16):08x}" for r in range(32)]
        lines += [f".globl ret_{v}", f"ret_{v}:", "    ret"]
    lines.append(".data")
    lines.append(".p2align 4")
    for v in range(vectors):
        lines.append(f"in_{v}: .space {BLOCK}")
    lines.append(".p2align 4")
    for v in range(vectors):
        lines.append(f"out_{v}: .space {DATA}")
    return "\n".join(lines) + "\n"


def build(work, name, words, vectors, blocks):
    src = os.path.join(work, name + ".s")
    obj = os.path.join(work, name + ".o")
    elf = os.path.join(work, name + ".elf")
    with open(src, "w") as f:
        f.write(program(words, vectors))
    subprocess.run(["clang", "--target=aarch64-linux-gnu", "-c", src, "-o", obj], check=True)
    subprocess.run(["ld.lld", "-static", "-o", elf, obj], check=True)
    # Fill the input blocks in place: find in_0 through the symbol table.
    syms = symbols(elf)
    data = bytearray(open(elf, "rb").read())
    for v, block in enumerate(blocks):
        offset = file_offset(elf, syms[f"in_{v}"])
        data[offset:offset + BLOCK] = block
    open(elf, "wb").write(data)
    return elf, syms


def symbols(elf):
    out = subprocess.run(["llvm-nm", elf], check=True, capture_output=True, text=True).stdout
    table = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 3:
            table[parts[2]] = int(parts[0], 16)
    return table


def file_offset(elf, address):
    out = subprocess.run(["llvm-readelf", "-lW", elf], check=True, capture_output=True,
                         text=True).stdout
    for line in out.splitlines():
        parts = line.split()
        if parts and parts[0] == "LOAD":
            offset, vaddr, _, filesz = (int(p, 16) for p in parts[1:5])
            if vaddr <= address < vaddr + filesz:
                return address - vaddr + offset
    raise ValueError(f"address {address:#x} is not file-backed")


def disassemble(words):
    """llvm-mc's text of each word (one call per word, so an invalid word
    does not shift the others)."""
    out = []
    for w in words:
        blob = " ".join(f"0x{b:02x}" for b in w.to_bytes(4, "little"))
        text = subprocess.run(
            ["llvm-mc", "--disassemble", "-triple=aarch64", "-mattr=+all"],
            input=blob, capture_output=True, text=True).stdout
        lines = [l.strip() for l in text.splitlines()
                 if l.strip() and not l.strip().startswith(".")]
        out.append(re.sub(r"\s+", " ", lines[0]) if lines else "?")
    return out


def run_model(cuts, store, elf, syms, vector):
    function = f"0x{syms[f'f_{vector}']:x}"
    until = f"0x{syms[f'ret_{vector}']:x}"
    out_address = syms[f"out_{vector}"]
    reply = subprocess.run(
        [cuts, "emulate-until", "--store", store, elf, function, "--until", until,
         "--show", f"0x{out_address:x}:{DATA}", "--max-instructions", "10000"],
        capture_output=True, text=True)
    try:
        answer = json.loads(reply.stdout)
    except json.JSONDecodeError:
        return None, reply.stdout[:400] + reply.stderr[:400]
    if answer.get("stop", {}).get("reason") != "reached":
        return None, json.dumps(answer.get("stop"))[:400]
    memory = answer.get("memory") or []
    for view in memory:
        if int(view.get("address", "0"), 16) == out_address and "bytes" in view:
            return bytes.fromhex(view["bytes"]), None
    return None, "no memory view in the answer: " + json.dumps(memory)[:300]


def register_names(source):
    """(word, cuts name) for `mrs x0, <reg>` of every register in cuts's table."""
    text = open(os.path.join(source, "src", "aarch64_system_ir.rs")).read()
    body = text[text.index("fn register_name"):]
    rows = re.findall(r"\((\d), (\d), (\d+), (\d+), (\d)\) => \"([a-z0-9_]+)\"", body)
    out = []
    for op0, op1, crn, crm, op2, name in rows:
        op0, op1, crn, crm, op2 = map(int, (op0, op1, crn, crm, op2))
        word = (0xD5200000 | (op0 << 19) | (op1 << 16) | (crn << 12) | (crm << 8)
                | (op2 << 5))
        out.append((word, name))
    return out


def main():
    p = argparse.ArgumentParser()
    p.add_argument("work")
    p.add_argument("--cuts", required=True)
    p.add_argument("--qemu", required=True)
    p.add_argument("--seed", type=int, default=20261125)
    p.add_argument("--vectors", type=int, default=4)
    p.add_argument("--source", default=os.path.join(os.path.dirname(__file__), "..", "..", ".."))
    args = p.parse_args()
    os.makedirs(args.work, exist_ok=True)
    store = os.path.join(args.work, "store")
    rng = random.Random(args.seed)
    results = []
    for index, (name, words, _) in enumerate(CASES):
        blocks = [block_bytes(*inputs(rng, v)) for v in range(args.vectors)]
        elf, syms = build(args.work, f"case{index:03d}", words, args.vectors, blocks)
        native = subprocess.run([args.qemu, "-cpu", "max", elf], capture_output=True)
        row = {"case": name, "words": [f"{w:08x}" for w in words],
               "llvm": disassemble(words), "vectors": args.vectors, "agree": 0,
               "differ": [], "model_stopped": None, "native_failed": None}
        if native.returncode != 0 or len(native.stdout) != args.vectors * DATA:
            row["native_failed"] = f"exit {native.returncode}, {len(native.stdout)} bytes"
        else:
            for v in range(args.vectors):
                expected = native.stdout[v * DATA:(v + 1) * DATA]
                got, why = run_model(args.cuts, store, elf, syms, v)
                if got is None:
                    row["model_stopped"] = why
                    break
                if got == expected:
                    row["agree"] += 1
                else:
                    diffs = []
                    for r in range(X_REGS):
                        a, b = expected[r * 8:r * 8 + 8], got[r * 8:r * 8 + 8]
                        if a != b:
                            diffs.append(f"x{r} native {a[::-1].hex()} model {b[::-1].hex()}")
                    for r in range(32):
                        o = X_REGS * 8 + r * 16
                        a, b = expected[o:o + 16], got[o:o + 16]
                        if a != b:
                            diffs.append(f"v{r} native {a[::-1].hex()} model {b[::-1].hex()}")
                    row["differ"].append({"vector": v, "registers": diffs[:6]})
        status = ("NATIVE-FAILED" if row["native_failed"] else
                  "MODEL-STOPPED" if row["model_stopped"] else
                  "AGREE" if row["agree"] == args.vectors else "DIFFER")
        row["status"] = status
        results.append(row)
        print(f"{status:14} {name:32} {' | '.join(row['llvm'])}"
              + (f"  [{row['model_stopped'] or row['native_failed'] or row['differ'][:1]}]"
                 if status != "AGREE" else ""), flush=True)
    names = []
    for word, name in register_names(args.source):
        text = disassemble([word])[0]
        llvm = text.split(",", 1)[1].strip().lower() if "," in text else text
        names.append({"word": f"{word:08x}", "cuts": name, "llvm": llvm,
                      "agree": llvm == name})
    summary = {
        "seed": args.seed,
        "vectors_per_case": args.vectors,
        "cases": len(results),
        "agree": sum(r["status"] == "AGREE" for r in results),
        "differ": sum(r["status"] == "DIFFER" for r in results),
        "model_stopped": sum(r["status"] == "MODEL-STOPPED" for r in results),
        "native_failed": sum(r["status"] == "NATIVE-FAILED" for r in results),
        "register_names": len(names),
        "register_names_agree": sum(n["agree"] for n in names),
        "register_name_differences": [n for n in names if not n["agree"]],
        "results": results,
    }
    with open(os.path.join(args.work, "summary.json"), "w") as f:
        json.dump(summary, f, indent=1)
    print(json.dumps({k: v for k, v in summary.items() if k != "results"}, indent=1))
    return 0 if summary["differ"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
