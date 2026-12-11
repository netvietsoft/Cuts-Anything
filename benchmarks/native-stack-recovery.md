# Native stack access correctness gate

Two static ELF fixtures test whether stack-access evidence can recover displacements relative to the stack pointer at function entry. LLVM objdump provides the instruction boundaries and bytes. The assembly supplies the displacement oracle. Clang also compiles a C function with a volatile two-word local array into each ELF. The verification reads the persisted IR, SSA and pseudocode through their normal CLI pagination.

| Function | x86-64 entry | AArch64 entry | Expected behavior |
| --- | --- | --- | --- |
| `frame` | `0x201201` | `0x2101f8` | Normalize accesses through the adjusted SP, frame pointer and a copied frame pointer. The AArch64 pair lanes occupy offsets −24 and −16. |
| `dynamic` | `0x20121d` | `0x210218` | Leave a load based on a runtime SP adjustment unclassified. |
| `agree` | `0x201229` | `0x210228` | Classify the joined load at −8 because both paths give it the same entry-relative base. |
| `disagree` | `0x20123a` | `0x210240` | Leave the joined load unclassified because its two incoming bases differ by eight bytes. |
| `frame_c` | `0x201250` | `0x210258` | Check Clang output including x86-64 saved-frame-pointer transfers and an AArch64 post-indexed load. |

Clang, LLD and LLVM objdump 18.1.3 ran in x86-64 WSL2. The x86-64 and AArch64 ELF SHA-256 digests were `0e1ec4df8797afa13fba27c78f959ce67a69145adf57754dd43244fb774e757f` and `ac2be256eea8458c0569880b2603806f74dcbd60372568e64bca53eb7c21a9c9`. The baseline executable SHA-256 was `4b4a6b830ed35ffb23432bc3b809477cc87f4fd2a96c2c0ab9d0816e5d4966d5`.

The baseline used renderer schema 7. The candidate used schema 8 and had executable SHA-256 `3fdb577046960d273958377d03256c8e209f588a811fac6bea0e37ae380c6010`. Both returned identical IR and SSA document digests, paged pseudocode text and byte provenance for all 65 instructions across ten functions. Repeating each pinned request returned the same artifact and coverage within its renderer version. Nine functions reported complete coverage. The AArch64 runtime stack adjustment reported partial coverage with two opaque instructions.

The candidate recovered 20 reads and writes with the expected widths and entry-relative displacements. Each base definition references an entry in the saved SSA document. The x86-64 assembly and C frames yielded three and six accesses. The AArch64 assembly and C frames yielded five and four. Each agreeing join added one access. The dynamic and disagreeing cases had zero classified accesses. The x86-64 compiler-generated instruction with a memory operand and flags update contributed one read.

REA 6.5.0 with Ghidra 12.1.4 reported the same 31 instruction starts as LLVM for the four `frame` and `frame_c` functions. Ghidra's x86-64 assembly frame decompiled to a return of the input. The AArch64 assembly frame decompiled to a two-lane result assembled from both inputs. On both ISAs, Ghidra rendered the compiled C routine as a sum of its inputs. The comparison covers static instruction boundaries and decompiler representation.

## Replay

Save the assembly and C below as `stack.S` and `frame.c`.

```sh
clang --target=x86_64-linux-gnu -fuse-ld=lld -nostdlib -static -O1 -fno-omit-frame-pointer stack.S frame.c -o stack-x86_64
clang --target=aarch64-linux-gnu -fuse-ld=lld -nostdlib -static -O1 -fno-omit-frame-pointer stack.S frame.c -o stack-aarch64
```

Save the checker below as `check.py`. From the fixture directory, compare the baseline release with the stack-access release.

```sh
python3 check.py /path/to/baseline/cuts /path/to/candidate/cuts
```

To repeat the Ghidra comparison, run `rea function <elf-path> <entry> --provider ghidra --format json` for the four `frame` and `frame_c` entries. Compare the start of each `normalized_result.assembly` row with LLVM objdump inside the symbol extent published by LLVM nm.

```asm
.text
.macro begin name
.globl \name
.type \name,%function
\name:
.endm
.macro end name
.size \name, .-\name
.endm

begin _start
    ret
end _start

begin frame
#ifdef __x86_64__
    sub $32, %rsp
    mov %rsp, %rbp
    mov %rbp, %r8
    mov %rdi, 8(%rsp)
    mov 8(%rbp), %rax
    mov 8(%r8), %rax
    add $32, %rsp
#else
    sub sp, sp, #32
    mov x29, sp
    mov x8, x29
    stp x0, x1, [sp, #8]
    ldp x0, x1, [x29, #8]
    ldr x0, [x8, #8]
    add sp, sp, #32
#endif
    ret
end frame

begin dynamic
#ifdef __x86_64__
    sub %rdi, %rsp
    mov 8(%rsp), %rax
    add %rdi, %rsp
#else
    sub sp, sp, x0
    ldr x1, [sp, #8]
    add sp, sp, x0
#endif
    ret
end dynamic

begin agree
#ifdef __x86_64__
    test %edi, %edi
    je .Lagree_alt
    mov %rsp, %r8
    jmp .Lagree_join
.Lagree_alt:
    mov %rsp, %r8
.Lagree_join:
    mov -8(%r8), %rax
#else
    cbz w0, .Lagree_alt
    mov x8, sp
    b .Lagree_join
.Lagree_alt:
    mov x8, sp
.Lagree_join:
    ldur x0, [x8, #-8]
#endif
    ret
end agree

begin disagree
#ifdef __x86_64__
    test %edi, %edi
    je .Ldisagree_alt
    mov %rsp, %r8
    jmp .Ldisagree_join
.Ldisagree_alt:
    lea -8(%rsp), %r8
.Ldisagree_join:
    mov -8(%r8), %rax
#else
    cbz w0, .Ldisagree_alt
    mov x8, sp
    b .Ldisagree_join
.Ldisagree_alt:
    sub x8, sp, #8
.Ldisagree_join:
    ldur x0, [x8, #-8]
#endif
    ret
end disagree

.section .note.GNU-stack,"",%progbits
```


```c
unsigned long frame_c(unsigned long x, unsigned long y) {
    volatile unsigned long words[2];
    words[0] = x;
    words[1] = y;
    return words[0] + words[1];
}
```


```python
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
SYMBOLS = ("frame", "dynamic", "agree", "disagree", "frame_c")


def run(*args):
    return subprocess.check_output(args, text=True)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def llvm(elf, symbol):
    listing = run("llvm-objdump", "-d", f"--disassemble-symbols={symbol}", elf)
    symbols = run("llvm-nm", "--print-size", elf).splitlines()
    start, size = next(row.split()[:2] for row in symbols if row.split()[-1] == symbol)
    end = int(start, 16) + int(size, 16)
    rows = {}
    for address, raw in re.findall(r"^\s*([0-9a-f]+):\s+([0-9a-f ]+)\t", listing, re.M):
        data = bytes.fromhex(raw)
        if "elf64-littleaarch64" in listing and len(raw.split()) == 1:
            data = data[::-1]
        if int(address, 16) < end:
            rows[int(address, 16)] = data.hex()
    return rows


def verify(cuts, elf, symbol, store):
    def cmd(*args):
        return json.loads(run(cuts, *args, "--store", store))

    decoded = llvm(elf, symbol)
    entry = hex(next(iter(decoded)))
    binary = sha(elf.read_bytes())
    graph = cmd("analyze", elf, "--address", entry)
    assert graph["binary_id"] == binary
    args = binary, "--address", entry, "--graph-artifact-id", graph["artifact_id"]
    result = cmd("decompile-id", *args)
    assert result == cmd("decompile-id", *args)
    pin = binary, entry, result["artifact_id"]

    def document(kind):
        data = bytearray()
        while True:
            page = cmd("read-semantic-document", *pin, kind, "--offset", str(len(data)), "--limit", "65536")
            data.extend(base64.b64decode(page["data_base64"]))
            if page["next_offset"] is None:
                assert len(data) == page["document_bytes"]
                assert sha(data) == page["document_sha256"]
                return json.loads(data), sha(data)
            assert page["next_offset"] == len(data)

    (ir, ir_digest), (ssa, ssa_digest) = (document(kind) for kind in ("ir", "ssa"))
    observed = {row["address"]: row["bytes"] for block in ir["blocks"] for row in block["instructions"]}
    assert decoded == observed, (elf.name, symbol, decoded, observed)
    lines = []
    while True:
        page = cmd("read-decompilation", *pin, "--offset", str(len(lines)), "--limit", "5")
        lines.extend(page["lines"])
        if page["next_offset"] is None:
            break
        assert page["next_offset"] == len(lines)
    assert len(lines) == result["line_count"]
    definition_ids = {definition["id"] for definition in ssa["definitions"]}
    sourced = {}
    accesses = {}
    for line in lines:
        if source := line["source"]:
            address = source["address"]
            assert source["bytes"] == decoded[address]
            assert source["size"] == len(decoded[address]) // 2
            sourced.setdefault(address, []).append(line["text"])
            accesses.setdefault(address, []).extend(line.get("stack_accesses", []))
    assert sourced.keys() == decoded.keys()
    return {
        "decompilation": result,
        "ir": ir_digest,
        "ssa": ssa_digest,
        "sources": sourced,
        "lines": [(line["text"], line["source"]) for line in lines],
        "stack": accesses,
        "definition_ids": definition_ids,
    }


EXPECTED = {
    "x86_64:frame": {0xa: [("write", -24)], 0xf: [("read", -24)], 0x13: [("read", -24)]},
    "aarch64:frame": {
        0xc: [("write", -24), ("write", -16)],
        0x10: [("read", -24), ("read", -16)],
        0x14: [("read", -24)],
    },
    "x86_64:agree": {0xc: [("read", -8)]},
    "aarch64:agree": {0x10: [("read", -8)]},
    "x86_64:frame_c": {
        0: [("write", -8)],
        4: [("write", -24)],
        8: [("write", -32)],
        0xc: [("read", -24)],
        0x10: [("read", -32)],
        0x14: [("read", -8)],
    },
    "aarch64:frame_c": {
        4: [("write", -8)],
        8: [("write", -16)],
        0xc: [("read", -8)],
        0x10: [("read", -16)],
    },
}


def compare(baseline, candidate, architecture, symbol):
    elf = ROOT / f"stack-{architecture}"
    label = f"{architecture}:{symbol}"
    entry = min(llvm(elf, symbol))
    with tempfile.TemporaryDirectory() as store:
        before = verify(baseline, elf, symbol, store)
        after = verify(candidate, elf, symbol, store)
    for key in ("ir", "ssa", "lines"):
        assert before[key] == after[key], (label, key)
    status = "partial" if label == "aarch64:dynamic" else "complete"
    assert before["decompilation"]["status"] == after["decompilation"]["status"] == status
    assert not any(before["stack"].values())
    assert not before["decompilation"]["coverage"].get("stack_accesses", 0)
    assert before["decompilation"]["artifact_id"] != after["decompilation"]["artifact_id"]
    definition_ids = after["definition_ids"]
    register = "rsp" if architecture == "x86_64" else "sp"
    actual = {}
    for address, records in after["stack"].items():
        if records:
            assert all(record["width_bits"] == 64 and record["entry_register"] == register
                       and record["base_definition"] in definition_ids for record in records)
            actual[address - entry] = sorted((record["kind"], record["displacement"]) for record in records)
    expected = {offset: sorted(records) for offset, records in EXPECTED.get(label, {}).items()}
    assert actual == expected, (label, actual, expected)
    count = sum(map(len, actual.values()))
    assert count == after["decompilation"]["coverage"]["stack_accesses"]
    print(label, hex(entry), len(after["sources"]), count, after["decompilation"]["status"],
          after["decompilation"]["schema_version"], flush=True)


def main(baseline, candidate):
    with ThreadPoolExecutor(max_workers=4) as pool:
        jobs = [pool.submit(compare, baseline, candidate, architecture, symbol)
                for architecture in ("x86_64", "aarch64") for symbol in SYMBOLS]
        for job in jobs:
            job.result()


if __name__ == "__main__":
    main(*(str(Path(path).resolve()) for path in sys.argv[1:]))
```
