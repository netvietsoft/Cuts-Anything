# Native call ABI correctness check

Two linked ELF executables exercise a direct call with callee-saved state live across it. The x86-64 fixture holds a value and address in `rbx` and `rbp`. The AArch64 fixture uses `x19` and `x20`. Both callers write `3` to the supplied address and clear the zero flag before the call. The callee stores `23` at that address, returns `7`, and sets the zero flag. The caller branches on the post-call flag and reads the address after the branch merge. The x86-64 driver executed on WSL2 and checked the return value `72` and memory value `23`. For AArch64, LLVM disassembly and the assembly source establish the expected behavior.

The register expectations come from the System V AMD64 psABI register usage table and AAPCS64 §6.1.1. The check requires partial status because recovering a call's target and ABI still leaves its callee-dependent effects unknown. [System V AMD64 psABI](https://gitlab.com/x86-psABIs/x86-64-ABI/blob/master/x86-64-ABI/low-level-sys-info.tex) · [AAPCS64](https://github.com/ARM-software/abi-aa/blob/main/aapcs64/aapcs64.rst)

## Baseline

The reference build (IR 6, SSA 5, executable SHA-256 `6a2d893fcb3c59caefdfeba8b5590407d5f84bb2a98b195eb678e605ce5d4ca4`) clobbered every tracked variable at the call. Both fixtures returned partial decompilations and matched all LLVM caller instruction starts.

| ELF | Caller instruction starts | Call address | Clobbered in baseline |
|---|---:|---|---|
| x86-64 | 17/17 | `0x16c9` | `flags`, memory, `rax`, `rbp`, `rbx`, `rdi`, `rsp` |
| AArch64 | 18/18 | `0x210194` | memory, `nzcv`, `sp`, `x0`, `x19`, `x20`, `x30`, `x9` |

The x86-64 ELF SHA-256 was `8b021b0ee2910c0496857f9e84d64371eab8fa3a65c64f06eee015f62a5a88fa`. The AArch64 ELF SHA-256 was `115473381909c126d949cfe482bba30fc0a65e9f074661e1113f1fa84c50dc10`. The fixtures used Clang 18.1.3 and LLD 18 on x86-64 WSL2 with Linux 6.18.58.1. This check measures semantic coverage for two callers. It includes no timing, resource measurement, or cross-tool decompiler comparison.

## ABI-aware build

The ABI-aware release build used IR 7 and SSA 6. Its executable SHA-256 was `a7e023cd9cf0c611991185a42f22b5dc0af55d87cee78c3e6b6887cc151e63fe`. Both fixtures matched every caller instruction start and the direct call target. The call's unknown flag state reaches the conditional branch, and its unknown memory state reaches the post-call load through the branch merge. The value and address reads reach their original pre-call definitions. Both reports show partial status and record the inferred convention in the durable IR, SSA issues, and pseudocode.

| ELF | Preserved across call | Still unknown at continuation | Decompilation artifact ID |
|---|---|---|---|
| x86-64 | `rbx`, `rbp`, `rsp` | `rax`, flags, memory, and other tracked volatile registers | `cd21ce95e0d3e8a75d2bb5a4853a77fe58c1399f18ceb4101864469d058662f7` |
| AArch64 | `x19`, `x20`, `sp` | `x0`, `x30`, NZCV, memory, and other tracked volatile registers | `9fa4c8afdff9ae423b4019e604d742bc4d6e9fb9ff49e1c2f34f74d8101f77aa` |

The AArch64 call record includes the architectural link address `0x210198` at callee entry. Its continuation uses an unknown definition for `x30`. Subsequent replay of each decompilation request returned the same immutable artifact ID and verified the stored IR and SSA document digests.

## Replay

Copy the three blocks below to `gate.S`, `main.c`, and `check.py` in a Linux or WSL scratch directory. Build the release `cuts` binary and set `CUTS` to its absolute path. Run the following commands in the scratch directory. Pass `--baseline` to the Python command to check a reference build that applies an opaque barrier.

```sh
clang -O2 -fuse-ld=lld gate.S main.c -o gate-x86
clang --target=aarch64-linux-gnu -fuse-ld=lld -nostdlib -static -Wl,-e,call_gate gate.S -o gate-arm
python3 check.py "$CUTS"
```

The checker compares exact caller instruction starts and the direct target with LLVM disassembly. It reads artifact-pinned IR, SSA, and pseudocode from the normal CLI, checks the paged JSON digests, and repeats decompilation against the same graph. It requires that the branch and load consume the call's unknown flag and memory definitions. In candidate mode it also checks the ABI tag, saved-register provenance, and inferred status in SSA and pseudocode.

```asm
#if defined(__x86_64__)
.text
.globl call_gate
.type call_gate,@function
call_gate:
    push %rbx
    push %rbp
    sub $8, %rsp
    mov %rdi, %rbp
    mov $41, %ebx
    mov $19, %eax
    movl $3, (%rbp)
    cmp $0, %eax
    call gate_callee
    jne 1f
    add $1, %ebx
1:
    add %ebx, %eax
    add (%rbp), %eax
    add $8, %rsp
    pop %rbp
    pop %rbx
    ret
.size call_gate, .-call_gate
.globl gate_callee
.type gate_callee,@function
gate_callee:
    movl $23, (%rdi)
    mov $7, %eax
    cmp %eax, %eax
    ret
.size gate_callee, .-gate_callee
.section .note.GNU-stack,"",@progbits
#elif defined(__aarch64__)
.text
.globl call_gate
.type call_gate,%function
call_gate:
    stp x19, x20, [sp, #-32]!
    str x30, [sp, #16]
    mov x20, x0
    mov w19, #41
    mov w0, #19
    mov w9, #3
    str w9, [x20]
    cmp w0, #0
    mov x0, x20
    bl gate_callee
    b.ne 1f
    add w19, w19, #1
1:
    add w0, w0, w19
    ldr w9, [x20]
    add w0, w0, w9
    ldr x30, [sp, #16]
    ldp x19, x20, [sp], #32
    ret
.size call_gate, .-call_gate
.globl gate_callee
.type gate_callee,%function
gate_callee:
    mov w9, #23
    str w9, [x0]
    mov w0, #7
    cmp w0, w0
    ret
.size gate_callee, .-gate_callee
#endif
```

```c
extern unsigned call_gate(volatile unsigned *value);
int main(void) {
    volatile unsigned value = 0;
    return call_gate(&value) == 72 && value == 23 ? 0 : 1;
}
```

```python
import base64
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

cuts = str(Path(sys.argv[1]).resolve())
baseline = "--baseline" in sys.argv[2:]


def run(*args):
    return subprocess.check_output(args, text=True)


def cmd(*args):
    return json.loads(run(cuts, *map(str, args), "--store", store))


def document(kind):
    data = bytearray()
    while True:
        result = cmd("read-semantic-document", *pinned, kind,
                     "--offset", len(data), "--limit", 997)
        data.extend(base64.b64decode(result["data_base64"]))
        if result["next_offset"] is None:
            assert len(data) == result["document_bytes"]
            assert hashlib.sha256(data).hexdigest() == result["document_sha256"]
            return json.loads(data)
        assert result["next_offset"] == len(data)


def name(definition):
    var = definition["variable"]
    return var.get("root", var["kind"]).lower()


run("./gate-x86")
for elf, saved, address_reg, ret, flags, stack, call_opcode, branch_opcode, load_opcode in (
    ("gate-x86", "rbx", "rbp", "rax", "flags", "rsp", "callq", "jne", "addl"),
    ("gate-arm", "x19", "x20", "x0", "nzcv", "sp", "bl", "b.ne", "ldr"),
):
    listing = run("llvm-objdump", "-d", "--disassemble-symbols=call_gate", elf)
    decoded = {
        int(address, 16): asm.strip()
        for address, asm in re.findall(r"^\s*([0-9a-f]+):[^\t]+\t(.*)$", listing, re.M)
    }
    by_opcode = lambda opcode: [a for a, asm in decoded.items() if asm.split()[0] == opcode]
    entry = hex(min(decoded))
    call, = by_opcode(call_opcode)
    branch, = by_opcode(branch_opcode)
    load = next(a for a in by_opcode(load_opcode)
                if a > branch and address_reg in decoded[a])
    with tempfile.TemporaryDirectory(prefix="cuts-native-call-") as store:
        graph = cmd("analyze", elf, "--address", entry)
        args = (graph["binary_id"], "--address", entry, "--graph-artifact-id", graph["artifact_id"])
        summary = cmd("decompile-id", *args)
        assert summary["graph_artifact_id"] == graph["artifact_id"]
        assert cmd("decompile-id", *args) == summary
        pinned = (graph["binary_id"], entry, summary["artifact_id"])
        ir, ssa = (document(kind) for kind in ("ir", "ssa"))
        call_ir, = (item for block in ir["blocks"] for item in block["instructions"]
                    if item["address"] == call)
        assert call_ir["status"] == "partial"
        target = int(re.search(r"0x([0-9a-f]+) <gate_callee>", decoded[call])[1], 16)
        call_effect, = (e for e in call_ir["effects"] if e["kind"] in {"call", "abi_call"})
        assert call_effect["target"] == {"kind": "direct", "address": target}
        rows = {row["address"]: row for block in ssa["blocks"] for row in block["instructions"]}
        assert set(rows) == set(decoded), (set(rows), set(decoded))
        defs = {d["id"]: d for d in ssa["definitions"]}
        clobbers = {name(defs[d]): defs[d] for d in rows[call]["clobbers"]}
        assert {ret, flags, "memory"} <= clobbers.keys()
        for reg in (ret, flags, "memory"):
            assert clobbers[reg]["origin"]["kind"] == "unknown"
            assert clobbers[reg]["origin"]["instruction"] == call
        reads = lambda address: {
            name(defs[d]): defs[d] for effect in rows[address]["effects"] for d in effect["reads"]
        }
        assert reads(branch)[flags] == clobbers[flags]
        def leaves(definition):
            origin = definition["origin"]
            if origin["kind"] != "phi":
                return {definition["id"]}
            return set().union(*(leaves(defs[item["definition"]]) for item in origin["inputs"]))

        assert leaves(reads(load)["memory"]) == {clobbers["memory"]["id"]}
        fallthrough = next(a for a in decoded if a > branch)
        assert summary["status"] == ssa["status"] == "partial"
        if baseline:
            assert {saved, address_reg, stack} <= clobbers.keys()
        else:
            assert not {saved, address_reg, stack} & clobbers.keys()
            assert reads(fallthrough)[saved]["origin"]["kind"] == "effect"
            assert reads(fallthrough)[saved]["origin"]["instruction"] < call
            address_def, = leaves(reads(load)[address_reg])
            assert defs[address_def]["origin"]["kind"] == "effect"
            assert defs[address_def]["origin"]["instruction"] < call
            if elf == "gate-arm":
                assert "x30" in clobbers
        rendered = cmd("read-decompilation", *pinned, "--limit", 100)
        call_lines = [line["text"] for line in rendered["lines"]
                      if line["source"] is not None and call == line["source"]["address"]]
        assert any(f"call({hex(target)})" in line for line in call_lines)
        if not baseline:
            convention = "aapcs64" if elf == "gate-arm" else "sysv_amd64"
            assert call_effect["kind"] == "abi_call"
            assert call_effect["convention"] == convention
            if elf == "gate-arm":
                assert call_effect["link_address"] == call + 4
            assert "inferred_call_abi" in ssa["issues"]
            assert any(f"inferred {convention} ABI" in line for line in call_lines)
        print(elf, {
            "sha256": hashlib.sha256(Path(elf).read_bytes()).hexdigest(),
            "instructions": len(decoded),
            "call": hex(call),
            "clobbers": sorted(clobbers),
            "status": summary["status"],
            "ir_schema": ir["schema_version"],
            "ssa_schema": ssa["schema_version"],
            "artifact": summary["artifact_id"],
        })
```



## Go register ABI evidence

Native IR v13 infers Go ABIInternal for a direct call only when its target has a normal Go runtime function record, a present `FUNCDATA_ArgLiveInfo` reference, and an in-bounds positive argument-liveness PC interval. This verifies positive compiler evidence of register spill tracking. It leaves signature, argument count, return behavior, and callee effects partial. The graph and IR retain the caller and target table offsets and raw target reference. For a selected Mach-O slice, offsets are relative to the original universal image. Go calls without this evidence report an unresolved ABI and give tracked continuation state unknown definitions. ARM64 ABIInternal calls record the architectural link address on a normal return. [Go internal ABI](https://go.dev/src/cmd/compile/abi-internal) · [Go argument liveness compiler pass](https://go.dev/src/cmd/compile/internal/liveness/arg.go) · [Go linker table writer](https://go.dev/src/cmd/link/internal/ld/pcln.go)

Go 1.27.4 fixtures cover 62 call instances across 28 function graphs. The corpus includes stripped amd64 and arm64 ELF, thin Mach-O, and the same Mach-O images selected from a universal binary inside an IPSW and ZIP. The check matched 22 inferred calls and 40 unresolved calls to decoded Go objdump bytes and raw table fields. The unresolved cases include an ABI0 assembly routine and an indirect call. Extra register-pressure fixtures supplied direct evidence of RBX/R12/R13/R15 writes on amd64 and X19–X26 writes on arm64. The candidate marks tracked registers from those sets unknown across the applicable calls. The fixtures passed reference-result checks on native amd64 and QEMU arm64. The saved IR and SSA were checked against the documented calling convention, not executed as whole programs.

Concurrent MCP clients read the complete graph, pseudocode, IR, and SSA pages again for all 28 functions after restart with the source snapshots moved away. A separate 12-candidate replay resumed the v23 plan with identical old result rows and pins, then created a v24 plan under a new ID. The native Windows CLI also reopened a v24 Go ABI pin without its input.

Across 3,228 functions in stripped Linux amd64 `gofmt`, the census observed 11,148 ABIInternal and 10,952 unresolved call occurrences in place of platform-ABI summaries. These correspond to 10,978 and 10,827 distinct call sites. Inferred calls target 1,809 distinct entries. All 291,180 instruction occurrences retained their addresses, bytes, and lift statuses. The sweep recorded 293 complete and 2,935 partial functions. Twelve HTTP clients on two servers completed the verification sweep in 6.757 s, using 10.60 server CPU seconds. All 3,228 pinned first pages reopened without the input. [Sweep performance](headless-concurrency-load.md#go-call-evidence-sweeps)

### REA/Ghidra comparison on the stripped Go fixture

Three fresh runs per tool used the same stripped amd64 ELF and logical CPUs 18 and 20 on WSL2. Cuts Anything performed targeted stdio MCP analysis, persisted the four functions, and exported pinned pseudocode. REA/Ghidra 12.1.4 used default ELF analysis and exported dossiers for the same four addresses. Both tools rendered the 145 instruction starts confirmed by Go objdump. Ghidra matched the direct targets and resolved the computed target on this fixture. Its call-site export reported the ABI0 and ABIInternal direct edges under the same generic call type. This benchmark measures targeted export and instruction coverage. The native fixtures provide independent ABI evidence.

| Tool | Median through first export | Median CPU through shutdown | Median peak RSS | Median warm repeat |
| --- | ---: | ---: | ---: | ---: |
| Cuts Anything MCP | 0.073 s | 0.06 s | 19,264 KiB | 1.338 ms |
| REA/Ghidra | 25.825 s | 45.65 s | 1,053,300 KiB | 13.921 ms |

The Cuts Anything pinned read alone took a median 0.613 ms. The release MCP SHA-256 was `c1bdbdb743b0f1d07b07cec4b116388248ed4c27a8beff2a2d93afcf6bb1e3a1`. The stripped Linux Go fixture SHA-256 was `63d0e5f8e47e43942267f9e76abf6a01e992818bb2807febe562083bdc6b170d`. The reports, `final_verify.py`, `final_compat.py`, `abi-atlas.json`, and the independent recomputation tools are in WSL under `/tmp/cuts-go-abi-20261119`. The full sweep report is `/tmp/cuts-go-runtime-20261119/go-sweep-d5wtjo9z/report.json`.

## i386 Go stack calls

IR v20 can infer the Go stack ABI for a direct i386 call when the image records a compatible Go release, the call lives inside verified Go text, and the target is exactly an ordinary Go runtime table entry. The target must have a normal function ID, zero runtime flags, and a known argument and result area width. The graph stores the original table row and each field's file offset. Go 386 uses zero argument and result registers. The summary recognizes ESP and possible closure context in EDX as inputs and preserves ESP at the continuation of an ordinary return. Other registers, flags, and memory retain unknown definitions across the call. Signature and callee behavior remain partial. [Go compiler ABI configuration](https://go.dev/src/cmd/compile/internal/ssa/config.go) · [Go ABI specification](https://go.dev/src/cmd/compile/abi-internal) · [Go 1.18 runtime table flags](https://github.com/golang/go/blob/go1.18/src/cmd/internal/objabi/funcid.go)

Go 1.27.4 built Linux/386 ELF and Windows/386 PE fixtures that executed with matching results. In a debugger, the ordinary direct Linux call pushed the expected return PC, wrote its results at caller ESP+8 and ESP+12, and returned with the original ESP. EAX, EBX, ECX, and EDX changed. Native Windows and WSL release CLIs agreed on ten checked graph and IR call sites. Four direct calls had byte-verified 16- or 28-byte argument and result areas. Two indirect calls and four assembly or stack-writing targets retained unresolved effects. A separate no-split Go fixture kept the same SSA stack base through both direct calls and recovered eight stack accesses. Memory got a fresh unknown definition at each call. The CLI reopened a pinned graph and IR with the original input offline. The fixtures and evidence are under `C:\tmp\cuts-go386-stack-oracle`.

The whole-image comparison used stripped Go 1.27.4 `gofmt` on WSL2 ext4 with affinity to CPUs 20/22/24/26 on a Ryzen 9 9950X3D. The PE was stripped by the Go linker and its headers were normalized by objcopy. V32 and v33 processed identical files and candidate inventories. Three concurrent HTTP clients used four server jobs, three sweep jobs, and slices of up to 32 candidates. Discovery allowed 8,192 candidates and 250,000 instructions with gap scanning disabled.

| Metric | Linux ELF32 | Windows PE32 |
| --- | ---: | ---: |
| Candidates | 3,305 | 3,405 |
| Verified stack call records | 14,022 | 14,644 |
| Distinct verified call addresses | 13,981 | 14,584 |
| Functions with a verified stack call | 2,405 | 2,561 |
| Complete / partial functions | 45 / 3,260 | 52 / 3,353 |
| v33 sweep wall | 20.73 s | 22.02 s |
| v33 server CPU | 9.18 s | 9.46 s |
| v33 peak server RSS | 33,068 KiB | 34,800 KiB |
| Logical store bytes v32 → v33 | 441,437,749 → 448,156,395 | 454,931,297 → 462,199,652 |

The verifier checked all 28,666 annotations against the original rel32 call bytes and target, caller and callee table rows, raw metadata fields, and matching IR effects. Graph shape and lift statuses matched v32. Four concurrent clients reopened all 6,710 pinned graphs and first pseudocode pages after restart with both input copies offline. The 91,516 checked source spans matched their pinned instruction bytes. One run per version and input was recorded on the shared host. The v33 figures describe the measured sweep and storage workload.

An interrupted v32 plan with five published rows resumed in v33 and reproduced all 24 rows and 48 graph and semantic pack digests from an uninterrupted v32 run. A fresh v33 plan generated separate graph and semantic IDs while the v32 pins remained readable. The compatibility report is `/tmp/cuts-go386-abi-compat-443ltmkp/report.json`. The full sweep reports and verifier are under `/tmp/cuts-go386-call-sweep`. The tested v33 MCP SHA-256 was `d434e70a882cb9d49707cd0a847d4ec795f3760b82c80796c9e1ef6b85e678a2`.
