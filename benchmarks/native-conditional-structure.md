# Native conditional structure correctness gate

Two linked freestanding ELF fixtures contain the same three control-flow shapes. The diamond tests a 32-bit input and selects 17 for zero or 11 otherwise, then adds 5 to the selected value. The taken arm falls through to the join. The other arm jumps there. The side-entry fixture has two branches to a shared arm, and the loop fixture has a conditional back edge. The gate uses static inspection, and the fixture executables were never run.

| Symbol | x86-64 entry | AArch64 entry | Instructions per ELF | Expected cuts rendering |
| --- | --- | --- | ---: | --- |
| `diamond` | `0x201170` | `0x210170` | 7 | Structured conditional with edge-specific join assignments |
| `side_entry` | `0x201184` | `0x21018c` | 9 | Conditional branches and explicit target labels |
| `loop_gate` | `0x20119d` | `0x2101b0` | 6 | Conditional branches and explicit target labels |

The fixtures used Clang, LLD, and LLVM objdump 18.1.3 on x86-64 WSL2 with Linux 6.18.58.1. The x86-64 ELF SHA-256 was `9db8d33bebb562f0a685da602bfe7c0603e282a1652cb6ee07716622354f306c`. The AArch64 ELF SHA-256 was `751d271b39c4168818a08e975e28d30ac15ca4f7edb5457f8ba90bde3da8005c`.

The baseline release (renderer schema 5, IR 7, SSA 6, executable SHA-256 `e1ef475f54d4b66052e1c1c47334d0b9aac35f6dec353326ac26579785529b68`) rendered the diamonds with conditional gotos and predecessor-labeled phi expressions. All six reports matched LLVM instruction addresses and original bytes and returned complete rendering status. In this context, complete describes the recorded instruction coverage in the artifact.

The structured release (renderer schema 6, IR 7, SSA 6, executable SHA-256 `3e52567687e34bba93d91d77bac718e800e28f210b95ebd7fdc0057f3670a71d`) folded both diamonds and kept the explicit edges for both rejected shapes. Across all six functions, every LLVM instruction start and byte sequence appeared in the paged pseudocode source records, and the baseline and candidate IR and SSA document digests agreed. The structured renderer preserved the zero predicate, selected the right incoming definition for every join phi, and kept the common addition and return after the branch. Repeating the pinned decompilation requests returned the same artifact IDs.

| ELF | Structured diamond artifact ID |
| --- | --- |
| x86-64 | `de573668c887798d6ccf2e4c60e26d2c5c3cc8a44a55b5de4da09236cae9ce13` |
| AArch64 | `01dff090b2ddae2348ab908fb25a15330b38ea1c1e483428d7a0689a53058c92` |

## REA/Ghidra comparison

REA 6.5.0 with Ghidra 12.1.4 retrieved function dossiers for both ELFs through default ephemeral headless analysis. Ghidra recovered the same condition polarity and common addition in both diamonds. Its x86-64 listing treated `diamond` as the ELF process entry and displayed the incoming EDI value. Its AArch64 listing showed a recovered parameter. The dossiers agreed with all 44 LLVM instruction starts and with the cuts successor sets for all 24 basic blocks. Ghidra also combined the side-entry tests into a disjunction and rendered the back edge as a loop. The comparable timed task below covers one structured seven-instruction diamond per ELF.

## Time to the first structured answer

Three fresh-process rounds per ELF used an AMD Ryzen 9 9950X3D, OpenJDK 21.0.13, ext4 inputs and fresh cuts stores, CPU 0 affinity, and a warm OS page cache. The `cuts-bench` runner alternated tool order between rounds, verified the fixture digest before and after the trial series, and used GNU time for wall, CPU, and peak RSS.

| ELF | Tool | Wall median (range) | CPU median | Peak RSS median |
| --- | --- | ---: | ---: | ---: |
| x86-64 | cuts | 0.04 s (0.04–0.08 s) | 0.01 s | 6,464 KiB |
| x86-64 | REA/Ghidra | 12.20 s (12.17–12.33 s) | 12.05 s | 639,868 KiB |
| AArch64 | cuts | 0.04 s (0.04–0.11 s) | Below 0.01 s resolution | 5,744 KiB |
| AArch64 | REA/Ghidra | 12.56 s (12.46–13.01 s) | 12.42 s | 656,016 KiB |

Each timed cuts trial analyzed one function, persisted the graph and decompilation, and read one pseudocode page. Its assertions checked the function and binary identifiers, complete status, seven exact instructions, one structured diamond, and a complete page. REA/Ghidra used default ephemeral whole-image auto-analysis and returned a function dossier. Its timed assertions checked the binary and function identifiers, body byte count, and the exact previously inspected pseudocode. All twelve timed trials passed their assertions. The architecture and CFG checks above ran separately. Peak RSS is the GNU time report for the measured process and waited descendants. It does not sum simultaneous memory consumption across processes. These measurements describe the two first-answer workflows on the fixture ELFs. Retained projects and whole-image decompilation are outside the timed workload.

To replay this workflow with independently obtained fixtures, write a case definition with the input path, digest, entry address, and assertions above. Pass `--graph-artifact-id` from `analyze` to `decompile-id`, retrieve up to 64 lines, and run `cuts-bench case.json --cache cold --trials 3` for each ELF. The historical case definitions are not in the public source proposal; [evidence status](evidence-status.md) explains the qualification gap.

## Replay

Copy the assembly and checker to `gate.S` and `check.py` in a Linux or WSL scratch directory. Supply the absolute release executable path as `CUTS`. Use `--baseline` to check the original goto renderer. The checker pins the graph and semantic artifact, pages through IR, SSA, and pseudocode, verifies stored document digests, and replays the same decompilation request. It checks the pure diamond's tested predicate, branch polarity, every join phi's per-edge copy, and all pseudocode source locations and bytes. It checks the two rejected shapes for both branch destinations and their labels.

```sh
clang -fuse-ld=lld -nostdlib -static -Wl,-e,diamond gate.S -o gate-x86
clang --target=aarch64-linux-gnu -fuse-ld=lld -nostdlib -static -Wl,-e,diamond gate.S -o gate-arm
python3 check.py "$CUTS"
```

To compare REA/Ghidra instruction starts and block edges, run `rea function <elf-path> <entry> --provider ghidra --format json` for each entry in the table. Save a diamond dossier as `gate-x86.rea.json` or `gate-arm.rea.json`, and append `.side_entry` or `.loop_gate` before `.rea.json` for the other functions. Run the checker with `--rea`.

```asm
#if defined(__x86_64__)
.macro regtest
    test %edi, %edi
.endm
.macro eq target
    je \target
.endm
.macro ne target
    jne \target
.endm
.macro jump target
    jmp \target
.endm
.macro setret value
    mov $\value, %eax
.endm
.macro inc_ret
    add $5, %eax
.endm
.macro dec_arg
    sub $1, %edi
.endm
#elif defined(__aarch64__)
.macro regtest
    cmp w0, #0
.endm
.macro eq target
    b.eq \target
.endm
.macro ne target
    b.ne \target
.endm
.macro jump target
    b \target
.endm
.macro setret value
    mov w0, #\value
.endm
.macro inc_ret
    add w0, w0, #5
.endm
.macro dec_arg
    subs w0, w0, #1
.endm
#endif
.text
.globl diamond
.type diamond,%function
diamond:
    regtest
    eq .Ltaken
    setret 11
    jump .Ljoin
.Ltaken:
    setret 17
.Ljoin:
    inc_ret
    ret
.size diamond, .-diamond

.globl side_entry
.type side_entry,%function
side_entry:
    regtest
    eq .Lshared
    dec_arg
    eq .Lshared
    setret 23
    jump .Lmerge
.Lshared:
    setret 29
.Lmerge:
    inc_ret
    ret
.size side_entry, .-side_entry

.globl loop_gate
.type loop_gate,%function
loop_gate:
    regtest
    eq .Lexit
.Lloop:
    dec_arg
    ne .Lloop
.Lexit:
    setret 31
    ret
.size loop_gate, .-loop_gate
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


def llvm(elf, symbol):
    listing = run("llvm-objdump", "-d", f"--disassemble-symbols={symbol}", elf)
    decoded = {}
    for address, raw, assembly in re.findall(r"^\s*([0-9a-f]+):\s+([0-9a-f ]+)\t([^\n]+)", listing, re.M):
        machine = bytes.fromhex(raw)
        if "elf64-littleaarch64" in listing and len(raw.split()) == 1:
            machine = machine[::-1]
        decoded[int(address, 16)] = (machine.hex(), assembly.strip())
    return decoded


def target(assembly):
    return int(re.search(r"0x([0-9a-f]+)\s+<", assembly)[1], 16)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def verify(elf, symbol, store):
    def cmd(*args):
        return json.loads(run(cuts, *args, "--store", store))

    def document(kind):
        data = bytearray()
        while True:
            page = cmd("read-semantic-document", *pin, kind, "--offset", str(len(data)), "--limit", "997")
            data.extend(base64.b64decode(page["data_base64"]))
            if page["next_offset"] is None:
                assert len(data) == page["document_bytes"]
                assert digest(data) == page["document_sha256"]
                return json.loads(data), digest(data)
            assert page["next_offset"] == len(data)

    decoded = llvm(elf, symbol)
    starts = list(decoded)
    entry = hex(starts[0])
    binary = digest(Path(elf).read_bytes())
    graph = cmd("analyze", elf, "--address", entry)
    assert graph["binary_id"] == binary
    args = (binary, "--address", entry, "--graph-artifact-id", graph["artifact_id"])
    result = cmd("decompile-id", *args)
    assert result == cmd("decompile-id", *args)
    assert result["graph_artifact_id"] == graph["artifact_id"]
    pin = (binary, entry, result["artifact_id"])
    (ir, ir_digest), (ssa, ssa_digest) = (document(kind) for kind in ("ir", "ssa"))
    lines = []
    while True:
        page = cmd("read-decompilation", *pin, "--offset", str(len(lines)), "--limit", "5")
        lines.extend(page["lines"])
        if page["next_offset"] is None:
            break
        assert page["next_offset"] == len(lines)
    assert len(lines) == result["line_count"]
    assert result["coverage"]["rendered_instructions"] == len(decoded)
    assert result["coverage"].get("structured_diamonds", 0) == int(symbol == "diamond" and not baseline)
    rows = {row["address"]: row for block in ir["blocks"] for row in block["instructions"]}
    assert {addr: row["bytes"] for addr, row in rows.items()} == {addr: raw for addr, (raw, _) in decoded.items()}
    sourced = {}
    for index, line in enumerate(lines):
        if source := line["source"]:
            addr = source["address"]
            raw = decoded[addr][0]
            assert source["bytes"] == raw and source["size"] == len(raw) // 2
            sourced.setdefault(addr, []).append(index)
    assert sourced.keys() == decoded.keys()
    rendered = [line["text"].strip() for line in lines]

    if symbol == "diamond":
        assert len(starts) == 7 and result["status"] == "complete"
        test, branch, fallthrough, jump, taken, join, ret = starts
        assert target(decoded[branch][1]) == taken
        assert target(decoded[jump][1]) == join
        assert {block["start"]: set(block["successors"]) for block in ir["blocks"]} == {
            test: {taken, fallthrough}, taken: {join}, fallthrough: {join}, join: set(),
        }
        definitions = {definition["id"]: definition for definition in ssa["definitions"]}
        ssa_blocks = {block["start"]: block for block in ssa["blocks"]}
        reads = {read for effect in ssa_blocks[join]["instructions"][0]["effects"] for read in effect["reads"]}
        register = "rax" if elf == "gate-x86" else "x0"
        phi, = [definition for definition in (definitions[key] for key in reads)
                if definition["variable"].get("root") == register]
        origin = phi["origin"]
        assert origin["kind"] == "phi"
        inputs = {row["predecessor"]: row["definition"] for row in origin["inputs"]}
        assert set(inputs) == {taken, fallthrough}
        for arm in (taken, fallthrough):
            assert definitions[inputs[arm]]["origin"]["instruction"] == arm

        if not baseline:
            condition_index, = [i for i in sourced[branch] if rendered[i].startswith("if (")]
            flags = ssa_blocks[test]["instructions"][-1]["effects"][0]["reads"]
            flag, = flags
            predicate = f'x86_condition("e", d{flag})' if elf == "gate-x86" else f"aarch64_condition(0, d{flag})"
            assert rendered[condition_index] == f"if ({predicate}) {{"
            else_index = rendered.index("} else {", condition_index)
            end_index = rendered.index("}", else_index)
            for arm, immediate, low, high in ((taken, "0x11", condition_index, else_index),
                                               (fallthrough, "0xb", else_index, end_index)):
                assert all(low < index < high for index in sourced[arm])
                assert f"L_{arm:x}:" not in rendered
                assert any(rendered[index].startswith(f"d{inputs[arm]} = ") and immediate in rendered[index]
                           for index in sourced[arm])
                for phi_id in ssa_blocks[join]["phis"]:
                    phi_inputs = definitions[phi_id]["origin"]["inputs"]
                    value, = [item["definition"] for item in phi_inputs if item["predecessor"] == arm]
                    assert f"d{phi_id} = d{value};" in rendered[low + 1:high]
            assert not any(line.startswith(f"d{phi_id} = phi(")
                           for phi_id in ssa_blocks[join]["phis"] for line in rendered)
            jump_index, = sourced[jump]
            assert else_index < jump_index < end_index
            assert rendered[jump_index] == f"/* continue to {hex(join)} */"
            assert rendered[end_index + 1] == f"goto L_{join:x};"
            assert rendered.index(f"L_{join:x}:") > end_index
            assert all(index > end_index for index in sourced[join] + sourced[ret])
            assert any(f"extract_bits(d{phi['id']}, 0, 32) + u32(0x5)" in rendered[index]
                       for index in sourced[join])
        else:
            assert any(line.startswith(f"d{phi['id']} = phi(") for line in rendered)
    else:
        assert "} else {" not in rendered
        branches = [row for row in rows.values() if re.match(r"^(?:j(?:e|ne)|b\.(?:eq|ne))\s", decoded[row["address"]][1])]
        assert len(branches) == 2
        for row in branches:
            addr = row["address"]
            taken = target(decoded[addr][1])
            fallthrough = starts[starts.index(addr) + 1]
            assert f"L_{taken:x}:" in rendered and f"L_{fallthrough:x}:" in rendered
            assert any(rendered[i].startswith("if (") and rendered[i].endswith(f"goto L_{taken:x};")
                       for i in sourced[addr])
            assert any(rendered[i] == f"goto L_{fallthrough:x};" for i in sourced[addr])
    if "--rea" in sys.argv[2:]:
        suffix = "" if symbol == "diamond" else f".{symbol}"
        response = json.loads(Path(f"{elf}{suffix}.rea.json").read_text())
        dossier = response["normalized_result"]
        assert response["subject"]["digest"]["sha256"] == binary
        assert [int(line.split(":", 1)[0], 16) for line in dossier["assembly"]] == starts
        edges = {int(block["start"], 16): {int(addr, 16) for addr in block["successors"]}
                 for block in dossier["basic_blocks"]}
        assert edges == {block["start"]: set(block["successors"]) for block in ir["blocks"]}
    print(elf, symbol, entry, len(decoded), result["status"], result["schema_version"],
          result["artifact_id"], ir_digest, ssa_digest)


for elf in ("gate-x86", "gate-arm"):
    with tempfile.TemporaryDirectory(prefix="cuts-native-structure-") as store:
        for symbol in ("diamond", "side_entry", "loop_gate"):
            verify(elf, symbol, store)
```

