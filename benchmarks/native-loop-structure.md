# Native loop structure correctness gate

Two freestanding ELF fixtures cover four control-flow shapes. Each starts an accumulator at 7, adds the 32-bit counter, and decrements it on each iteration. The pre-test variants exit before an iteration when the counter is zero. The post-test variant always runs its first iteration. In the side-entry variant, the initial branch can enter at the first body instruction or at the loop test, so the cycle has two entries. All verification used static inspection.

| Function | x86-64 entry | AArch64 entry | x86-64 instructions | AArch64 instructions | Basic blocks per ELF |
| --- | --- | --- | ---: | ---: | ---: |
| `pre_fallthrough` | `0x201171` | `0x210174` | 8 | 9 | 4 |
| `pre_taken` | `0x201184` | `0x210198` | 8 | 9 | 4 |
| `post_self` | `0x201197` | `0x2101bc` | 6 | 7 | 3 |
| `side_entry` | `0x2011a6` | `0x2101d8` | 9 | 10 | 4 |

Clang, LLD, and LLVM objdump 18.1.3 ran on x86-64 WSL2 with Linux 6.18.58.1. The fixture SHA-256 digests were `3e327770432c572261a6e2282158cfa2a0b18ef4947d11f78d4dd6ab8854fd63` for x86-64 and `4974a767182f70a6dfd833f74d3b23fe82bf23eaacafc9c4b078f99a3e50fda1` for AArch64.

The baseline release used renderer schema 6 and executable SHA-256 `41709e28db8d5b086b5ae22fbe6c8c468e5049fd27b28f13a894cf7ea71d8f4b`. The loop release used renderer schema 7 and executable SHA-256 `615865f344eb84277d343ecd056cd21425f9d13e8d885bc21fada6c0aa1532ea`. Both used IR schema 7 and SSA schema 6. The baseline rendered all eight functions with explicit conditional branches. The loop release rendered six as structured loops and retained explicit targets and labels for the two side-entry functions.

Both releases returned complete rendering coverage. Across all eight functions, every one of the 66 LLVM instruction starts and original byte sequences appeared in the IR and in paged pseudocode source records. REA 6.5.0 with Ghidra 12.1.4 agreed with those instruction starts and all 30 cuts basic-block successor sets. Each fixture produced byte-identical IR and SSA documents across the two releases, as verified by digest, and repeated pinned requests returned the same artifact ID.

The loop release placed the pre-test guards before the accumulator update and the post-test guards after the update and decrement. It used the original equality predicate when the branch exited, and inverted the inequality predicate when the branch repeated. The checker followed each emitted copy to verify its incoming SSA definition and checked that initialization preceded the loop and repeat copies followed the exit guard. Ghidra recovered both pre-test shapes as `for` loops, the post-test shape as `do ... while`, and preserved an explicit jump into the body of the side-entry shape.

## Time to the first structured answer

Three fresh-process rounds per ELF used an AMD Ryzen 9 9950X3D, OpenJDK 21.0.13, ext4 inputs and fresh cuts stores, CPU 0 affinity, and a warm OS page cache. The host also ran other project work during this measurement. The `cuts-bench` runner alternated tool order between rounds and verified the fixture digest before and after the trial series.

| ELF | Tool | Wall median (range) | CPU median | Peak RSS median |
| --- | --- | ---: | ---: | ---: |
| x86-64 | cuts | 0.05 s (0.05–0.05 s) | 0.01 s | 6,440 KiB |
| x86-64 | REA/Ghidra | 20.50 s (19.72–20.54 s) | 15.85 s | 633,748 KiB |
| AArch64 | cuts | 0.05 s (0.05–0.06 s) | 0.01 s | 5,924 KiB |
| AArch64 | REA/Ghidra | 20.89 s (20.86–27.62 s) | 16.36 s | 656,408 KiB |

Each trial requested `pre_fallthrough` on one ELF. The cuts command analyzed a function, persisted the graph and decompilation, and retrieved a complete pseudocode page. Its assertions checked the input digest, entry address, complete rendering status, exact instruction count, and one structured loop. The REA/Ghidra command performed default ephemeral whole-image auto-analysis and returned a function dossier. Its assertions checked the input digest, entry address, the 19-byte x86-64 or 36-byte AArch64 body, and the exact previously inspected pseudocode. All twelve timed trials passed. GNU time reports peak RSS for the measured process and waited descendants. The measurements cover fresh CLI workflows on the fixture ELFs.

To replay this workflow with independently obtained fixtures, write a case definition with the input digests and the `pre_fallthrough` entries above. Run `analyze`, pin its graph artifact in `decompile-id`, and retrieve up to 64 pseudocode lines using a fresh store for each trial. Use the assertions above and run `cuts-bench case.json --cache cold --trials 3` for each ELF. The historical case definitions are not in the public source proposal; see [evidence status](evidence-status.md).


## Replay

Save the assembly and checker as `loops.S` and `check.py` in a Linux or WSL scratch directory. Supply the absolute release executable path as `CUTS`. Pass `--baseline` to check the original explicit-branch renderer. The fixture ELF process entry is distinct from the four functions under test.

```sh
clang -fuse-ld=lld -nostdlib -static loops.S -o loop-x86
clang --target=aarch64-linux-gnu -fuse-ld=lld -nostdlib -static loops.S -o loop-arm
python3 check.py "$CUTS"
```

The last two columns of checker output are the IR and SSA digests. Compare them across releases in fixture order.

To check REA/Ghidra boundaries and successor sets, run `rea function <elf-path> <entry> --provider ghidra --format json` for the eight entries in the table. Save each dossier as `<elf-basename>.<function>.rea.json` and run the checker with `--rea`.

```asm
#if defined(__x86_64__)
.macro test_counter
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
.macro step
    sub $1, %edi
.endm
.macro begin_sum
    mov $7, %eax
.endm
.macro add_counter
    add %edi, %eax
.endm
#elif defined(__aarch64__)
.macro test_counter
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
.macro step
    subs w0, w0, #1
.endm
.macro begin_sum
    mov w1, #7
.endm
.macro add_counter
    add w1, w1, w0
.endm
#endif
.macro finish
#if defined(__aarch64__)
    mov w0, w1
#endif
    ret
.endm
.text
.globl _start
.type _start,%function
_start:
    ret
.size _start, .-_start

.globl pre_fallthrough
.type pre_fallthrough,%function
pre_fallthrough:
    begin_sum
    jump .Lhead1
.Lhead1:
    test_counter
    eq .Lexit1
    add_counter
    step
    jump .Lhead1
.Lexit1:
    finish
.size pre_fallthrough, .-pre_fallthrough

.globl pre_taken
.type pre_taken,%function
pre_taken:
    begin_sum
    jump .Lhead2
.Lbody2:
    add_counter
    step
    jump .Lhead2
.Lhead2:
    test_counter
    ne .Lbody2
    finish
.size pre_taken, .-pre_taken

.globl post_self
.type post_self,%function
post_self:
    begin_sum
    jump .Lbody3
.Lbody3:
    add_counter
    step
    ne .Lbody3
    finish
.size post_self, .-post_self

.globl side_entry
.type side_entry,%function
side_entry:
    begin_sum
    test_counter
    ne .Lbody4
.Lhead4:
    test_counter
    eq .Lexit4
.Lbody4:
    add_counter
    step
    jump .Lhead4
.Lexit4:
    finish
.size side_entry, .-side_entry

.section .note.GNU-stack,"",%progbits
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
            page = cmd("read-semantic-document", *pin, kind, "--offset", str(len(data)), "--limit", "65536")
            data.extend(base64.b64decode(page["data_base64"]))
            if page["next_offset"] is None:
                assert len(data) == page["document_bytes"]
                assert digest(data) == page["document_sha256"]
                return json.loads(data), digest(data)
            assert page["next_offset"] == len(data)

    decoded = llvm(elf, symbol)
    starts = list(decoded)
    entry = starts[0]
    binary = digest(Path(elf).read_bytes())
    graph = cmd("analyze", elf, "--address", hex(entry))
    assert graph["binary_id"] == binary
    args = (binary, "--address", hex(entry), "--graph-artifact-id", graph["artifact_id"])
    result = cmd("decompile-id", *args)
    assert result == cmd("decompile-id", *args)
    assert result["graph_artifact_id"] == graph["artifact_id"]
    pin = (binary, hex(entry), result["artifact_id"])
    (ir, ir_digest), (ssa, ssa_digest) = (document(kind) for kind in ("ir", "ssa"))
    lines = []
    while True:
        page = cmd("read-decompilation", *pin, "--offset", str(len(lines)), "--limit", "5")
        lines.extend(page["lines"])
        if page["next_offset"] is None:
            break
        assert page["next_offset"] == len(lines)
    assert len(lines) == result["line_count"] and result["status"] == "complete"
    assert result["coverage"]["rendered_exact"] == len(decoded)
    structured = not baseline and symbol != "side_entry"
    assert result["coverage"].get("structured_loops", 0) == int(structured)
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
    edges = {block["start"]: set(block["successors"]) for block in ir["blocks"]}

    conditional = [addr for addr in starts if re.match(r"^(?:j(?:e|ne)|b\.(?:eq|ne))\s", decoded[addr][1])]
    if structured:
        head = target(decoded[starts[1]][1])
        branch, = conditional
        taken = target(decoded[branch][1])
        fallthrough = starts[starts.index(branch) + 1]
        body, exit_block = (fallthrough, taken) if symbol == "pre_fallthrough" else (taken, fallthrough)
        assert edges[entry] == {head}
        assert edges[head] == {body, exit_block}
        assert edges[exit_block] == set()
        assert (body == head) if symbol == "post_self" else (edges[body] == {head})

        definitions = {definition["id"]: definition for definition in ssa["definitions"]}
        ssa_blocks = {block["start"]: block for block in ssa["blocks"]}
        repeats_from = body
        branch_ssa, = [row for row in ssa_blocks[head]["instructions"] if row["address"] == branch]
        flag, = branch_ssa["effects"][0]["reads"]
        is_ne = symbol != "pre_fallthrough"
        cc = "ne" if is_ne else "e"
        predicate = f'x86_condition("{cc}", d{flag})' if elf == "loop-x86" else f"aarch64_condition({int(is_ne)}, d{flag})"
        if is_ne:
            predicate = f"!({predicate})"
        opener = rendered.index("while (true) {")
        guard, = [i for i in sourced[branch] if rendered[i].endswith("break;")]
        end = rendered.index("}", opener)
        assert rendered[guard] == f"if ({predicate}) break;"
        assert opener < guard < end
        assert rendered[end + 1] == f"goto L_{exit_block:x};"
        assert all(i > end for i in sourced[exit_block])
        for addr in (row["address"] for row in ssa_blocks[body]["instructions"]):
            if addr != branch:
                assert all(opener < i < guard if body == head else guard < i < end for i in sourced[addr])
        assert any(phi["variable"].get("root") in {"rax", "x1"} for phi in (definitions[key] for key in ssa_blocks[head]["phis"]))
        assert any(phi["variable"].get("root") in {"rdi", "x0"} for phi in (definitions[key] for key in ssa_blocks[head]["phis"]))
        for key in ssa_blocks[head]["phis"]:
            origin = definitions[key]["origin"]
            assert origin["kind"] == "phi"
            values = {row["predecessor"]: row["definition"] for row in origin["inputs"]}
            assert set(values) == {entry, repeats_from}
            assert not any(line.startswith(f"d{key} = phi(") for line in rendered)
        for predecessor, region in ((entry, rendered[:opener]), (repeats_from, rendered[guard + 1:end])):
            state = {}
            counts = {}
            for line in region:
                match = re.fullmatch(r"(\w+) = (\w+);", line)
                if match:
                    destination, source = match.groups()
                    state[destination] = state.get(source, source)
                    counts[destination] = counts.get(destination, 0) + 1
            for key in ssa_blocks[head]["phis"]:
                values = {row["predecessor"]: row["definition"] for row in definitions[key]["origin"]["inputs"]}
                name, value = f"d{key}", f"d{values[predecessor]}"
                if name != value:
                    assert state.get(name) == value, (name, value, state)
                assert counts.get(name, 0) == int(name != value)
    else:
        assert "while (true) {" not in rendered
        for branch in conditional:
            taken = target(decoded[branch][1])
            fallthrough = starts[starts.index(branch) + 1]
            assert f"L_{taken:x}:" in rendered and f"L_{fallthrough:x}:" in rendered
            assert any(rendered[i].startswith("if (") and rendered[i].endswith(f"goto L_{taken:x};")
                       for i in sourced[branch])
            assert any(rendered[i] == f"goto L_{fallthrough:x};" for i in sourced[branch])
    if "--rea" in sys.argv[2:]:
        response = json.loads(Path(f"{elf}.{symbol}.rea.json").read_text())
        dossier = response["normalized_result"]
        assert response["subject"]["digest"]["sha256"] == binary
        assert [int(line.split(":", 1)[0], 16) for line in dossier["assembly"]] == starts
        rea_edges = {int(block["start"], 16): {int(addr, 16) for addr in block["successors"]}
                     for block in dossier["basic_blocks"]}
        assert rea_edges == edges, (rea_edges, edges)
    print(elf, symbol, hex(entry), len(decoded), len(edges), result["status"], result["schema_version"],
          result["artifact_id"], ir_digest, ssa_digest)


for elf in ("loop-x86", "loop-arm"):
    with tempfile.TemporaryDirectory(prefix="cuts-native-loop-") as store:
        for symbol in ("pre_fallthrough", "pre_taken", "post_self", "side_entry"):
            verify(elf, symbol, store)
```

