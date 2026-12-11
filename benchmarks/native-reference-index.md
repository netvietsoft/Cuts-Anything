# Native reference index correctness gate

Two freestanding ELF fixtures encode two direct calls to one callee, one conditional branch to a label inside the caller, and one register-indirect call through a previously loaded callee address. All verification used static inspection.

| ELF | Reference | Target address | Source address | Source file offset | Source bytes in file order |
| --- | --- | --- | --- | --- | --- |
| x86-64 | call | `0x201192` | `0x201174` | `0x174` | `e819000000` |
| x86-64 | call | `0x201192` | `0x201179` | `0x179` | `e814000000` |
| x86-64 | conditional branch | `0x20118d` | `0x201189` | `0x189` | `7402` |
| AArch64 | call | `0x210194` | `0x210174` | `0x174` | `08000094` |
| AArch64 | call | `0x210194` | `0x210178` | `0x178` | `07000094` |
| AArch64 | conditional branch | `0x21018c` | `0x210184` | `0x184` | `40000034` |

Clang, LLD, and LLVM objdump 18.1.3 ran under x86-64 WSL2 with Linux 6.18.58.1. Fixture SHA-256 digests were `c927f56c82e6b25deb6803a8b5c646b1d2ac1348980376fa0bdd54f88551984b` for x86-64 and `d0d30072036ca9764009be90e1ac2a94e776cd633cef707ede6e9c2de5959ec1` for AArch64. LLVM objdump identified the decoded source sites and direct targets. LLVM readelf reported the executable PT_LOAD mappings used for the file offsets.

REA 6.5.0 with Ghidra 12.1.4 agreed with the three expected direct reference sites per ELF. The callee query also returned the computed call site on x86-64 (`0x201185`) and AArch64 (`0x210180`), and the RIP-relative address calculation on x86-64 (`0x20117e`). The branch-target query returned only the expected conditional branch on each architecture. Ghidra's memory-byte results matched all 40 x86-64 and 44 AArch64 executable bytes at their ELF-mapped addresses.

The cuts release indexed both candidates per ELF and reported one partial graph, one indirect site, and three direct references. It recorded 12 graph instructions on x86-64 and 11 on AArch64. Building before sweep execution, after the caller alone, and after both candidates ran produced three distinct index IDs. Pending candidates progressed from two to one to zero and the callee queries returned zero, two, and two rows respectively. After completion, the original index IDs still returned their original pages. Four concurrent builds of the completed sweep and a subsequent independent process returned identical metadata and the same index ID. One-row paging returned each expected call in source-address order. All source byte sequences, instruction sizes, and graph pins matched the ELF and sweep results.

## Overlapping graphs and larger pages

The stripped WSL `/usr/bin/true` was a 26,936-byte x86-64 PIE with SHA-256 `8a63c98320173f79e263115e10cefc170155e47d1fd4b5a70e4429d2699cae28`. LLVM found three direct calls to PLT address `0x1280` at `0x1523`, `0x153e`, and `0x18cd`. REA/Ghidra reported the same three sites after accounting for Ghidra's `0x100000` image base. cuts returned 12 rows for the target. Each of the three sites appeared in the pinned graphs for entries `0x1480`, `0x1490`, `0x1ea0`, and `0x1fb0`. The reference rows matched the original file bytes at all three sites. The index was partial with 87 graphs, 2,536 indexed graph instructions, 540 total reference rows, 83 indirect sites, and 7,210 unexplored bytes.

A third x86-64 fixture used `.rept` to place 252 calls to one leaf and 550 calls to the following leaf in a single caller. The reference index reported complete coverage and 802 rows. Retrieving both targets in pages of 117 verified every source and its encoded relative displacement. The second target began four rows before a chunk boundary and spanned four chunks. Its SHA-256 was `30d128c04f52f15ddc57e20a89fe3dc2d5e52a85986e7f3f2ac3cc13fd0d6170`.

## Time to first branch-target answer

Three trials per ELF and tool used an AMD Ryzen 9 9950X3D with CPU 0 affinity, ext4 inputs and fresh cuts stores, OpenJDK 21, and a warm OS page cache. The host also ran other development work. Trials alternated ELF architectures within each tool, and the REA trials ran first. The cuts executable SHA-256 was `a267dd857fa450fc56a6b4cbfc3d2fc68f35389b2c0fc6e304403fe3415a09d9`.

| ELF | Tool | Wall median (range) | CPU median | Peak RSS median |
| --- | --- | ---: | ---: | ---: |
| x86-64 | cuts | 0.17 s (0.17–0.18 s) | 0.06 s | 11,148 KiB |
| x86-64 | REA/Ghidra | 12.50 s (12.30–15.15 s) | 12.29 s | 631,768 KiB |
| AArch64 | cuts | 0.17 s (0.17–0.19 s) | 0.06 s | 11,144 KiB |
| AArch64 | REA/Ghidra | 13.22 s (12.57–14.93 s) | 12.79 s | 663,004 KiB |

Every timed trial returned the exact expected branch source and input digest. cuts imported the binary, prepared and ran the sweep, built an index, and read the branch target. Timing includes the shell and JSON extraction used to chain those processes. REA ran a fresh ephemeral Ghidra analysis and requested all incoming references to the branch target. GNU time captured wall, user and system CPU time, and peak RSS for the measured command and waited descendants. Comparison applies to the answer for these branch targets. The workflows differ in persistence and in general reference coverage.

## Replay

Save the assembly and checker below in a Linux or WSL scratch directory as `references.S` and `check.py`. Supply the absolute path to the release executable as `CUTS`.

```sh
clang -fuse-ld=lld -nostdlib -static references.S -o xref-x86
clang --target=aarch64-linux-gnu -fuse-ld=lld -nostdlib -static references.S -o xref-arm
llvm-objdump -d xref-x86
llvm-objdump -d xref-arm
llvm-readelf -l xref-x86 xref-arm
python3 check.py "$CUTS"
```

Run `rea xrefs <elf-path> <target-address> --provider ghidra --format json` for each callee and branch target in the table. Check provider memory bytes with `rea read-bytes <elf-path> <entry-address> --length <segment-size> --provider ghidra --format json`, using `0x201170` and 40 bytes for x86-64 and `0x210170` and 44 bytes for AArch64. For the stripped PIE, use target `0x101280` with Ghidra and `0x1280` with cuts on the listed binary.

```asm
.text
.globl _start
.type _start,%function
_start:
#if defined(__x86_64__)
    sub $8, %rsp
direct_first:
    call callee
direct_second:
    call callee
    lea callee(%rip), %rax
indirect_site:
    call *%rax
    test %eax, %eax
branch_site:
    je branch_only
    xor %eax, %eax
branch_only:
    add $8, %rsp
    ret
#elif defined(__aarch64__)
    str x30, [sp, #-16]!
direct_first:
    bl callee
direct_second:
    bl callee
    adr x9, callee
indirect_site:
    blr x9
branch_site:
    cbz w0, branch_only
    mov w0, #0
branch_only:
    ldr x30, [sp], #16
    ret
#endif
.size _start, .-_start
.globl callee
.type callee,%function
callee:
#if defined(__x86_64__)
    mov $1, %eax
#elif defined(__aarch64__)
    mov w0, #1
#endif
    ret
.size callee, .-callee
.section .note.GNU-stack,"",%progbits
```

```python
import concurrent.futures
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

cuts = str(Path(sys.argv[1]).resolve())
fixtures = {
    "xref-x86": {
        "entry": 0x201170, "callee": 0x201192, "branch": 0x20118d,
        "sites": [(0x201174, "e819000000"), (0x201179, "e814000000"), (0x201189, "7402")],
        "indirect": 0x201185, "exec_bytes": 40,
    },
    "xref-arm": {
        "entry": 0x210170, "callee": 0x210194, "branch": 0x21018c,
        "sites": [(0x210174, "08000094"), (0x210178, "07000094"), (0x210184, "40000034")],
        "indirect": 0x210180, "exec_bytes": 44,
    },
}


def verify(elf, expected, store):
    def cmd(*args):
        return json.loads(subprocess.check_output((cuts, *args, "--store", store), text=True))

    body = Path(elf).read_bytes()
    digest = hashlib.sha256(body).hexdigest()
    entry = expected["entry"]
    callee = expected["callee"]
    branch = expected["branch"]
    assert cmd("import", elf)["binary_id"] == digest
    prepared = cmd("sweep-prepare", digest)
    sweep = (digest, prepared["sweep_id"])
    assert prepared["candidate_count"] == prepared["pending"] == 2

    def build():
        return cmd("xref-build", *sweep)

    def read(index, target, *options):
        return cmd("xref-to", digest, index["index_id"], hex(target), *options)

    empty = build()
    assert empty["coverage"]["pending_candidates"] == 2
    assert read(empty, callee)["total"] == 0
    assert cmd("sweep-run", *sweep, "--max-candidates", "1")["pending"] == 1
    partial = build()
    assert partial["index_id"] != empty["index_id"]
    assert partial["coverage"]["pending_candidates"] == 1
    assert read(partial, callee)["total"] == 2
    assert cmd("sweep-run", *sweep, "--max-candidates", "1")["pending"] == 0

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        index, *duplicates = pool.map(lambda _: build(), range(4))
    assert all(other == index for other in duplicates)
    assert index["index_id"] != partial["index_id"]
    assert index["status"] == "partial"
    coverage = index["coverage"]
    assert coverage["candidate_count"] == coverage["graphs_indexed"] == 2
    assert coverage["pending_candidates"] == 0
    assert coverage["references"] == 3 and coverage["indirect_sites"] == 1
    assert read(empty, callee)["total"] == 0
    assert read(partial, callee)["references"] == read(index, callee)["references"]
    assert index == build()

    pages = [read(index, callee, "--offset", str(offset), "--limit", "1") for offset in (0, 1)]
    assert [page["next_offset"] for page in pages] == [1, None]
    assert all(page["target"] == callee and page["total"] == 2 for page in pages)
    assert read(index, callee, "--offset", "2", "--limit", "1")["references"] == []
    branch_page = read(index, branch)
    assert branch_page["index"] == index
    assert branch_page["target"] == branch and branch_page["total"] == 1
    assert branch_page["next_offset"] is None
    graph = next(row["result"]["graph_artifact_id"] for row in cmd("sweep-page", *sweep)["entries"]
                 if row["candidate"]["address"] == entry)
    for page, (source, raw), kind in zip((*pages, branch_page), expected["sites"],
                                         ("call", "call", "conditional_branch"), strict=True):
        reference, = page["references"]
        assert reference["source"] == source and reference["function_address"] == entry
        assert reference["kind"] == kind and reference["graph_artifact_id"] == graph
        assert reference["bytes"] == raw and reference["size"] == len(raw) // 2
        offset = source - entry + 0x170
        assert body[offset:offset + reference["size"]].hex() == raw
    assert read(index, expected["indirect"])["total"] == 0
    print(elf, index["index_id"], coverage)


for elf, expected in fixtures.items():
    with tempfile.TemporaryDirectory(prefix="cuts-xref-check-") as store:
        verify(elf, expected, store)
```

## Guarded jump-table references

Schema v2 adds one inferred `jump_table` edge for each distinct destination of a validated table in a pinned graph. The row carries the original indirect branch bytes. Its graph pin and source address identify the instruction with the original table bytes and selector mapping. The coverage counter `indirect_sites` still counts all indirect sites, and `resolved_table_sites` reports which sites supplied table edges.

CLI queries recovered all eight expected destinations in each of five verified x86-64 or AArch64 ELF switch fixtures. Changing two selector rows to share one destination produced one reference to that destination for that source graph. A malformed AArch64 dispatch produced the same v1 index ID and target pages as the prior release.

The ZIP-to-universal-to-arm64 Mach-O sweep produced eight inferred references to the independently verified destinations. A restarted HTTP MCP process could read all eight references after the original input snapshot and source graph were moved aside in the scratch store. The same release rebuilt the old direct-only v15 sweep's index under the same v1 ID. The replay is `/tmp/cuts-macho-switch-20261119/check_workflow.py`. [Jump table validation](native-jump-tables.md)

## Native data references

Linked x86-64 and AArch64 ELF fixtures recovered all 11 expected references with their exact source bytes and virtual addresses. LLVM disassembly, the linker symbols, and an independent ELF program-header reader supplied the coordinates. The x86-64 fixture exercised RIP-relative address formation, read, write, and read-modify-write operands. The AArch64 fixture exercised ADR, a literal load, and adjacent ADRP pairs for address formation, load, and store. Both ELF fixtures returned the expected string and scalar bytes at their original file offsets. They rejected a byte request for BSS and requests above the 4,096-byte limit.

Six HTTP sessions across two server processes requested the default and data-enabled indexes concurrently for each ELF. Both modes returned their own deterministic IDs. One-row incoming pages and one-block outgoing pages returned the same source evidence after restart and with both input copies offline. The release CLI and HTTP API agreed on the saved indexes and byte payloads. The prior CLI returned the same default index ID and metadata.

REA 6.5.0 with Ghidra 12.1.4 returned seven of the eight independently identified instruction sources in the four exact-address queries for the linked string and scalar. The absent entry was the AArch64 `ADD` at `0x2101c8`, paired with the `ADRP` at `0x2101c4`, for the string at `0x2001ac`. Ghidra also returned sources in ELF header metadata. The comparison scores only the listed instruction sources.

A linked x86-64 PE32+ fixture independently verified two outgoing references and the exact readable `.rdata` and `.data` payloads at their preferred image addresses. For both slices of a real universal Mach-O, CLI and HTTP MCP returned the same 32 bytes at virtual address `0x4240`. The reported original offsets were `0x5240` for x86-64 and `0x10240` for AArch64. Those bytes matched the parent FAT binary and the two standalone thin dylibs. A loader test also exercises overlapping mappings and unsupported Mach-O `SG_HIGHVM`.

### Cost on saved stripped executables

Three rotated trials per mode built each index from already published `gofmt` graphs on WSL2 ext4 on a Ryzen 9 9950X3D. Each trial published a fresh index from the cloned store. The CLI was pinned to CPU 10 for x86-64 and CPU 18 for AArch64. Timings cover process startup through publication, including reading the saved graph packs. They exclude sweep discovery and decompilation.

| Linux input | Graphs | Data rows added | Median wall, prior / default / data | Median peak RSS, prior / default / data | Pack bytes, default → data |
| --- | ---: | ---: | ---: | ---: | ---: |
| x86-64 | 3,228 | 14,597 | 0.22 / 0.22 / 0.22 s | 12,992 / 12,500 / 13,012 KiB | 2,482,103 → 3,029,227 |
| AArch64 | 3,181 | 13,913 | 0.23 / 0.22 / 0.21 s | 12,288 / 11,780 / 12,296 KiB | 2,519,394 → 3,040,839 |

Both inputs had partial sweep discovery. The default packs matched the prior build byte for byte. The v4 packs retained every previous reference row and graph pin. An independent reader verified all chunk digests, and LLVM confirmed samples across the reported operand categories. The CLI paged 1,788 references to one target on x86-64 and 1,779 on AArch64 while enforcing the 128-row request limit. These results measure additional indexed operands and sampled correctness.

The prior and current CLI SHA-256 values were `adb159c3fb31af64762158ee75f5876edc8930c42bf274ac5fe5501f28727cb8` and `bfd3f650fda3017fd05b6e24c91f46cc1fe045e65a100c338208f44c0c34fb27`. The MCP SHA-256 was `2cf7768ccdcf3c1fd9ad9c489b2b7dfdd7a1ff8c6975ab09aee8e9b97ed834fa`. The paired ELF fixtures and provider outputs are in `/tmp/cuts-data-xref-validation-iddi9awz`, the PE check is in `/tmp/cuts-data-xref-pe-hgok4jm6`, and the indexed executable trials are in `/tmp/cuts-xref-go-jl7lp_zo` in WSL.
