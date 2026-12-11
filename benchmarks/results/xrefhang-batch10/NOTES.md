# xrefhang (batch 10b): a corrupted ELF made the reference index build spin

Track `xrefhang`, branch `worktree-agent-a6afb2bf2b169461e`, started from
`int8` at `96a7e15a`. CPUs 6-9 (Windows mask `3C0`, WSL `taskset -c 6-9`,
`-j 4`). Scratch `C:\zb10-xrefhang`, WSL `~/zword-bench/b10-xrefhang*`.

## The fault

Input: `C:\zb10-cpp\hostile\2-hier-gcc-O2`, a mutated copy of
`tests/fixtures/classes/hier-gcc-O2` (GCC -O2 build of the class fixture)
with eight section headers damaged.

Reproduced on plain int8 (Windows GNU release build of `96a7e15a`):

| command | result |
|---|---|
| `zword find-function --store s 2-hier-gcc-O2 main` | 94 ms, `partial` (function index builds fine) |
| `zword xrefs --store s 2-hier-gcc-O2 0x20c0` | killed by a 30 s wall limit, 100% of one CPU, budget 2000 ms ignored |

Cause: the last step of the quick reference build (`quick_refs::build`),
the scan of data sections for pointers to function starts
(`scan_data_pointers`). Section 21 (`.init_array`, `SHT_INIT_ARRAY`) has
`sh_size = 0xe974d780502f5108` instead of 8. `pointer_data_ranges` takes
the declared size, so the range is 0x48d8..~2^63.8. The scan reads 1 MiB
at a time; each read outside file-backed memory fails and the loop stepped
the cursor by 1 MiB and tried again, without counting the failed read
against any bound (the 256 MiB `MAX_DATA_SCAN_BYTES` limit counted only
bytes actually read). About 2^44 failed reads: a hang. The stage runs after
the per-function decode loop, where the call's deadline is no longer
checked, so the budget did not stop it either. This one field alone is
enough (the test patches only it).

Every one-call tool that builds the reference index (`xrefs`, `callers`,
`callees`, `find_string` references, `list_classes`/`read_class`, `prepare`,
MCP `build_reference_index`) went through this loop.

## Fix (design)

`scan_data_pointers` now bounds the work by the input's own mappings:

- A mapped read can succeed only when it starts inside a file-backed
  mapping (`Image::read_mapped_range` needs file backing at the start
  address; `quick_refs::Layout::mapped` is exactly those ranges). After a
  failed read the cursor moves to the first later point of the same 1 MiB
  stride that lies inside a mapping (`next_data_read`), or the range ends.
  The skipped points are those whose reads would fail, so on any image the
  rows found are the same as before: output is unchanged where the old loop
  terminated. A declared size up to 2^64 now costs one step per mapping.
- Failed reads that start inside a mapping (a read straddling a mapping's
  end) are counted; past `MAX_DATA_SCAN_BYTES / 1 MiB` (256) the scan stops
  with `data_scan_limit_reached` set, so the index is `partial` with that
  reason in its coverage.

The data scan is not resumable across calls (the partial-state file records
the next function only), so it is bounded rather than budget-checked: at
most 256 MiB read plus 256 failed reads plus one step per mapping and
range. On the reproducer the whole `xrefs` call now takes 159 ms and
answers `partial`.

No sweep profile, analyzer id or store format changes.

## Over MCP

`fuzz/mcp_repro.sh` starts `zword-mcp` on stdio (WSL, CPUs 6-9), imports
the hostile file by path and makes one call, wall limit 30 s:

| build | `xrefs` (address 0x20c0) | `list_classes` |
|---|---|---|
| int8 `96a7e15a` | no reply in 30 s (budget 2000 ms) | no reply in 30 s |
| fix `e61a57aa` | 10 ms, `partial`; server CPU 0.00 s in the 5 s after | 10 ms, `complete`; CPU 0.00 s after |

## Fuzzing the other preparation stages

Tools in `fuzz/` (copies of the scratch scripts that produced the numbers):

- `mutate.py <src> <out> <n> <seed>`: deterministic mutants of one binary.
  12% truncations (64 B, 512 B, 4 KiB, random length), 10% flipped bits
  (header, tail where ELF section tables live, anywhere), the rest
  corrupted fields chosen from a per-format table: ELF header counts and
  offsets, every program header's offset/vaddr/filesz/memsz, every section
  header's type/flags/addr/offset/size/link/info/entsize, symbol table rows
  (value, size, shndx, name), dynamic `d_val`s; PE section count, symbol
  table, entry, SizeOfImage, data directories, every section's sizes and
  offsets, export directory counts and arrays, import descriptors,
  exception directory rows; Mach-O ncmds/sizeofcmds, segment
  vmaddr/vmsize/fileoff/filesize/nsects, every section's addr/size/offset/
  reloff/nreloc, symtab, dysymtab, linkedit data commands, dyld info. Values
  are boundary values (0, 0xff.., 2^31, 2^63, ...), random, scaled, off by
  one or eight, single bit flips. `FIELD_COUNTS` sets fields per mutant.
- `fuzz_one.sh`: per input, each stage on a fresh store under
  `timeout -s KILL`: `prepare --wait --no-strings` (function index plus the
  whole reference scan, no budget), `find-string --budget-ms 2000` (string
  index), `prepare --budget-ms 2000` (all three), `import` +
  `sweep-prepare`.
- `analyze.py`: flags a kill at the wall limit, a panic, an exit other than
  0/1, or a time over max(4000 ms, 2x the unmutated original + 1 s) for the
  budgeted stages and over 2x original + 2 s for the unbudgeted ones.

Runs (WSL, `taskset -c 6-9`, 4 inputs in parallel; corpus is the eight
gate binaries; unmutated originals take 24-470 ms per stage):

| run | build | mutants | fields per mutant | wall limit | rows | flagged |
|---|---|---|---|---|---|---|
| r1 | fix | 60 x 8 | 1-3 | 60 s | 1,952 | 0 |
| r2 | int8 | 120 x 8 | 2-16 | 30 s | 3,872 | **105** (35 inputs x 3 stages) |
| r2 | fix | same 960 inputs | | 30 s | 3,872 | 0 |
| r3 | fix | 150 x 8 | 4-32 | 30 s | 4,832 | 0 |

Seeds: r1 101, r2 202, r3 303 (`mutate.py` is deterministic, so
`fuzz_run.sh <build> <tag> <n> <seed>` with the same `FIELD_COUNTS`
regenerates the inputs; the mutant files themselves were deleted to save
WSL disk).

All 105 int8 flags are kills at the wall limit in the three stages that run
the reference scan (`prepare_wait`, `prepare`, `find_string`), on 7
`elf-a64-gofmt`, 6 `elf-x64-python3.12`, 7 `elf-x64-tar`, 4
`macho-arm64-BootabilityBrain` and 11 `macho-arm64-gofmt` mutants. Every
one has a huge declared size on a non-executable data section: ELF
`sh_size` (e.g. python mutant `m202-031`: section 22's `sh_size` 8 ->
0x8d063f6e00000008 is its only effective change) or Mach-O section `size` (e.g. gofmt
`lc4.s5.size` 0x4611a -> 0x390ae220e37f7f5). The fault is the same loop
reached through two section tables (`pointer_data_ranges` takes ELF
section sizes and Mach-O/PE section `file_size`); the fix covers both. No
PE mutant hung (the PE path goes through the same fixed loop; the image
loader appears to reject or clamp PE section sizes before it, not checked
further). No panic, no crash, no other slow stage (function
index, string index, sweep-prepare) on either build. Mutants the importer
rejects (truncations, broken magic) answer `error`/`failed` in
milliseconds (360 rows each run).

Single-field reproducers, checked on both builds (`fuzz/check_min.sh`,
`prepare --wait --no-strings`, 20 s limit):

| input | int8 | fix |
|---|---|---|
| `hier-gcc-O2`, `.init_array` `sh_size` = 0xe974d780502f5108 | killed at 20 s | 28 ms |
| `hier-macho-O2.dylib`, `__DATA_CONST,__const` size = 0xe007403ed193265e | killed at 20 s | 32 ms |

Both are tests that patch the committed fixtures in memory, so no new
binary is committed.

## Gate binaries: output unchanged

`fuzz/ident.sh`: `prepare --wait` on each of the eight gate binaries with
int8 and with the fix. Function index id, reference index id, reference
count, status, string index id and the SHA-256 of the published
`quick-references-v3.zwi` are identical on all eight (e.g. shell32: refs
`5aaeeacf305501e0`, 232,673 references, zwi `b9904471...`).

## Suites and fast gate

- `cargo fmt --check`: clean.
- Linux (WSL, `657d7fc7`, CPUs 6-9, `-j 4`): 2,093 passed, 0 failed, 28
  ignored.
- Windows GNU (`657d7fc7`): 2,081 passed, 0 failed, 25 ignored (`C:\zb10-xrefhang\wintest.log`, read by the integrator after the track's session ended).
- Fast gate, `FAST_GHIDRA=0`, `FAST_CPUS=6-9`, plain int8 `96a7e15a` at
  13:29 and the fix `657d7fc7` at 13:33 in the same session: every
  correctness row, fact and native-replay count is identical (the two
  `fast-gate-summary.json` files differ only in job timings, load,
  paths, instruction counts and RSS). Native replay: 606 / 597 passed,
  415 / 395 structured and passed, on both. Both verdicts are `FAIL` for
  the same reasons already present on int8 (the cpp track's int8 gate
  shows them too): the macho-arm64-gofmt `find_by_string` self-check,
  42 rows / 4 facts against the published baselines, and the notepad peak
  RSS guard (int8 +11.1%, fix +10.2% over the speed baseline).
  Instructions, fix against int8: +0.17% to +0.27% on all eight binaries
  (sweep path, which this change does not touch; within the 1% bound).
  Peak RSS fix against int8: lower or equal on seven (0% to -3.7%),
  +0.8% on shell32 (65,148 -> 65,688 KB), within run-to-run spread.

## State and next steps

- Done: cause found, fix in `src/quick_refs.rs`, reproducer test
  `a_data_section_with_a_corrupt_huge_size_is_scanned_in_bounded_time`
  (patches the committed fixture `tests/fixtures/classes/hier-gcc-O2` at the
  one field), `a_macho_data_section_with_a_corrupt_huge_size_is_scanned_in_bounded_time`
  and `a_failed_data_read_moves_to_the_next_stride_point_inside_a_mapping`.
- Done: MCP reproduction on both builds; fuzz runs r1, r2 (int8 and fix),
  r3; reference indexes byte-identical on the eight gate binaries; both
  suites; fast gate against plain int8 in the same session.
- Not done: the data pointer scan is bounded, not budget-checked (it is
  not resumable: the partial-state file records only the next function);
  a resumable data scan would need a new partial format. The fuzzing
  drove the CLI one-shot path; the MCP path builds the same stages with
  the same code (the function index on a background thread), checked only
  with the reproducer. The class track's other two hostile copies
  (`0-`, `1-hier-gcc-O2`) finish in 147 and 318 ms on int8.
- Next steps: (1) give the post-loop stages of `quick_refs::build` (data
  pointers, anchored strings, chained parents) a resumable state so they
  also honour the deadline; (2) add the fuzz driver's section-size
  mutations to `tests/common` hostile families so CI covers the reference
  scan; (3) fuzz PE export/exception tables and Mach-O chained fixups with
  longer runs.
