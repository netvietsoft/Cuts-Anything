# radare2 (mainstream-compare-1): install, adapter and smoke test

Tool: radare2 6.2.6 with r2ghidra 6.2.6 (`pdg`, ghidra-native 0.7.2 vendored), r2dec 6.2.0 (`pdd`) and r2mcp 1.9.0 (radare2-mcp, stdio MCP). These are the latest releases as of 2026-11-20.

Adapter: `benchmarks/replay/mainstream-compare/adapters/radare2.py`. It uses the peer adapter interface from `peer-compare/adapters/README.md`, and its docstring describes how each function maps onto radare2.

Install: `install/radare2-fetch.sh` (the only step with network access), then `install/radare2-build.sh` (offline).

Results: `smoke.json` (notepad, tar, BootabilityBrain), `support.json` (all 8 files), and `SHA256SUMS` / `urls.txt` (the downloads).

## Sources and integrity

| Artifact | Source | SHA-256 | Verification |
| --- | --- | --- | --- |
| radare2-6.2.6.tar.xz | github.com/radareorg/radare2 release 6.2.6 | 1a0e09c0f781337ae8cd3f4a1d295ac64344d0b019031f75755dbc8e246b9f8a | matched the release's `checksums.txt` |
| r2ghidra-6.2.6.tar.xz | github.com/radareorg/r2ghidra release 6.2.6 | 4fe9aeb4ab226b6b552b5d61a284f9b6b08b20579bbac1bcaa6785bfe957991f | none published; hash recorded |
| r2ghidra_sleigh-6.2.6.zip | same release (the `r2ghidra-sleigh` dependency of r2pm's r2ghidra recipe) | dc824a89a0cdb589407932875da1e3e5eb86f8f8fa37e01920489a73b73efc2c | none published; hash recorded |
| r2dec-6.2.0-src-with-deps.zip | github.com/wargio/r2dec-js release 6.2.0 (the repository r2pm's db/r2dec points to) | 3bca1319f3cd4e60050c2bdc62061cae2739e8bc85f654eecb26f4e374837559 | none published; hash recorded |
| radare2-mcp-1.9.0.tar.gz | github.com/radareorg/radare2-mcp tag 1.9.0 archive | c8fa0684d9d83bd39fdbe1e199f8c272cf1c161315ec96a1203b09e034e22eff | none published for the source; hash recorded |
| meson-1.9.1-py3-none-any.whl | PyPI (build tool only: r2pm's r2dec recipe needs meson) | f824ab770c041a202f532f69e114c971918ed2daff7ea56583d80642564598d0 | matched PyPI's published sha256 |

The build follows the radare2-pm database recipes: db/r2ghidra (`configure` + `make -C src`, with the sleigh zip as its dependency), db/r2dec (meson + ninja) and db/r2mcp (`configure` + `make`). The recipes' user-install step is replaced by an install into `/root/zword-bench/mainstream/radare2/prefix`, because HOME is a tmpfs in the measurement sandbox.

The prefix is configured as `/tool`, which is also where the sandbox mounts it. The build ran inside bwrap with no network, on CPU 30, with `-j1`.

Optimisation settings:

- **radare2:** plain `./configure` compiles with `-g` and no `-O`. The build uses the flags of the official Debian packaging (`sys/debian.sh`): `CFLAGS="-Wno-cpp -Wno-unused-result -O2"`.
- **r2ghidra:** `CFLAGS=-O2`, as in its own `dist/debian/build.sh`.
- **r2dec:** meson `--buildtype=release`.
- **r2mcp:** its `src/Makefile` ignores CFLAGS, so it is built with `-g`. It is a thin JSON-RPC layer, and the analysis itself runs in libr at `-O2`.

Nothing was installed system-wide, and there were no apt changes.

## Sandbox (identical to the peer harness)

- `taskset -c 30 bwrap` with read-only `/usr`, the prefix read-only at `/tool`, and the corpus read-only at `/corpus`.
- Only `mainstream/radare2/out` is writable, mounted at `/out`.
- `HOME=/tmp` (tmpfs), `--unshare-all` with no network, and `--clearenv`.
- `SLEIGHHOME` points at the installed sleigh files, because r2ghidra's compiled-in default is under `$HOME`. `LD_LIBRARY_PATH=/tool/lib` is set because r2mcp is linked without an rpath.
- GNU time runs inside bwrap, directly around `r2` or `r2mcp`.

## Configuration choices (fairness)

**Analysis levels.** The documented levels are `aa` (symbols and the entry point) and `aaa` (adds calls, references, types and noreturn propagation; this is what the radare2 book recommends and what r2mcp's `analyze level 2` runs). r2 calls `aaaa` "experimental".

- The `analyse` row figures use `aaa`.
- `levels` adds `aa` and `aaaa` from the same number of runs, without decompilation.
- On tar, `aaaa` finds 975 functions against 624 with `aaa`, at about the same CPU (1.38 s against 1.29 s). It is a candidate for the rows if the driver prefers coverage. On notepad and BootabilityBrain, `aaaa` finds the same count as `aaa`.

**Relocations.** `bin.relocs.apply=true`: r2 itself prints a hint to enable it, and r2mcp sets it too.

**Decompiler.** The rows use r2ghidra `pdg`. r2dec `pdd` is available with `decompile(..., decompiler="pdd")`, and the smoke records it.

**Per-function timeout.** r2ghidra's own `r2ghidra.timeout` forks a child for each call and throws away its caches. So the adapter enforces the limit itself: 60 CPU-seconds of r2 since the last function marker (`FUNC_TIMEOUT_S`), with a wall backstop of 10x that.

- A function that hits the limit is killed and counted as a `timeout` failure.
- The sweep then restarts from the project at the next function.
- The first version of this watchdog used wall time. With CPU 30 shared, it reported 16 false timeouts on tar. For example, 0x48a50 needs 8.5 s of CPU but took 30 s of wall time. With the CPU-based limit, tar has 1 timeout (0x24e00).

**First answer.** `first_answer` uses `af @ A; pdg @ A`, which is the fastest documented single-function path with no whole-binary pass. The `aaa; pdg @ A` path is reported in `variants`.

## Support (all 8 corpus files)

Every file loads, `aaa` lists functions, and the batch-4 target decompiles with `af` + `pdg`. The table below comes from `support.json`: one run each on CPU 30. The aaa CPU column is in seconds and includes the project save. Function counts include import stubs.

| File | Format | aa | aaa | aaa CPU s | Borer | zword | target pdg |
| --- | --- | --- | --- | --- | --- | --- | --- |
| pe-x64-notepad.exe | PE x86-64 | 1 | 344 | 0.78 | 481 | 523 | complete |
| pe-x64-ntdll.dll | PE x86-64 | 2134 | 4095 | 12.0 | 4441 | 6352 | complete |
| pe-x64-shell32.dll | PE x86-64 | 812 | 17320 | 26.4 | 33242 | 34280 | complete |
| elf-x64-tar | ELF x86-64 | 233 | 624 (214 imports) | 1.19 | 606 + 214 thunks | 1034 | complete |
| elf-x64-python3.12 | ELF x86-64 | 2322 | 4319 | 22.2 | 11399 | 12221 | complete |
| elf-a64-gofmt | ELF AArch64 | 27 | 2935 | 6.57 | 3179 | 3181 | complete |
| macho-arm64-BootabilityBrain | Mach-O arm64e | 13921 | 13942 | 26.7 | 13352 | 13957 | complete |
| macho-arm64-gofmt | Mach-O arm64 | 3234 | 3298 | 8.43 | 3185 | 3254 | complete |

## Smoke test (notepad, tar, BootabilityBrain)

These figures are not measurements. During the runs, CPU 30 was shared with other agents' ghidra-mcp and angr processes (seen with `ps -o psr`). Wall times are 3-4x the CPU times, and the CPU times themselves were inflated: notepad `aaa` took 3.76 s in the smoke and 0.78 s in the later quiet survey. Real figures need the driver on an unshared CPU.

**What works.** Every adapter function returned on all three files: `supports`, `analyse`, `list_functions`, `first_answer`, `warm_read` (+ `live`), `decompile` with pdg and pdd, the five agent tasks through the CLI, and the same tasks through r2mcp.

**Whole-binary sweep (aaa + pdg):**

- **notepad:** 343 of 344 functions decompiled, 1 timeout (0x140013154). Sweep 33 s CPU, peak 625 MB RSS.
- **tar:** 409 of 410 non-import functions decompiled, 1 timeout. Sweep 627 s CPU: a few functions dominate, for example 0x24a10 alone takes 36 s of CPU.
- **BootabilityBrain:** with a 1800 s wall budget, 2715 functions were decompiled, 1 failed, and 10660 were not reached. That is about 0.16 s of CPU per function, so a full sweep is roughly 2200 s of CPU.

**First answer.** `af` + `pdg` takes 0.1-0.6 s of CPU. `aaa` + `pdg` takes 1.8 s (tar) to 34 s (BootabilityBrain).

**Warm read.** Reopening the project and running `pdg` costs more than the cold `af` path: 0.9 s against 0.1 s on tar, and 6.1 s against 0.6 s on BootabilityBrain. An r2 project is a replayed command script (`rc.r2`): 2.6 MB on tar and 47.6 MB on BootabilityBrain. It holds analysis, not pseudocode.

**Agent tasks.** All tasks answered on all three files except the following:

- **notepad `find_by_name __chkstk` is None** on both paths. The name is Borer's helper-signature name, and r2 lists the function as `fcn.140027440`.
- **tar `find_by_string` through the CLI returned []**. The referencing code (0x35123 ...) is in no `aaa` function. r2mcp found 0x340f0, because its `anal.hasnext` finds more functions.
- **tar callers:** 18 of the 42 call sites lie outside any `aaa` function. The CLI answer has 7 callers and the MCP answer has 9.

## Findings and limitations (radare2-side)

1. **CLI and MCP analyse differently.** r2mcp sets `anal.hasnext=true`, `emu.str=true` and `anal.strings=true` before analysing. Its level-2 analysis therefore lists 876 functions on tar against 624 for CLI `aaa`, 542 against 344 on notepad, and 16329 against 13942 on BootabilityBrain. The CLI rows keep radare2's own defaults.
2. **Project reload loses functions.** On BootabilityBrain, the saved project reloads with 13760 of 13942 functions, and r2 reports "Cannot add dupped function" errors. Warm-mode tasks run on the reloaded state; `R2_TASK_MODE=cold` reanalyses instead.
3. **r2mcp's string tools are limited.**
   - In r2mcp's default sandbox (grain `exec,socket`), the `search` tool refuses any range over 64 KiB ("Sandbox restricts search range").
   - `list_strings` prints the text without addresses.
   - On BootabilityBrain, `list_strings` with a filter finds nothing, because the `izqq` output is cut before the filter applies.
   - The adapter therefore derives the `str.<name>` flag (a Python copy of `r_name_filter`), resolves it with `calculate`, and passes it to `xrefs_to`. Each such answer is marked `flag_derived` (and `fallback` when the flag comes from the query text).
4. **MCP output is paged.** `decompile_function` and `disassemble_function` return pages of 1000 lines, so the adapter follows `pagination.nextCursor`.
5. **MCP costs.** Tasks are counted as requests after `open_file` + `analyze level 2` + `use_decompiler pdg`, which are setup (`setup_requests` 3). The server's CPU comes from `/proc`, and GNU time totals are taken when the session closes.
