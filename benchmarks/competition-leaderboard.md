# Historical reverse-engineering comparisons

These are historical, workload-scoped comparisons, not a ranking of a current downloadable release. A separate qualified peer result at prior source `4b096eae` covers one cold Apple arm64e known-entry window, described in [scoped peer evidence](public-peer-evidence.md#apple-arm64e-known-entry-window-against-stock-ghidra-at-4b096eae). Final-source and six-host package qualification remain open. IDA Pro 9.5, Binary Ninja 6.0, and Hopper have no matched run in this record, so their speed, memory, and recall remain unranked. There is no verified overall winner across all formats or workflows.

## Current tools and where they fit

Historical replay records cited below remain private pending source and rights review. [Scoped peer evidence](public-peer-evidence.md) separates their candidate identities, the `4b096eae` 80-byte Apple result, and the unranked Android diagnostics.

| Tool | Capabilities relevant to the comparison | What the benchmark establishes |
| --- | --- | --- |
| **Cuts Anything** | Local Rust CLI and MCP. Discovery, graph, IR, pseudocode, references, resumable concurrent sweeps, and bounded views with original-byte and file-offset evidence. A new process can reopen qualifying outputs after the source disappears. | Measured wins and losses below. Native semantics and format support remain explicit per artifact. [Architecture](../docs/architecture.md) · [Console coverage](playstation-console-coverage.md) |
| **IDA Pro 9.5** | Interactive type editing, debugger, FLIRT signatures, Hex-Rays pseudocode, IDAPython, `idalib` and first-party MCP. Version 9.5 documents CellOS PPU ILP32 analysis and decompilation, Apple kernelcache loading, and UEFI analysis. The separate SPU disassembler has documented support. | Unmeasured on the benchmark fixtures. The verified stock SPU disassembly feature does not establish SPU pseudocode support. [IDA 9.5](https://docs.hex-rays.com/release-notes/9_5) · [Pro](https://hex-rays.com/ida-pro) · [Official MCP](https://github.com/HexRaysSA/ida-mcp) · [Headless](https://hex-rays.com/ida-pro-headless) |
| **Binary Ninja 6.0** | Interactive analysis, decompiler and layered IL, debugger, extensible loaders, first-party GUI MCP and licensed headless MCP. Documented coverage includes PE, Mach-O, ELF and PowerPC, with edition-specific decompilers. | Unmeasured on the benchmark fixtures. PowerPC SPE is distinct from Cell SPU. [Features](https://binary.ninja/features/) · [Editions](https://binary.ninja/purchase/) · [MCP](https://docs.binary.ninja/guide/mcp.html) |
| **Stock Ghidra 12.2 PUBLIC** | Open-source desktop and headless analysis with decompiler, processor modules and scripting. | Strong reference coverage on the three fully qualified pseudocode delivery rows. Its fast symbol-only imports and full analyzed exports are scored in distinct workloads. [Stock release](https://github.com/NationalSecurityAgency/ghidra/releases/tag/Ghidra_12.2_build) |
| **Borer 0.3.0-dev** | Rust desktop, CLI and MCP for native analysis. | Competitive first-answer latency and the fastest qualified output on the small iOS sample. Unsupported on the exact PS3 PPU stock probe. [Borer](https://github.com/imjustprism/borer) |
| **RE Argo 0.1.0 `b020f2a`** | Stock CLI routes in this corpus provide fast inventory and some native pseudocode. | Recovers all 138 scoped PPU starts. Its tested PPU pseudocode is unsupported. Several very fast whole exports missed original reference entries. Exact peer methodology (private record) |
| **Hopper** | Mac-native interactive analysis, Objective-C and Swift support, C-like pseudocode, Python scripting, integrated MCP, and LLDB or GDB support. | Unmeasured on the benchmark fixtures. [Hopper](https://www.hopperapp.com/) |
| **radare2 and Cutter/Rizin** | Scriptable open-source analysis and the Cutter desktop frontend. Decompiler output depends on the selected backend. | The older eight-artifact test covers CLI and plugin-specific agent operations. These routes are not the stock Ghidra rows. [radare2](https://github.com/radareorg/radare2) · [Cutter](https://github.com/rizinorg/cutter) · Measured routes |
| **angr and RetDec** | angr exposes programmable execution, lifting and decompilation. RetDec provides an LLVM-based machine-code decompiler. | angr led repeated live retrieval on six supported inputs in the older comparison. RetDec has separate measured offline routes. [angr](https://docs.angr.io/en/latest/analyses/decompiler.html) · [RetDec](https://github.com/avast/retdec) · Measured routes |
| **REA with Ghidra provider and Kuna** | Additional command-based competitors in the behavior-qualified AArch64 and selected-function tests. REA and RE Argo are distinct tools. | Measured on the named workloads below. [Verified AArch64 results and versions](aarch64-whole-qualification.md) · [Selected PS5 function](ps5-native-preview.md) |

On the native Windows host, the installed IDA 9.5 `idat.exe` stopped before analyzing the PS3 PPU ELF, a private game DLL, and PS5 sectionless ELF. After the license agreement was accepted, the desktop app reached Quick Start and then reported that it found no valid license file when opening a new input. The headless retry also stopped before creating an analysis database. IDA speed and coverage remain unmeasured. Native Windows Cuts Anything `280f93e01623` returned text for all 2,849 independently witnessed starts across the three benchmark inputs. Its 5,104 saved export rows, sweep IDs, and sealed manifests matched the pinned Linux results byte for byte. [Hex-Rays installation and activation](https://docs.hex-rays.com/getting-started/install-ida)

## Library and executable coverage

| What comes in | Verified Cuts Anything workflows | Coverage boundary |
| --- | --- | --- |
| Windows EXE and DLL, Linux ELF and `.so`, macOS and iOS Mach-O and `.dylib` | Loaded-image inspection and native function decompilation on supported architectures. The corpus includes Windows system DLLs, Linux shared objects, universal Mach-O slices, and Apple arm64e. | Completeness depends on the instruction set, ABI, and available entry evidence. The matched headless results below establish rankings on their named inputs. [Supported inputs](../README.md#what-it-reads) · Robustness corpus |
| Static `.a` and `.lib` archives and object files | Archive catalog and member extraction. The robustness corpus includes 22 archives and 53 extracted members. x86-64 and AArch64 ELF and COFF objects can be analyzed through a synthetic link layout. | Thin archives reference files outside the archive. Mach-O `MH_OBJECT` members have symbol inspection, with relocatable code analysis unsupported. Archive sample counts · [Object analysis](../docs/agent-workflow.md#navigation-by-task) |
| .NET, Android, Java, and WebAssembly | Durable, format-specific sweeps on original Newtonsoft.Json, Termux:Boot, Gson, and sql.js artifacts. | Validation measures each format's defined methods or bodies and reports partial and absent results. The four-tool native table does not establish an overall bytecode ranking. In two-pair K-9 diagnostics, Cuts Anything's manual MCP slice route was slower than JADX while its bulk CLI route was faster; same-method peer coverage, crash recovery, and a 40-pair gate remain open. [Managed and bytecode corpus](corpus.md#managed-code-and-bytecode) · [Android diagnostics](public-peer-evidence.md#android-multi-dex-diagnostics-against-jadx-unranked) |
| Apple firmware, PlayStation 1 through 5, and original Xbox | Selected package catalogs and exact extraction, executable discovery and pseudocode, and selected media workflows. | Support depends on the exact package layer, executable, or codec. Known gaps include PS4 PFS traversal and PS5 inner firmware interpretation. [Firmware coverage](real-firmware.md) · [Console coverage](playstation-console-coverage.md) |

These results give Cuts Anything broad coverage of common binaries and libraries. Ghidra and IDA document overlapping loaders, and the corpus has no matched format-by-format result against every peer. [Ghidra loaders](https://ghidra.re/ghidra_docs/api/ghidra/app/util/opinion/package-summary.html) · [IDA supported formats](https://docs.hex-rays.com/8.5/user-guide/disassembler/supported-file-formats)

## Whole-binary pseudocode delivery

This table ranks **historical text delivery at independently witnessed starts** on the named builds. It does not grade every operand, current package quality, or the separate 80-byte Apple known-entry answer. Each witnessed start needed nonempty, address-attributed pseudocode from a stock or public workflow. No function addresses were supplied to the analyzers. Cells show median wall time, peak RSS, and delivered reference entries. Rankings count only runs that supplied every reference entry. The underlying reports describe exact builds, routes, worker budgets, and page-cache conditions. Some additional inferred functions and effects remain unverified.

| Binary | First qualified | Second qualified | Third qualified | Other measured result |
| --- | --- | --- | --- | --- |
| macOS arm64 `gofmt`, 3,184 | **Cuts Anything** 6.126 s · 35.3 MiB · 3,184 | Borer 14.226 s · 102.2 MiB · 3,184 | Ghidra 109.724 s · 844.7 MiB · 3,184 | RE Argo 1.190 s · 209.5 MiB · 3,176. Proof (private record) |
| macOS arm64e `BootabilityBrain`, 12,703 | **Cuts Anything** 12.926 s · 58.8 MiB · 12,703 | Borer 32.565 s · 186.6 MiB · 12,703 | Ghidra 313.269 s · 1,018.1 MiB · 12,703, one run | RE Argo 2.153 s · 317.4 MiB · 8,416. Proof (private record) |
| Windows x64 private game DLL, 2,653 | **Cuts Anything** 5.526 s · 38.9 MiB · 2,653 | Borer 13.590 s · 100.6 MiB · 2,653 | Ghidra 131.771 s · 960.3 MiB · 2,653 | RE Argo 4.330 s · 301.3 MiB · 1,407. Proof (private record) |
| iOS arm64e math dylib, 6 | **Borer** 47 ms · 43.4 MiB · 6 | Cuts Anything 172 ms · 19.7 MiB · 6 | Ghidra 13.424 s · 630.8 MiB · 6 | RE Argo 36 ms · 14.9 MiB · 0. Proof (private record) |
| PS3 `basic.ppu.elf`, 138 | **Cuts Anything** 168.285 ms · 27.8 MiB · 138 | Ghidra 12.100 s · 617.4 MiB · 138 | — | RE Argo and Borer report unsupported. Cuts Anything results are all partial. [Proof](ps3-ppu-whole-export.md) |
| PS2 `HOEPS2.elf`, 4,518 | **Cuts Anything** 5.984 s · 39.0 MiB · 4,518 | — | — | Ghidra emitted text at 1,735 verified starts and used a different opcode at the original R5900 witness. RE Argo emitted 10 verified entries. Borer reported unsupported. [Four-tool PS2 proof](hoeps2-four-tool.md) |
| PS5 sectionless Brotli ELF, 58 | **Cuts Anything** 310 ms · 24.2 MiB · 58 | — | — | Borer 553 ms · 50.6 MiB · 56. Ghidra 15.957 s · 662.6 MiB · 42. RE Argo 36 ms · 14.9 MiB · 0. Proof (private record) |

Against the other qualifiers on the first three rows, Cuts Anything had 2.3–2.5 times the wall-time throughput of Borer and 17.9–24.2 times that of stock Ghidra. These are export-delivery measurements. The original BootabilityBrain Cuts Anything build also emitted 52 false starts on inline data. A subsequent build withheld all 52 and retained the 12,703 original reference deliveries. BootabilityBrain precision audit (private record) · Retest (private record)

The separate `4b096eae` cold Apple known-entry check passed a 40-pair original-byte and scoped-answer gate and favored Cuts Anything on wall time, CPU, and RAM. Ghidra returned a smaller reply, and Cuts Anything partially rendered one instruction per arm. That result does not re-rank these historical whole-export rows or establish whole-function, native Mac, or broad Apple superiority. [Scope and numbers](public-peer-evidence.md#apple-arm64e-known-entry-window-against-stock-ghidra-at-4b096eae)

On the same HOEPS2 ELF, Cuts Anything `1ac92aaebe63` verifies conditional-move effects at 1,161 original instruction addresses across 795 decompiled functions. The 5,133 saved graph IDs match the preceding build. Complete results rose from 257 to 264. [PS2 conditional-move replay](hoeps2-four-tool.md#conditional-move-decompilation-in-v79)

Cuts Anything `ca1e3cf4d0fe` adds verified COP1 memory effects at 6,237 original sites across five PS2 inputs. The same build serves the first pinned decompilation request after restarting MCP in 2.419 ms for the selected PS3 PPU function and 27.606 ms for the selected SPU function. The previous build took 17.420 ms and 309.052 ms on those same pins. [PS2 COP1 replay](hoeps2-four-tool.md#cop1-word-accesses-in-v80) · [Matched PS3 cache timings](playstation-console-coverage.md#saved-ps3-decompilations-after-an-agent-restart)

The later paired console and mobile cohort found Cuts Anything at 148.53 ms and 58 of 58 on PS5, versus 515.53 ms and 56 of 58 for Borer. On iOS both delivered all six. Measured inner wall was 49.05 ms for Cuts Anything versus 26.54 ms for Borer. Paired publication timings (private record)

In the earlier small iOS rematch, Cuts Anything `32f1ffff256c` took 47.10 ms median versus 49.28 ms for its baseline and 25.84 ms for Borer. Each delivered all six original function-start records. Cuts Anything also retained 25 authenticated stubs omitted by the Borer stock C export. Median peak RSS was 19.8 MiB for Cuts Anything and 45.3 MiB for Borer. Matched timings and saved-artifact checks (private record)

On the larger original iOS `MobileSafariSettings` dylib, Cuts Anything `799e4b69df86` delivered all 1,989 verified code starts and took 2.205 seconds versus 3.590 for Borer. Cuts Anything won all ten pairs with less than half the peak RSS. The medium `SafariUsageBundle` lead changed between cohorts. Borer led all 15 pairs on the small input in the final rematch. Three-input iOS rematch and exact coverage (private record)

On `SafariUsageBundle`, Cuts Anything `0d8b739733d0` now recovers the four original Objective-C selector tails missing from its prior export. With those starts added to the gate, Cuts Anything, stock Borer and stock Ghidra each deliver 65 of 65. Borer leads the paired wall timing at 108.39 versus 113.00 ms for Cuts Anything. Ghidra took 19.673 seconds in a separate three-run cohort on the same CPU. Stock RE Argo produced zero bodies. Original branch witnesses and four-tool comparison (private record)

With the existing `dist` build profile, Cuts Anything used about 31% less executable space and 14% less peak memory on SafariUsageBundle than the release-profile build. The matched peer cohort was nearly even on wall time, with Borer winning eight of 15 pairs. The separate directory barrier optimization was reverted after timing showed a slowdown on the larger iOS dylib. Build profile and durability rematches (private record)

Cuts Anything `d834f5cddb71` removes one full input read on the fresh-store path. The original Windows MSHTML DLL went from 48.23 MB of logical source reads to 24.21 MB, and the default prepare median was 824.62 ms against 838.02 ms for the old release. Borer remained ahead in fresh whole-image export on the two small and medium iOS inputs. [Cold path and matched results](native-cold-path.md)

Cuts Anything `217d33977de6` recovers register-specific Objective-C retain and release inputs on the original iOS arm64e images. In the latest matched release cohort, Borer leads the small image at 28.91 to 43.97 ms and the medium image at 110.14 to 111.58 ms. Cuts Anything leads the largest image at 2.126 to 3.467 seconds with all 1,989 verified starts in both exports. Original call witnesses and matched timings (private record)

Full-run batch grouping reduced the large iOS export from 2.099 to 1.925 seconds on one core and from 1.048 to 0.832 seconds on eight equal cores. Stock Borer took 3.408 and 0.574 seconds, respectively, with the same verified start coverage. Borer led on the two smaller single-core fixtures. Matched speed and durability checks (private record)

Later compact-store experiments improved the tested default iOS CLI. On eight cores, adaptive scheduling cut SafariUsageBundle from 48.10–48.19 ms to 32.44–33.50 ms. Stock Borer still led both cohorts at 30.97–31.24 ms. Retaining the private export in memory cut 0.43–0.90 ms on one-core CloudBookmarks against the file-backed control, and Borer still led all four CloudBookmarks medians. In the separate optimized linker experiment, MobileSafariSettings took 448.51 ms against Borer's 585.51 ms and won all 18 pairs. All these exports met their independently verified start counts and detached replay checks. Adaptive timing and replay (private record) · Retained export (private record) · Large linker trial (private record)

In the optimized adaptive distribution, SafariUsageBundle led stock Borer in both eight-core default cohorts at 29.19 and 28.16 ms against 29.42 and 29.81 ms. It won 12 and 15 of 18 pairs. The same distribution preserved a MobileSafariSettings lead at 490.36 against 594.68 ms and won 17 of 18 pairs. CloudBookmarks still lacked a repeatable lead by both median and paired majority. All three originals preserved their exact saved rows, graph and decompilation pins, and separately witnessed starts. Optimized default and fixed-width cohorts (private record)

The later opt-in private bulk writer beat stock Borer on one-core CloudBookmarks in two cohorts. Its medians were 19.41 and 19.94 ms against 20.12 and 20.56 ms, with 14 and 12 paired wins. Borer retained both two-core leads. The same release retained the SafariUsageBundle and MobileSafariSettings leads and reproduced the exact detached artifacts. The private path skipped three scratch-file publications while retaining both public durability sequences. Single-group writer timings and fault checks (private record)

The integrated opt-in distribution also beat stock Borer on CloudBookmarks in both implicit eight-core cohorts. Its medians were 17.54 and 17.95 ms against 17.74 and 19.12 ms, with 13 paired wins each. Both original smaller inputs beat Borer in both one-core cohorts on the same build. The larger MobileSafariSettings export took 477.86 vs 605.11 ms and won 18 of 18 pairs. Borer kept both two-core CloudBookmarks leads and the first eight-core SafariUsageBundle median. Integrated codec, worker and verified-read measurements (private record)

Re-exporting a saved sweep on Cuts Anything `280f93e01623` takes 307.57 ms on gofmt and 395.82 ms on the private game DLL, down from 382.84 and 480.39 ms on `5479edf8b547`. Every paired output, graph pin, and decompilation pin matched. [Saved export timing and fresh-sweep results](saved-export-speed.md)

The subsequent `38c8c8d88e1c` fresh sweep used 2.37% to 2.64% fewer retired user instructions across gofmt, the private game DLL, and the PS5 fixture. All 30 runs preserved export bytes and pins. Elapsed results were mixed. [Profile and exact fresh-sweep results](fresh-sweep-work.md)

The `459b691df993` follow-up measures the shared snapshot reader and simplifier changes on the same three inputs. [Buffered sweep results](buffered-sweep.md)

The latest round isolates the remaining callee body reads, reduces provenance allocations, and streams complete batch segments from their original columns. [Sweep profiles and matched results](sweep-callee-and-pack.md)

## Intel Mach-O and large Windows PE

Stock Cuts Anything `86bfdae35bfb`, Borer `0.3.0-dev`, and Ghidra 12.2 emitted text at all 1,537 independently verified entries of the official stripped Intel macOS `jq` 1.8.2. Each start matched its original `LC_FUNCTION_STARTS` table bytes and first instruction. Ghidra verified the mapped bytes in its own loader. The tools discovered functions from the original binary. Cuts Anything reported 1,434 complete and 103 partial at these entries, and Borer emitted an inline assembly marker at one entry. [Official jq build and digest](https://api.github.com/repos/jqlang/jq/releases/assets/453012782)

Cuts Anything and Borer also delivered text at all 23,044 independently verified entry addresses in Windows x64 `shell32.dll`. The witness set uses primary `.pdata` entries, unwind records and original entry bytes. Cuts Anything emitted 34,280 text rows, with 12,211 complete and 10,833 partial at witnessed entries. Borer emitted 33,943 C bodies. An earlier one-core stock Ghidra run timed out during PE analysis. The follow-up on four physical cores completed analysis, verified the exact bytes at all 23,044 preferred addresses, then hit the 540-second external cap during C export. Its provisional export contained 4,533 complete text rows, including 4,200 witnessed starts.

A later stock Ghidra 12.2 qualification used eight physical cores and eight observed parallel decompiler callbacks. It verified the original bytes at all 23,044 preferred entry addresses, committed 32,455 rows, and exited normally. It emitted C text at 23,041 witnessed starts. Entries `0x18013a684`, `0x18036b538`, and `0x1803adf40` hit the default 30-second per-function timeout and emitted no text. This run misses the whole-text gate for a three-tool speed ranking. Its exact distributions, entry witnesses, source scripts, process logs, and per-row text hashes are recorded in `cuts-private-shell32-ghidra-evidence.zip` SHA-256 `25dea6e2e2fc293186d06449d459875b88df14c29a964f73416430d5125614a2`.

A separate diagnostic reopened a copy of the saved Ghidra project and set a 120-second limit for each of the three timed-out functions. All three emitted C. The saved source project stayed byte-identical. Cuts Anything emitted partial pseudocode for all three, and Borer emitted C bodies. Their verified `.pdata` owners span 49,721, 60,723, and 49,528 bytes, respectively. This result identifies the default per-function timeout as the observed cause of the three missing texts. The targeted retry is separate from the fresh whole-binary ranking. See `cuts-private-shell32-ghidra-retry-evidence.zip` SHA-256 `bb33b078ae4ed9d87648ee0ec3ec2b079cd510e4a4b875eedec5afac1f8637c9`.

Six preregistered order-balanced rounds per input used eight physical cores on one WSL2 host, warmed originals, and fresh offline ext4 workspaces. Each run had to export text at every witnessed start. Medians give wall time through durable exit, user plus system CPU time, and peak RSS.

| Input | Cuts Anything | Borer | Stock Ghidra |
| --- | --- | --- | --- |
| Intel macOS `jq`, 1,537 witnesses | 1.224 s wall · 7.09 s CPU · 102 MiB | **1.206 s wall** · 7.97 s CPU · 195 MiB | 64.626 s wall · 84.22 s CPU · 1,392 MiB |
| Windows x64 `shell32.dll`, 23,044 witnesses | **6.142 s wall** · 24.92 s CPU · 289 MiB | 12.086 s wall · 77.47 s CPU · 519 MiB | No qualifying export |

Cuts Anything won all six Windows pairs and two of six `jq` pairs against Borer. On `jq`, Ghidra and Cuts Anything shared every start in Cuts Anything's export. Ghidra's sole extra entry, `0x1000d5500`, is a synthetic external entry for the undefined libSystem import `__tlv_bootstrap`. It lies outside the Mach-O's original segments and Ghidra logged a decode error at that location. These trials qualify whole-text delivery at matched starts. Real-binary semantic equivalence remains open.

An authored AArch64 switch replay checked emitted text against independently executed original instructions in ELF, PE DLL and Mach-O dylib fixtures. Cuts Anything, Borer and Ghidra 12.1.4 each agreed in 72 of 72 cases spanning all eight switch arms, out-of-range values, upper register bits and two global values. Deliberately wrong default returns failed in every tool's replay. Cuts Anything printed 64-bit argument and return types despite the authored 32-bit signature. The IR preserves observed register widths. Those observations constrain the inferred interface and can fit multiple source declarations.

A separate replay on three real Windows private game DLL functions checked original returns and memory effects on 576 inputs. Cuts Anything's emitted bodies passed all 576 vectors. Stock Borer and Ghidra each passed 192 vectors on the hex parser. Borer's two string comparisons hit pointer/integer compile errors, and Ghidra's `__cdecl` declaration hit the common adapter's signature check. After signature-only adjustments, both peers passed all 384 additional vectors. The original replay and the adjusted diagnostics preserve each tool's observed result and its limitations.

### Shared simplifier experiment

Fresh single-worker profiles on Cuts Anything `86bfdae35bfb` put CFG refinement at 13.68% to 21.21% and the simplifier at 9.93% to 11.73% of sampled user cycles across ELF, PE and Mach-O. The scratch candidate reused simplifier operand-offset and block vectors. Six order-balanced pairs per input reproduced the exact 11,334 export rows, their graph and decompilation pins, and the prior sweep IDs. Baseline and candidate reproduced the saved exports in an isolated sandbox with the original and capture absent. Eighteen sampled graph pages and 36 complete IR and SSA documents matched byte for byte. The candidate passed 1,689 release tests with 22 ignored.

Single-worker matched counter runs used 0.21% to 0.24% fewer retired user instructions. Default-worker median wall time changed from 1.112 to 1.109 s for ELF, 1.125 to 1.108 s for Mach-O, and 1.314 to 1.315 s for PE. The candidate won 2, 4 and 3 of six pairs respectively. The observed wall-time gains were mixed, so the candidate stays in scratch.

The measured stock exports summary has SHA-256 `85020755642d32126147e2bccf8454fb1f68afbd7d12edda2d89e114ac2af442`. Raw paired runs, profile summaries, correctness receipts and the scratch patch are preserved in local `cuts-private-native-benchmark-evidence.zip` SHA-256 `42dbabe2d649ac0e1f5ea36ca069c245ce764190968576ae2b66b2e7aa84ee84`.

### Private graph proof speed

Private callee traversals no longer format instruction text for no-return proofs. The proof still uses the same instruction bytes, edges and limits. Six order-balanced pairs on eight WSL2 physical cores reproduced all 13,000 saved export rows and their exact pins. Offline re-export reproduced the original archives. Twenty-four sampled graph pages and 48 whole IR and SSA documents matched with the input and capture inaccessible. Both builds used the ordinary release profile.

| Real input | Baseline wall | Graph change wall | Change | Paired wins |
| --- | ---: | ---: | ---: | ---: |
| Linux ARM64 `gofmt` | 1.098 s | 1.065 s | 3.0% less | 6 / 6 |
| macOS ARM64 `gofmt` | 1.090 s | 1.032 s | 5.3% less | 5 / 6 |
| Intel macOS `jq` | 1.311 s | 1.258 s | 4.0% less | 5 / 6 |
| Windows x64 private game DLL | 1.261 s | 1.255 s | 0.4% less | 4 / 6 |

Median CPU was 2.8% to 5.7% lower. Median peak RSS rose by less than 1.2% on each input. The paired trials verify timing and artifact parity between the two Cuts Anything builds. The stock-tool Intel `jq` ranking above used the earlier pinned distribution.

A fresh six-pair Intel `jq` comparison on the exact combined ordinary release build gave Cuts Anything a 1.248 s median versus 1.141 s for stock Borer. Borer won all six pairs. Both covered all 1,537 witnessed starts. Cuts Anything's median CPU was 7.306 s versus 7.609 s and median peak RSS was 110 MiB versus 196 MiB. These values include full export and normal exit.

### Cold first answer and warm retrieval

The same known-entry AArch64 switch was queried across ELF, PE, and Mach-O. Each tool and phase had a separate payload replay qualification against 24 original machine-code input and state cases. All 27 cold launches and all 540 warm replies matched the qualified result for their route. Each input used one assigned WSL2 physical core throughout.

| Input | Cuts Anything cold | Borer cold | Ghidra 12.2 cold | Cuts Anything warm | Borer warm | Ghidra 12.2 warm |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ELF | 20.809 ms | 11.604 ms | 10.013 s | 0.0467 ms | 0.504 ms | 10.669 ms |
| PE | 21.120 ms | 11.019 ms | 14.894 s | 0.0471 ms | 0.488 ms | 9.814 ms |
| Mach-O | 42.699 ms | 15.551 ms | 9.509 s | 0.0446 ms | 0.496 ms | 8.802 ms |

Cold Cuts Anything used the durable `decompile` CLI. Warm Cuts Anything served a pinned pseudocode page from a loaded MCP session. Borer used stock full decompilation and Ghidra used its stock decompiler in headless mode. The three warm sessions per input and tool each excluded loading and one query, then recorded 20 replies. Resource receipts keep backend lifetime CPU and peak RSS separate from reply wall time. The same function family establishes a phase comparison for a known address.

The separate transient text benchmark used a fresh `preview-native-functions` process for one supplied entry. Both routes had to return the function's complete text. Both tools passed 24 semantic checks per input before timing, and all 36 timed replies matched the prior qualification. Each Cuts Anything preview also checked original source bytes at its returned spans. Six order-balanced pairs per input gave Cuts Anything medians of 4.895 ms for ELF, 5.003 ms for PE, and 4.945 ms for Mach-O. Borer medians were 7.108, 7.417, and 7.699 ms respectively. Cuts Anything won all 18 pairs. It uses a private temporary copy and leaves zero retained pins on this route.

Separately, the private MCP change now omits unrequested tokens before copying and serializing pseudocode lines. Two balanced cohorts covered 32 page shapes per format across the saved Linux ARM64 `gofmt`, macOS ARM64 `gofmt`, and Windows x64 private game DLL artifacts. The audited cohort measured native backend CPU directly. Median first token-free reply latency fell 6.4% to 9.0% after a token-bearing page prime, and median backend CPU for that request fell 7.4% to 8.4%. It won all 18 paired median comparisons. Exact repeats hit the existing result cache and were effectively tied. All checked replies matched the same stored page, including its offsets and original-byte source evidence.

The combined private build at `7b9c574` passed 1,690 release tests with 22 ignored. The exact executable build reproduced all 13,000 rows and sweep IDs from the four real inputs used in the graph experiment. CLI and MCP passed the restart check with the input and capture offline. On the saved real PE sample, the default reply matched the token-bearing page with 984 token spans removed and its remaining fields preserved.

The local `cuts-private-phases-and-speed-evidence.zip` contains the exact build and input pins, raw timed responses, qualification receipts, and SHA-256 manifest. The archive SHA-256 is `7a54c37cf7edf715b80b36cca403df460e1be9892e2a8121782562d7e085f8d1`. The corresponding cold preview and warm retrieval chart is `cuts-cold-warm-latency.svg` SHA-256 `4ba1e452456353153c137ea6488569d2aea9c0fb7227089a83821f051c7a8e2e`.

### Private profile-guided build and real agent task

The locally trained Linux x64 distribution build at `7b9c574` matched all eleven plain-build repository fixture comparisons. The highest required glibc symbol version was `GLIBC_2.34` on both executables. The exact CLI and MCP restart smoke reproduced saved artifact pages with both source and snapshot offline.

Six balanced fresh ext4 pairs per input compared this distribution with pinned stock Borer on eight WSL2 physical cores. Every export delivered text at every independent entry. The table gives wall time through durable exit, user plus system CPU time, and peak RSS.

| Input | Witnesses | Cuts Anything | Borer | Cuts Anything wins |
| --- | ---: | --- | --- | ---: |
| Linux ARM64 `gofmt` | 3,179 | 0.978 s wall · 4.44 s CPU · 68 MiB | 2.029 s wall · 13.61 s CPU · 182 MiB | 6 / 6 |
| Windows x64 `shell32.dll` | 23,044 | 6.006 s wall · 24.03 s CPU · 289 MiB | 11.803 s wall · 75.83 s CPU · 520 MiB | 6 / 6 |
| Intel macOS `jq` | 1,537 | 1.146 s wall · 6.58 s CPU · 105 MiB | 1.163 s wall · 7.65 s CPU · 194 MiB | 4 / 6 |

The Intel Mac margin was 1.5% by median. The prior ordinary release comparison used separate executables and favored Borer. The stock Ghidra parallel exporter smoke within a two-worker cap reproduced all 1,667 sorted rows from the earlier serial `jq` export, including every witnessed entry. The parallel route uses the stock C++ exporter's decompiler API and has an untimed qualification receipt. [Ghidra 12.2 C++ exporter](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.2_build/Ghidra/Features/Decompiler/src/main/java/ghidra/app/util/exporter/CppExporter.java)

Four order-balanced agent pairs used the same prompt, output schema, model (`gpt-6.2-sol`) and reasoning effort to answer a real hex parser question from Windows private game DLL. Both tools matched every cursor advance, return value, failure store, source address, and original instruction byte in all four trials. Each answer cited two genuine read-only calls. Cuts Anything used two pinned pages and Borer used decompilation plus disassembly. Borer won all four end-to-end pairs, with median time 16.026 s versus Cuts Anything's 18.835 s. Cuts Anything's native calls took 1.243 ms median versus Borer's 315.660 ms. Median token counts were 59,748 for Cuts Anything and 59,668 for Borer. They include cached inputs and the model session overhead. This result covers the preloaded real-function task.

Six new Cuts Anything-only pairs asked the same real-function question with one shared prompt, output schema, and stock MCP tool schema. The harness forwarded a 29-line page or followed the returned cursor to gather the same 29 lines in two pages. All twelve answers and original-byte citations passed. One page won five of six pairs and cut median agent time from 18.961 s to 17.791 s. The tool responses fell from 4,565 to 3,549 bytes. Provider receipts report 79,827 median total tokens for two pages and 69,544 for one page, including cached inputs. Median uncached input counts were 21,454 and 21,669, respectively. This is a Cuts Anything paging comparison with its own paired trials. The raw answers, calls, and scoring receipts are in `cuts-private-agent-page-evidence.zip` SHA-256 `9527375ae551f679e6424d31769b42eabf309bc1d421d71d97dcb6bbbdd08447`.

### Exact `4afc243` whole-export comparison

A fresh profile trained from the exact post-lookup source at `4afc243` reproduced all eleven ordinary-build fixtures. The installed PGO binaries matched the compiler outputs that delivered all 39,127 archived rows across the three real inputs below. The ordinary and PGO Linux x64 builds entered six balanced rounds with pinned Borer on eight WSL2 physical cores. Every trial matched the expected tool-specific archive and its complete independent set of entry witnesses. The time includes fresh durable export through process exit.

| Input | Witnesses | Ordinary Cuts Anything | PGO Cuts Anything | Borer | PGO wins vs. Borer |
| --- | ---: | ---: | ---: | ---: | ---: |
| Linux ARM64 `gofmt` | 3,179 | 1.037 s | 0.977 s | 1.992 s | 6 / 6 |
| Intel macOS `jq` | 1,537 | 1.177 s | 1.161 s | 1.182 s | 4 / 6 |
| Windows x64 `shell32.dll` | 23,044 | 6.238 s | 6.082 s | 11.999 s | 6 / 6 |

The PGO build also beat its same-source ordinary build in five, four, and six pairs, respectively. Its median CPU and peak RSS were lower than Borer's on all three. The private PGO package, SHA-256 `9d9761715f7a801638808993c957f32957361c2b9ef77344c594708de667d1ac`, contained the exact ranked binaries. The installed CLI and MCP reopened the pinned fixture offline after restart. Raw rounds, fresh training and binary provenance, archived export checks, and package replay are in `cuts-private-current-native-v5-evidence.zip` SHA-256 `c07454d5b85662db2c400430a2203eb9b368ba020db996c00cac3de1ae6f6f94`.

An independently frozen three-tool Intel macOS `jq` cohort used the same exact PGO Cuts Anything, pinned Borer, and stock Ghidra 12.2 on the same eight physical cores. Every one of the six permutations delivered text at all 1,537 verified original starts and reproduced the corresponding archive. The Ghidra preflight verified every original entry byte. Its timed rounds used the capped stock parallel decompiler API and included headless import, analysis, final C export, and project save. The median results were as follows.

| Tool | Wall time | CPU time | Peak RSS |
| --- | ---: | ---: | ---: |
| Cuts Anything PGO | 1.144 s | 6.50 s | 103 MiB |
| Borer | 1.170 s | 7.67 s | 195 MiB |
| stock Ghidra 12.2 | 43.823 s | 73.87 s | 1,374 MiB |

Cuts Anything won five of six paired rounds against Borer and all six against Ghidra. The median Ghidra run took 38.3 times as long as the median Cuts Anything run. The gate scores text at independently witnessed starts. The peer texts have separate semantic status, including 103 partial Cuts Anything results and one Borer inline-assembly result at those starts. The raw rounds and scripts are in `cuts-private-jq-three-tool-v5-evidence.zip` SHA-256 `91406fba2f5a7fc694d7801f47b97d8f39df6e2e7ea137c0b07ac6ea373d3e91`. The chart `cuts-private-speed-leaderboard-v5.svg` has SHA-256 `bed88465b908d0facd9d5d4c510af91d13641199febdbb3022aea82779d09d36`.

Four additional agent pairs used exact `4afc243` PGO MCP and pinned stock Borer on a preloaded function from the same Intel `jq` input. Both arms used the same model, prompt, output schema, and original-byte oracle. The measured answers covered four inputs to an unsigned 32-bit threshold and cited the comparison bytes at `0x100064578`. All eight answers passed. Cuts Anything supplied pseudocode and original bytes in one read and Borer supplied them in two. The median native tool times were 0.848 ms for Cuts Anything and 149.482 ms for Borer. Borer won three of four end-to-end pairs with a 15.716 s median versus Cuts Anything's 18.040 s. The 85.509 s first Cuts Anything turn remains in the raw results. Median provider token counts were 58,035 for Cuts Anything and 78,081 for Borer including cached context. Median uncached input counts were 20,186 and 29,793. Exact producer and reader identity, native evidence, answers, and usage receipts are in `cuts-private-agent-jq-v5-evidence.zip` SHA-256 `b6b9c25d3517548f578ccb709f4f96fb091ac52cbd4688a4d145872a6e8452c4`.

### Exact `2b18e41` arena whole-export comparison

The arena build and its predecessor trained their own PGO profiles. The decoded-instruction arena was the only Rust source change between them. Six balanced rounds per input measured both exact Linux x64 builds and pinned Borer on eight WSL2 physical cores. Every run produced its pinned archive and delivered text at every independently witnessed entry.

| Input | Verified starts | Arena Cuts Anything | Prior Cuts Anything | Borer | Arena wins vs. prior / Borer |
| --- | ---: | ---: | ---: | ---: | ---: |
| Linux ARM64 `gofmt` | 3,179 | 0.972 s | 0.985 s | 1.995 s | 4 / 6 · 6 / 6 |
| Windows x64 `shell32.dll` | 23,044 | 5.971 s | 6.035 s | 11.805 s | 4 / 6 · 6 / 6 |
| Intel macOS `jq` | 1,537 | 1.026 s | 1.139 s | 1.162 s | 6 / 6 · 6 / 6 |

The arena build's median CPU and peak RSS were lower on all three inputs than the previous profile-guided build's. On Intel `jq`, CPU fell from 6.42 s to 5.80 s and peak RSS from 104 MiB to 97 MiB. The Linux and Windows median export times improved about 1% to 2%. The Intel median improved about 10%.

The separately frozen Intel macOS `jq` comparison tested arena Cuts Anything, Borer, and stock Ghidra 12.2 with capped parallel decompilation. All six balanced rounds produced each tool's pinned archive and text at all 1,537 witnessed original starts. Cuts Anything had a 1.014 s wall median, 5.70 s CPU, and 96 MiB peak RSS. Borer had 1.184 s wall, 7.69 s CPU, and 201 MiB peak RSS. Ghidra had 44.460 s wall, 74.07 s CPU, and 1,382 MiB peak RSS. Cuts Anything led both peers in all six rounds.

The fresh Linux x86-64 GNU `tar` gate found text at 606 of 606 original FDE witnesses for Cuts Anything, 603 for Borer, and 395 for Ghidra. Ghidra's relocated ELF base was normalized against the original byte map. This case measures coverage with different per-tool text totals. The actual missing-address lists are in the qualification receipt.

On macOS ARM64 `gofmt`, all three tools delivered text at all 3,184 original Go function-table witnesses in six balanced rounds on the same eight WSL2 cores. Cuts Anything's medians were 1.080 s wall, 4.35 s CPU, and 73 MiB peak RSS. Borer's were 1.994 s wall, 13.40 s CPU, and 192 MiB peak RSS. Stock Ghidra's were 57.888 s wall, 142.66 s CPU, and 1,954 MiB peak RSS. Cuts Anything led both peers in all six rounds. The stock Ghidra median was 53.6 times Cuts Anything's median on this export. See `cuts-private-macos-arm64-rank-v6-evidence.zip` SHA-256 `8f97604207fa71847d691778b8d5d95c47086388b52d31d0d863cc0ccecc10a3`.

Cold first answers and offline reads used independent scopes. The exact durable `jq` answer was 187.18 ms median on arena Cuts Anything and 190.16 ms previously. Mac ARM64 `gofmt` was 73.51 ms and 73.17 ms. The three authored durable cases had matching complete replies and slight increases below 0.35 ms each. The separate authored transient cases matched the original-byte evidence with no persisted artifact files and took 5.03–5.15 ms median. Warm offline paged MCP reads returned identical pinned responses and had 0.115–0.123 ms medians, measured after server startup and warmup. These phase comparisons use the two Cuts Anything builds.

The expanded chart `cuts-private-speed-leaderboard-v6-expanded.svg` has SHA-256 `3a9e8ab8cd1197bda3eeda72dc9fcaac4e629332334098a25f110e45b8301889`. The frozen plans, raw rounds, cold and warm receipts, and additional coverage gates are in `cuts-private-arena-speed-v6-evidence.zip` SHA-256 `bfade22c5ec4f06c0058c7df9b17b5e680d606394347fe24982fda18c5888d07`.

### Native semantics spot checks

Static checks on the exact `4afc243` exports verified code and data spans against original bytes before reading the pseudocode. Exact `2b18e41` reproduced the same audited export bytes. These cases score signatures and individual behaviors separately from function-start coverage.

| Input and original behavior | Result |
| --- | --- |
| Linux ARM64 `gofmt`, `internal/bytealg.IndexByte` and `IndexByteString` | Cuts Anything's wrapper forwards the search byte, while the rendered callee signature omits it. The original vector duplicate instruction consumes the search byte. Twelve later vector-related operations remain opaque. [Go assembly](https://github.com/golang/go/blob/go1.27.4/src/internal/bytealg/indexbyte_arm64.s) |
| Windows x64 `shell32.dll`, `DllGetVersion` at `0x18025e640` | Original branches check the pointer and size before copying version data. Cuts Anything and Ghidra render a 64-bit return for the signed 32-bit HRESULT contract. Borer renders a 32-bit unsigned return and represents the multi-byte source as a one-byte string literal. [Windows Shell version contract](https://learn.microsoft.com/en-us/windows/win32/shell/versions) |
| Intel macOS `jq`, number-literal function at `0x100021750` | All three tools preserved the inspected nonliteral, NaN, infinity, cached-pointer, and signed-size branch operations. Allocation and conversion effects on the uncached path await behavior checks. [jq number implementation](https://github.com/jqlang/jq/blob/jq-1.8.2/src/jv.c) |

The earlier `86bfdae` Windows private game DLL replay matched 576 inputs across three native parser functions. The current build has separate coverage and evidence checks. The original-byte checks, historical replay pins, and comparisons are in `cuts-private-native-semantics-v6-evidence.zip` SHA-256 `9bc03e3ff54ce30613245082b8bcf18b95a98951db271315aedb9023039604f5`.

The pinned `IndexByteString` IR already records the exact `X2[7:0]` read at the `DUP`. Opaque comparison, reduction, and lane-move effects interrupt the modeled data flow to the return. A scratch `UMOV` lift matched LLVM MC on all 64 tested width and lane encodings and passed 11 isolated Rust tests. It is gated behind a new IR schema. The remaining vector effects and rendered signature still need work. See `cuts-private-a64-umov-v6-evidence.zip` SHA-256 `4b1d80796d74a0e09eb51855cee8ac0d240c071b2dceaceb7e85268337935903`.

The later `efdf422` scratch compile also models vector `CMEQ` and `ADDP`. On the same stripped Linux ARM64 `gofmt` input, its explicitly selected IR schema renders the third argument `x2` and reads its low byte at the original vector duplicate instruction at `0x193f0`. The function IR reports 55 exact instructions and zero opaque instructions, compared with 43 exact and 12 opaque in the checked earlier IR. The independent vector oracle checked all 32 single-match positions. The focused AArch64 suite passed 86 tests. Both old pins and the new profile's saved result reopened through CLI and MCP offline. The new profile is scratch-only. Full default-profile and cross-architecture validation remain open. See `cuts-private-a64-indexbyte-render-v7-evidence.zip` SHA-256 `ae50427838882fcf4408372fc67c39bd3a50ded21fc1d162ce92b1a58dbab4ed`.

#### Default ARM64 vector lifting

Linux AArch64 ELF sweep v84 and qualifying Mach-O ARM64 sweep v85 now lift register `CMEQ`, integer `ADDP`, and `UMOV` into IR 44. Mach-O eligibility resolves the existing ARC, DIT, and cleanup requirements first. The new route applies to otherwise-native functions whose vector instructions match the modeled forms and whose graph has no calls or detached cleanup. Old sweep keys and graph-analysis revisions remain readable.

Ordinary CLI sweeps and address-based decompilation recovered `x2` on both original `gofmt` binaries. All 3,181 ELF and 3,254 Mach-O graph pins matched the prior build. Only nine ELF and eight Mach-O semantic pins changed. Each input gained two results marked complete. All 6,363 independently witnessed starts still returned text. New and old pinned graph, pseudocode, IR, and SSA reopened through CLI and MCP with both inputs and saved captures offline.

Both binaries contain the same 224-byte original `IndexByteString` routine and now emit the same 56-line pseudocode. An isolated AArch64 QEMU check executed the original machine code and compiled the emitted pseudocode verbatim with independent intrinsic definitions. Both returned the byte-search oracle's result on all 108,864 padded-buffer cases. The corpus spans alignments 0–31, lengths 0–80, and matches at every position including outside the logical input. It also verifies that only the low byte of `x2` controls the search.

The release suite passed 1,705 tests, with 22 ignored. An initial synthetic test expected complete IR despite a helper call with explicitly partial ABI effects. The corrected test verifies five exact instructions, one partial call, and zero opaque instructions from the saved IR document. Separate detached checks preserve real arm64e ARC 54/36 and cleanup 56/36, Mach-O DIT 41/37, and R5900 53/43 pins. Selector tests exercise the combined ARC/cleanup/DIT branch. A retained real artifact on that combined branch remains unverified. See `cuts-private-default-a64-vector-v8-evidence.zip` SHA-256 `a56b0943df4aae97987403dbd23ae705d229e2211c9119d9919cc3dbad7de13e`.

Six balanced ordinary-release pairs per input on the same eight WSL2 cores used fresh ext4 stores and checked both profile-specific archives. Linux ARM64 `gofmt` median wall moved from 0.755 to 0.761 s, CPU from 4.50 to 4.55 s, and peak RSS from 72.6 to 70.6 MiB. Mac ARM64 `gofmt` median wall moved from 0.763 to 0.762 s, CPU from 4.53 to 4.49 s, and peak RSS from 79.8 to 80.3 MiB. The ranges overlap on both inputs. Every run preserved all 3,179 Linux or 3,184 Mac witnessed starts and its profile's expected text and pins. These timings compare the ARM64 fix to the prior ordinary Cuts Anything build. See `cuts-private-v8-vector-timing-evidence.zip` SHA-256 `54b3096ee289eb610513ea057d5c523b2ba9be1edc3a28787e28bc96fc94c7de`.

On x64 controls, the new binary reproduced 36,980 archived export rows and all 25,187 independently witnessed starts across Windows `shell32.dll`, Intel Mach-O `jq`, and Linux GNU `tar`. Fresh and detached archives matched the previously sealed digests. Old and new CLI readers returned identical pinned graph, pseudocode, IR, and SSA for the inspected `DllGetVersion` result. A fresh MCP process reopened those pages offline. See `cuts-private-v8-x86-parity-evidence.zip` SHA-256 `70614cc59e06c987661a2c9ca1ba3e922d867a55c6ab4c5d69c722891332997a`.

Three original iOS arm64e slices reproduced all 4,368 export rows, graph and semantic pins, and status counts across the two builds. The original load commands independently provided 2,057 function-start witnesses. Verified detached CLI and MCP samples used the normal persisted ARC and cleanup routes. On the original non-Go macOS `BootabilityBrain` binary, `ccaes_arm_encrypt_key256` kept its graph and control flow. The new route models a vector-lane copy to an integer register at `0x119c38`. To verify the original instruction on the matching image, use `instructions-at` on a local copy pinned by the BootabilityBrain replay (private record). Exact IR instructions rose from 30 to 31. The function retains ten opaque instructions and partial status. Both builds' pins reopened offline. See `cuts-private-v8-apple-artifact-evidence.zip` SHA-256 `793c27a213a55f8cb98bd5ff6014773f8f0d754a5a72d59ec360d49731fbb9bf`.

On the original iOS `MobileSafariSettings` slice, the audit found text at all 1,989 executable starts and partial results at 195. It traced unresolved stack adjustments in 74 of those partial rows to 54 original authenticated calls to the Darwin stack probe. The original chained records and libSystem bind identify the helper. The pinned Apple assembly shows the allocation size in `x9` and preserves `x8` on returning paths. Generic call lowering currently loses the incoming `x8` value at those calls. The diagnostic receipt `cuts-private-v8-ios-stack-probe-diagnosis.json` has SHA-256 `5ef748a5b4b386bd5b1f3f17daddb8ce51dd8168b6a822111f56fd50d6f5ae2f`. [Apple stack-probe implementation](https://github.com/apple-oss-distributions/libpthread/blob/42d026df5b07825070f60134b980a1ec2552dfee/src/pthread_asm.s#L280-L341)

The corrected private v86 scratch build passed four focused stack-probe and frozen-key tests. On the same original slice, its fresh export retained all 4,138 graph pins and all 1,989 witnessed executable starts. Exactly the 74 previously affected rows changed semantic pins and cleared their diagnosed stack-size marker. Forty-nine moved from partial to complete, while 25 remained partial. The fresh run, failed first compile, corrected build, and exact artifact delta audit are in `cuts-private-v86-fresh-ios-probe-evidence.zip` SHA-256 `252f4fd91ffa87cf371afaa6d933b0740f945c589b8c8acc6414cea6bba54e3e`.

The second harness run reproduced all 4,138 rows byte-for-byte through a fresh CLI process with the input and its capture outside the mount. All four selected IR and SSA pin pairs matched in full, with eight complete documents. The selected pins explicitly reported missing HIR in both contexts. The detached run published zero new rows. Its receipts and artifact identities are in `cuts-private-v86-ios-detached-evidence.zip` SHA-256 `de65e71eba064196b5d3338a41d4b74bbd7214e757486645529c9192a20871a4`.

The stronger private v86 build required a regular library-load command at the actual chained import ordinal. The full isolated release suite passed 1,710 tests, with 22 ignored. The stronger build reproduced the same text, status, and graph pins for all 4,138 rows as the earlier v86 build. Only the 74 verified semantic pins acquired stronger evidence identities. A fresh CLI process reproduced the full stronger export offline and reopened all eight selected IR and SSA documents. A separate v85 resume began with 11 rows published by v85. The stronger binary finished its remaining 4,127 rows under the explicit v85 sweep ID. The v85 CLI exported the old archive byte-for-byte, and sampled old graph, pseudocode, IR and SSA pins reopened offline in both CLIs. The tested stack-probe source was integrated into the private branch at `d67a3df`. Exact build, test, fresh, detached and old-resume receipts are in `cuts-private-v86-strong-release-and-replay-evidence.zip` SHA-256 `5b505f18c69c1c96ee2d4334c7a01b11661042ffed69caf28ae9f4439728c735`.

The same stronger binary and server reopened four v85 and four v86 pins in fresh CLI and MCP processes with each detached store mounted read-only. Each surface reproduced the original byte spans, full pseudocode text, and complete IR and SSA documents. The verifier read the actual saved semantic profiles and found the same graph artifact IDs for the old and new variants. The successful run and its initial verifier import failure are in `cuts-private-v86-cli-mcp-pin-parity-evidence.zip` SHA-256 `1cbc489ea475ca69d15fc45507687ea62a7a9cfcd5ff9ee7f6db661d56b96b26`.

The retained v86 audit classified all 146 remaining partial rows at witnessed starts. It verified 438 top-level and two nested cleanup traces ending at 105 original call sites in 105 functions. The calls, authenticated stub, chained import and regular library load identify `_Unwind_Resume`. The stored traces report no recorded return. All 25 remaining rows in the stack-probe cohort retain unknown `x12` at verified calls to the stack probe. These counts identify separate control-flow and register-provenance cases. The row-level audit and reproduction code are in `cuts-private-v86-ios-residual-evidence.zip` SHA-256 `d6bc4846e11bff46da399dd0acdbbf772cac071c6db4b44dbc1a389443d82e69`. [C++ exception handling ABI](https://itanium-cxx-abi.github.io/cxx-abi/abi-eh.html)

The private v87 scratch build preserves the reaching `x12` value across an authenticated stack-probe call. On the same original iOS slice, all 25 diagnosed functions moved from partial to complete, and all 82 saved unknown-`x12` markers cleared. The result is 1,868 complete and 121 partial across 1,989 executable witnesses. The export retains all 4,138 rows and all graph IDs. Another 49 rows acquired the new semantic-profile IDs with text and status parity. The fresh and detached v87 exports match byte-for-byte. All four sampled IR and SSA documents reopened exactly. The ordinary v87 suite passed 1,711 tests with 22 ignored. Four Linux, Windows and macOS controls reproduced their 42,381 archived desktop rows.

The explicit v86 resume kept the original key, published the remaining 4,127 rows, and reproduced the 4,138-row v86 archive. The first attached per-function check found the candidate's persisted result. The verifier stopped because its artifact reader handled batch packs and missed the standalone semantic pack. The exact build, fresh and detached outputs, and first compatibility attempt are in `cuts-private-v87-ios-release-and-replay-evidence.zip` SHA-256 `191a6d0b45b66635b5f7987bf9b680e93db8dbe1d7e9703869940def74502f6b`.

The repaired verifier checked both saved pack formats and reproduced the detached v86 whole export with zero new publications. At two original addresses, both CLI and MCP selected the saved v86 profiles in the detached v86-only store, then selected v87 when original bytes were available or both profile generations were saved offline. The checks matched the graph and leading instruction bytes, pseudocode, IR, and SSA. The retry receipts and verifier are in `cuts-private-v87-ios-legacy-retry-evidence.zip` SHA-256 `ed1af8830c972c7f5d9e4cbc4948a9bc37ee77d7983e86792646fb2f456b98cb`. The private branch integrated the seven verified source blobs at `152adab`. The previously ranked v9 binaries predate this integration.

The combined `85a7800` audit resolved the original target of 440 recorded cleanup terminals in 105 of the 121 remaining witnessed partials. The authenticated ARM64e stub, original chained `libSystem` import and original compact-unwind and LSDA landing-pad metadata identify `_Unwind_Resume`. Of the 105 functions, 92 have this as their only unidentified trace terminal, 11 have additional trace blockers and two have separate SSA diagnostics. Symbolic landing registers and memory keep all 105 partial even with an explicitly typed resume terminal. The other 16 partial results have separate causes. The audit includes 825 detached blocks and 1,477 original LSDA spans. The per-function evidence and proposed trace improvement are in `cuts-private-combined-ios-unwind-audit.zip` SHA-256 `8c877393ecfc49588bb0c3b7482ce7c488a749c979aa06e3c4e4761e077603a2`.

### Agent evidence for `DllGetVersion`

Four paired `gpt-6.2-sol` medium trials used the same prompt and oracle with exact `2b18e41` PGO MCP and stock Borer 0.3.0-dev. The task graded the ABI, null and size branches, copy sizes, copy source address, and citations for the checked original bytes. Cuts Anything used one bounded saved page and Borer used pseudocode and disassembly. During the first run, all eight answers passed the technical and citation checks. Web searches disqualified every pair under the tool-only rule. The repeat disabled web search in the benchmark client.

In the repeat, all eight answers passed the technical checks. The strict gate admitted all four Cuts Anything runs and three Borer runs. The remaining Borer reply used explicit `offset: 0`, which returned all 35 pseudocode lines with a numbered wrapper. Removing the wrapper reproduced every qualified line and the citations verified. The preregistered exact-output gate rejected that rendering, leaving three pairs and no aggregate speed ranking. In the three admitted pairs, Cuts Anything's native reads took 1.5–9.2 ms and Borer's took 1.96–2.17 s. Cuts Anything finished the full agent task first once. Both runs, exact answers, native call receipts, and recorded model token usage are in `cuts-private-shell32-agent-v6-evidence.zip` SHA-256 `9f198e36bec2d415a596885ccf58771a96b0b8526ce2043323b0ccc02f786f8f`.

The exact `efdf422` PGO MCP recheck froze the same prompt, model, and tool proof, and allowed Borer's full numbered rendering after validating its line count, sequence, and content. All eight answers and citations passed their technical checks. One Borer turn disconnected and retried the Codex stream, invoked the Apps search connector outside the task, and completed in 591.525 s. That turn recorded 1.973 s in the two permitted Borer calls. It leaves three admitted pairs and no aggregate rank under the four-pair gate. Borer finished the agent task first in all three admitted pairs. Their descriptive median full-task times were 22.99 s for Cuts Anything and 20.47 s for Borer. Median native tool times were 1.35 ms and 1.968 s respectively. Median provider input tokens were 70,324 and 52,951, with medians of 18,990 and 19,769 uncached tokens. The scoring inputs and exact call receipts are in `cuts-private-v7-agent-recheck-evidence.zip` SHA-256 `8571167b2601811250add75a92be11f3256e284190656ae6a980966c8d8a2032`.

### Exact `944aace` agent tasks

Two exact PGO MCP studies used `gpt-6.2-sol` at medium effort, stock Borer 0.3.0-dev, and the same prompt and oracle for each tool in its task. Four balanced pairs ran per task with the Apps and web features disabled. All 16 answers passed the original-byte and behavior gates. The audit recorded zero excluded turns, timeouts, or unapproved tool events. The Shell32 task graded the ABI, validation branches, and version copy. The ARM64 `gofmt` task graded four byte-search cases and the exact instruction that consumes the low byte of `x2`.

| Task | Median Cuts Anything / Borer full turn | Median Cuts Anything / Borer native calls | Median Cuts Anything / Borer provider tokens |
| --- | ---: | ---: | ---: |
| Windows `DllGetVersion` | 23.582 / 20.561 s | 1.541 / 2001.550 ms | 83,074.5 / 50,398.5 |
| Linux ARM64 `IndexByteString` | 13.031 / 12.444 s | 1.320 / 210.770 ms | 49,615.5 / 48,387.5 |

Borer won three of the four full turns per task. Tokens are provider-reported input plus output, including cached input. Total counts on Shell32 were 332,274 for Cuts Anything and 234,940 for Borer. On `IndexByteString` they were 198,434 and 209,239. The independent receipt `cuts-private-v8-agent-audit.json` has SHA-256 `f24a414675fbe406e57ad436f1878598b44618b1ce1a7e66ae3f25d93b759ea2`. The audited timing, scoring, and allowed-tool telemetry are in `cuts-private-v8-agent-evidence.zip` SHA-256 `7b7eb09905acdcb5f40728ea1783792195dd53139f260eb8ffdd6e31fab5927f`.

### Exact `f0ab322` agent tasks

Both tasks used the same `gpt-6.2-sol` model at medium effort, frozen prompts, same stock Borer release, and the same allowed tool schemas and order as their earlier v8 cohorts. All eight new pairs and all 16 individual answers passed the independent oracle, including original-byte citation checks. The audit recorded zero exclusions, timeouts or out-of-scope events.

| Task | Median full turn, Cuts Anything / Borer | Median native tool time, Cuts Anything / Borer | Cuts Anything full-turn wins |
| --- | ---: | ---: | ---: |
| Windows `DllGetVersion` | 21.011 / 20.059 s | 3.221 / 1,924.218 ms | 1/4 |
| Linux ARM64 `IndexByteString` | 13.741 / 14.086 s | 1.319 / 195.184 ms | 3/4 |

Cuts Anything led every native-tool comparison and four of eight full turns. Its v9 Go turn median rose from 13.031 s in the separate v8 cohort to 13.741 s. In Cuts Anything and Borer order, provider input plus output totaled 267,541 and 201,242 tokens on the Shell32 task, then 206,275 and 225,392 on Go. Go uncached input totaled 64,003 and 56,165 tokens. Each task gave the model the same single Cuts Anything read tool as v8, leaving the broader catalog change outside the measured model study. The frozen plans, output, citations, native calls, provider usage, and independent audit are in `cuts-private-v9-exact-agent-evidence.zip` SHA-256 `48219cf34863104344f34b74eb2fb9b54fc0797bca67bf51702504d927441fb3`.

### MCP catalog wire size

The description-only PGO candidate changed 13 descriptions, then ran all 45 MCP unit tests with fixture storage on Linux ext4. Eight isolated stdio sessions confirmed identical tool names, argument schemas, annotations and other catalog fields across the two versions. All 24 locked tool replies matched byte-for-byte across the pinned Windows `shell32.dll` and Linux ARM64 `gofmt` fixtures.

| Catalog | Tools | Previous wire bytes | Revised wire bytes | Reduction |
| --- | ---: | ---: | ---: | ---: |
| Default | 120 | 125,617 | 117,943 | 6.11% |
| Core | 18 | 44,493 | 37,934 | 14.74% |

The initial test attempt failed its deliberate snapshot overwrite on Windows Temp. An isolated file-mode probe reproduced the denial on that filesystem, and the ext4 retry passed the same tamper test. The tested descriptions were integrated in `4b23849`. The wire test measures catalog bytes. Model token use and agent latency remain open. The verified byte counts, transcripts and original failed test are in `cuts-private-v8-mcp-catalog-wire-evidence.zip` SHA-256 `566ad2057550d6a7b96490228a6ac39042dc37949e722d70c59adfa858768a3d`.

### Private performance experiments

A scratch ordinary release combined an instruction-record arena with removal of redundant thin Mach-O parsing during lookup. It preserved the complete exported archives and sampled offline graph, IR, and SSA pages on four real inputs. Six balanced pairs per input used the same eight WSL2 cores and fresh ext4 stores. On Intel `jq`, median durable export fell from 1.274 s to 1.152 s, with six wins in six pairs. The median changes on Linux ARM64 `gofmt`, Mac ARM64 `gofmt`, and Windows x64 `shell32.dll` were within 2.5%.

The same scratch build preserved all five cold durable replies and artifact pins in eight balanced pairs per input. The Intel `jq` entry fell from 226.0 ms to 192.5 ms, with seven wins. Mac ARM64 `gofmt` rose from 80.2 ms to 84.4 ms, with one win. The three authored ELF, PE, and Mach-O inputs had median changes between a 1.2 ms decrease and a 0.7 ms increase. An instrumented baseline on the three authored inputs observed five file or directory sync calls per durable request, taking 11 to 12 ms combined by median. The experiment preserved those durability barriers.

The isolated thin Mach-O lookup change passed 1,690 release tests with 22 ignored. Eight new balanced pairs on each of the same five inputs reproduced every archived reply and its graph and semantic pins. Intel `jq` fell from 236.5 ms to 215.7 ms with six wins. Median CPU fell from 212.4 ms to 185.0 ms. Mac ARM64 `gofmt` rose from 80.0 ms to 81.7 ms with four wins, and the three authored medians changed by at most 0.33 ms. The lookup change uses the existing universal-table parser and leaves thin-image validation to the native loader. The test log, inputs, executable identity, and raw timings are in `cuts-private-thin-macho-evidence.zip` SHA-256 `832e99f95ecfc3fb35586adf5a6c82cb2ca22345774713296658919cf07f5c53`.

The isolated instruction-record arena matched all four archived exports and the detached graph, IR, and SSA evidence in six balanced pairs per input. Intel `jq` fell from 1.256 s to 1.154 s with six wins. Windows `shell32.dll` fell from 6.386 s to 6.313 s with five wins. Both ARM64 `gofmt` medians changed by less than 1%, with mixed individual results. Median peak RSS fell on all four samples. The source and raw results are in `cuts-private-graph-arena-evidence.zip` SHA-256 `2d29ec51b0ba92437ef6169e0b975fb3251dd43b7897549f614aa5cb0c7ffe17`.

The arena retains peak slot capacity through finalization, including after Thumb pruning. Four fresh paired measurements on each of eight authored Thumb and x86-64 pressure cases showed median peak RSS reductions of 11.7% to 35.0%. In one Thumb case, traversal decoded 249,990 instructions, pruned to three saved instructions, and used 168 MiB versus 258 MiB in the original build. The builds returned identical saved graph packs and detached graph pages in every case. The four graphs within the semantic load budget also returned byte-identical IR and SSA. The four larger graphs returned the same explicit limit error. Both rejected the same corrupted stored block. This was single-process peak RSS testing with no timing claim. Fixture source and observations are in `cuts-private-arena-pressure-evidence.zip` SHA-256 `3200cb26c3ae7e83d0d686de4f621c8c7e9de8eb249d777c0b85ecc921ab5316`.

The arena-only cold cohort ran eight balanced pairs at the five earlier addressed cases, with exact reply and pin parity throughout. Every wall-time median changed by less than 3%. Intel `jq` was 207.7 ms without the arena and 206.2 ms with it. Mac ARM64 `gofmt` was 81.5 ms and 81.2 ms. The same native v5 evidence archive contains these isolated cold runs.

The development branch now includes the arena with the thin Mach-O lookup change. The integrated runtime source matched the earlier combined experiment. Formatting and all 1,690 release tests passed, with 22 ignored. Fresh integrated exports for Linux ARM64 `gofmt`, Intel macOS `jq`, and Windows x64 `shell32.dll` reproduced all 39,127 archived rows byte for byte. The current tool ranking covers the exact earlier `4afc243` PGO distribution. The integrated-source tests and fresh outputs are in `cuts-private-integrated-arena-v5-evidence.zip` SHA-256 `68e7270fcc5b6304e6aa76247ae3fe6c10c05e62b80e30d32bceb83901302fad`.

The existing opt-in `mimalloc` feature was also tested on the same ordinary release source. It won all six pairs on each of three inputs, with byte-identical exports and matching sampled offline pages. The median wall-time reductions were 13.8% on Linux ARM64 `gofmt`, 16.2% on Intel `jq`, and 11.0% on Windows x64 `shell32.dll`. Their respective median peak RSS changes were 71 to 145 MiB, 107 to 178 MiB, and 300 to 314 MiB. Feature-enabled library and binary tests passed. The feature-enabled integration suite failed to compile because the crate and an allocation-counting test binary both define a global allocator. The allocator remains opt-in.

An instrumented build isolated two reasons fresh export abandons the streamed archive and rereads fully published results. The 64 KiB text cap disabled the stream for Intel `jq` and ARM64 Linux `gofmt`. Raising it to 1 MiB in scratch changed the reported final export phases from 99 to 10 ms and 287 to 17 ms respectively. `shell32.dll` reached the 256 pending-row cap with either text setting. A separate scratch trial raised the row count to 4,096 and then reached the 2 MiB pending-text cap. Its fallback phase was about two seconds in both runs. These single instrumented passes identified the guard that fired. Every export reproduced the archived bytes. See `cuts-private-export-diagnostics-v6-evidence.zip` SHA-256 `fba9e738d67e220004333caf711b299d3ac5758ff6495fd61fa06da4aa8601be`.

The private `cuts-private-native-pgo-and-agent-evidence.zip` contains build manifests, method and input pins, raw runs, agent answers and call receipts, the Ghidra qualification records, and a SHA-256 manifest. The archive SHA-256 is `b3e4a5fa8266fffed7f817d95e138c24df6d67a9bbb1d0e3c051cd58bb11b74b`. The companion chart `cuts-private-speed-leaderboard.svg` has SHA-256 `a735f13635ccf6be0a242c7fda5d1d2fdd6977382ff4327d537308512989c311`.

### Bounded fresh export streaming

Oversized pseudocode rows use the checked reader after their pack and result have committed. Encoded rows above the existing pending memory budget can spill to a bounded private file. The staged archive verifies each spilled row before it can be published. A corrupted spool regression confirms the checked export still works with the input detached. Both ordinary builds reproduced all 39,127 sealed archive rows and returned text at all 27,760 independently witnessed starts. Detached same-store re-exports matched. Formatting passed and the candidate passed all 1,695 release tests with 22 ignored.

Six balanced pairs per input used the same eight WSL2 physical cores and fresh ext4 stores. Both ordinary Linux x64 release builds used the same compiler and default allocator. Every timed export reproduced its sealed archive. The candidate won all 18 pairs.

| Input | Prior wall | Candidate wall | Wall reduction | Median CPU, prior → candidate | Median peak RSS, prior → candidate |
| --- | ---: | ---: | ---: | ---: | ---: |
| Windows x64 `shell32.dll` | 6.444 s | 4.769 s | 26.0% | 26.61 → 25.27 s | 288.5 → 297.4 MiB |
| Linux ARM64 `gofmt` | 1.075 s | 0.781 s | 27.4% | 4.90 → 4.63 s | 69.5 → 70.9 MiB |
| Intel macOS `jq` | 1.134 s | 1.046 s | 7.7% | 6.51 → 6.44 s | 99.3 → 103.7 MiB |

These timings compare the new exporter to exact `2b18e41` with the ordinary release profile. The peer rankings above use separate PGO builds and frozen cohorts. The source hashes, test log, qualified outputs, and all raw timing, CPU, and RSS receipts are in `cuts-private-bounded-export-v7-evidence.zip` SHA-256 `5aa37c4efe3f82e260b0a4730d0c273f2e93bc4df897c99f1a1cc80b32e510cc`.

The exact `efdf422` GNU release ran on native Windows x64 and reproduced all 39,127 archived rows, on fresh sweep and after removing the inputs and captures. New CLI processes verified samples of the graph, pseudocode, IR, and SSA. A fresh MCP process matched the checked graph and pseudocode pages. On a separate authored PE, the process resumed from two committed results to a clean four-row archive.

Separate ordinary-release checks passed on the PS3 PPU and both SPU fixtures, PS4 OpenOrbis, one sectionless PS5 module, and one iOS arm64e leaf. All 5,201 rows matched the prior exporter and reopened offline. Original-byte graph audits covered all 34,891 saved PS3 instruction rows across 161 partial function results. The PS4 export still contains text at all 4,871 original `.text` symbol starts, with 96 of 4,937 results marked partial. The PS5 module retains 14 partial results and 93 unexplored ranges. Its checked entry at `0x7110` returns the expected `0x30000`. The iOS leaf returned text at all six original `LC_FUNCTION_STARTS` entries and retained one partial result across 36 rows. The first bootstrap replay harness omitted `/tmp`; the same detached store passed with a private temporary directory. These compatibility runs were untimed. See `cuts-private-export-v7-native-and-console-evidence.zip` SHA-256 `fac82d6b9774707d213d914806b8aeab68c81eaf38d3eca049fd5a3aa42df09c`.

### Exact `efdf422` PGO whole export and first answers

The exact Linux x64 `dist` build trained a fresh profile from its own instrumented CLI with the same compiler, options, and 11 fixtures used by `2b18e41`. The six balanced orders on eight WSL2 physical cores preserved each tool's sealed export and all 27,760 independently witnessed starts. All trials began with fresh ext4 state and measured process launch through durable export and exit. This gate compares availability of pseudocode text at original entry addresses.

| Input | Starts | Current Cuts Anything | Prior Cuts Anything | Borer | Borer time ÷ current Cuts Anything |
| --- | ---: | ---: | ---: | ---: | ---: |
| Linux ARM64 `gofmt` | 3,179 | 0.705 s | 0.991 s | 2.047 s | 2.90× |
| Windows x64 `shell32.dll` | 23,044 | 4.410 s | 6.053 s | 11.905 s | 2.70× |
| Intel macOS `jq` | 1,537 | 0.953 s | 1.041 s | 1.169 s | 1.23× |

Cuts Anything led both comparison builds in every round. Current median CPU for the three inputs was 4.11 s, 22.31 s, and 5.71 s, respectively. Median peak RSS was 70, 292, and 101 MiB. Borer's respective medians were 13.78 s, 75.91 s, and 7.75 s CPU and 187, 522, and 207 MiB peak RSS.

The separately frozen three-way Intel `jq` rerun delivered text at all 1,537 original starts in every round. Medians were 0.972 s for Cuts Anything, 1.176 s for Borer, and 43.437 s for stock Ghidra 12.2. This cohort used the same eight WSL2 cores, fresh isolated ext4 state, and matched complete text gates. Cuts Anything led both peers in all six rounds. Respective median CPU was 5.62, 7.69, and 74.29 s, and peak RSS was 101, 202, and 1,422 MiB. See `cuts-private-intel-mac-jq-v7-evidence.zip` SHA-256 `774e2a91b11a51846aa1aaa57ed74201304234b3263aa9b2a230771be7058f5c`.

The matching stock ARM64 Mac `gofmt` cohort delivered text at all 3,184 Go-table witnesses in every trial. Medians were 0.712 s for Cuts Anything, 2.046 s for Borer, and 57.494 s for stock Ghidra. Cuts Anything led both peers in all six rounds. Respective median CPU was 4.08, 13.67, and 142.27 s, and peak RSS was 75, 191, and 1,889 MiB. These are measurements of the exact `efdf422` Linux x64 tool on a Mach-O ARM64 input. See `cuts-private-arm64-mac-gofmt-v7-evidence.zip` SHA-256 `1743ff4d7e22dd18a61cfe687151322104e304a7711599d965c2423cb57a4545`.

The Cuts Anything CLI's reported median export phase fell from 1,885 to 73 ms on `shell32.dll`, 285 to 17 ms on Linux ARM64 `gofmt`, and 99 to 9 ms on Intel `jq`. Its Windows PE sweep phase rose from 3,870 to 4,056 ms. These internal timers help identify the remaining cost. The measured whole-export counts and resources include process exit.

Eight paired first-answer rounds used the earlier exact replies and saved pins. Current cold durable Intel `jq` took 187.08 ms versus 183.06 ms previously. Mac ARM64 `gofmt` took 76.67 ms versus 74.65 ms. Each of the three authored cold durable wall medians moved by approximately 1 ms or less. Current transient previews took 5.24–5.73 ms on the three authored workloads. Warm offline MCP reads reopened the exact pinned replies and took 0.112–0.122 ms median after startup and warmup. These phase comparisons use the two Cuts Anything builds. Source, binary, profile, and original-input pins and raw receipts are in `cuts-private-native-pgo-and-phases-v7-evidence.zip` SHA-256 `70217bfa26c5c15030e230c8eab995aaa507cefcedbb1cf36552bafc89100774`.

### Exact `944aace` PGO timings

The Linux x64 `dist` binary was built with Rust 1.100.0 and a fresh profile from its own instrumented CLI. The 11 training inputs matched the previous build's checksums. The native rerun used six balanced tool orders per input, eight physical WSL2 cores, and fresh ext4 stores or projects. Each trial measured process startup through durable output and exit. Every tool supplied text at all 27,760 independently witnessed starts and reproduced its own sealed export on each input. Borer was the pinned stock 0.3.0-dev build.

| Input | Witnessed starts | Cuts Anything `944aace` | Cuts Anything `efdf422` | Borer | Borer time ÷ current Cuts Anything |
| --- | ---: | ---: | ---: | ---: | ---: |
| Linux ARM64 `gofmt` | 3,179 | 0.702 s | 0.704 s | 2.034 s | 2.90× |
| Windows x64 `shell32.dll` | 23,044 | 4.515 s | 4.590 s | 11.796 s | 2.61× |
| Intel macOS `jq` | 1,537 | 0.957 s | 0.949 s | 1.165 s | 1.22× |

Current Cuts Anything led Borer in all 18 paired rounds and the previous build in 12 of 18. In table order, current median CPU was 4.10 s, 22.55 s, and 5.79 s. Median peak RSS was 73.0, 296.8, and 101.3 MiB. Borer used 13.56 s, 75.02 s, and 7.61 s CPU and 186.2, 517.4, and 194.9 MiB peak RSS. The rank gate measures delivery at original function starts. Pseudocode semantics are scored separately in the byte and behavior checks.

The separately paired ARM64 Mach-O `gofmt` rerun retained all 3,184 independent starts. Current and previous wall medians were 0.7048 s and 0.7053 s, with two current wins in six rounds. Median CPU rose from 4.04 s to 4.12 s, and peak RSS from 75.4 to 77.3 MiB. Each build reproduced its own archive, including the verified new ARM64 vector output.

Cold first-answer timings compare the two Cuts Anything builds on exact replies and saved artifact pins. ARM64 Mach-O `gofmt` fell from 80.85 to 75.80 ms. Intel `jq` rose from 175.26 to 180.49 ms. The authored ELF, PE, and Mach-O cases each moved by less than 0.9 ms. Authored transient previews took 5.36–5.44 ms with exact replies, and saved offline MCP retrieval took 0.117–0.129 ms across the five inputs after restart and warmup.

The source and build receipts, original fixture hashes, and native and phase run receipts are in `cuts-private-v8-pgo-and-phase-evidence.zip` SHA-256 `b4e3554b723a8ad63d77e3b1318ebd40fe7e1325a03bb4c1f2fbda1f0589e231`. Native rank SHA-256 is `85a906e2155319d2fa16f4a9171fa1d017682382eaf02e1ed53d93939c1b6a64`.

Two distinct three-way Mach-O cohorts included stock Ghidra 12.2. All 18 timed trials per cohort delivered text at the same byte-verified starts. Cuts Anything won all six paired rounds against each peer on each input.

| Input | Witnessed starts | Cuts Anything | Borer | Ghidra | Peer wall ÷ Cuts Anything wall |
| --- | ---: | ---: | ---: | ---: | --- |
| Intel macOS `jq` | 1,537 | 0.960 s | 1.189 s | 44.388 s | 1.24× Borer, 46.23× Ghidra |
| ARM64 macOS `gofmt` | 3,184 | 0.718 s | 2.021 s | 57.747 s | 2.82× Borer, 80.47× Ghidra |

On Intel `jq`, median CPU in tool order was 5.66 s, 7.65 s, and 73.88 s. Median peak RSS was 101.4, 199.2, and 1,372.2 MiB. On ARM64 `gofmt`, CPU was 4.17 s, 13.56 s, and 144.56 s. Peak RSS was 79.2, 187.1, and 1,874.6 MiB. Cuts Anything reported 103 and 208 partial results at the respective witnessed starts. Borer emitted inline-assembly markers at 1 and 39. Ghidra recorded text that it emitted. These classifications measure different outputs and leave cross-tool semantic equivalence unscored. The independent audit and all raw runs are in `cuts-private-v8-stock-macho-evidence.zip` SHA-256 `d4d9c26717ffbba17549af2a18f854f7bad599a9769b98296dfad7b1d6cdeb93`.

Two fresh untimed GNU coreutils `ls` x86-64 holdout passes used 185 independently authenticated ordinary FDE-backed entries. Cuts Anything and Borer delivered text at all 185 in both passes. Stock Ghidra delivered text at 94 under the same qualification. The three-way speed ranking excluded this input. Original entry bytes, raw qualification receipts, and frozen tool identities are in `cuts-private-v8-stock-gnu-ls-qualification.zip` SHA-256 `486a4211eea10a63d5d3fb30f5710e0b1efdd3dc2cd128811bea1d36d1e77fa5`.

The Windows private game DLL holdout mapped all 3,785 PE exception records to original bytes and used the 2,653 primary unwind owners as witnesses. The separately identified 1,132 chained records did not add primary-owner witnesses. Each stock tool delivered text at all 2,653 witnesses in both untimed qualifications and every timed run. The exact v8 build won all six paired rounds against each peer. Median wall time was 0.894 s for Cuts Anything, 2.171 s for Borer, and 70.306 s for Ghidra 12.2. Median CPU was 4.707, 14.031, and 194.875 s, with median peak RSS of 92.8, 181.9, and 1,729.5 MiB. Cuts Anything reported 784 partials and Borer retained 15 inline-assembly markers at witnessed starts. The timing gate covers text at the same original starts. The independent audit and raw rounds are in `cuts-private-v8-private-dll-stock-receipts.zip` SHA-256 `0796d7b113087b200b1f31cbd9b8ea41feabf2695083f630351ea75730ce27d9`.

User-cycle profiles of the ordinary build used a single worker on four of the same inputs and reproduced all four pinned TSV exports. Inclusive SSA construction accounted for 10.93% of sampled cycles on Linux ARM64 `gofmt`, 11.09% on ARM64 Mac `gofmt`, and 12.57% on `shell32.dll`. The Intel `jq` profile put 58.23% under refined graph analysis, including hot instruction formatting and no-return call processing. Inclusive values overlap. These diagnostic runs use the ordinary build and one worker. See `cuts-private-v8-ordinary-cycle-receipts.zip` SHA-256 `deef9e96b25025569352be9d90050fbd4933e45907b70c3a602db2c420e96fc0`.

An isolated ordinary build omitted assembly string formatting inside private callee register summaries. Four inputs passed six balanced pairs each on eight WSL2 physical cores. All 48 trials reproduced the sealed archives, including their graph and semantic pins, and covered the same 30,944 witnessed starts. The scratch build passed 14 focused tests.

| Input | Baseline wall | Scratch wall | Scratch wins |
| --- | ---: | ---: | ---: |
| Linux ARM64 `gofmt` | 0.805 s | 0.803 s | 3/6 |
| ARM64 macOS `gofmt` | 0.848 s | 0.799 s | 5/6 |
| Intel macOS `jq` | 1.109 s | 1.074 s | 4/6 |
| Windows x64 `shell32.dll` | 4.888 s | 4.817 s | 2/6 |

The scratch change remains isolated and the ordinary timings support a follow-up on ARM64 Mach-O. The source patch, build and statistical receipts are in `cuts-private-v8-register-summary-experiment.zip` SHA-256 `3ee8fac0fae5aecd92d2b0d1e3c8526cde4f2a139c5dd4db242183c8d45d6536`.

A second one-factor ordinary experiment reused SSA staging and liveness buffers. It passed 25 focused SSA tests and the MIPS O32 delay-slot argument test. All 48 paired trials reproduced the four sealed exports and retained all 30,944 original witnesses. Relative to the ordinary control, median wall time fell 0.82% on Linux ARM64 `gofmt` and 1.52% on Intel `jq`. It rose 0.55% on ARM64 Mac `gofmt` and 0.79% on `shell32.dll`. The scratch build won 13 of 24 pairs. It remains isolated. The four complete trial sets and the patch and build receipts are in `cuts-private-v8-ssa-scratch-evidence.zip` SHA-256 `fd191a957d1220fb2c6eba936fefabc192c4b7ee7aa2bbce615e1f4b314feda8`.

Two untimed diagnostic exports reproduced the sealed Intel `jq` and `shell32.dll` archives. The initial counter expected a single returned graph per exported address. Bounded callee-argument analysis also uses that graph entry point. The raw trace covered every exported address and included additional graph returns. The independent reconciliation uses the 512-instruction limit to distinguish eligible returns or preserve both possibilities. For `jq`, both methods agree on the totals at every address with ambiguous ownership. The resulting reconstruction gives 6,040,622 valid formatter calls for 85,172 retained valid instructions. On `shell32.dll` it gives approximately 1.205 valid formatter calls per retained instruction. Under an equal-cost assumption for formatter events and the prior user-cycle sample, the avoidable `jq` calls correspond to roughly 10% of user CPU before final re-decoding. This is an estimate from instrumented counts. The raw traces, unsuccessful first aggregation, and audited reconstruction are in `cuts-private-v8-graph-format-diagnostic.zip` SHA-256 `badfbfa24734daa7cc4b939daa440448642ca7ad0b59a4804515cbaa4ab08f40`.

The one-factor ordinary build deferred valid assembly rendering until graph refinement finished on x86-64 Mach-O. It retained eager invalid and truncated text. The final renderer takes the original bytes and instruction address, with an eager retry on a decoding mismatch. Median Intel `jq` wall time fell from 1.074 s to 0.944 s and median CPU from 6.355 s to 5.490 s. The candidate led all six rounds. The other three control medians moved by less than 0.5%. All 48 trials reproduced the full sealed TSVs and graph and semantic pins for the 30,944 original witnesses. The focused analysis suite passed 31 tests. This ordinary A/B comparison is separate from the stock PGO rankings. Build and test receipts and every paired run are in `cuts-private-v8-intel-format-ab-evidence.zip` SHA-256 `fd8c61b275d1c6ad519770141414d626fa7f67599b0529a7f1a298db9e71be55`.

### Exact `f0ab322` private build verification

The ordinary Linux x64 release build passed `cargo fmt --all -- --check` and 1,711 release tests, with 22 ignored. Fresh exports reproduced all 42,381 sealed rows across Linux ARM64 `gofmt`, Windows `shell32.dll`, Intel Mach-O `jq`, and ARM64 Mach-O `gofmt`. Those archives contain text at all 30,944 independently witnessed starts. The ARM64 Mach-O build uses a new sweep key and reproduced the existing desktop archive byte-for-byte.

On iOS arm64e `MobileSafariSettings`, the build reproduced all 4,138 rows from the stronger v86 export with the input and its capture offline. All eight sampled IR and SSA documents reopened exactly. On the older v85 store, it kept 11 committed rows and completed the remaining 4,127 under the original explicit sweep key. The previous reader exported the old archive byte-for-byte. These checks qualify output on the ordinary build. The optimized peer timing cohorts run separately. The exact build, native and iOS checks, and upgrade receipts are in `cuts-private-v9-integrated-release-evidence.zip` SHA-256 `d73e138d6626c8cb4c34dafccdfb85b37d5a3c1a36c91108f110a7103d525da1`.

### Exact `f0ab322` PGO timing on ELF and PE

The Linux x64 `dist` CLI and MCP pair used Rust 1.100.0 and a fresh profile from the instrumented CLI and all 11 pinned training fixtures. The build receipt SHA-256 is `59518bafaf45b6f6a7de35cbcc46dd6dc44cd0eae1800be04865983456b9b335`. Each of the six balanced orders used eight WSL2 physical cores, warmed original input pages, and fresh ext4 stores. Wall time spans process launch through durable export and exit. Stock Borer is the same pinned 0.3.0-dev executable used in the prior cohort.

| Input | Original starts | v9 Cuts Anything median | v8 Cuts Anything median | Borer median | v9 paired wins vs. v8 / Borer |
| --- | ---: | ---: | ---: | ---: | ---: |
| Linux ARM64 `gofmt` | 3,179 | 0.7047 s | 0.7037 s | 2.0264 s | 3/6 / 6/6 |
| Windows x64 `shell32.dll` | 23,044 | 4.3967 s | 4.5525 s | 11.8432 s | 6/6 / 6/6 |

Cuts Anything led Borer by 2.88× on Linux `gofmt` and 2.69× on `shell32.dll`. The Windows input's v9 median wall time fell 3.42% from v8 while peak RSS rose 3.00%. Linux median wall time changed by 0.14%. In v9, v8, and Borer order, `gofmt` used 4.116, 4.162, and 13.518 s median CPU and 72,070, 73,184, and 189,194 KiB median peak RSS. `shell32.dll` used 22.322, 22.401, and 75.194 s CPU and 310,868, 301,818, and 540,202 KiB peak RSS.

The independent shell32 audit found four GNU `time` elapsed readings 2.13–2.20 s below the preregistered monotonic timer. The outer monotonic timer agreed with less than 74 ms of wrapper overhead in those trials, and CPU readings agreed within 0.02 s. GNU `time` on the benchmark host uses `gettimeofday` for elapsed wall time. The discrepancy is consistent with a wall-clock adjustment whose source remains unresolved. The table uses the preregistered monotonic readings. In the two rounds where all three lanes' wall timers aligned, the v9, v8, and Borer medians were 4.353, 4.466, and 11.769 s. Those two rounds are a sensitivity check. The report and audit program are in `cuts-private-v9-elf-pe-independent-audit.zip` SHA-256 `fbd6f0b0b976ce4cd38a48e4ac750dabe4555155a8b6dbc71e587d14fa12690f`.

Each lane returned text at all 26,223 original starts across both inputs and reproduced its sealed archive. Both Cuts Anything builds produced byte-identical exports and preserved 247 and 10,833 partial results at the witnessed starts, respectively. The rank measures text delivery. Separate byte and behavior checks evaluate semantic fidelity. Exact input and build identities, qualification, archive hashes, and all raw timing and resource receipts are in `cuts-private-v9-elf-pe-pgo-evidence.zip` SHA-256 `cae0774eb6e3e258cced5e0c89f79bfbafa89e8ee8cc686d2793aecdb6d94d3c`.

An independent six-order `shell32.dll` repeat reproduced all 23,044 witnessed starts and every sealed output. In v9, v8 and Borer order, median monotonic wall times were 4.4417, 4.5819 and 11.9078 s. V9 led Borer by 2.68× in all six pairs and v8 by 3.06% in median wall, with five wins. The companion monotonic timer preserved each pairing. V9 median peak RSS was 299,022 KiB versus 308,098 KiB for v8, reversing the memory direction in the initial session.

A separate observer sampled `CLOCK_REALTIME`, `CLOCK_MONOTONIC` and `CLOCK_MONOTONIC_RAW` across qualification and ranking. It recorded six backward changes of 2.157–2.252 s in the realtime-to-monotonic offset. Both monotonic clocks advanced at each change. The full sample window advanced 180.83 s on `CLOCK_MONOTONIC` and 168.52 s on `CLOCK_MONOTONIC_RAW`. Five GNU elapsed readings understated their paired monotonic wall by 2.17–2.26 s. The sampler supports the wall-clock explanation and leaves the host cause and individual step-to-trial alignment open. The admitted timings use the preregistered monotonic clock. Clock samples, exact output gates and raw runs are in `cuts-private-v9-shell32-repeat-evidence.zip` SHA-256 `deaf21133ac20d92b1f0bf6bc9795fb928b0859deee59aa26ab01f720b6db96e`.

A separate eight-second Linux sleep measured 8.0129 s on `CLOCK_MONOTONIC`, 7.430859–7.430862 s on `CLOCK_MONOTONIC_RAW`, and 7.5329 s in the Windows QPC wrapper including WSL launch and exit. Linux realtime elapsed was 8.0129 s in this sample. The observed rate difference also occurs outside decompilation. The retained timing adapter records each clock at the same fork-to-wait4 boundary and bounds the raw elapsed interval. It passed synthetic interval and backward-clock checks, plus successful and failing command checks. Existing rankings retain their preregistered clock. The calibration code and raw receipts are in `cuts-private-wsl-clock-calibration-evidence.zip` SHA-256 `f91882e257ff151715611c6ec34888475a32c8179dd11308d9f890c37a6983b7`.

### Exact `f0ab322` small stripped GNU `ls` holdout

The original Linux x64 PIE has 185 independently verified `.text` frame-descriptor starts. Both Cuts Anything builds and Borer emitted text at all 185 starts in two untimed qualifications and all six balanced rounds. Cuts Anything v9 delivered 172 complete and 13 partial witness results. Borer emitted one inline assembly result at a witnessed start. Stock Ghidra's retained 94/185 text coverage remains coverage-only.

In v9, v8, and Borer order, median whole-export wall times were 110.835, 112.821 and 209.852 ms. Median CPU was 366.653, 369.935 and 1,112.888 ms. Median peak RSS was 45,726, 47,028 and 127,732 KiB. V9 led Borer by 1.89× and won all six pairs against it. V9 led v8 in four of six rounds. Both Cuts Anything builds reproduced the same 402-row archive and sweep key. Both detached v9 qualification exports reproduced the sealed archive and published zero new rows. The eight-core method, raw runs, exact input and tool identities, and offline evidence are in `cuts-private-v9-small-linux-gnu-ls-evidence.zip` SHA-256 `9bd0b558321d642883cdcd8b970da687737acdd3d6ab77f5f7fb2d278d1db389`.

### Exact `f0ab322` Windows private game DLL comparison

Two fresh qualifications verified the 2,653 primary x64 PE unwind owners against original bytes. All timed lanes returned text at every witnessed address and reproduced their own sealed exports. The 1,132 chained unwind fragments stay outside the primary-owner denominator. The v8 and v9 Cuts Anything builds shared an identical 4,899-row archive and sweep key. Cuts Anything marked 784 witnessed results partial. Borer emitted inline assembly in 15 witnessed rows. Ghidra recorded emitted text. These classifications describe each tool's own output.

| Tool | Median wall | Median CPU | Median peak RSS | Original starts with text |
| --- | ---: | ---: | ---: | ---: |
| Cuts Anything v9 | 0.8410 s | 4.667 s | 93,188 KiB | 2,653 |
| Borer 0.3.0-dev | 2.1875 s | 14.127 s | 186,742 KiB | 2,653 |
| Ghidra 12.2 | 69.5992 s | 193.708 s | 1,718,514 KiB | 2,653 |

Cuts Anything v9 led both peers in all six balanced orders, at 2.60× Borer's speed and 82.76× Ghidra's. In a separate six-pair v8/v9 control, v9's median wall was 0.8383 s versus 0.8257 s for v8. V9 won two pairs and used 2.74% less median peak RSS. The control measured the two exact builds in the same cohort.

Seven peer runs had GNU `time` elapsed readings 3.41–6.50 s below their preregistered monotonic readings, including a negative reading. The outer monotonic timer was within 86 ms of the inner timer for every peer run, and the peer CPU timers agreed within 0.02 s. The table uses the preregistered monotonic readings. The six balanced v8/v9 pairs had less than 0.10 s disagreement between their wall timers. Qualification, original byte mapping, complete timing and resource receipts, and both cohorts are in `cuts-private-v9-private-dll-peer-evidence.zip` SHA-256 `e0082ca7a405a615a363f3ef6c6d9c6c7126f57e48fa6783d24cb15dce25de2f`.

The independent audit reparsed all 3,785 original PE unwind records and authenticated 10,165 bytes at the 2,653 primary starts against the Ghidra input and mapping receipts. It confirmed that the detached v9 run reproduced all 4,899 rows with zero new publications and recomputed both cohorts from 30 raw timed calls. Both monotonic timers gave v9 all six head-to-head wins against Borer and Ghidra. The report and audit code are in `cuts-private-v9-private-dll-independent-audit.zip` SHA-256 `2306f50983bbf05fcec105d0d09006cfe17b2e2ac4235e11790d665ad849fea5`.

### Exact `f0ab322` Intel Mach-O `jq` comparison

Both Cuts Anything builds reproduced the sealed 1,666-row archive and exact sweep key. Cuts Anything, Borer and Ghidra delivered pseudocode at all 1,537 independently verified executable starts from the original stripped binary. Cuts Anything marked 103 witnessed rows partial. Borer emitted one witnessed inline assembly row. Ghidra recorded 1,537 emitted results at the witnessed starts.

| Tool | Median wall | Median CPU | Median peak RSS | Original starts with text |
| --- | ---: | ---: | ---: | ---: |
| Cuts Anything v9 | 0.8740 s | 5.143 s | 101,704 KiB | 1,537 |
| Borer 0.3.0-dev | 1.2108 s | 7.656 s | 209,130 KiB | 1,537 |
| Ghidra 12.2 | 44.1601 s | 74.681 s | 1,518,986 KiB | 1,537 |

Cuts Anything v9 led both peers in all six rounds, at 1.39× Borer's speed and 50.53× Ghidra's. In the independent v8/v9 schedule, v9 lowered median wall from 0.9460 s to 0.8377 s, a reduction of 11.45% with six wins in six pairs. Median CPU fell 11.60% and median peak RSS fell 2.59%. This measures durable whole-binary export.

The auxiliary GNU `time` readings for the six Ghidra trials and one Borer trial fell 2.16–4.38 s below their monotonic readings. The outer monotonic timer was within 77 ms of the inner timer on every peer run. The six v8/v9 pairs had less than 0.10 s disagreement between their inner monotonic and GNU elapsed times. The table uses the preregistered inner monotonic values. Archive hashes, witness checks, and timing and resource receipts are in `cuts-private-v9-jq-peer-evidence.zip` SHA-256 `bca373967e518bd1133612389c5c8d5e4a08d2d4c4934e0d0921a27e00b94cb3`.

The independent audit decoded the original function-start table and verified the mapped bytes for all 1,537 witnesses. Ghidra's sole extra archive address relative to Cuts Anything was `0x1000d5500`, a synthetic external `__tlv_bootstrap` entry outside every original segment. Both monotonic timers give v9 all six wins in each comparison. The audit and its input manifest are in `cuts-private-v9-jq-independent-audit.zip` SHA-256 `e030862d452b42b93dbc09bf1a2a76d77d6fd604b1112bf06e183f45161d7e94`.

### Exact `f0ab322` ARM64 macOS `gofmt` comparison

Two qualifications independently matched all 3,184 original Go function starts. The raw table carries 3,187 records, with three identified markers outside that denominator. Every timed lane delivered pseudocode text at all 3,184 starts across the six balanced orders. The Cuts Anything archive retains 3,254 rows, including 208 partial results at the witnessed starts.

| Tool | Median wall | Median CPU | Median peak RSS | Original starts with text |
| --- | ---: | ---: | ---: | ---: |
| Cuts Anything v9 | 0.7231 s | 4.082 s | 80,864 KiB | 3,184 |
| Borer 0.3.0-dev | 2.0397 s | 13.705 s | 197,934 KiB | 3,184 |
| Ghidra 12.2 | 57.3467 s | 141.029 s | 1,797,246 KiB | 3,184 |

Cuts Anything v9 led all six rounds against both peers on both monotonic measurements. Median whole-export wall was 2.82× faster than Borer and 79.31× faster than Ghidra. In the separate six-pair v8/v9 control, wall medians were effectively tied at 0.71556 and 0.71529 s. V9 won five rounds on the admitted timer and three on the enclosing monotonic clock. The auxiliary GNU elapsed clock diverged on six Ghidra trials and reported negative elapsed on one Borer trial and one v8 control. The stock peer order remained the same on both monotonic timers.

The fresh v9 sweep key changed and the exported bytes matched the sealed v8 archive. The first compatibility attempt supplied `--workers` on a bounded seed command, which Clap rejected without `--all`. The repaired seed used `--max-candidates 11` alone, and the v9 reader published the remaining 3,243 rows under the original v8 key. The old exporter reproduced its archive with zero new publications. The six sampled old and new offline replies for progress, page, graph, pseudocode, IR and SSA matched byte-for-byte. The failed attempt, repeated qualification, and all timing, resource and store evidence are in `cuts-private-v9-mac-arm64-peer-evidence.zip` SHA-256 `7628a00795a9001022a29fc9d3e2138df6abe7659e2ee56bd6f0343e70354bad`. The original-byte and raw receipt audit is in `cuts-private-v9-mac-arm64-independent-audit.zip` SHA-256 `0e8180b38ed3f37816b4c599b46fe22bca4b74d361113b6c56c637d5049408ae`.

### Direct block finalization experiment

The ordinary `f0ab322` builds differed only in the deferred x86 block finalization patch. Both passed the sealed sweep key, full archive and witness gates for four inputs. On Intel `jq`, both readers reopened pinned graph, IR and SSA samples and the exact original archive after input detachment. Each case used six balanced pairs with seven workers on eight pinned WSL2 physical cores, warmed source pages and fresh offline stores. The table uses the preregistered monotonic fork-to-wait4 wall clock.

| Input | Control median | Changed median | Changed wins |
| --- | ---: | ---: | ---: |
| Intel Mach-O `jq` | 0.9240 s | 0.9233 s | 2/6 |
| Linux ARM64 `gofmt` | 0.7747 s | 0.7764 s | 3/6 |
| macOS ARM64 `gofmt` | 0.7756 s | 0.7774 s | 3/6 |
| Windows x64 `shell32.dll` | 4.8166 s | 4.8380 s | 1/6 |

The largest median change was 0.44%, and the primary `jq` target improved by 0.07%. This experiment did not demonstrate a repeatable wall-time improvement. The patch remains in scratch. The build and qualification receipts, preregistered method, and all 48 timed processes are in `cuts-private-v9-direct-finalization-evidence.zip` SHA-256 `ad9a551a17dd95933e16ba68c8b1b66f020719fce152afb8a608b01d91d2b08a`.

The independent audit reconstructed all 48 timed calls, eight qualifications and 36 detached reads. The enclosing monotonic clock also gave the changed `jq` build two wins in six rounds. Two auxiliary GNU elapsed readings were distorted during measured backward realtime steps. Audit code and raw receipt checks are in `cuts-private-v9-direct-finalization-independent-audit.zip` SHA-256 `3f349e391500041264710637ab43f7fd216fcd7f59d92bde9818d8efe42f8aa2`.

### Exact combined `85a7800` qualification and worker scaling

The ordinary Linux x64 release built both integrated fixes from Git archive SHA-256 `40196aa8cbf1d1a4f0ed1a014c57edc0d0c3a93df04d4b8181edeffcc4bb310f`. Formatting passed. The locked offline suite passed 1,711 tests with 22 ignored. In the same build, the original iOS input reproduced the audited 4,138-row export on fresh and detached reads, cleared all 82 diagnosed `x12` markers, and reopened the sampled semantic documents. The Intel `jq` positive and 11 conflicts matched the 15 frozen replies. Both retained legacy Intel Mach-O controls matched, and four desktop exports reproduced 42,381 archived rows.

The initial verifier stopped on an obsolete expected sweep ID for ARM64 Mac `gofmt`. The v87 change gives the same 3,254 rows a new sweep ID, `b074336c…6c66`. The continuation checked that ID and the unchanged archive against the earlier isolated v87 build. The older release seeded 11 rows under the v86 ID, and the combined release resumed its remaining 3,243 rows. The old reader reproduced the full export with zero publications. All six sampled offline old and new replies matched byte-for-byte. The complete continuation receipt hash is `c62d23792329a79542ee00fe4381281e6887ee62950bf212ce483392f371c27c`.

The same exact ordinary CLI then ran six balanced pairs with seven and 15 workers on the same 16 pinned physical cores under WSL2. Each trial used warmed original pages and a fresh offline ext4 store. Both worker counts reproduced the same complete export, sweep ID and status counts on each input. Every trial recorded wait4 CPU and peak RSS, plus fork-to-wait4 monotonic and bracketed `CLOCK_MONOTONIC_RAW` wall time.

| Input | Monotonic wall, 7 → 15 | Raw wall, 7 → 15 | CPU, 7 → 15 | Peak RSS, 7 → 15 | Wall wins for 15 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Intel Mach-O `jq` | 0.940 → 0.671 s | 0.875 → 0.626 s | 5.59 → 7.76 s | 103,322 → 182,008 KiB | 6/6 |
| Windows `shell32.dll` | 4.704 → 4.309 s | 4.383 → 4.015 s | 26.98 → 30.12 s | 294,328 → 453,172 KiB | 6/6 |

Fifteen workers lowered median raw wall time by 28.5% on `jq` and 8.4% on `shell32.dll`. The additional workers increased median CPU and peak RSS on both inputs. Both clocks agree on every paired winner. This comparison isolates the worker count on one build and host. The separate stock-peer rankings use eight-core affinity. The exact combined release, repaired replay, four worker qualifications and all 24 timed exports are in `cuts-private-combined-release-and-worker-evidence.zip` SHA-256 `702eb8d337160b70dc4d72a15840495fa3d31dc0a9099b4f6906964f95f5164e`.

An independent audit recomputed all clock intervals from the 28 raw calls and checked the source, CPU, sweep and status pins. Each 15-worker win held across the full raw clock bounds. Two shell32 trials saw the realtime clock step backward by approximately 2.2 s. The elapsed figures use the two monotonic clocks recorded above. See `cuts-private-combined-worker-independent-audit.zip` SHA-256 `157778143417c7a6901ddc02387a96ff6aef5d61186c7e959cf18e563e2ecb8a`.

### Exact combined `85a7800` self-PGO whole exports and latency phases

The Linux x64 `dist` CLI and MCP server were optimized with a fresh profile from a 4,000-candidate self sweep and the same 11 previously pinned training fixtures. The build identity is SHA-256 `34fc7f1e3aafdf8ee193a82d4ed6fe5c3e0207d95a4188fb3ed750e2b1643485`. Both binaries import glibc symbols requiring at most `GLIBC_2.34`.

The first three whole-export cohorts use six balanced pairs per input, eight pinned WSL2 physical cores, fresh offline ext4 state, and the same stock Borer 0.3.0-dev binary. Both tools delivered text at every independently verified start and reproduced their own pinned archive in every trial. The wall column uses the admitted inner monotonic process clock.

| Input | Matched original starts | Cuts Anything wall | Borer wall | Cuts Anything CPU / RSS | Borer CPU / RSS |
| --- | ---: | ---: | ---: | ---: | ---: |
| Linux ARM64 `gofmt` | 3,179 | 0.712 s | 2.069 s | 4.167 s / 72,122 KiB | 13.786 s / 188,478 KiB |
| Linux x64 GNU `ls` | 185 | 0.116 s | 0.219 s | 0.364 s / 44,728 KiB | 1.114 s / 127,962 KiB |
| Windows x64 `shell32.dll` | 23,044 | 4.608 s | 11.958 s | 22.437 s / 302,068 KiB | 75.571 s / 535,284 KiB |

Cuts Anything won all six pairs on each input, with median ratios of 2.91×, 1.89× and 2.60× respectively. The independent audit also found all 18 wins on the surrounding RAW observer, with ratios of 2.82×, 1.59× and 2.60×. That observer includes enclosing adapter work, which is proportionally larger on GNU `ls`. The logs contain four backward realtime anomalies, including one negative GNU elapsed reading. The ranking uses the admitted inner monotonic clock. The independent recomputation and artifact verification are in `cuts-private-combined-benchmark-independent-audits.zip` SHA-256 `5ea85814d67079cf4aa4b921d8780f9e9d8f02852a4ac2ce3862c4d004c7c302`.

Against `f0ab322` PGO, the build qualified eight pairs per cold durable case across five inputs, six pairs per cold transient case across three inputs, and four pairs per warm detached case across five inputs. The cold durable Intel `jq` median moved from 177.204 to 174.465 ms. ARM64 Mach-O `gofmt` rose from 75.423 to 76.132 ms, and the three authored durable cases rose by 0.3 to 1.2 ms. Combined authored transient replies took 5.266 to 5.749 ms by median. Two improved and one rose from 5.458 to 5.749 ms. Warm detached medians ranged from 108.986 to 118.036 µs per reply. Warm ARM64 `gofmt` fell from 115.082 to 108.986 µs, while the other median changes stayed within 4.3 µs. The phase artifacts retain per-run CPU and RSS observations and exact reply gates. The full first three whole cohorts and all three latency suites are in `cuts-private-combined-initial-pgo-speed-evidence.zip` SHA-256 `77ad20b96ff3f961e86143289b0998e9c62b572f453175b24d43f1f754d7b3a5`.

### Exact combined 16-core whole-export comparison

The same self-PGO build used 15 Cuts Anything workers against the pinned stock Borer binary on a common 16-core affinity mask. Borer selected its normal worker configuration. Both tools ran fresh offline processes with warmed original pages and reproduced their sealed archives. The observer measured fork to process exit, including the enforced durable output boundary. The RAW clock column gives the midpoint of the recorded clock bounds.

| Input | Matched original starts | Cuts Anything RAW wall | Borer RAW wall | Cuts Anything CPU / RSS | Borer CPU / RSS |
| --- | ---: | ---: | ---: | ---: | ---: |
| Intel Mac `jq` | 1,537 | 0.597 s | 0.701 s | 7.059 s / 178,674 KiB | 9.015 s / 267,284 KiB |
| Windows x64 `shell32.dll` | 23,044 | 3.950 s | 7.223 s | 26.517 s / 447,586 KiB | 86.972 s / 858,692 KiB |

Cuts Anything won six of six pairs on each input on both clocks. The RAW median ratios are 1.17× and 1.83×. The 16-core `shell32.dll` cohort shows a smaller lead than the separate eight-core cohort. Host file timestamps suggest that a short archive compression task on an SMT sibling may overlap the second 16-core `shell32.dll` pair. Removing that whole pair in a sensitivity check gives a 1.85× median ratio and five wins in five. The six-pair result is retained and a clean `shell32.dll` repeat is queued. The method, four untimed calls per input and all 24 timed exports are in `cuts-private-combined-sixteen-core-peer-evidence.zip` SHA-256 `97a23957b7eb60c72fe87791720b7ed26f8cdd108ee06054b5529b6e2f731909`. The independent audit checked all 32 calls, recalculated both clocks from raw endpoints and verified the sensitivity calculation. Its receipt archive is `cuts-private-combined-wide-peer-independent-audit.zip` SHA-256 `7ca6a4b7425f809969f44b1f8f3234a7675ef1a67f978b67a29a952c665499ef`.

The isolated six-pair `shell32.dll` repeat separated archive preparation from the timed calls. All 12 runs again reproduced the sealed archives and returned text at the same 23,044 starts. Median RAW wall was 4.0714 s for Cuts Anything and 7.3406 s for Borer, a ratio of 1.80×. Inner monotonic medians were 4.3730 and 7.8535 s. Cuts Anything won all six pairs on both clocks and used 27.180 s CPU and 448,538 KiB peak RSS by median. Borer used 89.894 s CPU and 850,232 KiB peak RSS. The repeat and its raw receipts are in `cuts-private-combined-shell32-clean-repeat-evidence.zip` SHA-256 `ab526608d26251b07642af959ef1625d4718c8845fe7701a3604a0e39dca69fb`.

### Exact combined Intel `jq` whole export with both stock peers

The `85a7800` self-PGO build, stock Borer 0.3.0-dev and stock Ghidra 12.2 delivered text at all 1,537 independent Intel Mach-O function starts in both qualifications and all six timed orders on eight pinned WSL2 physical cores. The verifier reconstructed the starts and their original bytes from `LC_FUNCTION_STARTS`. Every run reproduced its own archived output. Cuts Anything marked 103 witnessed rows partial. Borer marked one witnessed row with inline assembly. Ghidra emitted text for all witnessed rows.

| Tool | Inner wall | Enclosing RAW wall | CPU | Peak RSS |
| --- | ---: | ---: | ---: | ---: |
| Cuts Anything | 0.8364 s | 0.8244 s | 5.051 s | 102,534 KiB |
| Borer | 1.1720 s | 1.1360 s | 7.571 s | 205,542 KiB |
| Ghidra | 43.8641 s | 40.9024 s | 72.580 s | 1,322,932 KiB |

Cuts Anything won every pair on both clocks. Inner median ratios were 1.40× against Borer and 52.44× against Ghidra. Enclosing RAW ratios were 1.38× and 49.62×. For the Ghidra runs the independently sampled realtime durations were 2.218 to 4.517 s shorter than the enclosing monotonic durations. The ranking uses inner monotonic measurements, and the RAW intervals separate all six wins against each peer.

Ghidra's only extra address relative to Cuts Anything's archive was `0x1000d5500`, a synthetic `__tlv_bootstrap` import 1,280 bytes beyond the last original mapped segment. The original symbol table authenticates the undefined import. All three archived bodies at `0x100064570` recovered one parameter and the guard-failure call. The audited original unsigned thresholds yielded matching results on four stable-guard inputs. Behavior under a changing guard remains unverified. The raw outputs, 24 trial receipts and independent verifier are in `cuts-private-combined-stock-jq-audit.zip` SHA-256 `b24163e02ab84f2a4218f601cf8c06c50ca35a84b750fd5e268761d14f783de8`.

### Intel Mac early stack-failure traversal qualification

The ordinary build at `85a7800` with the experimental early stack-failure traversal exported all 1,666 rows on Intel Mac `jq`. All 1,537 original function starts received the same pseudocode and status as the ordinary baseline, with 1,434 complete and 103 partial. Across the full archive the graph and semantic artifact IDs were the only changed fields. The six sampled offline reads from the original v70 plan reproduced the baseline replies byte for byte.

The first offline read from the new v88 graph plan failed digest authentication at `0x100002810`. Compact decoding rebuilt the original payload under the current v14 manifest, and the reader's accepted manifest candidates omitted the v30 analyzer that wrote the pin. The speed gate stopped at that failure. The source patch, 1,712 passing release tests, raw control and continuation calls, both whole-export archives, and per-address delta are in `cuts-private-jq-v88-detached-graph-failure.zip` SHA-256 `b38a4dd8fd9c89214a1f09d9d72869898e9695809a334e46dafa073c769f5f46`.

The compact reader repair reproduced the previously rejected v30 graph from the original saved batch. The v14 and v30 readers returned the same graph fields apart from analyzer version and artifact ID. Both profiles coexisted in one store and reproduced their sealed exports after withdrawal of the input and capture. The full release suite passed 1,713 tests with 22 ignored. The five tested Rust files match the private integration commit `3b5857d` byte for byte.

Six order-balanced pairs compared the ordinary `85a7800` build with the repaired ordinary candidate on one pinned core, one worker, and fresh WSL2 ext4 stores. All 24 timed and detached archives matched their respective qualifications. Pseudocode text and row status matched at all 1,666 addresses. The 1,537 independently witnessed starts included 1,434 complete and 103 partial results in each build.

| Build | Median RAW wall | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: |
| Ordinary `85a7800` | 3.6950 s | 3.6539 s | 41,380 KiB |
| Intel early stack-failure candidate | 2.2066 s | 2.1536 s | 40,228 KiB |

The candidate won all six RAW intervals. The median paired speed ratio was 1.676×, with pair ratios from 1.565× to 1.748×. One baseline trial's realtime clock stepped backward 2.286 s relative to the enclosing monotonic interval. The conservative RAW clock bounds support all six wins. This comparison measures the change on the single Intel Mach-O input. Raw timings, both archive sets, release tests, and independent audits are in `cuts-private-v88-intel-jq-speed-evidence.zip` SHA-256 `c6fc73a4e465c45a92e7c10525dfe54398f471fae84459200350355feb0ae77b`.

The integrated `3b5857d` source produced a fresh Linux x64 `dist` CLI and MCP build with profile-guided optimization. All 12 training runs finished. The 11 fixed training fixture receipts matched the previous `85a7800` build after excluding elapsed time. The build identity is SHA-256 `a0df7df4895190f02f169352e3e366f64bd43c86edbd2940e02d82988c6369d2`. The sealed source, compiler, tuning, build, and training receipts are in `cuts-private-integrated-3b5857d-pgo-build-evidence.zip` SHA-256 `44159b1dd4668612844981bb77effabb6ec18abbff3316fbdfb864baf66f78f5`. The earlier 1.676× result measures the ordinary single-core comparison.

The optimized CLI passed all six untimed archive qualifications on Intel `jq`, GNU `ls`, Linux ARM64 `gofmt`, Windows private game DLL and Shell32, and macOS ARM64 `gofmt`. The 47,682 exported rows include 33,782 original-byte witnesses across the six files. Each archive matched its expected digest. The jq check reproduced the old compact-reader failure, reopened the exact v30 graph with the optimized reader, and replayed the v70 and v88 archives from one detached store. The raw receipts, archives, and input proofs are in `cuts-private-integrated-3b5857d-qualification-evidence.zip` SHA-256 `9388cf41e40452cdd5b25fbee5e4d211b6b8e4e135203b8d095aa2e6047a3d3f`.

### Exact integrated `3b5857d` matched whole exports

Each comparison used six order-balanced pairs on eight pinned WSL2 physical cores, fresh isolated ext4 state, and the exact PGO build qualified above. All 24 pairs emitted text at the same independently witnessed original starts. The ranked wall boundary runs from process spawn through durable exit. The enclosing RAW intervals were disjoint in all 24 pairs and support the same wins.

| Original binary | Other build | Witnesses per tool | Median wall, Cuts Anything / other | Median CPU, Cuts Anything / other | Median peak RSS, Cuts Anything / other | Wall ratio |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Intel Mach-O `jq` | Cuts Anything `85a7800` PGO | 1,537 | 0.467 / 0.872 s | 2.552 / 5.072 s | 91,648 / 103,724 KiB | 1.87× |
| GNU x64 ELF `ls` | Stock Borer | 185 | 0.115 / 0.203 s | 0.368 / 1.145 s | 46,758 / 124,722 KiB | 1.76× |
| Linux ARM64 ELF `gofmt` | Stock Borer | 3,179 | 0.712 / 2.070 s | 4.155 / 13.584 s | 72,912 / 187,646 KiB | 2.91× |
| Windows x64 PE `shell32.dll` | Stock Borer | 23,044 | 4.533 / 12.054 s | 22.610 / 76.321 s | 299,402 / 533,740 KiB | 2.66× |

Both Cuts Anything builds exported 1,666 Intel `jq` rows with identical pseudocode and statuses. Of the witnessed rows, 1,434 were complete and 103 partial. The standalone Ghidra ELF qualifications delivered text at 94 of 185 `ls` witnesses and 2,179 of 3,179 Go witnesses, so the timed ELF pairs use Cuts Anything and Borer. The frozen plan, small raw receipts, archive digest attestations, and independent audit are in `cuts-private-v88-early-whole-export-evidence.zip` SHA-256 `9df9719b30f7e2bcb48969acdf3bdc1143c9a41a57b8b513c8725d25ebf79d4f`.

The first Shell32 attempt stopped before timing at the 272 MiB free-space guard. Archiving one closed preflight store freed 24,399,872 bytes. The fresh retry used the original plan, cap, and six orders. The independent audit decoded all 23,130 PE exception records, excluded 86 chained fragments, and checked 89,308 original bytes at the 23,044 primary starts. Cuts Anything reported 12,211 complete and 10,833 partial at those starts. In the separate stock Ghidra run, three functions hit the default per-function timeout, leaving text at 23,041 of 23,044. The RAW intervals supported all six retry wins with a 2.66× median ratio. Three Borer realtime samples were 2.277–2.352 s shorter than their monotonic intervals. The two monotonic clocks agreed on the ordering. The fresh raw receipts, prior coverage receipts and independent audit are in `cuts-private-v88-shell32-whole-export-evidence.zip` SHA-256 `111a1b7596c37bda93eb8162233176e0072671e6bc4958eb9a58272ad68dd89a`.

A separate Intel Mac `jq` cohort ran all six orders of Cuts Anything, stock Borer 0.3.0-dev, and stock Ghidra 12.2 with its parallel export adapter. Every run emitted text at all 1,537 original function starts. Each tool reproduced its own qualified archive. Fresh Ghidra runs include JVM startup, original binary import, analysis, C export, and project save.

| Tool | Median wall | Median outer RAW | Median CPU | Median peak RSS | Original starts with text |
| --- | ---: | ---: | ---: | ---: | ---: |
| Cuts Anything | 0.476 s | 0.504 s | 2.588 s | 92,026 KiB | 1,537 |
| Borer | 1.186 s | 1.153 s | 7.712 s | 206,852 KiB | 1,537 |
| Ghidra | 44.889 s | 41.787 s | 73.566 s | 1,394,028 KiB | 1,537 |
| RE-Argo, untimed coverage | — | — | — | — | 279 |

Cuts Anything won all six comparisons against each timed peer. The median wall ratios were 2.49× against Borer and 94.26× against Ghidra. The enclosing RAW intervals support all 12 wins, with median ratios of 2.29× and 82.93×. One Ghidra outer realtime duration differed from its monotonic interval by 4.698 s. The rank uses inner monotonic elapsed time. Among witnessed starts, Cuts Anything emitted 103 partial bodies, Borer emitted one inline-assembly body, and Ghidra emitted text at every start. These classifications establish text delivery. Cross-tool semantic equivalence remains unscored. All 24 timed and qualification receipts, the untimed RE-Argo address ledger, and the independent audit are in `cuts-private-v88-intel-jq-stock-evidence.zip` SHA-256 `a40e6aff02fa4ef58c5132a66ccfa9a7c078dd8e081d4ed4bad21f70a80f7155`.

The fresh Windows x64 private game DLL cohort used the same exact PGO Cuts Anything, stock Borer 0.3.0-dev and stock Ghidra 12.2. All six balanced orders reproduced text in each tool's pinned archive at the same 2,653 independently verified original unwind starts. The independent audit decoded 3,785 runtime records, verified 10,165 original entry bytes, and excluded 1,132 chained fragments. Cuts Anything marked 1,869 of the witnessed starts complete and 784 partial. Borer emitted 2,638 ordinary and 15 inline-assembly results. Ghidra emitted text at all 2,653 starts. The separate untimed RE-Argo export emitted text at 1,407 of the same starts.

| Tool | Median wall | Median outer RAW | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| Cuts Anything | 0.844 s | 0.849 s | 4.726 s | 93,028 KiB |
| Borer | 2.237 s | 2.110 s | 14.358 s | 180,558 KiB |
| Ghidra | 70.649 s | 65.603 s | 196.238 s | 1,729,574 KiB |

Cuts Anything won all six pairs against each peer. The median ranking clock ratios were 2.65× Borer and 83.74× Ghidra. The enclosing RAW intervals independently separated all 12 wins, with 2.49× and 77.30× median ratios. Each Ghidra outer realtime sample was 4.67–7.06 s shorter than the corresponding monotonic interval. The original rank stopped when Ghidra's first result exceeded the 64 MiB scratch allocation cap. A fresh qualification and rerun used a 128 MiB cap and the same fixtures, tools, output gates, and balanced timing orders. The highest Ghidra checkpoint was 70,709,248 bytes. The 24 compact receipts, both methods, archived RE-Argo coverage, and independent audit are in `cuts-private-v88-private-dll-stock-evidence.zip` SHA-256 `ae595cfe789b1c73e2d6f0b13e2c5f9c52335f959f436b6870f4a56c9dbd3507`.

### Exact optimized ARM64 Mac `gofmt` whole export

Cuts Anything, stock Borer, and stock Ghidra each emitted text at all 3,184 byte-verified original starts in both qualification orders and all six timed orders. Cuts Anything marked 2,976 witnessed starts complete and 208 partial. Cuts Anything emitted 3,254 total rows, Borer emitted 3,185 and reported 67 library or stub exclusions, and Ghidra emitted 3,321. Ghidra logged improper instruction alignment at 67 extra addresses. The audit mapped them to the odd-indexed slots of the original six-byte `__symbol_stub1` section. All 67 lie outside the witnessed starts.

| Tool | Median wall | Median outer RAW | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| Cuts Anything | 0.710 s | 0.707 s | 4.083 s | 80,044 KiB |
| Borer | 2.070 s | 1.953 s | 13.646 s | 193,634 KiB |
| Ghidra | 57.278 s | 53.119 s | 141.859 s | 2,094,136 KiB |

Cuts Anything won all six pairs against each peer. The ranking clock median ratios were 2.91× and 80.62×. The enclosing RAW intervals independently separated every paired win, with median ratios of 2.76× and 75.10×. Ghidra's longest realtime discrepancy relative to the enclosing monotonic interval was 4.749 s. The first qualification passed both fresh orders but compared the v86 legacy sweep to an earlier v85 identity. The repaired runner pinned the actual v86 identity, completed the 11-result seed and 3,243-result resume, reopened all six sampled offline replies, and reproduced the sealed archive. Fresh outputs used the current v87 profile. Raw receipts, the repaired method, and the independent byte and timing audit are in `cuts-private-v88-arm64-mac-stock-evidence.zip` SHA-256 `947e3568307e036088971f6895d4eaeb6fd3fcea63d14466b72f246237a560be`.

Across the six exact workloads, Cuts Anything won all 36 Borer pairs. The ratio of medians ranges from 1.76× to 2.91×. Holding the observed Borer medians fixed, a 4× lead would require 27.2% to 55.9% lower Cuts Anything wall times. This target calculation concerns durable export. Cold and warm reply phases have separate measurements.

### Function status and instruction coverage on the six exact exports

The archive audit independently checked original entry bytes and read the renderer metadata at all 33,782 witnessed starts. All had pseudocode, with 21,594 complete and 12,188 partial. The two PE files account for 11,617 partial results. Shell32 had 10,833 of 23,044 partial starts (47.01%) and the private game DLL had 784 of 2,653 (29.55%). The other four files ranged from 6.53% to 7.77% partial.

The 12,188 partial rows contain 1,364,130 recorded instruction entries, of which the renderer marked 1,230,138 exact, 131,552 partial, and 2,440 opaque. Only 348 partial rows contain an opaque instruction. Forty partial rows have zero instruction entries labeled partial or opaque. Among rows with complete function status, 20,564 include at least one instruction marked partial. The counters come from the lift before pseudocode formatting. The function status also incorporates diagnostics for control flow, live unknown values, and other issues. All 33,782 rows have equal recorded and rendered instruction counts and none reached the text output limit. These fields establish reported coverage and leave cross-tool semantic equivalence and per-function causes open. The exact archive digests, recheck method, and independent arithmetic are in `cuts-private-v88-arm64-upgrade-mcp-and-coverage-evidence.zip` SHA-256 `22e02bd57aba1d5530ed37b9b66cad9b8ba899a01c5bd526bdfc9916f5a68719`.

### Shared native profiling and ARM64 instruction oracle

A one-worker, symbolized ordinary `3b5857d` overlay reproduced the sealed exports for GNU x64 ELF `ls`, stripped ARM64 ELF `gofmt`, and Windows x64 PE private game DLL. The sampler recorded 150 samples on `ls` and approximately 1,000 per larger binary, with zero reported losses. Staging derived artifacts accounted for 7.08%, 8.89%, and 8.90% of inclusive sampled user cycles, respectively. These are source-level profiling results. The optimized timing ratios come from the separate PGO cohorts.

The independent AArch64 AES oracle ran the original instruction words under QEMU and matched all 28 expected records, including 12 isolated instruction records and 16 complete leaf records. The oracle compared scalar and vector registers, flags, and guarded memory. Candidate lifter equivalence still requires the candidate export and detached replay. Profile summaries, original instruction witnesses, and the oracle transcript are in `cuts-private-v88-profile-and-arm64-oracle-evidence.zip` SHA-256 `0ed8483529a04ca44483bea3b089e1b1b6102665a53bc92b4fa2adc9150b791e`.

### Exact integrated `3b5857d` selected reply phases

The optimized `3b5857d` and `85a7800` builds completed 104 order-balanced pairs on one pinned WSL2 physical core. Each of five cold durable, three cold transient, and five warm detached cases ran eight pairs. All 208 ranked and 26 qualification replies reproduced the accepted per-case bytes and artifact pins. The request cases use fixed function addresses and warmed input pages. Warm reply timing excludes server startup. CPU and peak RSS are recorded separately over the warm server lifecycle.

| Selected workload | `85a7800` median | `3b5857d` median | Paired result |
| --- | ---: | ---: | --- |
| Intel Mac `jq` cold durable | 180.149 ms | 181.713 ms | 4 of 8 wins, 0.999× median paired ratio |
| Authored ELF cold transient | 5.643 ms | 5.436 ms | 7 of 8 wins, 1.033× median paired ratio |
| Authored PE cold durable | 20.069 ms | 19.668 ms | 6 of 8 wins, 1.018× median paired ratio |

All five warm reply medians rose slightly, from a baseline range of 119.07–127.15 µs to 120.46–129.21 µs. The other cold results were mixed. The independent verifier checked all ten preserved durable stores, 1,600 warm timing samples, and 240 sampled detached graph, IR and SSA hashes. Warm replies retain timings and per-case byte evidence. A complete wire transcript for every warm reply was outside that receipt. Raw timing and source evidence and the independent recomputation are in `cuts-private-exact-v88-selected-latency-verified.zip` SHA-256 `24f08bfd7d639bc9427d52e5af6a82fe0e9a459ba50c47a7f30beb80ac30fc6b`.

### Exact combined Windows x64 private game DLL whole export with both stock peers

The same PGO build and two stock peers returned text at all 2,653 primary unwind-backed entries in both qualifications and all six timed orders. The exact file audit decoded 3,785 unwind records. It compared 10,165 original bytes at the primary starts and checked 1,132 chained fragments separately. Every fresh lane reproduced its own archived output. At the matched witnesses Cuts Anything reported 1,869 complete and 784 partial results, Borer emitted 2,638 ordinary and 15 inline-assembly bodies, and Ghidra emitted 2,653 results.

| Tool | Inner wall | Enclosing RAW wall | CPU | Peak RSS |
| --- | ---: | ---: | ---: | ---: |
| Cuts Anything | 0.8249 s | 0.8086 s | 4.649 s | 93,098 KiB |
| Borer | 2.2085 s | 2.1075 s | 14.139 s | 187,474 KiB |
| Ghidra | 70.1699 s | 65.3230 s | 194.065 s | 1,776,972 KiB |

Cuts Anything led every pair on both measured clocks. Inner ratios were 2.68× against Borer and 85.06× against Ghidra. Enclosing RAW ratios were 2.61× and 80.78×. Ghidra's sampled realtime durations were 4.488 to 6.785 s shorter than enclosing monotonic durations. All paired RAW intervals separated.

The archived four-hex parser bodies match the earlier selected replay, in which each tool passed 192 of 192 vectors. Cuts Anything inferred a 64-bit return where both peers emitted 32-bit returns. Cuts Anything's two archived string comparisons passed their earlier original-code oracle on 192 vectors each. Borer and Ghidra passed their separate diagnostic replays with documented adapter adjustments. These semantic checks cover the selected functions. The original unwind and archive proof, clock recomputation and all 24 trial receipts are in `cuts-private-combined-stock-private-dll-audit.zip` SHA-256 `2d595a400281bd3b39fd4e9b13bfb63c5d568af10aaac54459e8868757bc2927`.

### Exact combined `85a7800` agent turns against stock Borer

Four order-balanced pairs per input used `gpt-6.2-sol` at medium reasoning effort, the same prompt and response schema for both arms, restricted read-only tools, and preloaded inputs. The Intel Mac `jq` task used a freshly pinned function from the exact PGO CLI. The Windows private game DLL task used pages saved by `7b9c574` that the exact PGO MCP reader reproduced byte for byte. Every one of the 16 turns passed the answer and original-byte citation checks. No pair was excluded.

| Input | Cuts Anything median agent turn | Borer median agent turn | Cuts Anything median native calls | Borer median native calls | Cuts Anything turn wins |
| --- | ---: | ---: | ---: | ---: | ---: |
| Intel Mac `jq` guard comparison | 13.256 s | 12.314 s | 0.708 ms | 144.803 ms | 1 / 4 |
| Windows x64 private game DLL hex parser | 16.428 s | 13.991 s | 2.936 ms | 321.320 ms | 0 / 4 |

Cuts Anything won all eight pairs on summed native call wall time. Borer won seven full agent turns. The full-turn timer covers the local client from launch through exit. The native timer measures the bridge's backend calls. The local client recorded most of the elapsed time before the first tool event and after the last tool event. These tasks begin with a known function and measure use of prepared evidence.

Provider receipts include input, cached input, and output tokens. Across the four `jq` turns per arm, Cuts Anything used 189,865 input-plus-output tokens and 82,114 uncached input tokens. Borer used 207,661 and 68,644. On the private game DLL, Cuts Anything used 196,597 and 71,436, versus Borer's 196,174 and 86,581. This workload measures token use with the observed cache behavior.

The fixed plans, raw calls, answers, timing and usage receipts, and independent reconstruction are in `cuts-private-combined-pgo-agent-evidence.zip` SHA-256 `56985420a53b0b528290356c3de58e8b1f11c6f4b7d0b0ac94a8c863044c72f9`. The independent reconstruction verified the original Mach-O and PE bytes, both native routes, all 16 answers, and the timer boundaries.

### Full stock agent catalogs on the prepared ARM64 Go task

Sixteen fresh `gpt-6.2-sol` turns used the full stock catalogs from the exact `85a7800` PGO server and pinned Borer 0.3.0-dev. Each tool had four cold-worker turns and four new agent turns against those retained workers. Both arms used the same prepared `gofmt` evidence, matching task variants, and the same read-only approval conditions. The stock-wire census measured 120 tools and 117,943 bytes for Cuts Anything and 34 tools and 23,047 bytes for Borer. This is a wire measure. Native, provider usage, and full-turn receipts were present for every turn.

The frozen rules admitted zero of four cold pairs and zero of four warm pairs. Cuts Anything passed all eight content and original-byte citation checks. Seven turns included extra host-side completions that did not reach the observed stock server, leaving one Cuts Anything turn fully qualified. Borer routed every call and cited the correct original bytes in all eight turns. Each Borer answer used spaces in its byte string, which the exact string scorer rejected. The prompt did not require a spacing convention.

An independent audit decoded both byte-string spellings to the same literal original bytes, with all other checks retained. That diagnostic accepted eight of eight Borer and one of eight Cuts Anything turns and provides one warm pair for diagnostics. The primary preregistered study remains unranked. Full timed turns, raw machine replies, token receipts, and scoring code are in `cuts-private-exact-full-stock-agent-evidence.zip` SHA-256 `05d2b201b85f66562fcaa4acf0e20bf822e029b1a548a5f8168176b8e50d7f1b`.

The `9212049` MCP change advertises the original physical-offset byte reader as read-only and describes the temporary capture and object-layout work that the preview and virtual-address routes can perform. The tested ordinary overlay on `3b5857d` passed format checks and 1,714 release tests with 22 ignored. All 120 stock tool request schemas remained equal. Three tool descriptions changed, and only the original physical-offset reader gained annotations. The wire check compared bounded replies on ELF and COFF objects and 224 authenticated literal bytes from the stripped ARM64 Go executable. The physical reader left the persistent store tree unchanged. The verified source and wire receipts are in `cuts-private-v88-arm64-upgrade-mcp-and-coverage-evidence.zip` SHA-256 `22e02bd57aba1d5530ed37b9b66cad9b8ba899a01c5bd526bdfc9916f5a68719`.

The fresh agent-study preflight passed offline with the exact ordinary overlay and pinned stock Borer. The adapter delivered the verified full catalogs of 120 and 34 tools, respectively, and preserved the same stock process from cold to warm requests. Cuts Anything's original physical-offset reply matched independently mapped Go bytes. Borer's warm reply differed in four documented session suffixes. Both arms preserved stock error replies and verified that denied local requests stayed out of the stock server. The test measured protocol and evidence parity. Fixed-model turn costs and rankings require the separate live study. The raw preflight and scope receipts are in `cuts-private-v88-stock-agent-native-parity-evidence.zip` SHA-256 `7fb6183878c18837800714618256101df054e244bcbae682c410d1f571a6930e`.

### Exact combined ARM64 Mac `gofmt` whole export with both stock peers

Both retained fresh qualifications and all six timed orders returned text at all 3,184 original Go starts. All three lanes preserved their own archive digests and original byte gates. Cuts Anything marked 2,976 witnessed results complete and 208 partial. The verifier first reached both fresh qualifications, then stopped because the bounded legacy seed combined `--max-candidates 11` with the `--workers` flag that requires `--all`. The continuation authenticated both completed qualifications and repaired the bounded seed. It published 11 rows with the exact old binary and resumed the remaining 3,243 under the original sweep ID with the combined PGO CLI. The old and new readers reproduced all six sampled offline replies and the sealed archive.

| Tool | Inner wall | Enclosing RAW wall | CPU | Peak RSS |
| --- | ---: | ---: | ---: | ---: |
| Cuts Anything | 0.7141 s | 0.7147 s | 4.107 s | 79,810 KiB |
| Borer | 2.0303 s | 1.9330 s | 13.450 s | 190,180 KiB |
| Ghidra | 56.9683 s | 52.9796 s | 140.539 s | 1,784,372 KiB |

Cuts Anything won every pair on both clocks, with inner ratios of 2.84× against Borer and 79.77× against Ghidra. The enclosing RAW ratios were 2.70× and 74.13×. Every enclosing RAW interval separated Cuts Anything and its paired peer. The failed seed, corrected store proof and all rank receipts are in `cuts-private-combined-stock-arm64-mac-evidence.zip` SHA-256 `13720392558692ffdf4c0bbd808c7e645365a1b594fe4c2f675c85211902a839`.

### Exact v8 cold native answers

The exact `944aace` PGO client and pinned stock peers each started in a fresh offline sandbox on the same physical CPU. Reply wall time runs from process start through the last native reply required by each selected-function oracle. CPU and peak RSS cover the observed backend process lifetime. Cuts Anything's transient replies left its store empty. Targeted Ghidra ran with project auto-analysis disabled.

| Input and tool | Median reply wall | Median process CPU | Median peak RSS |
| --- | ---: | ---: | ---: |
| PS4 `getArch`, Cuts Anything | 10.554 ms | 33.285 ms | 23,778 KiB |
| PS4 `getArch`, Borer | 295.610 ms | 300.184 ms | 91,336 KiB |
| PS4 `getArch`, Ghidra | 5,997.450 ms | 5,457.119 ms | 541,852 KiB |
| Private game DLL hex parser, Cuts Anything | 33.434 ms | 54.143 ms | 27,564 KiB |
| Private game DLL hex parser, Borer | 324.318 ms | 325.474 ms | 89,262 KiB |

Cuts Anything won all six rounds against each measured peer. Every PS4 response matched the exact return value and the original immediate instruction. Both private game DLL routes reproduced their qualified text and instruction bytes for the four-digit parser, including the result, cursor movement, and failure stores scored by the original executed cases. The Intel `jq` qualification reproduced the unsigned threshold and original comparison bytes, then failed the exact payload gate. The transient renderer introduced `rsi` and `rdx` and printed an unresolved target for a call the original Mach-O indirect symbol table resolves to `___stack_chk_fail`. It has no speed rank. The frozen plan, raw replies, and independent audit are in `cuts-private-v8-peer-cold-first-answer-evidence.zip` SHA-256 `ba8eb96ad0f2f98adf956aa79d339937c931f71b8356a7c99b103c3f6bb4ec35`.

### Exact `f0ab322` selected first answers and retrieval phases

The fixed addressed-function tasks use fresh offline WSL2 state and one pinned CPU. Reply wall time ends when the last required evidence arrives. CPU and peak RSS cover process lifetime. Cuts Anything uses one transient MCP preview after initialization. Borer opens the image and retrieves decompilation and instruction bytes. Targeted stock Ghidra on the PS4 input imports with automatic analysis disabled, then creates and decompiles the addressed function.

| Task | Backend | Median reply wall | Median process CPU | Median peak RSS |
| --- | --- | ---: | ---: | ---: |
| PS4 OpenOrbis `getArch` | Cuts Anything v9 | 10.515 ms | 31.859 ms | 22,552 KiB |
| PS4 OpenOrbis `getArch` | Borer | 276.981 ms | 284.425 ms | 89,614 KiB |
| PS4 OpenOrbis `getArch` | Ghidra | 5,849.006 ms | 5,293.729 ms | 541,732 KiB |
| Windows private game DLL four-hex parser | Cuts Anything v9 | 33.677 ms | 56.351 ms | 27,136 KiB |
| Windows private game DLL four-hex parser | Borer | 327.541 ms | 329.233 ms | 87,904 KiB |

Cuts Anything led every paired round for both tasks. The PS4 speed ratios were 26.34× Borer and 556.27× targeted Ghidra. The private game DLL ratio was 9.73× Borer. The PS4 replies reproduce the return value and original bytes. The private game DLL replies preserve each tool's qualified pseudocode and original evidence for cursor updates, invalid stores, and the hex result. One PS4 Ghidra GNU elapsed field reported 3.750 s while the reply arrived at 5.831 s. Both monotonic process clocks independently recorded over 5.96 s in that trial. The rank uses the monotonic reply clock. The exact Intel `jq` v9 transient reply still matches the rejected v8 payload, so its selected first answer remains unranked. The independent audit checked all 30 timed and six untimed calls. See `cuts-private-v9-selected-first-answer-evidence.zip` SHA-256 `c6c3ce3621a39157ae4cef67ce631640cf9e7576b73c0074149bee3aad871b7e`.

The separate v8/v9 phase audit checked 26 qualification receipts and 156 timed processes or sessions, including original graph bytes and frozen semantic digests. Cold durable ARM64 Mac `gofmt` improved from 79.574 to 74.231 ms and won six of eight pairs. Intel Mac `jq` moved from 177.187 to 181.378 ms and won four of eight. The other three cold durable medians moved by at most 0.31 ms. V9 transient medians were 5.135–5.246 ms on three authored switch inputs. Warm v9 detached medians were 115.93–154.35 µs per reply across five inputs. Warm `jq` moved from 122.63 to 130.19 µs. The warm wall clock excludes startup, priming and the validation calls. Warm CPU and RSS cover the full server session. Case-level raw results and audit code are in `cuts-private-v9-latency-phases-evidence.zip` SHA-256 `b84d63f982ef2ecd78acc0e3a1a59c2a3c420a7ee516cad64778c2c7e08e2e0d`.

In a separate ordinary scratch build, the authoritative loader proof recovered the frozen one-argument Intel `jq` body and `__stack_chk_fail()` call with the same coverage, complete graph and original direct-call bytes. Both ordered batch reads matched single-function reads. All eleven conflict controls left the original call generic, with a partial result. In the two contradictory-binding controls with unchanged caller bytes, the verifier also observed downstream original code beyond the call. The focused MCP test and wire checks passed. See `cuts-private-jq-cold-strict-correctness-evidence.zip` SHA-256 `401d0e9ff0a4586786dfcd0c2558b9dcc4fb42435954308bca28890da4cc1ec8`.

The scoped ordinary release repeated the modern proof and all eleven conflict controls, matching all 15 saved wire documents. The exact old and new replies for official Intel `jq` 1.6 and the authored Intel dylib matched, including the legacy call attribution. Four verified whole exports matched the sealed archives for all 42,381 rows. Formatting and the full suite passed with 1,711 tests and 22 ignored. The private branch integrated all five qualified source blobs at `85a7800`. The combined qualification above repeated these checks with the iOS x12 change present. See `cuts-private-v9-jq-scoped-correctness-evidence.zip` SHA-256 `1b501d6fb2b7beafc119956ccff54829b1ddd864f1d942e8c1598156e352a599`.

### Exact combined Intel `jq` cold first answer

The ordinary `85a7800` Cuts Anything MCP server and stock Borer 0.3.0-dev both passed two fresh qualifications and all six balanced timed pairs on the same pinned CPU and original file. Each run started in a fresh offline environment with warmed input pages. The shared oracle requires one recovered parameter, the original unsigned low-32 threshold, the named guard failure and four behavioral vectors under the stated stable guard assumption. Cuts Anything's reply preserves the 18-instruction coverage and the two byte-backed comparison and call citations. Borer's qualification uses all 18 original instructions. The timing ends when the required reply evidence arrives, and resource metrics cover process lifetime.

| Tool | Median monotonic reply wall | Median RAW reply wall | Median process CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| Cuts Anything | 8.265 ms | 7.743 ms | 29.298 ms | 27,410 KiB |
| Borer | 148.175 ms | 138.813 ms | 166.917 ms | 69,704 KiB |

Cuts Anything led all six pairs on both clocks. The RAW median ratio is 17.93×. The first qualification stopped because the observer expected a clock tag absent from the pinned timing adapter. Offline replay reconciled the raw timing fields and verified all four saved replies. The repaired method ran both qualification orders again before admitting any timings. An independent verifier checked all 16 new receipts and found each Cuts Anything RAW upper bound below the paired Borer lower bound. The ranked summary hash is `5ca867f394b8a80cd20737c030ea04d750cfd07b833e81f85456ffece93ef398`. The first attempt, fresh qualifications, raw timings and replicated reply evidence are in `cuts-private-combined-jq-first-answer-and-pgo-provenance.zip` SHA-256 `5ff045bf051f1018432458d80c0b3ab76aa2e5df094e1192ce38b38d3bc45140`.

### Standalone RE-Argo whole-binary coverage

An untimed qualification found text at all 386 independent x64 unwind witnesses in Cuts Anything and Borer. Stock native Rust RE-Argo `0.1.0` emitted text at 219 witnesses. Its fresh export reported 19 explicit engine failures outside the independent witness set, with no rows for the other 167 witnesses. The separate REA Agents `6.9.0` CLI workflow used Ghidra 12.2 and reached its 160-second time limit after writing 143 individually hash-verified functions to its checkpoint. It produced no completed export index. These coverage receipts are in `cuts-private-notepad-coverage-v7-evidence.zip` SHA-256 `18b1cd3cbf3f0ae30ed2ce776a3cd7215fdbe07021c30147d71146afa6b8bcbf`.

The archived standalone executable has SHA-256 `b062a6053845751b97251a93fe059c56d02c8647e5cee0bee78e2401702a8aaf`. The audit used nonempty pseudocode at the original independently witnessed addresses. These results remain coverage-only.

| Original input | Standalone RE-Argo with text | Original witnessed starts |
| --- | ---: | ---: |
| Windows x64 `Notepad` | 219 | 386 |
| Linux GNU `tar` | 421 | 606 |
| Linux ARM64 `gofmt` | 819 | 3,179 |
| macOS ARM64 `gofmt` | 3,176 | 3,184 |
| macOS ARM64e `BootabilityBrain` | 8,416 | 12,703 |
| Windows x64 `shell32.dll` | 8,820 | 23,044 |
| Windows x64 private game DLL | 1,407 | 2,653 |

The retained tiny iOS and PS5 checks found text at zero of six and zero of 58 original starts. The PS3 PPU pseudocode route reported unsupported. The independent PS3 inventory cohort remains a separate workload and reached all 138 witnessed code starts across Cuts Anything, standalone RE-Argo, and the stock Ghidra import. The coverage audit, tool identities, and inventory replay recipe are in `cuts-private-reargo-coverage-audit.zip` SHA-256 `183c4058ffb309e48b02316ce23efd1ba403fcf0060d3562cd4c9d6e23cc6988`.

On the exact Intel `jq` input, standalone RE-Argo exited successfully and returned 404 text bodies. Of the 1,537 independently decoded original starts, 279 had text and 1,258 had no output row. The pinned stock export reported zero explicit per-function failures and exposes no per-function partial status. This run measures coverage. The stock stdout, original address ledger and parser are in `cuts-private-v88-reargo-jq-coverage-evidence.zip` SHA-256 `aa878184cd58bb05652170d6d1b8c0752894e78d6be82eeaba67ce6028e92099`.

### Private Linux x64 soak and package replay

The exact ranked PGO binaries at `7b9c574` passed a 720.53-second loopback HTTP MCP soak on four WSL2 physical cores. Eight readers and six rotating writer sessions completed 179,782 reads and 575 sweep plans with zero busy responses. An independent verifier confirmed 1,284,132 saved rows across those plans. Read latency was 0.46 ms median, 1.95 ms p95, and 14.24 ms p99. Sampled RSS rose from 27.5 MiB at startup to a peak of 84.2 MiB. The final three minutes ranged from 79.1 to 84.2 MiB. All 60 pinned queries reopened after a server restart with the original input and captured bytes offline. The raw receipts and audit are in `cuts-private-pgo-mcp-soak-evidence.zip` SHA-256 `75276e944db393a8238fdcdf6992d7ec5de714c575aca8d0523fe251b9bd50fe`.

Two private packaging runs produced the same Linux x64 ZIP, SHA-256 `0c5df7f30254b359060324b682f081e33c2e4f98e97fd825a7b1d2b9571abeff`, with both ranked executables and five exact source documents. The unpacked build passed CLI and MCP smoke tests on Rocky Linux 9.9. It resumed a copied beta.2 store after the prior process received SIGKILL following an eleven-row committed slice. It matched the uninterrupted control, and a separate current-format plan matched its fresh control. Each plan recovered 73 graphs, 73 pseudocode results, and 146 complete IR and SSA documents offline. The package and replay receipts are in `cuts-private-linux-package-evidence.zip` SHA-256 `e8a4a8c6591e07d3bfb827e5b25c163118c64a080c0780af9c3df232d4fe6727`.

The exact `4afc243` PGO archive used in the new ranking also passed the Rocky Linux 9.9 clean install, concurrent offline reads, and interrupted beta.2 upgrade on the same fixture. The greatest required glibc symbol version was `GLIBC_2.34` on both binaries. Both the restored beta.2 plan and a fresh current-format plan reopened all 73 graph and pseudocode results and 146 IR and SSA documents offline. See `cuts-private-linux-package-v5-evidence.zip` SHA-256 `926a1a0402c06b250912796e0d360410ef08a3297bcd64c9ec498b0f9441da5a`.

### Private Windows x64 package and recovery

The exact source archive at `4afc243` built with Rust 1.100.0 and MinGW on WSL2. The direct native build had stopped during import-library generation because its bundled `dlltool.exe` lacked a GNU assembler. Two packaging passes on the cross-build produced the same Windows x64 ZIP, SHA-256 `190d96e86cfd8c2a3feabdc52283f57903ea87a324bae16fe1c272520aeb2e66`. Both PE32+ executable hashes and five packaged source documents matched.

The extracted binaries passed native Windows 11 Pro build 26300 tests with a fresh profile and a system-only child PATH. The current package resumed a store after its process was stopped mid-sweep, and it resumed a copy of a beta.2 store interrupted after two of four candidates were published. Each found all four verified rows and matched its uninterrupted control. The CLI and MCP reopened the verified graph and semantic results offline. Two independent HTTP clients reopened saved pages concurrently. The harness uses Windows extended-length paths to copy digest-named result packs.

The same installed Windows CLI then exported Linux ARM64 `gofmt`, Intel macOS `jq`, and Windows x64 `shell32.dll`. All 39,127 rows matched the archived Linux exports byte for byte. Those rows include text at all 27,760 independently witnessed entries. This was an untimed cross-host output check. The package, upgrade, and real-input receipts are in `cuts-private-windows-package-v5-evidence.zip` SHA-256 `781f728f9a9ae389b67ea55b86dacb333e4f7db6652fe51e4c9c1536c6b7dae7`.

### Exact arena x64 package checks

Both private packages use the exact `2b18e41` source, including the instruction-record arena. The Linux x64 `dist` build uses a fresh profile trained locally with its own instrumented CLI and 11 pinned fixtures. The ZIP SHA-256 `43c29fc48b2980359ba6226d6a7c9251f40b70ae62df33c307e0e3cf3cd71705` binds the ranked CLI and MCP. It passed the Rocky Linux 9.9 installed sweep, concurrent pinned reads, offline restart, and recovery of an interrupted beta.2 store. Both resulting plans verified 73 graph pins, 73 pseudocode pins, and 146 complete IR and SSA documents.

The Windows x64 package uses the ordinary GNU release cross-build. Two packing passes with the same executables produced ZIP SHA-256 `590d78fa021a1ad998320387b7b2892666e4f40ddbb1d027578e24d37bd8e5e7`. On Windows 11 build 26300 it passed installed stdio and HTTP MCP, offline restart, interruption in both current and beta.2 stores, and byte-identical export of all 39,127 rows from the three real binaries. Build, package, and runtime evidence is in `cuts-private-arena-packages-v6-evidence.zip` SHA-256 `6b6c00ae860b8b7c527dcafad79e009912c43e865a0a5a9c1bf8c443a29d011e`.

### Exact arena mixed MCP soak

The exact `2b18e41` Linux x64 PGO server ran for 721.52 seconds with eight readers and six rotating writer sessions on four WSL2 physical cores. The workload included three Linux ELF images and the x64 Windows private game DLL PE. It completed 499 sweep plans and 180,667 verified reads, with zero busy read or write responses. Median read latency was 0.46 ms, p95 was 1.98 ms, and p99 was 11.93 ms. The per-input p95 values ranged from 1.89 to 2.05 ms. Peak sampled RSS was 113 MiB, and the last three minutes ranged from 108 to 113 MiB.

The independent batch decoder confirmed 1,344,293 rows across the plans, including exact repeat behavior. All 80 checked pinned queries reopened after a server restart with originals and snapshots offline. The different input mix keeps this workload separate from the earlier ELF-only soak. Raw responses, latency and RSS samples, complete batch checks, and executable identity are in `cuts-private-mixed-mcp-soak-v6-evidence.zip` SHA-256 `fcb500c108ec15d9689f57f8c35b762b34e440671136305071de2ceafc1163c4`.

### Exact bounded exporter mixed soak and interruption recovery

The independently audited `efdf422` PGO mix completed 515 plans and 180,310 exact reads over 720.68 seconds on the driver clock. It used eight reader sessions and six rotating writer sessions on four WSL2 physical cores, with three ELF inputs and a PE DLL. No reads or writes returned busy. Read p50 was 0.458 ms, p95 was 2.016 ms, and p99 was 12.025 ms. The separate process time receipt recorded 675.0 s wall, 725.94 s CPU, and 114,440 KiB maximum RSS. Peak sampled server RSS was 115,044 KiB, and the last 180 seconds ranged from 111,596 to 115,044 KiB. The independent batch decoder verified 1,387,441 published rows, including exact repeated rows. All 80 sampled queries reopened after a fresh MCP process started with the input captures offline.

The fresh CLI export was stopped while 128 of 3,181 ARM64 ELF `gofmt` rows were committed and a staged TSV existed. The final path was still absent. After the child was killed, a new process preserved the four completed batch files and published exactly 3,053 remaining rows. The resulting output and the detached replay both matched the sealed archive. The old 552,377-byte staging file survived recovery and detached replay. Raw receipts, methods, and the independent audit are in `cuts-private-v7-mixed-soak-recovery-evidence.zip` SHA-256 `fdf469cc4176f3e4392665d602d9e5127872ac79492c68216f58a25808eb8977`.

The direct `944aace` PGO run repeated the interrupted ARM64 ELF export with byte-identical fresh and detached output. It retained four completed batch files and exactly 128 committed rows, then published all 3,053 pending rows after restart. One 552,642-byte staging file remained unchanged. This run exercised interruption with the staged TSV active.

The same exact build served 30,102 exact mixed ELF and PE reads and completed 84 plans in 120.80 seconds. Eight reader sessions and six fresh writer sessions per plan ran on four WSL2 physical cores. There were zero busy replies and read p95 was 2.297 ms. All 80 sampled queries reopened offline after restart. The decoder verified 226,527 row publications, including exact repeated rows. The sampled server RSS peaked at 109,272 KiB and held that reading over the terminal samples in this window. Raw runs and the audit are in `cuts-private-v8-runtime-recovery-evidence.zip` SHA-256 `8179f5b0ea1d7c33d7f4c6d6bee795c9a7f6ef5b6b14cd59f9eae7f2f6f7f746`.

### Exact `f0ab322` sustained MCP, recovery, and store upgrade

The Linux x64 PGO pair served eight concurrent readers and six rotating sweep connections on four pinned WSL2 cores. During 721.223 s on the workload's monotonic clock, it returned 180,244 exact reads and finished 506 sweep plans. Read p50 was 0.467 ms, p95 was 2.029 ms, and p99 was 12.285 ms. Both read and write busy counts were zero. The separate process receipt recorded 671.14 s auxiliary GNU elapsed and 717.69 s CPU. The sampled process CPU delta was 717.37 s. Timing statements use their recorded clock boundaries.

The batch verifier checked 1,362,639 row publications, including exact repeated rows. After restart, a fresh process reopened all 80 selected results with original inputs and captures offline. Sampled RSS rose from 36,272 to a peak of 109,988 KiB. The final 180 s ranged from 105,860 to 109,988 KiB, with a 108,100 KiB median. Peak isolated disk use was 378,417,152 bytes. These observations cover the recorded workload interval.

The independent audit counted 179,938 reads and 505 completed plans inside the first 720 harness seconds. The last plan began at 719.853 s and finished at 721.220 s. Filesystem timestamps corroborate approximately 671.15 s of daemon wall time. The 720-second harness gate passed, and a 720-second wall-clock duration remains unverified. The audit reconstructed all 42,824 batches and verified the raw resource samples, historical store files and replay receipts. See `cuts-private-v9-soak-independent-audit.zip` SHA-256 `2eb570534aab5a9b821c063748d46186dacf9fc4a5b5e54441d6efb33fa110a4`.

In the separate timed interruption test, the runner stopped the CLI with a staged TSV, 128 committed rows and four saved batches. A fresh process preserved those batches and published the remaining 3,053 rows. The completed and detached 3,181-row exports matched byte-for-byte. The original 552,642-byte staging file survived unchanged. A copied v7 store reproduced its older 3,181-row export with zero publications. A separate v7 store served all 80 exact historical MCP reads and preserved its existing durable files.

The first attempt stopped at the disk guard. The second completed interruption recovery, then stopped on a verifier that required a session header from the stateless MCP server. The continuation authenticated the preserved recovery and correctly checked stateless `2025-03-26` negotiation before running the store upgrade and the full soak. The exact receipts, latency and resource samples, raw reads, verification code and recovery hashes are in `cuts-private-v9-sustained-soak-evidence.zip` SHA-256 `b0d70fd09af04570d36899bae784e78f34f3a459756e98534d57c6de7b67ecd1`.

### Exact combined `85a7800` sustained MCP run and recovery

The ranked Linux x64 PGO CLI and MCP executables passed the concurrent recovery and load gates on fresh WSL2 ext4 and four pinned physical cores. The driver measured a conservative `CLOCK_MONOTONIC_RAW` load interval of 721.494939 s. The enclosing realtime clock measured 721.495893 s. Eight readers queried saved results, and six sweep connections processed each plan across mixed ELF and PE inputs.

The verifier counted 182,354 exact reads with no busy reads or writes. Read latency was 0.416 ms p50, 1.749 ms p95, and 11.024 ms p99. All 544 admitted sweep plans completed. The decoder verified 1,467,032 published rows across 46,104 batches, including repeated rows, with 10,787 distinct rows. After restart, all 80 sampled pinned replies matched with originals and captures offline.

Sampled RSS rose from 38,932 KiB to 114,812 KiB. The final 180 s ranged from 114,396 to 114,812 KiB, and every sample in the final 30 s was 114,812 KiB. The `/proc` high-water mark was 114,812 KiB. This covers the observed 12-minute workload. Peak isolated allocation was 438,018,048 bytes during the load phase.

A separate interrupted ARM64 ELF export preserved all four batches and 128 committed rows. The resumed CLI published exactly 3,053 remaining rows. The completed and detached 3,181-row exports reproduced the sealed archive. The interrupted 552,642-byte staging file remained unchanged. The v7 compatibility check exported the older plan with zero new publications and reproduced 80 historical MCP replies while preserving 1,077 existing durable files.

The exact executable and input pins, raw load and restart receipts, verification code, and clock samples are in `cuts-private-combined-pgo-sustained-soak-evidence.zip` SHA-256 `20366321437073772c6482be7f6a45dda7de2d401438ae50b60b25396933d649`. An independent audit recomputed the clock bounds and counted 181,974 exact reads and 543 completed plans in the first 720 RAW seconds. The final admitted plan finished within the measured interval. Independent batch decoding counted 1,224,952 complete and 242,080 partial publications, with zero unsupported or failed publications in this workload. Its report and verifier are in `cuts-private-combined-pgo-soak-independent-audit.zip` SHA-256 `fbf7f344a33b947d149443264e2c19c23b9a448d75510fe309203fcb24174ae4`.

### Exact `f0ab322` native Windows x64 package

The ordinary Windows GNU CLI and MCP package reproduced the same ZIP from the same binaries. Its archive SHA-256 is `c612599ab20ec8fe5db9fd816dfd7f568b16f4ece9c0e971de8b5a247c4f3058`. The installed binaries passed CLI and stdio MCP startup on native Windows x64. A stopped sweep resumed after a committed slice in the current package and in the beta.2 upgrade case. Each recovered store served all four pinned results to a fresh process with the original input and its capture offline.

Fresh and detached exports reproduced 45,060 archived rows across Intel Mach-O `jq`, Windows `shell32.dll` and the private game DLL, Linux x64 GNU `tar`, and Linux ARM64 `gofmt`. The runner also verified older and upgraded ARM64 store profiles and sampled graph, pseudocode, IR and SSA replies. This is a host compatibility result for the ordinary package at the ranked Linux source revision. The native receipt and all 309 files in its manifest are in `cuts-private-v9-native-windows-evidence.zip` SHA-256 `ab1352a0a68798a59c579ee766d39839feebb1038fba7c417d674c87fec74d3d`.

### Exact combined `85a7800` native Windows x64 GNU package

The ordinary GNU package produced byte-identical ZIPs in two packing passes and passed the installed CLI and MCP checks on Windows 11 x64 build 26300. The private ZIP SHA-256 is `2cd5e81540899d1984336d903d2773864a6a242460aad41979e9a3069a9b2cdb`. The small Mach-O fixture reproduced all three witnessed starts and matching graph and pseudocode pages after restart with source and capture offline. A separate PE interruption test resumed after a committed slice in both the current and beta.2 upgrade cases. Both reopened all four pinned results offline.

Fresh and detached exports reproduced 45,060 archived rows across Intel Mach-O `jq`, Windows `shell32.dll` and the private game DLL, Linux x64 GNU `tar`, and Linux ARM64 `gofmt`. The last input also reproduced the sealed old plan and current profile, including sampled graph, pseudocode, IR and SSA pins. This verifies untimed native behavior for `x86_64-pc-windows-gnu` at the ranked Linux source revision.

All 309 files in the retained native evidence manifest verified. The Linux ARM64 and Windows x64 package jobs each exited successfully. The outer queue recorded exit 127 when it encountered a trailing carriage return after writing its completed marker. The verified install and replay receipts, manifest, and separate statuses are in `cuts-private-combined-windows-x64-evidence.zip` SHA-256 `fb24a884b4a63551a962efefdd39590f776107d5e94393aa0fb1f96d7f7d3cba`.

### Exact combined Linux x64 PGO package

The private Linux x64 archive at source `85a7800` contains the exact ranked PGO CLI and MCP executables and verified member checksums. Its SHA-256 is `995b82a1f3480a49635d9ed6fb294d1c1a5dedb20b6de65ad0fbabb68f4f913f`. The portable install imported an AArch64 Mach-O fixture, published all three independently verified starts and reopened the same graph and pseudocode in fresh CLI and MCP processes after withdrawal of the input and capture. The installed executables also ran as an unprivileged user in the pinned Rocky Linux 9.9 glibc 2.34 userspace. The Rocky ELF sweep returned 72 complete and one partial result, and two loopback HTTP clients independently reopened the same saved content.

The offline WSL upgrade test stopped a beta.2 server after 11 committed rows and resumed the copied store with the exact installed package. It verified the preserved old backup and the original and fresh 73-row plans. In each plan, fresh processes reopened all 73 graph pins, 73 pseudocode pins and 146 IR or SSA documents with the original copies offline. The package identity, checked manifests and raw replay logs are in `cuts-private-exact-combined-linux-package-evidence.zip` SHA-256 `7c17ad64069bad45b0b82715fe0bb4bff0d2f45ce53033f6edcb3c35d205e006`.

### Exact `3b5857d` Linux x64 and native Windows x64 GNU packages

The Linux x64 private PGO ZIP `d117ca67b87368bee107561b8a76047740a5ca5f0d79aadbe08cf693a3ed8b47` contains the same CLI and MCP as the ranked build. Both executables require glibc 2.34 or earlier. The unpacked package passed clean CLI and MCP startup, all three fixture starts, and pinned restart replay. It also ran as an unprivileged user in the pinned Rocky 9.9 userspace with two loopback HTTP clients. The beta.2 process was killed after 11 committed rows. For both legacy and current 73-row plans, the upgrade check verified 73 graphs, 73 pseudocode results, and 146 IR and SSA documents with the source and capture offline.

The ordinary Windows x64 GNU package produced identical ZIPs, SHA-256 `8550dc0602737cf63fd4d6418562355d0d849236e2cb6278a890fd4153d6760d`. On native Windows 11 build 26300, it passed installed CLI and stdio MCP startup, process interruption and recovery, and offline restart of the current and beta.2 stores. Fresh and detached exports matched the pinned 45,060-row corpus across five binaries and preserved both historical and current ARM64 ELF store profiles. The MSVC archives have separate host gates.

On both package builds, the corrected `jq` seed committed 11 legacy rows and the installed CLI resumed the remaining 1,655. Both profiles retained text at all 1,537 independently decoded function starts. Their 1,666 full export rows retained statuses and pseudocode, with the expected graph and decompilation identity changes across profiles. At `0x100002810`, the independent audit authenticated 73 original instruction bytes, nine pseudocode lines, and the complete matching CLI and MCP IR and SSA documents in the detached store. The package receipts, raw replay pages, and verifier are in `cuts-private-v88-exact-x64-package-evidence.zip` SHA-256 `57308803df50f4988c5681ee4ddfbe9551a40a2e15fa3a5f9089a371c666c014`.

### Exact `3b5857d` Linux ARM64 package under QEMU

The ordinary archive `f5f1629d1f01e825f01214b9c8dab67a92a27a8c5c5a623b164e9c61a65728a6` reproduced byte for byte in two packs. With QEMU 8.2.2 and Ubuntu glibc 2.31, the installed CLI and MCP found all three fixture starts and reproduced their saved pages offline after restart. An actual guest process was killed while holding a claim. The next process preserved two committed rows and verified all three results after recovery.

The package retry used the exact archive identified by the original run's archive locator. The old `jq` executable committed 11 rows and the exact installed build committed the remaining 1,655. Both profiles matched the sealed 1,666-row archives, with text at all 1,537 original starts. The detached CLI and MCP checks authenticated the same 73 original instruction bytes, nine pseudocode lines, and complete IR and SSA documents as the x64 package runs. This proves replay in QEMU userspace. Native ARM64 runtime qualification remains open. The raw receipts and independent audit are in `cuts-private-v88-arm64-upgrade-mcp-and-coverage-evidence.zip` SHA-256 `22e02bd57aba1d5530ed37b9b66cad9b8ba899a01c5bd526bdfc9916f5a68719`.

### Exact combined `85a7800` Linux ARM64 package under QEMU

The ordinary Linux ARM64 CLI and MCP package reproduced the same archive in two packing passes. Both executables require symbols up to `GLIBC_2.30` and ran under QEMU 8.2.2 with an Ubuntu glibc 2.31 userspace. The private package SHA-256 is `4fa1d78ef2869391a044c879bfbddcc5928762f03d79a94e1dc978debf1c1ff4`.

The unpacked binaries found all three independently verified Mach-O starts and reopened the same pinned graph and pseudocode after restart with the original and capture offline. A killed guest held a real sweep claim. Recovery committed the single remaining row, preserved the two completed rows, and verified all three against the uninterrupted control. The build records and raw replay receipts are in `cuts-private-combined-arm64-emulated-evidence.zip` SHA-256 `d918bd95d198886f5f6f8c97e069a146e3b6932d8fb99bed534071ca3637d728`.

On the real stripped ARM64 ELF `gofmt`, the older package was killed after committing 11 of 3,181 v70 rows. The exact `85a7800` executables resumed all 3,170 remaining rows, then created the current v84 plan alongside it. Both completed archives match their frozen digests. Detached CLI and MCP compared all 55 original instruction words, all pseudocode lines, and complete pinned IR and SSA for the selected function in both plans. The first attempt reached the old offline graph check and submitted an oversized MCP page. The continuation authenticated the retained completed v70 store and completed both checks with the supported page size. All 89 raw receipt hashes verified. The upgrade evidence is in `cuts-private-combined-arm64-upgrade-evidence.zip` SHA-256 `7935d676b931f5d7fcb78dbdcb4282c4d80672ef7fe72ad35a5ebebe136aee04`. Both checks cover untimed behavior in QEMU userspace. Native ARM64 verification remains open.

### Private Linux ARM64 package emulation

The exact `2b18e41` ordinary release built Linux ARM64 CLI and MCP executables importing versions up to `GLIBC_2.30`. Both ran from a checksum-verified private archive under QEMU 8.2.2 with the verified Ubuntu glibc 2.31 userspace. They found the three independently verified starts in the installed Mach-O fixture. The restarted MCP and fresh CLI reopened the same pinned graph and pseudocode after the source and captured copy were removed.

The recovery test paused the installed emulated CLI after it obtained a claim. A peer published a different row. After the owner received SIGKILL, a fresh process committed the single missing row. All three rows and their integrity records matched the uninterrupted control. The archive SHA-256 is `f61b48e6b8ab672e22565e535033deb05bf7a2f040300d19cb016ad8305f6725`. This establishes userspace behavior under emulation. Native ARM64 host and distribution-profile parity remain open. The raw evidence is in `cuts-private-aarch64-emulated-v6-evidence.zip` SHA-256 `20ada4e9d385ca8ff691e25a6fd58ea91cf603f6736242b44825f4120ad61623`.

## Cold function inventory and selected answers

| Workload | Qualified ranking by wall time | Coverage and limitations |
| --- | --- | --- |
| PS3 PPU `basic.ppu.elf`, complete witnessed inventory through process exit | **Cuts Anything transient CLI 6.82 ms**, RE Argo 10.40 ms, Ghidra fast import 4.371 s | Each returns 138 of 138 scoped executable starts in all five paired runs. The set includes 133 sized starts. Borer was unsupported. Peak RSS was 14,952, 17,908, and 378,524 KiB, respectively. Cuts Anything preview returns exact verified input and index digests, with no retained input or index. |
| PS4 OpenOrbis Hello World, all witnessed `.text` starts | **Cuts Anything 129.10 ms**, Borer 327.03 ms, Ghidra fast import 5.579 s | Five runs each. All recover 4,871 of 4,871 witnessed `.text` starts. Cuts Anything saves a discovery index. The full executable inventories held 4,937, 4,936, and 4,872 starts respectively. RE Argo reported 45 executable starts and zero of the witness set. Fast Ghidra import omits linkage stubs which its full analysis recovered. |
| PS4 `getArch()` cold known-address query | **Cuts Anything 11.16 ms**, Borer 274.78 ms, Ghidra 5.662 s | All qualifying tools return 1 with five decoded instructions and original evidence. RE Argo had no qualifying answer. This earlier cohort measured a different operation from whole inventory. [Proof](playstation-media-and-plt.md#cold-first-answer-on-the-same-ps4-elf) |
| Small AArch64 ELF first verified entry | **Borer 15.1 ms**, Cuts Anything 46.9 ms, Kuna 310.2 ms, Ghidra 7.799 s, REA 14.998 s | All five meet the first-answer gate. All find the same 97 starts. In the separate whole behavior gate, Cuts Anything passed all 3,936 cases and the other four each passed 3,444, with 12 missing original return values per peer. [Proof](aarch64-whole-qualification.md) |

The PS3 and PS4 inventory cohorts used build `57f296b7ecb4`, stock versions recorded above, five randomized fresh offline runs, warmed input pages, and one CPU on a Ryzen 9 9950X3D under WSL2. Cold preview on PS3 returns an MCP reply in 7.21 ms versus 15.26 ms for the optimized durable MCP listing in the same cohort. The previous durable MCP build was 20.54 ms in that cohort, with substantial storage variation across runs. The PS4 durable inventory ranges overlap, and the optimized build's median peak RSS increased from 28,600 to 32,664 KiB. There is no demonstrated PS4 durable improvement. The PS3 native pseudocode sweep is a separate operation and RE Argo reported its PPU pseudocode unsupported. The PS4 durable pseudocode export retained the same output SHA and measured 3.01 seconds on this build.

Across PPU, PS4, and both macOS inputs, all 22,645 function rows, index IDs, and row evidence matched between preview, durable candidate, and prior index. The transient route reconstructs the inventory for each page. An entire BootabilityBrain pagination replay took 5.60 seconds transient versus 230 ms from the durable route. On a large scan the durable route is faster across pages and its index reopens after a server restart. [Preserved index and condition-state checks](native-inventory-latency.md)

## The exact Ghidra-only starts on the two Mac binaries

| Original binary | Ghidra-only starts | Independently verified explanation |
| --- | ---: | --- |
| `BootabilityBrain` | 323 | 124 lie within existing original function bodies, including 102 frame setups immediately after a metadata-backed `pacibsp`. Thirteen identify original non-code bytes. The other 186 are synthetic external thunk addresses without backing input bytes. |
| arm64 `gofmt` | 70 | Sixty-seven enter an original AArch64 `ldr` two bytes after its instruction start. Three are padding NOPs after calls to `runtime.throw` at `0x10004cc4c`, `0x10006bb7c`, and `0x10006bcec`. |

The audit found zero confirmed distinct missed functions among these 393 addresses. It used original bytes, executable sections, function-start metadata, unwind records, direct references, and existing owner graphs. Different stripping, compiler output, or loader settings need their own witnesses. Exact audit and source checks (private record)

## Stripped Linux x64 Python coverage audit

An independent parser rebuilt all 11,415 executable starts from the original ELF segment mappings, GNU exception-frame index, and byte-backed frame descriptors. The archived Cuts Anything `86bfdae35bfb` result delivered text at all 11,415 starts, with 10,953 marked complete and 462 marked partial. Stock Borer 0.3.0-dev delivered 11,391. Its missing set contains explicit decompile failures at `0x43f9cb` and `0x662910` and 22 other witnessed addresses with no export outcome record. Cuts Anything marked 23 of those 24 complete and one partial. The discovery and exclusion paths for the 22 absent addresses remain unobserved. Stock Ghidra 12.2 reached the 480-second qualification limit before it committed an archive, after reporting an analysis timeout.

The earlier Borer count was 11,390. The parser treated both failure comments as part of the preceding record and then rejected the complete body at `0x43f903`. The corrected reader uses both kinds of outcome marker to delimit records. It reproduced all 11,397 bodies and both explicit failures in the C header without changing the input or either executable. The separate six previously ranked Borer archives contain zero explicit failure comments and produced identical address sets under both parsers. The address-level evidence and original receipts are in `cuts-private-stripped-python-output-audit.zip` SHA-256 `57b4616500c380030ab3c627d113402191ecde081ca43506ed21b47fb2055b0b`. This historical cohort establishes coverage only.

## Stripped Linux ARM64 Go coverage audit

The retained stock Ghidra project for ARM64 `gofmt` contained 2,192 function records. The reopened list matches the complete C export and includes 2,179 of the 3,179 byte-verified names and starts reconstructed from the original `.gopclntab`. The 1,000 missing starts include 331 `runtime` functions, 113 `go/ast` functions, 93 `go/parser` functions and 78 `type:` helpers. Of the 2,179 witnessed starts with text, 2,166 use generic address-based names in their C headers. The analysis log reports untested Go 1.27.4, missing bootstrap RTTI and initialization errors from both Go analyzers. The exact discovery decision for each missing start remains unobserved.

LLVM disassembly and original instruction bytes agree on 14 direct `b` instructions within original Go spans whose entries Ghidra retained, targeting six missing starts. These include `_rt0_arm64` branching to `runtime.rt0_go` and all eight runtime write-barrier wrappers branching to `gcWriteBarrier`. Across those retained spans the scan found zero direct `bl` encodings to any missing start. The exact omitted list, byte coordinates and retained project receipts are in `cuts-private-linux-go-ghidra-omissions-audit.zip` SHA-256 `e4780a2172afb889df5030852ebc99f1fcb48eab9e5373f136bd4e1a01853de5`.

The read-only stock replay exported the 2,509 body ranges from the unchanged 2,192-function Ghidra project and cross-checked each missing address against `getFunctionContaining`. Of the 1,000 missing starts, 12 sit inside another saved function and 988 are outside all saved function bodies. Across their original Go spans, two are fully covered by the saved-body union, 14 partly covered and 984 have no overlap. The replay checked all 3,179 original entry words and all 14 direct branch words against the saved program bytes. The counts describe the saved function data model. The original-range and ownership records are in `cuts-private-linux-go-saved-ghidra-body-audit.zip` SHA-256 `42009af4d908c8b91273d9a2801ff3a88ef01addce6d6fc86e8497811e184ab1`.

## What still prevents an overall ranking

Portable and inspectable output is Cuts Anything's strongest demonstrated reason to choose it for headless batch analysis. IDA and Binary Ninja also support headless and agent workflows, plus editing, a debugger, and mature type and project workflows. The published methods and feature lists leave relative speed and whole-corpus decompilation quality against these two commercial tools unresolved. A matched licensed local run is needed for their timing and recall rows.

The historical eight-binary mainstream comparison preserves the cases where lower latency, CPU, and memory winners differ. It records the exact adapter and build limitations. The broader 45-tool screening retains discovery differences and incomplete runs. The measured ARM store-return case and the Mac address audit are separate qualification exercises. Console coverage remains per format, with explicit partial PPU and SPU semantics and unresolved package and media cases. Mainstream measurements · 45-tool evidence · [Platform coverage](playstation-console-coverage.md)

On the original ANSi View PS3 PKG, Cuts Anything verified all five clear metadata packets. Borer identified raw input, stock Ghidra reported no loader match, and RE Argo reported unsupported. The probe covers standalone package metadata and yields no matched timing rank. [PS3 package evidence](ps3-package-metadata.md)

On the developer-published prepISO `PARAM.SFO`, Cuts Anything returned 17 original metadata rows. The same stock peer routes returned no typed metadata. Two original PS4 CNT members and the other PS3 samples broaden the verified PSF corpus to 68 rows. [PSF scope and byte checks](playstation-sfo.md)
