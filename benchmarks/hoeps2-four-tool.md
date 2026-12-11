# Whole-ELF comparison on a PlayStation 2 boot binary

The exact 2,568,440-byte ELF comes from both HOEPS2 v1.0 disc variants. Its SHA-256 is `42547914170e5440bf60f9dfb83eafd8885f0ff4f49d5c227ac28003b79088d4`. GNU readelf and an independent byte reader verified 4,518 distinct `.eh_frame` starts entirely within mapped Emotion Engine `.text`. The reader checked each CIE backpointer, encoded location and extent, and original file offset. The adjacent `.vutext` section belongs to the Vector Unit. [Original disc and frame evidence](playstation2-disc-boot.md) · [HOEPS2 release](https://github.com/2AGamesOfficial/HOEPS2/releases/tag/v1.0)

The qualification gate requires nonempty address-attributed pseudocode at every verified frame start and the correct R5900 instruction at the original entry witness. The frame starts are an observed reference set. Functions without frame records may also exist, and the text counts do not establish machine-behavior equivalence.

| Stock route | Observed `.text` starts | Original frame starts found | Original frame starts with text | Wall through exit | CPU | Peak RSS | Gate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Cuts Anything `16a870047277` | 5,133 | 4,518 | 4,518 | 5.984 s | 5.778 s | 39.0 MiB | Qualified |
| Ghidra 12.2 PUBLIC | 2,719 | 1,738 | 1,735 | 143.744 s | 131.948 s | 868.4 MiB | Incomplete coverage and incorrect instruction |
| Borer 0.3.0-dev | 0 | 0 | 0 | 31.16 ms | 23.76 ms | 27.8 MiB | Unsupported architecture |
| RE Argo `b020f2a7be35` | 11 | 10 | 10 | 86.07 ms | 73.54 ms | 31.6 MiB | Incomplete coverage |

Wall and resources are medians of three fresh measured runs for Cuts Anything, Borer, and RE Argo. Ghidra completed one fresh default-analysis run. Cuts Anything's three wall values span 5.959–6.172 s. Borer's diagnostic runs span 29.33–32.72 ms. RE Argo's exports span 78.06–104.42 ms. The table describes each route's actual outcome. Only Cuts Anything met the common gate, so the workload has no cross-tool speed ratio at matched coverage.

## What the engines returned

- Cuts Anything produced identical 42,697,239-byte TSVs with 5,133 rows, including 257 marked complete and 4,876 partial. The frame rows include 225 complete and 4,293 partial. The retained store was 11,240,908 logical bytes. The earlier offline graph replay checked 672,604 original instruction occurrences. Every observed start and instruction was inside the verified EE text. [Saved graph replay](playstation2-disc-boot.md#frame-backed-discovery-in-v78)
- Ghidra used its default `MIPS:LE:64:64-32addr`. The project matched the mapped `.text` start, length, and original witness bytes. At `0x10001c`, file offset 156, Ghidra decoded the original instruction as a bit-field extract. GNU R5900 binutils and the Cuts Anything graph identify a zero-register quadword store through the address in `v0`. The Ghidra export returned 2,890 nonempty bodies. It also recorded eight failed requests and one timed-out request. All 180 starts outside original `.text` and `.vutext` mapped to `.data`. The eight-byte unwind range at `0x1002e8` is an example of a missing body. The saved Ghidra listing decoded its original `jr ra` word there and had no function entry at that address. The project retained 21,791,738 logical bytes and its TSV used 6,207,788 bytes.
- Borer identified the file as ELF, labeled its code architecture unknown, exited with status 1 in every run and wrote no C export.
- RE Argo returned 11 nonempty bodies on every run, including the original entry and ten frame starts. Four reference bodies contained unmodeled-instruction markers. Its stock frame stage emitted zero starts and its final export was 6,512 bytes. The observed coverage agrees with the pinned analyzer's use of DWARF subprogram records on a file with `.eh_frame` and no `.debug_info` or `.eh_frame_hdr`. This explains the zero frame seeds as an inference from the inspected source and log.

## Replay conditions

All commands used the same original input with warmed pages, fresh private ext4 storage, offline Bubblewrap, and logical CPU 28 on a Ryzen 9 9950X3D under WSL2. The timed process tree ran through exit and content publication. The sampler records whole-process CPU time and peak aggregate RSS. No analyzer received the reference addresses. The saved Ghidra project was reopened after analysis to inspect the original mapped bytes and stock instruction rendering. For final Cuts Anything and short peer timings, all recorded attempts followed the offline witness. Earlier runs during that witness reproduce the exact exports and are outside the timing table. Separate profiling work used CPU 22 during part of the comparison.

The 60-entry `hoeps2-four-tool-evidence.zip` contains the original frame-reference TSV, normalized outputs, exact missing addresses, timings, status and artifact digests, and replay scripts. Its SHA-256 is `ffca4d3744083e13c2a3ee7a86da915098576487e1c5641159e4fa7b2902a5b2`. The independently audited coverage report inside has SHA-256 `2715170a770cdef2d79f3a0b7eb4efff6575753954ce6fe5f3578d08d0e8835b`.

## Cuts Anything performance and semantic coverage

Two exact `perf` profiles on the same ELF attributed 45.76–47.43% of sampled user cycles to the decompiler pipeline. Allocator leaf samples represented 30.56–32.04%. The simplifier repeatedly queried two operands by constructing and discarding a temporary operation. The new path finds those operands directly and preserves the same alias resolution order and compression for other operations.

Five randomized pairs on CPU 22 compared the previous build with just this change. Both routes used one worker, warmed input pages, fresh stores, the same perf observer, and offline Bubblewrap. All 51,330 repeated TSV rows, semantic pins and sealed plans matched. Median retired user instructions fell 0.73% and median user cycles fell 1.76%, with improvements in five of five pairs for both counters. Median CLI wall moved from 6.220 to 6.080 s, with overlapping ranges of 6.090–6.320 s and 5.190–6.550 s. The candidate finished earlier in three of five pairs. Peak RSS went from 40,944 to 41,000 KiB. These measures compare Cuts Anything builds under one profiler and are separate from the four-tool table.

The exact patch in `284e78257829` also matched all 11,314 archived rows and plans across eight inputs spanning macOS, iOS, Windows, PS1, PS5, and Xbox. The focused tests passed all 21 checks, including binary and nonbinary alias compression. The `hoeps2-cx-sweep-speed-evidence.zip` replay archive has SHA-256 `040a89cbdaa20b20d4f5012029bfbdde57722c7e24db277cd8b99db7100a784c`.

The integrated CLI reproduced the 5,133-row export, sealed plan and packed inventory exactly. It also reopened 16 pre-optimization IR documents with the original file and captured snapshot hidden. Their output hashes were identical. The exact export replay receipt SHA-256 is `5187e532f65cc30b8bf998ac04ae90d67de9348d442d2ef23ae30628a42e4bb9`. The detached IR replay receipt SHA-256 is `bb941b67bdf3419e783d87fd8d37ff75b84a4954372d43ca60881cfc62ab36e6`. Formatting passed, and 1,620 release tests passed with 20 ignored.

The v78 diagnostics reported 1,160 distinct `movz` and `movn` addresses across 795 functions. They also reported 3,089 distinct `lwc1` and `swc1` addresses across 287 functions. Eleven general diagnostics carried no instruction address. The replay checks the original words at `0x1011d4` for `movz`, `0x1007f4` for `movn`, `0x10067c` for `lwc1`, and `0x10039c` for `swc1`.

## Conditional-move decompilation in v79

Cuts Anything `1ac92aaebe63` models the low 64-bit register reads and conditional destination writes of `movz` and `movn`. The model preserves the upper 64 bits and the branch decision already latched when the move executes in a delay slot. Semantic profile 51 uses IR schema 41 for these effects. Sony's Emotion Engine manual specifies the operations on printed pages 87 and 88. The PCSX2 interpreter implements the same width and zero-register behavior. [Emotion Engine Core Instruction Set Manual](https://github.com/ninjadynamics/PS2Docs/blob/main/EE_Core_Instruction_Set_Manual.pdf) · [PCSX2 interpreter](https://github.com/PCSX2/pcsx2/blob/master/pcsx2/R5900OpcodeImpl.cpp)

The source-detached v78 graph census matched 1,161 distinct original instruction addresses across 795 functions. Its 2,072 graph occurrences also include 21 occurrences that carried no matching old diagnostic. The independent byte check decoded register fields from the original ELF words and checked every new pinned move effect against 10,360 register-state cases. The instruction rows include 2,058 marked exact and 14 with a modeled move plus unresolved delay-slot control effects. Pinned pseudocode changed in the 795 affected functions. Among those move occurrences, 172 have a directly attributed rendered line. All 2,072 retain their original instruction byte evidence in IR.

| Matched PS2 inputs | Saved functions | v78 or v73 complete | v79 complete | v79 partial |
| --- | ---: | ---: | ---: | ---: |
| HOEPS2 ABI2 boot ELF | 5,133 | 257 | 264 | 4,869 |
| Four PS2SDK EABI64 homebrew ELFs | 1,441 | 68 | 80 | 1,361 |

All 6,574 matching result rows kept their original function starts and graph IDs. The new runs reached zero failed, unsupported, or pending results. On HOEPS2, the candidate reopened all 5,133 old v78 sweep rows and all 795 checked old IR and pseudocode pairs with the source detached. The four EABI64 checks reopened all 1,441 old v73 integrity entries and four full old IR and SSA pairs with their original paths and captures detached. A separate regression check reproduced the saved plans and all 11,314 export rows byte-for-byte on the eight earlier non-R5900 inputs. The EABI64 replay receipt SHA-256 is `aa066b74f787a009738f4b8f93cf5930c480ac12801711129c5fed1be9e76302`. The non-R5900 receipt SHA-256 is `0a49b36b236edd546c64826f932bd812b14ba4d0c7e84436c53a1e2f4c9dec68`.

| HOEPS2 Cuts Anything build | Median wall | Wall range | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| `284e78257829`, v78 | 6.06 s | 5.03–6.15 s | 5.83 s | 40,904 KiB |
| `1ac92aaebe63`, v79 | 6.05 s | 5.11–6.19 s | 5.83 s | 40,076 KiB |

Five randomized pairs on Ryzen 9 9950X3D logical CPU 22 under WSL2 measured fresh CLI import, sweep, and TSV publication through process exit. Each trial used warmed input pages, one worker and offline Bubblewrap. All trials matched the same 5,133 graph IDs and reproduced each build's own export bytes. The new build finished earlier in two of the five pairs, used less peak RSS in every pair, and retired 0.28% more user instructions at the median. The overlapping wall ranges establish no measured speed gain. These timings cover Cuts Anything builds with different instruction semantics.

All 1,624 release tests passed, with 20 ignored, and formatting passed. The 49-entry `ps2-conditional-moves-verified.zip` includes the paired timing report, release test log, matched coverage and byte audits, and replay scripts. Its SHA-256 is `d2d346c8c878b00267202947435fc973185081b6828791f434eb9c98085af13c`.

## COP1 word accesses in v80

Cuts Anything `ca1e3cf4d0fe` models `lwc1` and `swc1` as raw 32-bit little-endian transfers between memory and the identified FPR. The address uses the low 32 bits of the GPR and a signed 16-bit displacement. The new profile retains a partial lift for COP1 availability and memory exceptions. A provably misaligned absolute address stays opaque. Sony documents the instruction fields and exceptional paths on printed pages 358 and 379. [Sony Emotion Engine Core Instruction Set Manual](https://studylib.net/doc/28989088/ee-insns)

| Original input group | Unchanged graph IDs | Distinct original COP1 sites | Verified graph occurrences | Changed pseudocode bodies | Complete / partial |
| --- | ---: | ---: | ---: | ---: | ---: |
| HOEPS2 ABI2 boot ELF | 5,133 | 3,423 | 4,272 | 287 | 264 / 4,869 |
| Four EABI64 homebrew ELFs | 1,441 | 2,814 | 3,230 | 255 | 80 / 1,361 |

The HOEPS2 audit compared all 4,272 saved transfer effects against original instructions and exercised 12,816 independent little-endian address and value cases. The whole export's opaque instruction count fell from 10,583 to 6,676. The corresponding 3,907 occurrences moved to partial. Another 365 transfer occurrences were already partial, including slots with unresolved control effects. The v79 and v80 function completion counts are identical. All 5,133 old v79 rows and all 287 checked old IR and pseudocode pairs reopened without the source. The exact v80 export SHA-256 is `b7dddd5884d9b902597129a58e08a68388273d0ed7e0151c451d2209992cc12c`.

The four EABI64 inputs reopened all 1,441 old v79 results and representative full saved IR and SSA documents with both original paths and captures hidden. A fresh repetition reproduced the EABI64 receipt with SHA-256 `d4c208f178a64226385b6372af0a1db981ddb07745bb009eac48c75c0245d512`. All 6,574 candidate rows reached terminal status with zero failed or unsupported results. The unrelated eight-input regression check reproduced 11,314 saved output rows and plans byte for byte. Its report SHA-256 is `4c2a982f440e3979134183ee5714bddf353eabc5bd2bb6df51bdcff9a780cd27`.

Five randomized pairs measured import through durable TSV publication on logical CPU 22 of the AMD Ryzen 9 9950X3D under WSL2. The runs used one worker, warmed input pages, fresh stores and offline Bubblewrap. Every run matched the same 5,133 graph IDs and the independently verified export for its own semantic profile. The v79 and v80 median wall times were 6.05 and 6.11 s, with overlapping ranges of 5.32–6.30 and 4.83–6.20 s. Median CPU time was 5.87 and 5.88 s. Peak RSS was 40,628 and 40,460 KiB at the median. The richer semantics retired 0.24% more user instructions at the median.

Formatting passed, and the historical release suite passed 1,628 tests with 20 ignored. The private diagnostic archive includes the two PS2 replay archives, regression receipts, paired whole-sweep timings, and saved-artifact PS3 MCP timings. It is not part of the public source proposal; those timings are [unranked for the public candidate](evidence-status.md).

## R5900 quadword accesses in v81

Cuts Anything `66681b8f0b80` models `lq` and `sq` as little-endian 16-byte transfers on the successful memory path. It adds the signed displacement to the low 32 bits of the base, wraps at 32 bits, and clears the low four bits. The effect uses all 128 bits of the source or destination register. A store from `$zero` writes 16 zero bytes, and a load into `$zero` discards the value. This model covers the ordinary mapped-memory transfer. Unresolved ABI calls and other instruction effects remain partial. [Sony Emotion Engine Core Instruction Set Manual, printed pages 141 and 287](https://studylib.net/doc/28989088/ee-insns)

| Original input group | Unchanged graph IDs | Distinct original sites in graphs | Verified graph occurrences | Changed pseudocode bodies | v80 → v81 complete / partial |
| --- | ---: | ---: | ---: | ---: | --- |
| HOEPS2 ABI2 boot ELF | 5,133 | 17 | 17 | 3 | 264 / 4,869 → 264 / 4,869 |
| Four PS2SDK EABI64 homebrew ELFs | 1,441 | 323 | 343 | 59 | 80 / 1,361 → 82 / 1,359 |

On HOEPS2, all 17 original occurrences move from opaque to exact, including the startup store at VA `0x10001c` and file offset `0x9c`. The independent audit checked 85 prestate cases on the original words and 15 cases on three separate register and displacement controls. The exported pseudocode changes at `0x100000`, `0x1df3c0`, and `0x1eae00`. All other bodies match. The whole export's opaque instruction count falls from 6,676 to 6,659. The v81 export SHA-256 is `bb34118e3e3dd17a389dd8cff3afd14dcbaf511e808669efde6d109eb95e303f`.

On the four EABI64 inputs, the updated IR carries the transfer effect at all 343 occurrences. Ten share an instruction record with an unresolved call and retain a partial instruction status. The independent audit ties every occurrence to the original bytes, an executable section, and an executable LOAD mapping. Aligned word patterns outside saved graphs carry no corresponding discovery or decompilation claim. The EABI64 receipt SHA-256 is `29fbb8ba37d57a5088942145ad46639f97aa9d3cdf884c4e54643111e26c103f`.

The new build reopened all 6,574 v80 result rows and representative pinned semantic documents with the inputs detached. All new results reached a terminal state with zero failed or unsupported rows. The eight-input regression cohort reproduced its 11,314 saved export rows, plan IDs and sealed manifests byte for byte. Its receipt SHA-256 is `7081f3174c0ffaa76a1aa8b8f26bf38298c777dc5cfd20f6546921cb09523fbd`.

| HOEPS2 Cuts Anything build | Median wall | Wall range | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| `b3956a0d2464`, v80 | 5.93 s | 5.01–6.16 s | 5.75 s | 40,316 KiB |
| `66681b8f0b80`, v81 | 6.19 s | 5.93–6.28 s | 5.91 s | 39,396 KiB |

Five randomized pairs measured import through TSV publication on Ryzen 9 9950X3D logical CPU 22 under WSL2. Each run used one worker, warmed input pages, a fresh store and offline Bubblewrap. All 5,133 graph IDs matched in every run, and the five candidate exports matched the independent byte audit. The new build took longer in all five pairs. Its median RSS fell 2.3%, and median retired user instructions changed by less than 0.01%.

Formatting passed. The release suite passed 1,648 tests with 20 ignored. The 49-entry `ps2-quadword-memory-verified.zip` contains both replay archives, the non-R5900 regression receipts, the release logs and all paired timing records. Its SHA-256 is `5eeb7f2af89edbef3df30d220a8ad0793b63e8be057303335d2f0ad43e613fcd`.
