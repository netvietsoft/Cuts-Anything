# AArch64 whole-image qualification

Five engines analyzed the same 6,032-byte AArch64 ELF with symbols available. All five found the same 97 entries and preserved the same 252 instructions and file offsets across the entire 1,008-byte executable region. Cuts Anything passed 3,936 of 3,936 behavior cases. Each competitor passed 3,444 cases and all memory checks. Each rendered 12 store routines with a void return, leaving their original return values out of the saved output.

All five qualified for the first-answer workload. Borer led it at 15.1 ms, followed by Cuts Anything at 46.9 ms. Cuts Anything was the sole qualifier for the whole-image workload. Borer and Kuna produced their whole-image exports sooner, with the return-value gaps recorded in the per-function results. This compiler fixture establishes behavior for a small, named ELF. Broader rankings require more artifacts and qualifying peers.

## Cold results

Medians of three invocations per engine on logical CPU 12 of an AMD Ryzen 9 9950X3D, WSL2 Linux 6.18.58.1, and local ext4. Each invocation used a fresh process and output directory with a warm OS page cache. The engines ran in separate batches.

| Engine | First verified answer | Whole saved output | All evidence stored | CPU | Peak RSS | Retained logical bytes | Whole qualification |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Cuts Anything v40 | 46.9 ms | 1.209 s | 1.359 s | 0.46 s | 41.7 MiB | 919,229 | 3/3 |
| Ghidra 12.2 | 7.799 s | 8.050 s | 8.050 s | 7.71 s | 531.3 MiB | 1,171,476 | 0/3 |
| REA 6.9.0 with Ghidra 12.1.4 | 14.998 s | 16.558 s | 17.282 s | 16.29 s | 660.5 MiB | 661,896 | 0/3 |
| Kuna 1.1000 | 310.2 ms | 0.417 s | 0.530 s | 0.53 s | 76.2 MiB | 174,996 | 0/3 |
| Borer 0.3.0 | 15.1 ms | 0.099 s | 0.154 s | 0.20 s | 44.4 MiB | 161,013 | 0/3 |

The first answer is the discovered `_start` at `0x2101c4`, its self-loop, and the underlying four bytes. Whole saved output ends when each engine's persistent result and, for Ghidra, its project are available. The evidence column includes any later full evidence capture. CPU and RSS extend through process shutdown, including the benchmark client when it runs inside the measured command. GNU time's peak RSS is the maximum it accounts for among the command and waited descendants. Cuts Anything's server alone had a median peak RSS of 17.5 MiB. Retained disk counts logical sizes of native outputs and evidence exports, with the parts reported separately. The exports hold different representations and levels of detail.

Cuts Anything used one worker and one sweep worker over loopback HTTP MCP. REA and Borer used local stdio MCP for first answers. Kuna used CLI processes to list, decompile, and read. Borer wrote its index and C export with separate CLI processes. Ghidra used a precompiled launcher with one logical CPU and public import, auto-analysis, and decompiler APIs. Its saved output matched the successful stock headless runs byte for byte. A third stock run returned exit code zero despite a script preparation failure and missing export. The attempt and diagnostics are retained separately from the precompiled series. [Ghidra release](https://github.com/NationalSecurityAgency/ghidra/releases/tag/Ghidra_12.2_build) · [REA release](https://github.com/morluto/rea/releases/tag/rea-agents-6.9.0) · [Kuna release](https://github.com/Noelo-Lab/kuna/releases/tag/v1.1000) · [Borer release](https://github.com/imjustprism/borer/releases/tag/v0.3.0)

## Behavior, evidence, and reopening

The independent oracle cross-checks ELF symbols, the executable load segment, LLVM's instruction boundaries, and the input bytes. It links the original body bytes into a static harness, verifies the bytes after linking, then executes the original routines under QEMU. Each of the 96 returning routines has 41 vectors checking the low 32 bits of the return register, the pointed-to word, and its two adjacent guard words. The entry point is structurally checked as an unconditional self-loop. Each engine chose entries through its ordinary discovery path before the oracle was applied.

Cuts Anything's verifier executes its saved IR for those inputs, checks the SSA links and published return values, and checks that the rendered output cites the original instructions. The four competitor adapters compile and run normalized recovered C under QEMU, keeping emitted expressions, branches, and memory effects. Normalization binds the inferred parameters to the fixture's ABI and accounts for 32-bit wraparound. A void body receives memory-check credit only. No signatures were supplied to the decompilers. The fixture has no callers providing independent return-type information. The gate scores whether the persisted answer preserves the actual return effect and does not require recovery of the source type.

All engines exported 97 bodies. There were zero unexplored executable ranges and zero missing or extra functions. The qualification results keep each engine's export status and each routine's behavioral result, including the 12 missing return expressions in every competitor. Cuts Anything matched every graph, pseudocode page, IR document, and SSA document on a fresh MCP process after moving both the imported file and the store's input snapshot aside. Every trial reopened all 97 pinned results. Ghidra regenerated its export from a retained project with the original import path unavailable. REA verified saved hashes on a fresh resume with the ELF available. Kuna's generated files remained readable, and a fresh Borer CLI read its saved index.

## Warm MCP retrieval

Three Cuts Anything trials used four worker slots on logical CPUs 20, 22, 24, and 26. Each fresh server reopened all 97 results before timing. Independent sessions then fetched one pinned pseudocode page at a time. Every response matched the saved text and source evidence.

| Concurrent clients | Requests per trial | Median trial p95 |
| ---: | ---: | ---: |
| 1 | 128 | 0.56 ms |
| 4 | 512 | 1.95 ms |
| 8 | 1,024 | 4.53 ms |

The replay verified 4,992 timed page reads across three trials. Matched warm retrieval and concurrent-client timings for the four comparators are still open.

The follow-up publication benchmark compares v40 with the newer Cuts Anything storage path on this exact ELF. [Paired publication results](native-sweep-publication.md)

A later crossover reran the first-answer gate in 24 paired stdio trials. Borer led all 24 pairs. Both tools passed every first-answer gate. [Fresh first-answer results](native-sweep-storage.md#qualified-first-answer-against-borer)

## Results and replay

- Timing, CPU, RSS, and retained bytes · All qualification outcomes · Per-function observations and gaps
- Independent byte and execution oracle · First-answer gate · Whole-image gate
- Cuts Anything captures · Ghidra captures · REA captures · Kuna captures · Borer captures
- Build and replay commands are retained in the private benchmark record.
