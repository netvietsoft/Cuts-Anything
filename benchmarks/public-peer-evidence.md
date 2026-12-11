# Scoped peer evidence

These measurements identify the source revision, task, host, and answer standard used in each run. Every table is tied to its named revision. A separate 40-pair Apple known-entry result at prior source `4b096eae` appears below; it establishes no all-workflow or final-package ranking. Later source fixes require their own checks before a release claim.

## Historical cold agent questions against Borer at `ad95ae17`

Cuts Anything `ad95ae17` and stock Borer were tested in 40 balanced cold pairs on each of six frozen static-analysis questions. Each trial started a fresh server and store. The input copy and operating-system page cache were shared. Codex CLI `0.173.0-alpha.4.1` used `gpt-6.2-sol` at medium effort in the same workspace-write sandbox. The primary clock ran from Codex client launch to the completed turn on a 28-CPU Linux ext4 host. The grader required a correct answer, its original-byte citations, and original bytes in successful subject replies. All 480 answers and citations passed. Peak memory is process-tree resident memory. Tokens are provider input plus output, with uncached input shown separately. [Corpus inventory](corpus.md)

| Question | Median wall, Z/B s | p95 wall, Z/B s | Median peak RAM, Z/B MiB | Median total tokens, Z/B | Median uncached input, Z/B | Median tool calls, Z/B |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Windows C++ DLL | 23.82 / 64.38 | 27.10 / 95.89 | 69.9 / 124.3 | 224,048 / 662,169 | 22,464 / 41,720 | 5 / 29.5 |
| Mach-O ASN.1 depth | 24.40 / 29.30 | 32.88 / 35.43 | 95.4 / 167.9 | 225,615 / 234,282 | 23,347 / 23,565 | 6 / 8 |
| Notepad BOM | 25.85 / 31.15 | 30.05 / 38.08 | 61.8 / 139.5 | 224,425 / 231,109 | 22,176 / 22,541 | 5 / 10 |
| Windows RTL uniform | 16.10 / 24.57 | 19.45 / 29.43 | 60.1 / 113.5 | 146,973 / 188,722 | 17,154 / 19,461 | 2 / 4 |
| Python method table | 28.56 / 33.21 | 36.53 / 44.51 | 79.4 / 225.5 | 220,405 / 282,379 | 21,561 / 22,724 | 8 / 13 |
| Linux tar syscall | 22.86 / 29.36 | 26.88 / 37.73 | 62.2 / 83.1 | 217,526 / 229,824 | 21,165 / 23,139 | 7 / 8 |

Cuts Anything won the recorded median, p95, RAM, total-token, and uncached-input comparison on all six questions at this revision. This is a cold cited-answer result for the tested artifacts and model. It does not establish a lead for other inputs, hosts, tool editions, or whole-binary decompilation. The private score receipt has SHA-256 `60a476b923ff289dd2c9fd3741c0f22c5b03085305655db11e0a76dba2fdde18`.

A later `8db71885` six-task rerun stopped after its 40-pair Linux tar task when confirmed release-source defects required a new candidate. That one task passed its answer and original-byte gate; the other five did not run. The six-task results above do **not** qualify `4b096eae` or later source. No six-task cited-answer speed, provider-token, call, or durability rank has been established for that later source.

## Apple arm64e known-entry window against stock Ghidra at `4b096eae`

Forty balanced cold pairs compared a local Linux x86-64 release CLI with stock Ghidra 12.2 PUBLIC on one real arm64e Mach-O known-entry window. The preregistered gate required the same 20 contiguous original-file instructions (80 bytes) and a correct scoped conditional return answer from both tools. All 80 arms passed. This was a **known-entry, 80-byte answer**, not whole-function analysis, whole-image export, native Mac use, or an iOS app test. Ghidra used its stock loader and decompiler through a headless driver with `-noanalysis`; its whole-function graph and extent were not measured. Cuts Anything reported one partially rendered instruction in every arm despite complete overall graph and decompilation statuses.

| Measure, 40 pairs | Cuts Anything | Ghidra |
| --- | ---: | ---: |
| Median inner-process wall | **25.235 ms** | 15.712 s |
| Wall p95 | **33.709 ms** | 16.070 s |
| Median waited-tree CPU | **19.748 ms** | 14.190 s |
| Median peak tree RSS | **26,816 KiB** | 560,138 KiB |
| Median reply size | 4,658 bytes | **3,435 bytes** |

The median paired wall ratio was 0.00162159, with a preregistered paired-bootstrap 95% interval of 0.00159952–0.00166492. The ranked clock excludes sandbox-wrapper startup; including it, observed outer-wall medians were 65.1 ms and 15.77 s. Java startup and headless import are included in Ghidra's cold route. Cuts Anything's reply was about **36% larger**, because it included the opt-in original-instruction window. The original-byte window supports this specific answer; four branch citations alone do not establish every predicate load. Provider tokens and calls do not apply to this CLI/headless comparison. The score (SHA-256 `a0d48484b1c69439642351cd8eeddcf37eafc8fd138a3f605c368c5f8ead3936`), raw input, and trial records remain private pending distribution review. A rights-cleared public methods and aggregate evidence summary is planned after that review and separate publication approval; this page alone does not expose the raw trials.

## Android multi-DEX diagnostics against JADX, unranked

At exact source `39e09d58`, two matched pairs per APK produced different speed directions by supported Cuts Anything route. The manual MCP slice route took **64.70 s versus JADX 24.06 s** on two-DEX K-9 and **161.83 s versus 42.79 s** on three-DEX Fennec; Cuts Anything lost both pairs for each APK. A distinct K-9 bulk CLI route took **7.892 s versus JADX 21.592 s** and won its two clean pairs. The bulk and manual K-9 routes published the same 60,032 method selectors, statuses, saved pins, and errors. These routes have different call and CPU accounting, so their timings are not interchangeable.

JADX exited with 217 K-9 and 345 Fennec decompiler errors. Its Java-file count is not method-body coverage, and a same-method peer coverage and behavior map was not complete. Cuts Anything's K-9 run reported 56,721 complete, 140 partial, and 3,171 independently verified bodyless definitions; Fennec reported 147,147 complete, 193 partial, and 7,206 bodyless definitions. A later **uncommitted V4 diagnostic**, whose change was subsequently committed at `599b38b2`, converted 127 K-9 partial methods to complete, leaving 13 partial and the same 3,171 bodyless definitions among 60,032 pinned methods. A detached verifier checked those **uncommitted-build** pins against original DEX bytes. Separately, ten direct alternating bulk comparisons of committed `39e09d58` versus `599b38b2` preserved 60,032 method rows and found a paired V4/V3 wall ratio of 1.00274 (95% interval 0.99503–1.01653), so they did not establish a speed gain or regression. Those ten pairs compared Cuts Anything versions, not JADX. Final-archive and interrupted-recovery checks remain open. The JADX cases are two-pair diagnostics, not a qualified speed, CPU, RAM, coverage, or durability rank.

## Known C++ entry against stock Ghidra

An ordinary Linux x86-64 Cuts Anything package from source `f716a56a` and stock Ghidra 12.2 PUBLIC ran 40 balanced cold transient-entry pairs on an authored C++ ELF. Both recovered the tested two-call addition in every pair. The original entry bytes were checked independently. The median wall time was 0.083 s for Cuts Anything and 6.035 s for Ghidra. p95 was 0.104 s and 6.327 s. Median peak resident memory was 45.4 MiB and 473.6 MiB. Cuts Anything was faster in all 40 pairs.

The graph-completeness comparison is **unmeasured across these routes**. Cuts Anything reported a partial graph in every run because two indirect virtual calls remained unresolved. Ghidra also rendered indirect calls, and its transient route did not expose a comparable graph status. The original scorer assigned Ghidra a complete grade from successful C output alone, causing a recorded quality failure that does not establish a Cuts Anything completeness loss. Preserve that private score as the original audit record. The timing is diagnostic and cannot be ranked as an overall peer win. The original score summary has SHA-256 `d8085028a5a74385a4e534008ffa35bf8c52007d28043cb1c58a575d3b193ff8`.

## MCP reply-cap regression check

An MCP build from `a1e9da9b` was compared with the pre-fix `e19803ef` build in 80 balanced warm pairs per call on one pinned Linux ELF. Response content hashes and wire-size sets matched. Median `inspect_artifact` latency was 2.065 ms before and 1.921 ms after. Median paged `list_functions` latency was 6.057 ms before and 3.524 ms after. This local debug-build check supports the reply-cap change on those calls. It does not measure cold agents or a distributable release archive. The private summary receipt has SHA-256 `51bdb5a2fcd0f957a8ce0f72d8ffd94e2de25d3cd3e44a193960b1324305555c`.
