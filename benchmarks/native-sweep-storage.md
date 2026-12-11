# Native sweep write-path experiments

The v44 follow-up overlaps the graph file sync with semantic staging and verifies both file syncs before publication. Historical overlap timings are local diagnostics; see [evidence status](evidence-status.md) for the public comparison gate.

This comparison held the native analysis profile, inputs, artifact IDs, and stored formats fixed. One experimental build deferred the graph file sync until the semantic pack had been staged. A second combined that ordering with buffered byte-limit accounting for semantic JSON. The combined build still synced both files before publishing either name, and still synced the containing directory before acknowledging the result.

## Apple Libm

Each cohort ran eight alternating release pairs on a Ryzen 9 9950X3D under WSL2, with local ext4 and CPUs `20,22,24,26`. Three concurrent HTTP MCP clients used a slice limit of 16. Both Libm cohorts reopened all 59 graph, pseudocode, IR, and SSA results per run with the source and snapshots offline. Each output matched the exact v42 capture, its 59 result pins, and the 22 unexplored ranges.

| Median | Paired v42 control | Deferred graph sync | Separate paired v42 control | Deferred sync and buffered limits |
|---|---:|---:|---:|---:|
| Launch through stored sweep | 511.5 ms | 531.0 ms | 511.4 ms | 515.8 ms |
| Sweep after discovery | 351.9 ms | 397.0 ms | 383.3 ms | 351.2 ms |
| Launch through full evidence export | 795.3 ms | 812.2 ms | 776.8 ms | 833.9 ms |
| Server CPU through export | 0.415 s | 0.425 s | 0.400 s | 0.420 s |
| Peak server RSS through export | 20,180 KiB | 20,270 KiB | 19,966 KiB | 20,320 KiB |

The combined build improved the sweep phase in seven of eight pairs. Both experimental builds increased median launch-to-stored time. Retained analysis was exactly 4,625,729 bytes throughout. The deferred order was reverted after these measurements. Deferred-only trials · Combined trials

## Qualified AArch64 integer fixture

The earlier v42 build and the combined experiment each ran 24 first-answer trials and eight whole-image trials per transport on logical CPU 12. The four build and transport configurations rotated across rounds. Cold means a new process and empty store with a warm OS page cache.

| Qualified workload | v42 HTTP | Combined HTTP | v42 stdio | Combined stdio |
|---|---:|---:|---:|---:|
| Median first correct answer | 36.35 ms | 35.10 ms | 33.50 ms | 33.35 ms |
| Median complete stored sweep | 879.95 ms | 887.09 ms | 883.05 ms | 860.60 ms |
| Median complete evidence export | 1,025.79 ms | 1,031.42 ms | 979.81 ms | 952.36 ms |

Every first answer and whole export had the same digest across both builds and transports. The offline check for each configuration reproduced all 97 functions, 3,936 behavior cases, and 1,008 executable bytes. Whole-image stdio improved while whole-image HTTP slowed. Configuration · All timings and resources · Paired summary · Offline checks

## Debian ARMHF BusyBox

Three alternating v42 and combined-experiment pairs swept the symbol-restored ARMHF BusyBox. The prior corpus driver used three clients, four general workers, three sweep workers, and local ext4 on CPUs `20,22,24,26`. The timer starts after import and includes discovery, the durable sweep, and paging the saved inventory and ranges. Server resource measurements run through shutdown.

| Median | v42 | Deferred sync and buffered limits |
|---|---:|---:|
| Client wall | 45.69 s | 45.90 s |
| Server CPU | 14.55 s | 13.33 s |
| Peak server RSS | 39,756 KiB | 39,976 KiB |
| Retained bytes, including input snapshot | 727,299,460 | 727,299,460 |

Elapsed time varied from 21 to 49 seconds across the cohort. The combined build was faster in one of three pairs. All measurements returned identical pins and retained 227 complete and 3,994 partial functions with 4,998 unexplored ranges. After restart with both input copies offline, each run returned matching first graph and pseudocode pages for all 4,221 candidates. An independent byte check matched 52,587 source instruction rows per run. All trials and unexplored ranges · All candidate statuses and pins

## Process interruption before publication

The interruption replay tested the combined experimental build. It stopped the process after the semantic file sync finished and while the graph file sync was delayed. Both artifact names were still private. The previously acknowledged result batch remained byte-identical, and all 96 other candidates remained pending. Two replacement servers and four clients completed the sweep. Both rebuilt packs matched the staged hashes, and all 97 graph, pseudocode, IR, and SSA results matched the v42 reference once both input copies were offline. Interruption report

## Buffered semantic serialization

The retained change moves byte-limit checks below the existing JSON buffer. Serde writes directly to the buffer. The writer counts, validates, and hashes each batch before committing the pack. The limit still rejects oversized serialized documents, and the same bytes produce the same whole-document and per-page digests.

Eight additional Apple Libm pairs kept the original graph sync order in both builds. Median launch-to-stored time moved from 520.2 to 530.4 ms. Median full evidence export moved from 810.0 to 796.7 ms. Server CPU through export moved from 0.395 to 0.385 s, and peak RSS moved from 20,086 to 20,106 KiB. The complete captures agreed in all 16 runs, including offline reads. Buffered-only Libm trials

Three additional BusyBox pairs with the same graph sync order reduced median sweep and inventory time from 22.19 to 21.54 s. Two of the three pairs improved. Median server CPU fell from 12.96 to 12.28 s, and peak RSS fell from 40,732 to 40,140 KiB. Retained bytes, all 4,221 candidate results, their offline first pages, and the 52,587 checked instruction rows matched the v42 control. Buffered-only BusyBox trials

The retained build also passed the rename-interruption replay. Four clients across two clean servers completed the 96 pending rows and reused the verified orphaned semantic pack. A third server reopened all 97 results with both input copies offline and reproduced the v42 graph, pseudocode, IR, and SSA. Retained-build recovery report

## Qualified first answer against Borer

The buffered build and Borer's pinned v0.3.0 release ran 24 alternating stdio MCP pairs on the 97-function AArch64 ELF, on logical CPU 12 and ext4. Both measurement paths start immediately before launching a fresh process and finish once the client receives the pseudocode and original instruction bytes. Cuts Anything persists and rereads its first sweep result during that interval. Borer loads a fresh input and returns its first decompilation and byte-bearing disassembly.

| First-answer workload | Cuts Anything | Borer |
|---|---:|---:|
| Median first correct answer | 35.17 ms | 13.46 ms |
| Range | 33.14–84.27 ms | 12.48–25.43 ms |
| Median peak child RSS | 16,274 KiB | 48,186 KiB |
| Rust qualification gate | 24/24 | 24/24 |

The gate checked the discovered `_start` address and name, the unconditional self-loop, and the original four bytes. Borer won all 24 pairs. The previous five-engine run covers whole-image qualification and retains Borer's missing return effects. Peer configuration · All timings · Per-run gates · Original replies · [Five-engine comparison](aarch64-whole-qualification.md)

The later native entry preview comparison puts the same gate on three routes. It includes a transient preview and the same-build durable route. Its historical local timings are not a qualified public peer result; see [evidence status](evidence-status.md).
