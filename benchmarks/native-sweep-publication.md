# Native sweep publication

A cold native sweep now stages the graph and semantic pack, syncs both files, and publishes both names under one function-directory sync. The graph lookup lock covers publication through that sync. The semantic lookup hint and sweep result become available afterward. A semantic publication failure still records the saved graph pin. Existing graph and semantic pack formats and identities are compatible with the earlier implementation.

A syscall trace on the 97-function AArch64 ELF counted 194 → 97 function-directory syncs. Both builds issued 97 graph-file syncs and 97 semantic-file syncs. A separate Cuts Anything v40 control produced identical output on tmpfs and ext4. The tmpfs run is a diagnostic for storage overhead. Durable measurements use ext4. Syscall counts · Storage diagnostic captures

## AArch64 compiler ELF

Paired release runs used a Ryzen 9 9950X3D, logical CPU 12, WSL2 Linux 6.18.58.1, and fresh ext4 stores with a warm OS page cache. The client and engine shared that CPU. Trials rotated across both builds and both transports. Each first-answer series has 24 trials per build and transport. Each whole-image series has eight. The first answer includes the discovered self-loop and its four observed bytes. The whole-image export also reads the graphs, pseudocode, IR, SSA, and source evidence of all 97 functions.

| Median | HTTP baseline | HTTP paired publication | Stdio baseline | Stdio paired publication |
| --- | ---: | ---: | ---: | ---: |
| First verified answer | 40.55 ms | 38.09 ms | 37.14 ms | 35.67 ms |
| Whole image saved | 1.157 s | 0.909 s | 1.141 s | 0.896 s |
| Whole image saved and exported | 1.304 s | 1.058 s | 1.226 s | 1.002 s |
| Peak server RSS, whole image | 17,290 KiB | 17,202 KiB | 17,742 KiB | 17,874 KiB |

The updated build saved and exported the whole image faster in every pair on both transports. First answers were faster in 19 of 24 HTTP pairs and 15 of 24 stdio pairs. Borer retains the earlier 15.1 ms first-answer lead on this fixture. The new runs compare two Cuts Anything builds. Every first answer and whole-image export had identical bytes across the four configurations. Offline replay independently checked all 97 bodies, all 3,936 behavior vectors, and all 1,008 executable bytes. Each whole run retained 539,402 bytes in the native store and 379,827 bytes in the evidence export. [Earlier competitor comparison](aarch64-whole-qualification.md) · Crossover setup · All timings · Paired summary · Offline verification

## Debian ARMHF BusyBox

Three alternating pairs used the symbol-restored Debian ARMHF BusyBox in the corpus index. Each trial ran three independent MCP clients against one server with four job slots and three sweep slots. The server used logical CPUs 20, 22, 24, and 26. Client wall starts after import and ends after discovery, all sweep slices, and paging the saved inventory and unexplored ranges. Server CPU and peak RSS cover the server lifetime through shutdown.

| Median | Baseline | Paired publication |
| --- | ---: | ---: |
| Client wall | 27.74 s | 21.31 s |
| Server CPU | 12.49 s | 12.28 s |
| Peak server RSS | 39,840 KiB | 39,988 KiB |
| Retained bytes including input snapshot | 727,299,460 | 727,299,460 |

All six runs saved the same 4,221 distinct result rows and artifact pins. Each retained 227 complete results and 3,994 partial results, with zero failed, unsupported, or pending rows. Discovery left 628,722 executable bytes unexplored across 4,998 ranges in each run. Fresh servers with both input copies offline returned identical first graph and pseudocode pages for every pin across all six runs. The first graph pages exposed 52,587 matching instruction rows per run, verified against the original stripped ELF's bytes. The input and symbol-restoration recipe is withheld; [corpus policy](corpus-policy.md) describes what a public replay must provide.

## Interrupted publication

A separate process-interruption test delayed the graph rename on the second AArch64 function. It killed the owned MCP process after the semantic pack name appeared and while the graph name and cache hint were still absent. The single acknowledged row survived and the other 96 remained pending. Four clients across two fresh servers completed the remaining rows exactly once. The orphaned semantic pack was verified and reused. A third server reopened all 97 matching graph, pseudocode, IR, and SSA artifacts with both input copies offline. Work interrupted before acknowledgment can redo graph analysis. This experiment exercises process termination. Recovery result · [Replay commands](replay/durable-sweep/README.md)

A later comparison isolates graph sync order and semantic serialization costs and records a new first-answer crossover against Borer. [Write-path and peer results](native-sweep-storage.md)
