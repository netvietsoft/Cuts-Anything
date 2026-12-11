# iOS whole-binary speed target

The 4× gate measures startup through durable pseudocode export on the same original iOS arm64e input. It requires a median at or below one-quarter of the matched Borer median and a 4× lead in a majority of paired runs. Each lane must reach all verified function starts without receiving their addresses. Cuts Anything's saved TSV and pinned analyses must reproduce after the source path and captured snapshot are detached. The export and its directory are synced in both lanes. Diagnostic capture occurs outside the timed region.

| Original input | Verified starts | Cuts Anything 217d3397 | Borer | Historical 4× target |
| --- | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier | 6 | 43.97 ms | 28.91 ms | 7.23 ms |
| SafariUsageBundle | 65 | 111.58 ms | 110.14 ms | 27.54 ms |
| MobileSafariSettings | 1,989 | 2.126 s | 3.467 s | 866.85 ms |

These are historical medians from the one-core release cohort. The replay harness recomputed 117 timing records and checked 75,954 rows across the exact Cuts Anything and Borer output files. It also verified full detached CLI and MCP replay across the three releases. The portable harness SHA-256 is `31cc2f8905195d08c53b85b6190b8b5a3039299f8a264ebafadddee3cfd5e874`. [Original inputs and correctness gate](ios-arc-abi.md)

## Eight physical cores

Eight position-balanced rounds on the same MobileSafariSettings arm64e file gave both tools the same eight physical cores under WSL2 on a Ryzen 9 9950X3D. Stock Borer used automatic threading. Every run reproduced its own exact export and reached all 1,989 witnessed starts. Fresh CLI and MCP processes verified all 4,138 Cuts Anything rows with the originals and snapshots detached.

| Tool | Median wall | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: |
| Stock Borer | 589.87 ms | 3.518 s | 143.06 MiB |
| Cuts Anything 217d3397, 1 worker | 2,037.90 ms | 1.91 s | 33.5 MiB |
| Cuts Anything 217d3397, 4 workers | 1,086.37 ms | 1.936 s | 45.11 MiB |
| Cuts Anything 217d3397, 7 workers | 1,097.16 ms | 2.140 s | 54.13 MiB |

Borer won all eight rounds against every Cuts Anything worker count. The 4× threshold for this cohort is 147.47 ms. The Cuts Anything four-worker final export phase alone took 169.5 ms at the median. The eight-core evidence SHA-256 is `f5657f819d36d4714aaa4bf248a4775a74c25ba0c26750eba51d7adb73e9cc1b`.

## Private-store commit diagnostic

A scratch wrapper ran the exact release against an unpublished store, collected its ordinary output, synced the retained file bodies and directory hierarchy, installed the store without replacing a competing path, then published and synced the TSV. Sixteen fresh-store pairs per image ran on CPU 30. The timed region ends after both durable publications. Every timed run reproduced the exact TSV and stable store bytes.

| Input | Ordinary release | Private staged commit | Faster pairs |
| --- | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier | 45.10 ms | 34.20 ms | 14 / 16 |
| SafariUsageBundle | 112.77 ms | 95.79 ms | 14 / 16 |

The prototype verified all 230 saved rows through ordinary CLI and MCP readers with inputs detached. On the small input the private compute phase took 20.80 ms at the median, with 12.97 ms spent on commit. It remains a scratch prototype. The timing report SHA-256 is `9d2f4616512e0e7c336f7c17720394edd53f0495a953d5d03848ed9bd5ff9536`.

A separate scratch run intercepted file syncs to measure the small input's present compute floor. The exact current binary still took 21.91 ms and emitted the exact 36-row archive. In a synthetic storage probe with precomputed bytes, one synced payload and parent directory took 4.95 ms. A store followed by a separately published TSV took 9.64 ms median. These diagnostics quantify the current implementation and filesystem. No durability was removed from a ranked run. The reports have SHA-256 `9283d164e55d8e4d9f84adbff0b7685858a466262bae7a1905d56733ce378d6b` and `23c14daff6cf2b7b132f22af2cc68e64c2e46c113f42a554d3df1a76dee61ad3`.

## Four result batches per full-run pack

The candidate groups up to four existing 32-row result files in one pack. Each private result file syncs, and the pack and its parent directory remain durable before any result is linked. All linked results share a directory sync. The publisher keeps claims until that sync succeeds and resumes after the last successful link on retry. A run with a candidate budget keeps its existing two-batch limit.

| Original input | 217d3397 median wall | Candidate median wall | Borer median wall | Candidate wins vs 217d3397 |
| --- | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier | 45.599 ms | 47.226 ms | 22.031 ms | 6 / 15 |
| SafariUsageBundle | 115.288 ms | 108.942 ms | 102.405 ms | 10 / 15 |
| MobileSafariSettings | 2.099 s | 1.925 s | 3.408 s | 9 / 9 |

The comparison used scratch source fingerprint `2a8baa33e7cd`, CPU 26, fresh ext4 stores, and the artifact-only output capture rule. Both Cuts Anything builds preserved every plan, verified start, pseudocode byte and logical pin in 39 position-balanced rounds. With both source paths and snapshots detached, all 4,368 saved rows passed CLI integrity verification and MCP replay. The medium pack count fell from four to two. The large pack count fell from 65 to 33, with 130 result batches on both builds. Its median peak RSS was 34,388 versus 34,252 KiB, and median CPU was 1.794 versus 1.775 s. The paired large median improved by 152.44 ms.

The matched 4× targets in this cohort were 5.51 ms, 25.60 ms, and 851.89 ms. Zero pairs reached them. The evidence archive SHA-256 is `6d498e6487e1017d6e0a0395b4aed6ed7b2794eed875a34f1e9087620d779d7f`.

On eight equal physical cores, the four-worker Cuts Anything run improved from 1,048.45 to 831.95 ms and won all eight pairs against the previous release. Borer won all eight peer pairs at 574.45 ms, setting a 143.61 ms target for this cohort. Cuts Anything's persistence phase fell from 823.0 to 605.5 ms, with final export at 171.5 ms. Median CPU fell from 1.952 to 1.915 seconds and peak RSS from 46,306 to 45,916 KiB. The verified starts and detached archive matched. The eight-core grouped evidence SHA-256 is `c42dd3955c756c86b671a6f66425498ccc5ff948f5f41400cef8a9b49b03531a`.

An injected file-sync error on the prototype's third private result file produced zero result links. The same SafariUsageBundle process restaged all four files, finished all 194 rows and reopened every graph and SSA pin offline. The fault report SHA-256 is `591af7f08675640ac44c47f13f9910175113fcd906ff05397cd9afb782899d25`.

Integrated revision `a99baa146733` passed formatting and all 1,655 release tests with 20 ignored, including retries after each partially linked batch prefix and process exits at every publication boundary of a 110-row sweep. The exact integrated build reproduced the three verified archives and reopened all 4,368 saved results in detached CLI and MCP. The integrated preflight report SHA-256 is `fa656cee19b696ccf58b2ae0a286a5ad775b76b6dbc033266fe94f58215e93fd`.

## Retain the freshly rendered text

An isolated prototype wrote a private TSV from freshly rendered, pinned rows as the sweep ran. Before publishing it, the exporter checked each committed pack once by byte count and SHA-256. It fell back to the ordinary checked export for incomplete, reused, out-of-order or changed rows and packs. The candidate tested here started from `217d3397`.

| Input | Ordinary median wall | Fresh text median wall | Borer median wall | Fresh text wins vs ordinary |
| --- | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier | 44.664 ms | 43.300 ms | 25.050 ms | 11 / 15 |
| SafariUsageBundle | 112.481 ms | 108.622 ms | 100.360 ms | 10 / 15 |
| MobileSafariSettings | 2.072 s | 1.916 s | 3.339 s | 9 / 9 |

The final export phase on the large artifact fell from 167 to 9 ms. Its median process CPU fell from 1.749 to 1.620 seconds, with median peak RSS from 33.52 to 33.63 MiB. All 4,368 rows and saved pins matched, including detached CLI and MCP replay. The CPU 26 cohort used the artifact-only gate with independent timing for each exact binary. The prototype's source fingerprint was `3b2c8c438930`, and its summary SHA-256 is `afec4e6291619493d4b54f1e5f98cac5d67297a518775a224c42dd1c4ccb6d02`.

## Native private-store prototype

A Linux Rust prototype built on `a99baa146733` assembled a bounded fresh sweep in a private directory, synced the store and atomically installed its directory, then linked and synced the TSV. It used the existing physical store format. An original above the input-size cap and a synthetic 300-function control above the candidate cap both entered the ordinary sweep path and reproduced its archive. The small and medium originals used the private path, retained the exact stable store bytes and reopened all 230 result pins in detached CLI and MCP.

| Input | a99baa1 median wall | Private store median wall | Borer median wall | Private store wins vs a99baa1 | Private store wins vs Borer |
| --- | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier | 48.610 ms | 36.724 ms | 22.367 ms | 13 / 15 | 0 / 15 |
| SafariUsageBundle | 108.144 ms | 96.911 ms | 106.401 ms | 12 / 15 | 12 / 15 |

The native prototype's median paired lead over Borer on SafariUsageBundle was 7.443 ms. On the small and medium files its peak RSS medians were 20,432 and 22,004 KiB, and its CPU medians were 22.052 and 73.136 ms. Fifteen rounds per file used CPU 26, fresh ext4 stores, warmed original input pages and identical artifact-only capture. The timing includes the final TSV publication. The scratch implementation requires recovery fixes before integration. It must retain the original write handles through commit so an earlier writeback error can be reported, and recheck the requested destination directory through its original path so a retargeted alias cannot redirect publication. Its patch fingerprint is `1200b24a5e34`. The timing and fallback receipts have SHA-256 `6b339eaa7ad59accf620100fc7548d60430425a90b395c6c38fd311728bd6a45` and `bbb2d1686be16b008eacd5bb9cc2c6312f0e26912ed459968e9ac5dfaa6e0f8c`.

### Retained writer handles

The next private-store build retains bounded copies of the original writable file descriptions and rechecks the requested parent path before publication. A fresh cohort on CPU 26 used 15 position-balanced triples per original with `a99baa146733`, native scratch build `31b89099bae8` and stock Borer 0.3.0-dev. The timer includes startup and durable publication. Cuts Anything persisted its graph and semantic store with the TSV. Borer persisted its C export.

| Original input | a99baa1 wall | Private store wall | Borer wall | Private wins vs a99baa1 | Private wins vs Borer | Private CPU | Private peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier | 46.321 ms | 37.447 ms | 23.461 ms | 14 / 15 | 0 / 15 | 20.730 ms | 20,448 KiB |
| SafariUsageBundle | 109.407 ms | 93.265 ms | 109.352 ms | 12 / 15 | 12 / 15 | 72.288 ms | 22,180 KiB |

The 4× thresholds were 5.865 ms and 27.338 ms. Zero pairs reached them. The trial verified 6 and 65 function starts and all 230 archived rows with detached CLI and MCP. An injected file-sync error on a retained writable pack handle left both public paths absent. A retargeted parent alias also stopped publication. TSV sync failure and a racing output destination left the installed store available for detached retry. The ordinary path reproduced the archive when the output parent, input size or candidate count exceeded eligibility. The timing, preflight and recovery report SHA-256 values are `2a94815f3ba8f32800fc76d3e462d76080ece5e9e1c563a34310b289779d8080`, `27c1eef3f1e6a244069a7205c77e23a5c9fbfe159c492b76cad40c5ace3ced36` and `ffec96791579aad9b0e52bee229c3e85564169f3ae89a966e170fef75ff6b58d`.

Review found that an interrupted result link can leave a discarded writer in the ledger. A later successful retry then fails the final commit. The timed build stays in scratch pending a focused recovery fix and requalification. A process killed before private-store installation would also restart this bounded sweep from the input. Existing incremental routes retain their checkpoint behavior.

The revised scratch build `4688bb87b717` retires the ledger entry only after it confirms that the exact discarded writer has no remaining links. The build rechecks eligibility on the captured input. Injecting an interruption at the first result link recovered within the same call for both originals. The 36 and 194 rows, all saved pins and stable store bytes matched. A fresh CLI and MCP verified the same archive with the inputs detached. The recovery and preflight report SHA-256 values are `3003f6127d7a092c3b7fe5a50c68561011fc71c0787894136f22a4fdcffd7b86` and `8c408eca6f97e8bac0764b76996495c4ac231dd0fa569ccb39da694a06695b2a`.

| Original input | a99baa1 wall | Revised private wall | Borer wall | Private wins vs a99baa1 | Private wins vs Borer | Private CPU | Private peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier | 46.260 ms | 35.864 ms | 20.496 ms | 12 / 15 | 0 / 15 | 20.604 ms | 20,620 KiB |
| SafariUsageBundle | 107.081 ms | 90.092 ms | 104.345 ms | 12 / 15 | 12 / 15 | 71.296 ms | 22,224 KiB |

The latest matched 4× targets were 5.124 ms and 26.086 ms on CPU 26. Zero pairs reached them. The report SHA-256 is `ebdc61cc45ed2a6beb45edfb7729b8fa8e0e7395b745b9efe800324104dc9535`. The revised path is a Linux fresh-store prototype. A kill before installation can leave a private staging directory and the next invocation starts over.

### Composition with ordered export

The composed private-store prototype `da77263bd1d9` uses the integrated ordered exporter and validates committed packs before the private store is installed. A second prototype `a035f0b2f0f0` grouped internal directory syncs with file syncs in parallel. Both return to the ordinary path outside the private-store eligibility bounds. The two public parent syncs remain separate. Sixteen position-balanced rounds on CPU 26 compared the integrated build, both private-store prototypes and stock Borer. Both private builds reproduced all 230 iOS rows, physical graph and semantic packs, and detached CLI and MCP pins. All lanes reached the same 6 and 65 verified function starts.

| Original input | Integrated wall | Composed wall | Parallel sync wall | Borer wall | Composed wins vs integrated | Composed wins vs Borer | Composed CPU | Composed peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier | 44.613 ms | 34.970 ms | 40.309 ms | 24.109 ms | 16 / 16 | 0 / 16 | 18.894 ms | 19,416 KiB |
| SafariUsageBundle | 99.955 ms | 84.643 ms | 91.943 ms | 102.776 ms | 14 / 16 | 14 / 16 | 65.359 ms | 21,048 KiB |

The composed prototype’s paired SafariUsageBundle median lead over Borer was 16.023 ms. The parallel variant lengthened the final phase from 14.5 to 19.0 ms on CloudBookmarksAccountsNotifier and from 15.5 to 23.0 ms on SafariUsageBundle. It finished before the composed build in 2 and 4 rounds, respectively. The measured 4× ceilings were 6.027 and 25.694 ms, with zero qualifying rounds. The raw cohort summary SHA-256 is `8c730891dd1e4f38e435d6ae23c328286f2b28a8296ad1ba994b142e0448e87f`.

The composed build passed 14 focused Rust tests and nine release fault probes. The parallel variant passed the fault probes and an additional internal directory sync failure before publication. Both retained the original writable file descriptions. The composition used the canonical reader for the size- and candidate-limit fallbacks and reproduced their stable file digests. Installation still exposes the private store all at once, which means a process killed earlier loses that attempt's incremental work. The composition and parallel recovery report SHA-256 values are `22749eba5dc7e801e2f668fcab90fc42738125936bb4cf0366e2b36844197799` and `6c9393ac3e1950da5534d936d9bab63c32462131a30c315314888a421ad7d7ec`.

## Avoid unused formatting and per-instruction codec allocations

The candidate initializes an x86 formatter only when it formats an x86 instruction. It stores compact graph successor predictions inline and reuses an instruction-byte buffer. The one-core comparison used CPU 26, one Cuts Anything worker, warmed original input pages, fresh ext4 stores, artifact-only output capture and position-balanced triples with exact `a99baa146733` and stock Borer. The candidate scratch fingerprint was `a6ae6d96467c`.

| Original input | a99baa1 wall | Candidate wall | Borer wall | Candidate wins vs a99baa1 | Candidate wins vs Borer | a99baa1 → candidate CPU | a99baa1 → candidate peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier | 43.692 ms | 44.901 ms | 22.814 ms | 6 / 15 | 0 / 15 | 21.407 → 20.113 ms | 20,448 → 19,160 KiB |
| SafariUsageBundle | 108.352 ms | 104.374 ms | 107.058 ms | 8 / 15 | 7 / 15 | 75.321 → 72.984 ms | 22,072 → 20,988 KiB |
| MobileSafariSettings | 1.915 s | 1.908 s | 3.414 s | 4 / 9 | 9 / 9 | 1.747 → 1.761 s | 34,384 → 33,148 KiB |

The candidate lowered median CPU on the smaller files and lowered peak RSS across all three. Paired wall results show mixed effects against the prior Cuts Anything release. Zero pairs reached the 4× gate. The three originals retained every verified start, 4,368 byte-identical export rows and detached CLI and MCP replay. Exact matched macOS ARM64 `gofmt`, Windows AMD64 private game DLL and PlayStation 2 MIPS `HOEPS2.elf` exports separately replayed 3,254, 4,899 and 5,133 rows after both input copies were detached. The one-core timing receipt SHA-256 is `b44240efb0208d89501e4b88aa2000954c3bcf5bd9ffce2d13f2ca10bf4ef9ab`.

The tested source is integrated as `cc5ef690b09e`. Formatting and all 1,655 release tests passed, with 20 ignored. The timing, recovery, cross-format replay and diagnostic receipts have archive SHA-256 `a15684a9e35588231abc413034e415ac17fd57895371fe6a11b38c7b7d97baf1`.

## Fresh text with four workers

The ordered exporter retains a bounded amount of out-of-order text as workers finish. Before linking the archive it verifies the committed pack names and bodies, the sealed plan and candidate inventory, and the exact result batch names and hashes. A changed result, a redirected file, a retry or a mixed store sends the request through the ordinary checked reader. On the original MobileSafariSettings, the verified path opened each of the 33 packs and 130 result batches once. It reproduced all 4,138 archived rows and pins after the input and snapshot were detached.

| MobileSafariSettings, eight physical cores | Median wall | Median CPU | Median peak RSS | Median final export phase |
| --- | ---: | ---: | ---: | ---: |
| Cuts Anything a99baa1, four workers | 830.183 ms | 1.903 s | 44,688 KiB | 165.5 ms |
| Cuts Anything scratch 5f5f048db486, four workers | 686.043 ms | 1.761 s | 46,350 KiB | 13.0 ms |
| Borer 0.3.0-dev, automatic workers | 573.794 ms | 3.521 s | 151,974 KiB | |

All eight position-balanced rounds recovered all 1,989 qualified function starts. The ordered exporter won eight of eight against the previous Cuts Anything build. Borer won all eight peer pairs. The 4× ceiling was 143.449 ms. Zero pairs reached it. Six focused tests passed, including early out-of-order workers, pack and result corruption and canonical lookup precedence. The WSL2 cohort used CPUs 0, 2, 4, 6, 8, 10, 12 and 14, warm input pages and fresh ext4 stores. The raw rounds and fault receipts have archive SHA-256 `9599cdf240cc603feb30d70febb7f4ab38074641f409d67263423dcd75faaad3`.

### Integrated build

Revision `54fcce8ed7c1` combines ordered export with the codec changes. The timed binaries are pinned as build `dfa71e21ea87`. The source hashes of the tested runtime files match the commit. Formatting and all 1,661 release tests passed, with 20 ignored. With the original paths and snapshots detached, CLI and MCP reproduced all 4,368 iOS rows and their graph and semantic pins. The three macOS ARM64, Windows AMD64 and PS2 MIPS controls replayed their exact archives with zero newly published rows. The four- and seven-worker original MobileSafariSettings runs entered the fast path and verified all 33 packs and 130 result batches.

| Original input, one physical core | a99baa1 wall | Integrated wall | Borer wall | Integrated wins vs Borer | Integrated CPU | Integrated peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier | 45.509 ms | 43.635 ms | 21.858 ms | 1 / 15 | 19.959 ms | 19,380 KiB |
| SafariUsageBundle | 107.558 ms | 100.780 ms | 102.781 ms | 8 / 15 | 67.924 ms | 21,304 KiB |
| MobileSafariSettings | 1.947 s | 1.783 s | 3.458 s | 9 / 9 | 1.631 s | 33,648 KiB |

The one-core cohort used CPU 26 and one Cuts Anything worker. The 4× ceilings were 5.464 ms, 25.695 ms and 864.540 ms. The integrated build won 9, 10 and 9 pairs against `a99baa1`, respectively. The SafariUsageBundle paired median lead against Borer was 0.205 ms. The MobileSafariSettings median ratio against Borer was 1.940×. Zero pairs reached 4×.

| MobileSafariSettings, eight physical cores | Median wall | Median CPU | Median peak RSS | Median final export phase |
| --- | ---: | ---: | ---: | ---: |
| Cuts Anything a99baa1, four workers | 837.820 ms | 1.943 s | 45,030 KiB | 169 ms |
| Cuts Anything integrated, four workers | 693.863 ms | 1.795 s | 44,888 KiB | 14 ms |
| Cuts Anything integrated, seven workers | 619.590 ms | 1.877 s | 53,916 KiB | 14 ms |
| Borer 0.3.0-dev, automatic workers | 580.417 ms | 3.512 s | 148,334 KiB | |

Every lane had the same eight physical cores. The eight rounds balanced each lane over all run positions. Seven workers won all eight pairs against both Cuts Anything controls. Borer won all eight peer pairs. The 4× ceiling was 145.104 ms, and the seven-worker median was 6.75% higher than Borer's. Both cohorts used original files, warm input pages, fresh local ext4 stores and offline durable export. All lanes recovered 6, 65 or 1,989 verified function starts, according to the input. The one- and eight-core summary SHA-256 values are `f0c681ab8da27d854e0f02d05a3c5322b5df76020b26bc65e32011c9ad3ab84b` and `3bef82ea1bebe9093edc466b7b877c0d6a9757ac85b731d2bab97a9e7cf46fc0`. The build and qualification evidence archive SHA-256 is `0f4dcfe410a115f572871cad83bbd8de31526361b6576c54e6bc205882c9bb5d`.

### Overlap grouped publication and worker dispatch

A scratch build assigned durable publication to a bounded publisher so the main loop could continue to receive worker completions and refill claims. Twelve position-balanced triplets used the same eight physical cores for the seven-worker integrated build, seven-worker publisher and automatic-threaded stock Borer.

| MobileSafariSettings | Median wall | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: |
| Cuts Anything integrated | 618.272 ms | 1.871 s | 53,098 KiB |
| Cuts Anything publisher prototype | 588.373 ms | 1.888 s | 56,970 KiB |
| Borer | 584.299 ms | 3.463 s | 152,444 KiB |

The publisher won 10 of 12 against the integrated build and 3 of 12 against Borer. Its median paired difference against Borer was 13.652 ms slower. The sweep phase fell from 546 to 519.5 ms and the final export phase took 14 ms on both Cuts Anything lanes. All timed runs preserved the verified 1,989 starts and their own exact text output. The publisher produced the same 4,138 rows as the integrated build. Detached CLI and MCP reproduced the archive and pins. The matched 4× ceiling was 146.075 ms, with zero qualifying pairs.

In a separate cancellation probe, a callback stopped a fresh run with 388 durable published rows. A subsequent call published the remaining 3,750 and exact detached replay verified all 4,138. Source review identified a progress reporting race if a scan sees a publisher's result link before its directory sync. The timed prototype remains isolated while acknowledgement handling is verified. The tested prototype patch SHA-256 is `d61207854dd10d3c26833826d8ae39276c662c39ac86ab9a036114e59caa86d0`. The timing summary SHA-256 is `660c0cab3ec1e45d6d5b615df552573e837cd766e6625b530caca761525df1b2`.

#### Integrated bounded publisher

The final publisher preserves local claim ownership through directory sync, masks unacknowledged local results from interim progress and syncs newly observed foreign results before reporting them. At most two submitted groups wait for acknowledgement. One-worker, small, resumed and explicitly candidate-bounded runs use the existing scheduling path. The exact build combines the publisher with the owned-column source below. It matches the 321 runtime build inputs of commit `4102a33e66db`.

| MobileSafariSettings, eight physical cores | Median wall | Median CPU | Median peak RSS | Sweep phase |
| --- | ---: | ---: | ---: | ---: |
| Cuts Anything buffers only, seven workers | 628.442 ms | 1.886 s | 54,062 KiB | 560.5 ms |
| Cuts Anything integrated publisher, seven workers | 603.751 ms | 1.921 s | 56,812 KiB | 533.5 ms |
| Stock Borer, automatic workers | 573.237 ms | 3.497 s | 149,794 KiB | |

The integrated publisher won 10 of 12 against the buffers-only build and 4 of 12 against Borer. Its median paired difference was 33.957 ms faster than the Cuts Anything control and 29.827 ms slower than Borer. The matched 4× ceiling was 143.309 ms and zero pairs reached it. Each round used the same eight WSL2 physical cores and a fresh store. All lanes recovered all 1,989 verified starts. Cuts Anything retained the exact 4,138 rows, graph and semantic pins and per-row status.

All 1,666 release tests passed, with 20 ignored. The same-source release replayed all 4,138 rows after a blocked publication barrier, an injected result file sync failure and an injected result directory sync failure. The foreign observer test covered a separate writer's staged link and the progress barrier. The exact final binary also reproduced all 230 smaller iOS rows and their detached MCP pins, and the macOS ARM64, Windows AMD64 and PS2 MIPS archives after detachment. The eight-core timing, release fault and test-log SHA-256 values are `4f6ecbbc2d5f9baf6602c99fe0b6611b0cc0d997f7a16bba5fb4dea6453af6fc`, `3f97f5ea7339c5494b88729c44040a63b569e9fb71705034c4c8d5296b815563` and `11ae9804b091d911311d70e9e3f7ef3caf8462e766ec340aec91681b94c3d9ec`. The final CLI and MCP SHA-256 values are `73490e9372204a20450f7974dbe5e15cae50c6a334c31f037ec7335360fd2a0e` and `9bd612d357f9a95f9dbcd2b6d4961e49cc30b1154179d05399114c27e115ed5e`.

The same binaries ran a separate one-core gate on CPU 26. The publisher build finished CloudBookmarksAccountsNotifier in 43.089 ms versus 42.605 ms for the buffers-only build and 21.237 ms for Borer. MobileSafariSettings finished in 1.744 s versus 1.750 s and 3.417 s. It won all nine large peer pairs. SafariUsageBundle took 104.145 ms versus 97.802 ms and 106.192 ms. A 15-round repeat with a different balanced order measured 115.609 ms versus 98.031 ms and 103.941 ms for that fixture, with the publisher winning three of 15 against the buffers-only build and six of 15 against Borer. The repeat establishes a one-core regression despite the eight-core gain. The two one-core summary SHA-256 values are `fd4748ad9446347ece9a913152f71ef62e3836f4c3930d388880b2ff9d10e42a` and `b1dd260ab5d2a452a455b68be5911807c87afebcdf2a8861c969587e10120412`.

The repair sends an owned publication group only when a background publisher needs it. The serial path drains ready rows directly and records acknowledgements without a receipt array. If serial staging fails, any selected claims that remain are released before worker teardown. The asynchronous path still collects the group before starting a publisher, preserving claim release if startup fails.

| Repaired publisher on one core | Buffers-only wall | Repaired wall | Borer wall | Repaired wins vs buffers only | Repaired wins vs Borer | Repaired CPU | Repaired peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier | 42.264 ms | 44.053 ms | 23.167 ms | 6 / 15 | 0 / 15 | 19.152 ms | 19,216 KiB |
| SafariUsageBundle | 99.163 ms | 99.465 ms | 104.009 ms | 8 / 15 | 11 / 15 | 66.135 ms | 21,036 KiB |

All 30 rounds matched exact archives and verified starts. The repaired build `dffd82344769` reduced the SafariUsageBundle paired median by 0.587 ms against the buffers-only build and 5.449 ms against Borer. Its CloudBookmarksAccountsNotifier paired median was 0.628 ms slower than the buffers-only build. The 4× gate remained open. The receipt SHA-256 is `9dabd6e0d493fee64f375d864c9b2cff8fbafc4799b425d496fae608d3da6984` and the release fault receipt has SHA-256 `083f5c4f302d5d12a9c1c9f6632610db9dc194f7579242047a142aa56ff45947`. The package for the initial publisher comparison, one-core regression and snapshot experiment has archive SHA-256 `37b951c415f186849efc3c5f6c0666862393272b5dbb5375f9e104d67eb30ab7`.

| Repaired publisher confirmation | Buffers-only wall | Repaired wall | Borer wall | Repaired wins vs buffers only | Repaired wins vs Borer | Repaired CPU | Repaired peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| SafariUsageBundle, one core | 103.751 ms | 98.745 ms | 102.085 ms | 8 / 15 | 11 / 15 | 65.614 ms | 21,160 KiB |
| MobileSafariSettings, one core | 1.751 s | 1.798 s | 3.427 s | 2 / 9 | 9 / 9 | 1.638 s | 33,596 KiB |
| MobileSafariSettings, eight physical cores | 635.962 ms | 594.712 ms | 573.314 ms | 10 / 12 | 4 / 12 | 1.893 s | 56,862 KiB |

The one-core confirmation used CPU 26 and a different balanced order from the initial small and medium runs. SafariUsageBundle won 11 of 15 against Borer in both cohorts. MobileSafariSettings retained its one-core lead over Borer and took 2.72% longer than the buffers-only build. On eight physical cores the repaired seven-worker build improved its paired median against the seven-worker control by 58.45 ms. Borer used automatic workers. The fresh-store archives and 6, 65 and 1,989 verified starts remained exact. No matched pair reached 4×. The repaired one-core and eight-core confirmation summary SHA-256 values are `3e2b8f17973e979d9e5ac21df4d2d70ffd635f4d0fe71d78c4c6564739f65547` and `575b986b76023813722591804c69d248f29c23c8b36e5fd5b3fe07a2175d2b01`.

The tested source is integrated as `d4daadd85168`. All 321 tracked compile inputs match the frozen build. All 1,666 release tests passed, with 20 ignored. The same-source blocked barrier and both sync error probes preserved all detached large pins. The macOS ARM64, Windows AMD64 and PS2 MIPS archives again reproduced 3,254, 4,899 and 5,133 rows after both copies of the inputs were detached. The repaired evidence archive SHA-256 is `c7be0acf7221025d6dc3875f23e7f2ba91e07c9f087923ccb493530906b8b7af`.

### Allocation diagnostics

The owned-column prototype `3c6339669bc0` transfers the graph and pseudocode codec buffers to the batch writer on the first part of each column. It also transfers the encoded manifest buffer. The borrowed-register prototype looks up register roots without first allocating an owned string and preserves the original SSA variable interning order. Each prototype reproduced all 4,368 rows and pins. The owned-column preflight also matched 178 stable stored files by SHA-256. All 25 focused SSA tests passed for the borrowed-register prototype.

| Original input | Integrated CPU | Owned-column CPU | Borrowed-register CPU |
| --- | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier | 20.224 ms | 19.349 ms | 20.324 ms |
| SafariUsageBundle | 70.362 ms | 68.635 ms | 70.492 ms |
| MobileSafariSettings | 1.674 s | 1.654 s | 1.638 s |

The four-lane diagnostic used 12, 12 and eight position-balanced rounds on CPU 26. All four lanes experienced I/O pauses. At one inspection the host reported `/proc/pressure/io` full `avg10=25.52`. On SafariUsageBundle, the usually 100 ms lanes had individual samples from 0.64 to 2.18 seconds. The raw data includes every pair. Its wall times provide diagnostic evidence for the host stall and require a clean repeat for a ranked comparison. The source and artifacts remain in scratch. The detached preflight reports have SHA-256 `aa0f6c4af7d3ef70d88db44a2511ac9314523b79008c1f73143b5a2b042cd6cc` and `959f20b12ca11b06e2b477b729e373a83dba9b14c6da72aa6594a829cc179d6d`, respectively. The diagnostic summary SHA-256 is `4621de6aae03208e8913a38c9daaeb298cfdf012c14ebb178b5cd00463d27096`.

The owned-column variant passed formatting and all 1,661 release tests, with 20 ignored. Fresh and detached CLI runs on the macOS ARM64, Windows AMD64 and PS2 MIPS controls reproduced the same archives, with 3,254, 4,899 and 5,133 rows. The private-store, publisher and allocation evidence archive SHA-256 is `65519f875546e0220d60275fc28b3233ad5e0f0e41cc67674c9ffd6b210a160a`.

#### Matched repeat with streaming graph verification

Ten rounds per input repeated the comparison with an additional scratch build that checks the compact graph reader's output one instruction at a time. The existing wire format and all graph fields remain checked. Fifteen focused codec tests passed, and the scratch build reproduced the exact stored files, all detached result pins and 245 selected graphs across the three iOS inputs. All five lanes ran on CPU 26 with fresh ext4 stores and warmed originals under the artifact-only gate. Every lane appeared twice in each trial position and before its peer in five rounds. The highest sampled full I/O pressure `avg10` was 1.41.

| Original input | Integrated control | Owned columns | Borrowed registers | Streaming graph check | Borer | Owned wins vs control | Owned wins vs Borer |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier | 49.049 ms | 42.278 ms | 45.851 ms | 44.225 ms | 27.180 ms | 9 / 10 | 0 / 10 |
| SafariUsageBundle | 105.232 ms | 100.790 ms | 103.830 ms | 104.169 ms | 110.557 ms | 7 / 10 | 7 / 10 |
| MobileSafariSettings | 1.800 s | 1.759 s | 1.752 s | 1.770 s | 3.390 s | 8 / 10 | 10 / 10 |

The owned-column CPU medians were 19.341 ms, 66.475 ms and 1.604 s, compared with 20.551 ms, 67.963 ms and 1.633 s for the control. Owned-column peak RSS was 19,278, 20,992 and 33,564 KiB, up 392, 184 and 418 KiB. The borrowed-register build won nine large pairs against the control. The streaming graph build won six. All Cuts Anything lanes reproduced all 4,368 rows and their pins, and all five lanes recovered all 6, 65 and 1,989 verified starts. Zero pairs reached the matched 4× ceilings of 6.795 ms, 27.639 ms and 847.434 ms.

The owned-column source is integrated as `e7be5cbddf10`, byte-checked against frozen build `3c6339669bc0`. The borrowed-register and streaming graph builds are isolated. The matched summary is SHA-256 `cef234ad642fdb979bdfba4f218aee6cd966dda382ade853e41d5793e2e9a787`. The streaming graph preflight has SHA-256 `b42e084397e3277f83cc587f7da55566c2ac46c20abcb80fb2e4657dd75c5315`. The integrated buffer-reuse evidence archive has SHA-256 `69d808b4f7daab4c91214872fdf2022467327c99d41dc65808cc7d11b7f62cd8`.

### Carry the verified image and plan

An isolated same-binary comparison carried the SHA-256-verified first image and sealed plan from preparation into the supervised worker pool. Existing and concurrent plans still use the ordinary reader. Both lanes independently validated the sealed address chunks. The preflight exercised concurrent exports and corruption of a candidate inventory left by an earlier process. It reproduced the exact 36 and 194 rows and all 230 detached pins.

| Original input | Ordinary wall | Carried image wall | Carried image wins | Ordinary → carried CPU | Ordinary → carried peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier | 43.688 ms | 43.788 ms | 6 / 12 | 19.751 → 19.590 ms | 19,452 → 19,136 KiB |
| SafariUsageBundle | 102.083 ms | 102.042 ms | 6 / 12 | 67.256 → 66.632 ms | 21,112 → 20,828 KiB |

The 12 balanced pairs per input used CPU 26, the same pinned executable `4eb34e56581d` and fresh stores. The measurement found a small drop in CPU and peak RSS with an even wall-time split. The variant remains isolated. The timing and qualification SHA-256 values are `d285eacc6dd3b6b4aba3f1060627cdd3060a6588d7b46368795fc5115dbbd912` and `453813c9c7551cffa0b1483ee8f391707b9a89789ca0474bac02c3ff7bb9fdef`.

## CPU budget for the fourfold target

At the matched eight-core 143.61 ms ceiling, total CPU can be at most 1.149 seconds. The grouped build used 1.915 CPU seconds, so it would need to remove at least 0.766 CPU seconds even with full core occupancy and zero I/O latency. A separate diagnostic reanalyzed exact original bytes and reproduced every pinned graph. On one warm core, all 2,149 MobileSafariSettings stubs took 53.348 ms of graph and rendering CPU. The 1,989 text functions took 835.074 ms. A route that eliminated the measured stub compute entirely would cover under 7% of the required CPU reduction. The probe excludes disk publication and is separate from the ranked whole-binary runs.

The new ordered export cohort still allows at most 1.148 CPU seconds at 4×. The measured 1.761 CPU seconds exceed that budget by 0.614 seconds even before serial and I/O constraints. An isolated same-snapshot callee cache lowered misses from 4,227 to 2,381 and measured summary CPU from 48.420 ms to 36.681 ms while preserving the exact full archive. The counter probe used four logical CPUs on two physical cores. It measures a specific phase of one untimed qualification and accounts for about 12 ms of compute. The report SHA-256 is `c4ec6c9e4d7a49a8c0014ff171d6d22fa4f9cd06da65969701ca498de29f9472`.

The integrated seven-worker run leaves at most 1.161 CPU seconds at the current 4× ceiling. It consumed 1.877 CPU seconds. In a separate full-input hardware cycle sample of the exact binary, allocator routines and `memmove` accounted for 36.8% of sampled user cycles. The sampled export reproduced the exact 4,138-row TSV. An instrumented warm single-thread probe reproduced all 1,989 ordinary function graphs and kept its semantic document digest stable with timing active or disabled. It measured 115.6 ms of initial simplification, 66.7 ms of resimplification after PAC or atomic changes, 61.2 ms collecting SSA variables and 61.8 ms renaming SSA values. The stage timings exclude publication. The phase probe report SHA-256 is `e1e8b7331336513be4f9be111b6a3d57d682bdb710b90ca0355267f158ee5a95`.

A small-input diagnostic sampled user cycles over 16 exact CloudBookmarksAccountsNotifier exports from the owned-column binary. The filtered trace contained 124 process samples. The stack for writing the optional snapshot verification record accounted for 9.3% of sampled cycles, including its reread and page sampling. The 70,560-byte source has only 18 pages, compared with up to 32 pages probed by a verification record. This gives a concrete reason to measure a full sequential SHA-256 check on small snapshots against the sampled cache path.

A scratch build tried a full SHA-256 on every open for snapshots at or below 131,072 bytes, omitting the optional verification record and backdating on these files. The preflight preserved snapshot file sync, rename, readonly permissions and parent sync, reopened all 230 pins offline and rejected same-size corruption after timestamps were restored. The 131,073-byte control kept the existing record.

| Original input | Buffers-only wall | Full small snapshot hash wall | Borer wall | Prototype wins vs Cuts Anything | Prototype CPU | Prototype peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier | 43.362 ms | 42.270 ms | 20.424 ms | 9 / 15 | 19.525 ms | 19,404 KiB |
| SafariUsageBundle | 100.714 ms | 105.312 ms | 104.809 ms | 7 / 15 | 66.932 ms | 21,184 KiB |

The paired wall differences were 0.896 ms faster and 0.131 ms slower, respectively, against the buffers-only build. CPU increased slightly in both cases. The scratch variant remains isolated. The trial used CPU 26 and 15 fresh-store triples per unmodified original, preserving 6 and 65 verified starts and the exact pseudocode archive. The qualification and timing SHA-256 values are `0085364b3a80c2ed9bc3306fcd49ee6d8a74d223366a0ed0d73a9d8046d820d5` and `6afa35ff88f2527eb90e6865973bad365e1d2a18362b83d94f7f3ec6269d193e`.

## Batch pack compression

An isolated build `aa8b4a70d9e9` exposed deflate levels 6, 3 and 1 through a benchmark-only setting. All levels decoded to the same raw columns, with identical logical artifact pins. Using level 6 produced the stock pack bytes. Each level independently reproduced 36, 194 and 4,138 exact pseudocode rows and their detached pins through the stock CLI and MCP. The qualification receipt SHA-256 is `0a9ebc12177a3b36361f72b0228d9646d1a14c96f0f5d470602dae765a9050c7`.

| MobileSafariSettings, eight physical cores | Median wall | Median CPU | Peak RSS | Median pack bytes | Wins vs Borer |
| --- | ---: | ---: | ---: | ---: | ---: |
| Deflate level 6, seven workers | 606.685 ms | 1.941 s | 56,926 KiB | 2,797,540 | 1 / 12 |
| Deflate level 3, seven workers | 585.444 ms | 1.927 s | 56,972 KiB | 2,993,915 | 3 / 12 |
| Deflate level 1, seven workers | 573.123 ms | 1.900 s | 57,260 KiB | 3,987,572 | 7 / 12 |
| Stock Borer, automatic workers | 576.307 ms | 3.521 s | 147,230 KiB | | |

Twelve position-balanced rounds ran on CPUs 0, 2, 4, 6, 8, 10, 12 and 14 with warm inputs, fresh stores and the independently verified 1,989 starts. The level 1 build won 11 of 12 against level 6 and had a 42.613 ms paired median gain. Against Borer, the paired median lead was 6.223 ms. Its packs grew by 42.5%, about 1.19 MB. Level 3 grew by 7.0% and beat level 6 in nine pairs. All 48 runs matched their exact archived output. Zero pairs reached 4×. The timing summary SHA-256 is `72aee011d8919786b6032f65a67e142667e0cc2a680bc8e711c3433ae45fb186`.

## Skip cache lookups in a private draft

A scratch build `ed511ad36e7f` layered the prior private Linux store on the repaired publisher source. An alternate lane skipped graph and semantic lookup and shadow-file checks only while holding the process's private draft capability, with both artifact directories absent and a plan of strictly increasing addresses. Its standard lane used the same executable with the existing checks. In the traced CloudBookmarksAccountsNotifier run both lanes used the private installation path and emitted exact TSV bytes. Function path probes fell from 252 to zero.

| Original input, one core | Integrated wall | Private with lookup | Private without lookup | Borer wall | Without lookup wins vs lookup | Without lookup wins vs Borer |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier | 45.565 ms | 34.820 ms | 33.095 ms | 21.893 ms | 10 / 16 | 2 / 16 |
| SafariUsageBundle | 101.486 ms | 83.463 ms | 82.501 ms | 104.130 ms | 8 / 16 | 14 / 16 |

Sixteen balanced rounds per original used CPU 26 and the same verified input and archive gate. CloudBookmarksAccountsNotifier's paired median improved by 2.096 ms against the private control. On SafariUsageBundle the paired median was 1.287 ms slower than the private control. Without lookup, CPU and peak RSS medians were 18.258 ms and 19,978 KiB on CloudBookmarksAccountsNotifier, and 64.542 ms and 21,600 KiB on SafariUsageBundle. The authoritative stored files and all 230 detached pins matched. The private path remains isolated because it publishes the draft all at once and a process killed earlier must restart that attempt. The preliminary and timing report SHA-256 values are `d7ec62661cd5680c8c9e45797a1367f37c51c086c7ee78c07b525686624611ba` and `63a068e460d54aa459b1bb750ff287f38ee2f6941cd977885cf4e1e70d9c0dec`.

### Sealed single-file replay proof

A separate experiment indexed the actual saved native records in a capsule and regenerated the TSV directly from its verified graph and semantic pins. The CloudBookmarksAccountsNotifier capsule stored six authoritative records in 95,960 bytes and reproduced all 36 rows. The SafariUsageBundle capsule stored 12 records in 218,783 bytes and reproduced all 194 rows. Neither capsule embeds the TSV. Detached replay mounted only the capsule. Native graph, plan, status and semantic decoders and the exact TSV hash verified both outputs.

The release fault gate rejected altered capsule or member digests, left both public names absent after an injected capsule file sync error, preserved an incumbent TSV, and allowed one seal to win in a race. The capsule completed file and parent sync before publishing the separate TSV. Qualification began with already saved native records, and the scope measured replay and publication correctness. The cold producer and regular MCP integration remain experimental. The release proof SHA-256 is `bdf0db4fc7fde488761ffe511953004f864d4e00580d3f9aecd79f6c1e2dee5d`.

## Overlap private preparation with ordered publication

For fresh, batched native exports large enough to use the background publisher, one thread prepares the next group's private files and makes its packs durable while the publication thread links the preceding group's results. A waiting group can share a results-directory barrier with the group ahead of it if both are ready. Progress, archive receipts and claim release still follow the durable results barrier. Failed private writeback recreates the affected stages. A failed link preserves the published prefix and restages only the remaining suffix. The trace observed early preparation in 17 of 32 adjacent groups, up from zero, with the same 33 pack and 33 result barriers during that run.

| MobileSafariSettings, eight physical cores | Median wall | Median CPU | Peak RSS | Median pack bytes | Wins vs Borer |
| --- | ---: | ---: | ---: | ---: | ---: |
| Repaired Cuts Anything control | 617.198 ms | 1.955 s | 56,538 KiB | 2,796,354 | 1 / 10 |
| Faster compression in background publisher | 559.632 ms | 1.880 s | 55,946 KiB | 3,987,376 | 8 / 10 |
| Static ARM64 SSA register slots | 604.831 ms | 1.903 s | 56,022 KiB | 2,799,986 | 2 / 10 |
| Overlapping preparation and publication | 536.877 ms | 1.970 s | 56,252 KiB | 2,798,510 | 9 / 10 |
| Stock Borer | 587.720 ms | 3.544 s | 148,962 KiB | | |

Each of the ten rounds used the same eight physical cores, warmed originals, fresh ext4 stores and isolated networking. Every lane occupied every position twice and preceded each peer five times. All 50 exports recovered the 1,989 independently verified starts. Each Cuts Anything lane reproduced all 4,138 exact rows and logical graph and semantic pins. Borer reproduced its 3,663 bodies. The highest sampled full I/O pressure avg10 was 5.91. All samples are retained. Cuts Anything used seven analysis workers and Borer used its default scheduling.

The overlapping build won nine of ten against the Cuts Anything control, with an 85.929 ms median paired gain. It beat the fast-compression build in eight pairs and added 0.077% pack bytes compared with the control. Its paired lead over Borer was 46.644 ms. The 4× ceiling was 146.930 ms and no pair reached it. Even with full occupancy of eight cores, the measured 1.970 CPU seconds must shrink by at least 0.795 seconds to fit that ceiling before any I/O or serialization cost.

The same-source CLI and MCP replayed every iOS pin after the snapshot and original were detached, including blocked publication and injected result-file and result-directory sync failures on MobileSafariSettings. The exact frozen release also replayed 3,254 macOS ARM64 Mach-O rows, 4,899 Windows PE rows and 5,133 PS2 MIPS ELF rows with both copies of those inputs detached. The 1,667 release tests passed with 20 ignored. The filesystem durability checks ran under WSL2 ext4.

The frozen overlapping CLI and MCP SHA-256 values are `97d77d23f09d885ff35fb0ec1799f1e4eaa22e266c76cc0620a028a8e29cfd4e` and `36bf9a95e57cebb74112f900e893b4e28ece31571566e2a90183ade53b4499d0`. The timing and release fault receipt SHA-256 values are `e73b0dad53518409cf1418a6ae665bdd9a29d88b6b415e834340ab692531722c` and `aacfb0cefeaf69b95273bf7f2fbfe414cd4d6f65c48cc7b64c88745b5eff1297`. The adjacent-group trace report has SHA-256 `1130874dfc79a4566d2e643e40f95ae9c6398a1296918c47265beb5dcd03fd56`.

### One-core confirmation

The exact frozen builds also ran 12 position- and pair-balanced trials per original under the artifact-only wait4 gate. These runs pinned CPU 26 and used fresh ext4 stores with warmed inputs. Every run covered the same verified starts and reproduced its archived output. Separate preflight runs verified the full 36, 194 and 4,138 stored pins through detached CLI and MCP replay.

| Original input | Repaired wall | Overlapping build wall | Borer wall | Wins vs Borer | Overlapping build CPU | Peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier | 43.713 ms | 43.463 ms | 25.257 ms | 0 / 12 | 19.300 ms | 18,924 KiB |
| SafariUsageBundle | 99.001 ms | 101.627 ms | 104.502 ms | 8 / 12 | 65.100 ms | 20,698 KiB |
| MobileSafariSettings | 1.739 s | 1.732 s | 3.329 s | 12 / 12 | 1.569 s | 33,318 KiB |

The code change won six of 12 against the control on each fixture. It had median paired differences of 0.943 ms slower, 1.139 ms faster and 1.685 ms faster, respectively. No 4× pairs passed. The one-core report is SHA-256 `deb03c819ca34160d916119f26cc02c7184b1dce96f59afeed88823ac67ef4f0`.

The source is integrated as `5639c6041649`. All 448 tracked compile, integration test and fuzz inputs checked against the frozen source matched byte for byte. Current native profiles are eligible for overlap. Direct library callers reusing historical v53, v62 or v63 plans publish serially and could lose the prior background scheduling gain. Real fault and performance measurements ran under WSL2 ext4. The corrected cross-format proof has SHA-256 `3bab92a39014ea8754c3a8450a783f74153ee5624159bddb99907ed0326e6b3a`.

## Cold capsule production

The direct cold prototype analyzed each original through the verified native export path under an exclusively owned draft. It deferred the private draft's 20 or 32 explicit durability barriers and produced a single verified, self-contained capsule. It synced the capsule and its parent before publishing the separate TSV. Both capsules matched the independently decoded conversion byte for byte. A capsule-only reader reproduced each TSV, and the error, collision, resource-cap and concurrent publication checks passed.

| Original input, one core | Repaired Cuts Anything | Cold capsule | Borer | Capsule CPU | Capsule peak RSS | Capsule wins vs Borer |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier | 44.171 ms | 30.754 ms | 22.383 ms | 19.186 ms | 13,700 KiB | 0 / 15 |
| SafariUsageBundle | 105.580 ms | 80.707 ms | 105.658 ms | 65.862 ms | 15,300 KiB | 13 / 15 |

Each input used 15 matched triples on CPU 26. The capsule won all 15 CloudBookmarksAccountsNotifier rounds and 13 SafariUsageBundle rounds against the repaired build. It preserved all 6 and 65 independently verified starts and all 36 and 194 original rows. The median 4× wall ceilings were 5.596 ms and 26.414 ms, below the prototype's CPU medians on one assigned core. Zero pairs reached 4×. The prototype uses a separate executable and storage format. Normal CLI and MCP integration, reuse of partially completed jobs, and further performance work remain open. The cold fault and SafariUsageBundle timing receipts have SHA-256 `4dab44a7b00bd94fdebe6b1bce3f8269a966dc492a8c04040a949659cfc22d3a` and `d728671244b88f481d73a3c846786df543fce1585f1c2e0b2960f9d30f6c485c`.

The consolidated cold capsule timing report has SHA-256 1e2e9fecc9a8dcd4c111c9ccdb935efe76fb37abe61e74ce997b1d51239bc3a1.

## Simplifier work reuse

An isolated build reused simplifier working buffers and removed redundant value-numbering map lookups while keeping rewrite order and work-limit charges. Its 33 focused tests passed. It reproduced all 4,368 iOS rows, all physical packs and all detached pins against the overlapping publication build.

| MobileSafariSettings | Overlapping build wall | Simplifier wall | Borer wall | Overlapping build CPU | Simplifier CPU | Simplifier wall wins vs overlap |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| One core, eight pairs | 1.738 s | 1.711 s | | 1.580 s | 1.536 s | 7 / 8 |
| Eight cores, 12 triples | 517.104 ms | 527.393 ms | 571.470 ms | 1.950 s | 1.908 s | 6 / 12 |

The eight-core repeat confirmed the overlapping build's Borer lead in all 12 matched rounds. The simplifier used less CPU in nine of those pairs against the overlapping build and had a 3.115 ms slower paired median wall time. Its eight-core median peak RSS was 57,150 KiB versus 56,444 KiB for the overlapping build and 145,672 KiB for Borer. The simplifier remains isolated pending a repeatable parallel latency gain. The gate, one-core and eight-core SHA-256 values are `34039515ac55ec8e4ad7f9b6667502a8a13f8a8fb4bbe5800ee3edcebc7c1c72`, `255957f09bc4465252f29299963040ae58da6f28dbb9ca089f6f8cc59d957271` and `9ea023438d4312aafd82594d18b99cd1d0ef302f84d4412c225bded8eff5be87`.

The eight-core initial cohort's median elapsed time after preparation through persistence fell from 551 ms to 472 ms with overlapping publication, while preparation stayed at 44 ms. A separate CPU 26 timing calibration ran the empty `true` command 21 times in the same sandbox. The inner wait4 median measured 1.962 ms, including process entry and the time wrapper. The outer sandbox-through-exit median was 32.362 ms. Rankings use the inner clock. The smallest cold capsule's 5.596 ms target allows roughly 3.6 ms above that measured empty-command reference. The calibration SHA-256 is `a3f8114f425b6f84e55d4b230f2fa865279dc7103ccdb0bc286a19cf0a714aa9`.

## Cold critical path and overlapping private writes

Five monotonic syscall traces of the original CloudBookmarksAccountsNotifier on CPU 26 reproduced the exact 36-row archive under the committed build. They measured 30.256 ms median elapsed time with at least one sync call in progress. These are diagnostic traces with tracer overhead. The separately timed cohorts use wait4 without a tracer.

| Durable stage | Median union of sync time |
| --- | ---: |
| Snapshot file and object directory | 2.761 ms + 2.188 ms |
| Plan files and plan directories | 4.561 ms + 4.110 ms |
| Pack and result private files, then public directories | 4.804 ms + 8.654 ms |
| Export file and export parent | 2.487 ms + 2.229 ms |

Each row reports the medians of the two named components. The trace already observed pack and result private-file syncs overlap. The ordered dependent publication stages explain why shaving only analysis or archive rendering cannot close the small-input gap on this filesystem. The trace receipt SHA-256 is `72174f100a58ceb86eb7105ec3c88cfa764640960f4cc904c527cc6b96e0f472`.

### Private snapshot discovery and early native TSV sync

The snapshot prototype takes a SHA-256-identified private copy of a small native Mach-O and starts discovery while its file sync runs. It still checks the published snapshot, digest, discovery limits and actual profile. The regular verified resolver covers unsupported inputs, preexisting plans and failed speculation. The private trace opened the hashed staging file three times before rename, where its same-executable control did not read the private copy. Injected snapshot file EIO cleaned the stage and left snapshot, plan and export names absent. The single-candidate control kept the exact bounded partial record.

The early TSV prototype writes all remaining contiguous rows to the private export file and overlaps its fsync with final native publication. Publication of the TSV name still follows durable native results and the standard plan, result and pack checks. Real early-TSV and result-directory sync failures recovered through canonical export. Blocking the result barrier left exact staged TSV bytes private. Killing the process there exposed no TSV, and ordinary restart recovered all 36 rows. Thirty-four focused tests passed, with one ignored.

| Original iOS input, one core | Committed build | Prefetch off | Prefetch on | Early TSV | Stock Borer |
| --- | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier | 41.853 ms | 41.195 ms | 41.812 ms | 40.242 ms | 26.765 ms |
| SafariUsageBundle | 106.128 ms | 98.758 ms | 100.744 ms | 96.607 ms | 102.536 ms |

Ten position- and pair-balanced rounds per fixture ran on CPU 26 with warm originals, fresh ext4 stores and the independent start gate. All exports matched their exact reference. Prefetch won six of ten small pairs and four of ten medium pairs against the same executable with prefetch disabled. Its median was slower on both. Early TSV took seven of ten against the committed build on both, cutting median final export time from 4 ms to 2 ms. Against Borer it won zero small and five medium pairs. Every candidate reproduced 4,368 iOS archive rows and their detached pins. The snapshot fault, snapshot parity, early TSV qualification and five-lane ranking receipts have SHA-256 `89e2c10ff7e8a9ff28689d7d16483db49c829822870e8eab0b83a88035fcbb57`, `5c611891163440fd46f4972d47622af0dfd40fc726c28ebfd492421091049aa7`, `a08e46d34d1dcff5a5e3c3ad1f0049bbef44faa1e92a769c0954bc08e00ccafd` and `888338a8b1092d8eccc043a37da430d0300d7901bfe7c66da3c9242bbeaebff1`.

### Overlapping cold capsule publication

The standalone capsule now syncs the private TSV alongside the private capsule, then publishes their names in the original order. The capsule file and parent are durable before the TSV link. Capsule and TSV digests matched the sequential implementation. Faults in either data sync, the capsule directory sync and both name collisions were exercised. Separate output parents and concurrent seals passed. A capsule-only reader verified all 230 rows.

| Original iOS input, CPU 26 | Sequential capsule | Overlap capsule | Borer | Overlap wins vs sequential | Overlap wins vs Borer |
| --- | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier | 30.752 ms | 28.865 ms | 20.531 ms | 12 / 15 | 2 / 15 |
| SafariUsageBundle | 81.647 ms | 80.870 ms | 101.374 ms | 9 / 15 | 15 / 15 |

On the smaller input, the paired median gain was 3.035 ms, and median elapsed time in the two final commits fell from 9.917 ms to 7.702 ms. Median measured private-file sync overlap was 2.496 ms. The new lanes used median CPU of 18.829 ms and 66.008 ms and peak RSS of 13,648 and 15,236 KiB, respectively. The cold capsule and ordinary store have different physical formats and readers. None of the paired runs reached 4×. The publication proof and timing SHA-256 values are `56328afc0ff9100636700bcabedb6d4e465ac65bf03db6be7300a3e3e83155a1` and `f73c265b560b4b0706c3599d6dae1159485f9706edb67627254e9d81ec07ba87`.

### ARM64 callee register analysis

The isolated callee build replaces per-function alias allocations with a fixed ARM64 bitset and skips the register scan when the existing direct local-call filter finds no callees. Twenty-nine focused tests passed, including a differential alias check. All 4,368 iOS rows, equivalent durable files and offline pins matched the committed build.

| MobileSafariSettings cohort | Committed wall | Callee wall | Borer wall | Committed CPU | Callee CPU | Callee wall wins vs committed |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| CPU 26, eight pairs | 1.732 s | 1.723 s | | 1.574 s | 1.532 s | 6 / 8 |
| Eight physical cores, 12 triples | 518.551 ms | 521.939 ms | 563.271 ms | 2.003 s | 1.930 s | 7 / 12 |

On eight cores the paired median CPU gain was 57.190 ms and the paired median wall gain was 0.325 ms. Its wall median was 3.388 ms higher than the committed build. The candidate won 11 of 12 against Borer and the committed build won 12 of 12. It remains isolated pending a repeatable parallel wall gain. The qualification, one-core and eight-core receipts have SHA-256 `4ad8850762d4ff9a14584100ea0093a37db92258943e7fa37dc66f3dc57e0d53`, `d58c81ebd2c47b8083c0a201a4e474158667034e1b277bf3edc4a866d2e8cb2e` and `78b45646fa147f6793a0004eacf2b5883829cc84c95ff705de12dd0de58a963c`.

### Early TSV confirmation

The same exact stage-and-sync build ran 12 balanced triples per iOS original with CPU 26 pinned. A separate 12-round large cohort used eight physical cores and seven Cuts Anything analysis workers. Both used the precise wait4 timer, matched reference starts, warmed originals, fresh ext4 stores and durable exits. The one-core runs used artifact-only capture. The eight-core harness also synced Borer diagnostic files through its standard native capture wrapper. All trials are retained. The highest sampled full I/O pressure avg10 was 0.79 on small, 1.01 on medium and 15.19 during the large one-core cohort.

| Original iOS input | Committed wall | Early TSV wall | Borer wall | Early TSV wins vs committed | Early TSV wins vs Borer | Early TSV CPU | Peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier, one core | 45.155 ms | 43.991 ms | 23.622 ms | 5 / 12 | 0 / 12 | 19.746 ms | 19,028 KiB |
| SafariUsageBundle, one core | 115.257 ms | 100.297 ms | 102.733 ms | 10 / 12 | 10 / 12 | 65.975 ms | 20,680 KiB |
| MobileSafariSettings, one core | 1.744 s | 1.742 s | 3.352 s | 8 / 12 | 12 / 12 | 1.580 s | 33,248 KiB |
| MobileSafariSettings, eight cores | 505.667 ms | 514.056 ms | 571.799 ms | 8 / 12 | 12 / 12 | 1.939 s | 56,904 KiB |

The paired median on SafariUsageBundle improved by 10.508 ms against the committed build and 2.247 ms against Borer. CloudBookmarksAccountsNotifier's median fell 1.164 ms against the committed build, while the paired median was 1.323 ms slower. On eight cores the early TSV build had a higher absolute median than the committed build and a 7.512 ms paired median gain. Both won every pair against Borer. The one-core and eight-core summary SHA-256 values are `ad8b8e4149f7c7fe4a01bc52a419c5500955db39528d4b40d7b19cd5d7c98364` and `3ccd01e9ce738cdd76b2bc4d0230270989f1315070cd55db47fb5ca9eed1732c`.

The early TSV source is integrated as `e47c608fc7b8`. All 448 tracked build, test and fuzz inputs matched the frozen source byte for byte. The full release suite ran 44 targets with 1,667 passing, 20 ignored, three filtered by the existing suite and zero failed. With one and seven workers, detached CLI and MCP replay reproduced the macOS ARM64 Mach-O, Windows x86-64 PE and PS2 MIPS ELF controls at 3,254, 4,899 and 5,133 rows. Both original and snapshot were absent during replay, with zero new publications. The full test, cross-format and source identity receipts have SHA-256 `6d06a3d70617a4f94d20cdd39f55be0dc2576a59953ec522dd71775e027a7174`, `312cb5b92c37343244437296eeba8e26c28286e7407fa4d68b3546cc3a838278` and `568eb79844810192cf93487eea6d15ed883ded8c396b5126f21627aa16e00948`.

For the small capsule, subtracting each run's final publication and draft assembly measurements leaves a 19.768 ms residual median. Keeping the measured publication cost yields a roughly 13.3 ms pre-publication budget to match Borer's 20.531 ms. Hitting that budget would require about 6.4 ms of further savings before publication. An earlier 36-row diagnostic measured only 2.379 ms CPU for graph recovery and rendering combined. The two timings use different scopes. The next investigation measures CPU in the exact capsule's generic staging, verification and worker coordination path. The paired phase analysis SHA-256 is `65e891fb2409d8d6adbf13e0926c361fe7451a2cfa2834a00850cf49f78fd35c`.

## Memory-backed private draft

An isolated version of the cold capsule sends its unpublished native draft to a mode-0700 directory on the benchmark sandbox's private tmpfs. The default lane sends the same records from the same executable to ext4. The original inputs and final public outputs stay on ext4 for both lanes. The cold capsule and ordinary TSV still use separate ordered durable publication. The sandbox recorded its filesystem types before the cohort.

| Original iOS input, one core | Ext4 draft | Tmpfs draft | Stock Borer | Tmpfs wins vs ext4 | Tmpfs wins vs Borer | Tmpfs CPU | Tmpfs peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier | 27.933 ms | 20.754 ms | 19.893 ms | 13 / 15 | 6 / 15 | 12.632 ms | 13,740 KiB |
| SafariUsageBundle | 78.776 ms | 71.502 ms | 105.455 ms | 13 / 15 | 15 / 15 | 59.650 ms | 15,328 KiB |

Fifteen matched triples per original ran under the inner wait4 timer on CPU 26 with warmed inputs, fresh outputs and artifact-only capture. The paired gains against the ext4 draft were 6.477 ms and 7.134 ms. All 60 capsule productions matched the previously verified capsule and TSV SHA-256 values. Both staging modes replayed all 230 rows in independent capsule-only sandboxes, covering six and 65 verified starts. No pair reached 4×. The CloudBookmarksAccountsNotifier 4× ceiling was 4.973 ms, below its 7.296 ms median publication phase alone. This remains a separate capsule executable and storage format. The timing report SHA-256 is `b80d41ef32a237c412cdcb6d96979af007701e7472251a0b8043812acf08fbb3` and the exact capsule executable SHA-256 is `23aa502c94b94a45ae77f7f78db5c2c2346bfca7205ac1ab73fc7e9f3af13b5d`.

Process CPU clocks and nested thread CPU clocks in a separate diagnostic attributed the tiny draft's main improvement to snapshot import and sweep-plan preparation. Ordinary process resource records also captured user and system CPU. Sixty-four fresh runs held both output digests exact with instrumentation on and off. Eight detached replay gates passed.

| CPU phase | CloudBookmarks ext4 | CloudBookmarks tmpfs | SafariUsageBundle ext4 | SafariUsageBundle tmpfs |
| --- | ---: | ---: | ---: | ---: |
| Prepare including import and planning | 5.697 ms | 1.203 ms | 6.310 ms | 1.898 ms |
| Sweep | 9.552 ms | 9.061 ms | 58.159 ms | 60.001 ms |
| Assemble and clean up draft | 0.783 ms | 0.571 ms | 1.360 ms | 1.096 ms |
| Publish CPU | 0.662 ms | 0.638 ms | 1.043 ms | 1.211 ms |
| Total process CPU | 16.748 ms | 11.421 ms | 66.959 ms | 63.899 ms |

In the tiny tmpfs run, graph analysis used 1.067 ms CPU and semantic rendering used 2.990 ms. Graph staging and semantic staging used another 0.815 and 1.002 ms. The coordinator's 1.505 ms included 0.277 ms encoding result batches and 0.622 ms appending and finalizing packs. Capsule member encoding used 0.194 ms. These are nested CPU categories. Publication wall includes time blocked on sync. The phase diagnostic SHA-256 is `5ceb1e6b5c6321f21459d6a1a9ea1dae7d99d2a2086b486432412af0fff12866`.

### Reuse checks inside the exclusive draft

A second same-binary experiment skips graph and semantic reuse and loose-artifact shadow checks only when the runner holds the private draft root, its candidate addresses strictly increase, and loose and packed artifact directories are absent. The ordinary options retain all checks. In the traced small tmpfs run, path references under the per-function directory fell from 72 to zero. The native artifact digests and both public directory barriers matched. Injected final file sync failure left both public paths absent.

| Original iOS input, one core | Ext4 draft | Tmpfs with reuse checks | Tmpfs without them | Borer | Without checks wins vs tmpfs control | Without checks wins vs Borer |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier | 29.085 ms | 21.057 ms | 21.560 ms | 20.197 ms | 8 / 16 | 6 / 16 |
| SafariUsageBundle | 78.667 ms | 72.978 ms | 66.866 ms | 107.055 ms | 13 / 16 | 15 / 16 |

Sixteen position- and pair-balanced rounds per fixture used the same pinned executable for the three Cuts Anything lanes, with the original ext4 input and outputs. Without reuse checks, CPU and peak RSS medians were 11.703 ms and 13,728 KiB for CloudBookmarksAccountsNotifier, and 53.832 ms and 15,356 KiB for SafariUsageBundle. The matching tmpfs control used 12.543 and 59.519 ms CPU. The tiny sweep phase dropped from 8.317 to 7.412 ms, while final publication varied between lanes. The small paired wall delta was 0.167 ms slower. SafariUsageBundle improved its paired median by 7.319 ms against the tmpfs control and by 38.018 ms against Borer. Exact archives and independent detached reads passed in each mode. No 4× pair passed. The fault, preflight and timing SHA-256 values are `97c8e09013d6e1eb0207828c9d0fc97cfcceb4c9117da00b1410ae3c6d802a9d`, `3a20c02974b90fbd6c78c87dd2cadbab3a2bc46ddcb837ba176ce29aa5a8bbf8` and `c702285e66101b78b61196b40391c276a38af3f7a0337604c07f48012b3692c6`.

### Normal-reader compatibility proof

An explicit Rust scratch restoration command verifies the capsule and native member types before creating an exclusive disposable store. It copies the original typed native members byte for byte into the usual layout. It rejected an incumbent root, a dangling symlink, and a rehashed capsule envelope with corrupted native result bytes. The corrupt case failed before store creation.

The frozen standard CLI and MCP, with the capsule, original binary and restored snapshot outside their sandbox, replayed all 36 and 194 graph and semantic pins from the restored native members. The matching archives contain 35 complete and one partial row, and 189 complete and five partial rows. The CLI produced no new analysis rows. This proves the standard readers can consume the restored records. The scratch restore is an explicit throwaway operation. Atomic durable installation and automatic command routing are separate implementation work. The proof receipt SHA-256 is `2987065bf90e1c7d5a5cfb5c715408d43c671d70d3c7025cebb596bd64c53465`.

### Repeatable capsule win at the small input

The next exact capsule build keeps the tmpfs draft and exclusive no-reuse checks. Its bounded compact result encoder avoids writing JSON rows when the typed fields establish the same length limits. A separate switch uses file data sync for the two private output payloads. Both output directories still use full sync, and the native authority remains durable before the separate public TSV appears. A trace verified both private file data syncs and the two ordered directory barriers. The injected data-sync failure left both public names absent.

| Original iOS input and cohort, CPU 26 | Previous tmpfs capsule | Compact plus full file sync | Compact plus file data sync | Borer | File-data-sync wins vs Borer |
| --- | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier, first | 19.664 ms | 20.373 ms | 19.747 ms | 22.412 ms | 11 / 16 |
| CloudBookmarksAccountsNotifier, repeat | 19.925 ms | 19.766 ms | 20.021 ms | 22.537 ms | 11 / 16 |
| SafariUsageBundle | 68.162 ms | 65.701 ms | 65.551 ms | 102.443 ms | 16 / 16 |

Each round used the original input, artifact-only wait4 capture, fresh ext4 outputs, network isolation and the same assigned core. The balanced schedules used different seeds. Both output SHA-256 values matched the earlier, independently validated capsule and TSV for every qualifying capsule run. The existing detached reader verified all pins in both modes before ranking. Median process CPU and peak RSS for file data sync were 11.876 ms and 13,722 KiB on the first small cohort, 11.833 ms and 13,740 KiB on the repeat, and 54.455 ms and 15,336 KiB on SafariUsageBundle.

The capsule route won both small cohorts by median and paired count. Its previous executable was also competitive in the same later cohorts. Against compact results with full file sync, data-only sync had nine of 16 wins in the first small cohort and seven of 16 on the repeat, with paired medians of 0.199 ms faster and 0.677 ms slower. These cohorts establish a small-input lead for the measured capsule configuration. The earlier capsule runs in this report still lost, and each isolated change needs a repeatable paired gain before adoption. No pair reached 4×. This is still an isolated executable. The normal reads restored from capsule members passed separately, and the native durable cold install remains under test.

The exact compiled capsule SHA-256 is `b04386d6fb0013441b41856e92443ba47d788b8455462dc0570a501ad110b5eb`. The two timing receipt SHA-256 values are `eca0d94a8bcf56408adc945e443c3830852f75df56706670ff6f586e3f5baa76` and `82a8729f129b0a8cea1d57ee1710fa4cab0ff2260bc1ef6baf3104fa29a551a8`. The fault and output qualification receipt SHA-256 values are `86b893628d881d823f86a86eeb09b31d21c56b7410b0d43b483198e0231410d9` and `834544bb740ab4d5af82db1e2bd2f2c2ec3d662e6f60d5a317b1f355c25974fb`.

The typed compact result encoder was also tested separately in an unmodified-store build based on `e47c608`. All 139 compact result batches, all 4,368 iOS archive rows and detached pins matched. Twelve focused tests passed, including exact native names and bytes, legacy fallback and rejection of rows exceeding the JSON byte cap after escaping. The separate parity receipt SHA-256 is `c090ef23a150998352112aae0cfba44e6f05178e9abbb6c33bedd3b70b07355d`.

### Native private directory barrier experiment

A separate existing native-tree transaction synced original private file handles first. It then compared serial child-to-parent directory sync with a bounded joined directory worker group. Both modes waited for all private syncs before the no-replace native-root rename and its parent barrier. The TSV name still followed that barrier. The two modes reproduced every physical archive and detached pin for both originals, and reached the same eleven real fault and collision recovery outcomes.

| Original iOS input, one core | Serial private directories | Parallel private directories | Borer | Parallel wins vs serial |
| --- | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier | 34.189 ms | 32.831 ms | 20.961 ms | 8 / 15 |
| SafariUsageBundle | 83.336 ms | 84.975 ms | 108.833 ms | 5 / 15 |

Parallel directory sync had a 0.514 ms small paired median gain and a 1.852 ms medium paired median loss. Neither mode reached 4×. The current native cold prototype uses serial private directory sync for its first test. The directory timing and ordered fault proofs were obtained with the older native-tree transaction, separate from the tmpfs-authored prototype. Timing receipt SHA-256 is `cefa8f8e79125966e072fc6a81e42e006e278f66b671e6054993bc5cea6158b4`.

### Transfer to an ordinary durable native tree

A bounded Linux scratch command authored the small input in tmpfs, checked its fresh export through the existing producer tee, and copied each authoritative member through its original private ext4 writer. After joining the file syncs and completing the private directory barriers, it installed the native root with a no-replace rename. Its root parent barrier completed before the ordinary TSV link. Normal frozen CLI and MCP replay verified all 36 pins with the original and restored snapshot absent. Same- and split-parent outputs, a competing root and seven actual I/O faults were checked. When the public root was visible after a parent-sync failure, the test finished that barrier before detached recovery, with the TSV still absent.

| CloudBookmarksAccountsNotifier, 16 rounds on CPU 26 | Median wall | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: |
| Current Cuts Anything native CLI | 39.127 ms | 18.479 ms | 19,076 KiB |
| Tmpfs to durable native tree | 30.579 ms | 17.305 ms | 13,882 KiB |
| Tmpfs to capsule | 20.902 ms | 11.619 ms | 13,904 KiB |
| Stock Borer | 19.844 ms | 14.213 ms | 46,330 KiB |

The native prototype won 12 of 16 against the current Cuts Anything CLI and one of 16 against Borer. The capsule split 8–8 against Borer in this additional cohort. The highest sampled full I/O pressure avg10 was 0.82. The native median publication phase was 17.082 ms, including 4.937 ms for writing the ext4 private tree and 8.206 ms for its file syncs. The stages are independently summarized medians. Zero matched pairs reached 4×.

This first native-tree diagnostic only accepts an absent store and one publication group. It intentionally rejected the 194-row original. It copied the snapshot with default writable permissions, so a normal-store implementation must also retain the usual readonly snapshot mode. The scratch route preserves the capsule producer and the standard native reader, while automatic normal CLI selection remains open. The four-lane diagnostic and fault/parity proof SHA-256 values are `b5f658e28c45fce6846a99add48f092fcb0704b6266c17c510848689e39da376` and `903cec120ec0185d341c16ed3dcb06ee721540456e2d0a4337d8f3b5e30ce8a0`.

### Single durable capsule in the store directory

A separate capsule-store prototype writes one digest-named, readonly capsule into a private ext4 directory. It joins the file sync and private directory sync, installs the directory without replacing an incumbent, and syncs its parent before linking the public TSV. It preserves the exact capsule and TSV digests on both small and medium. From those checked capsule files, explicit restoration and then ordinary frozen CLI and MCP reproduced all 230 saved pins while the original and snapshot were detached. An injected private sync failure left both public names absent. Automatic normal CLI and MCP routing remains open.

| CloudBookmarksAccountsNotifier, CPU 26 | Current native CLI | Standalone capsule | Capsule in store root | Stock Borer | Store-root wins vs Borer |
| --- | ---: | ---: | ---: | ---: | ---: |
| First 16-round cohort | 42.830 ms | 21.268 ms | 22.256 ms | 20.186 ms | 5 / 16 |
| Repeat 16-round cohort | 41.768 ms | 20.953 ms | 23.839 ms | 21.292 ms | 6 / 16 |

The store-root prototype won 15 and 14 pairs against the current native CLI, respectively. It used median CPU of 12.131 and 12.666 ms and peak RSS of 13,762 and 13,742 KiB. Its median publication phases were 10.043 and 10.832 ms. The standalone capsule won seven and eleven pairs against Borer in these additional cohorts. No Borer pair reached 4×. The capsule-root binary SHA-256 is `0f81954a4902b9d88a2f7661e5fd24420d3488cf013b5b1717bf2b9b66d0e696`, the preflight is `39f431fab3fc295870a2062bb98ba975490c73393bf080a08f74c5121f53e17c`, and the matched summaries are `5538bbb5142a2b63efcec591f38b9685ee4d6aea803be25c31d0ad6f0f010ff6` and `471fa88954f1871055f4472c89ff9f90e5b19423da0513fc7ea446ac2c1cb840`.

A follow-up build of the multi-file native-tree diagnostic now makes its snapshot readonly through the original private ext4 writer before the data barrier. The same and split parent layouts, all 36 detached CLI and MCP pins and seven actual I/O failures passed. It has separate build identity and untimed evidence. The readonly qualification SHA-256 is `decf20cc2bf9267248d88a649bcfe12930b77ae785760fdd1298637b3e8f0b58`.

## Routing ordinary commands to a verified capsule store

The isolated routing build recognizes a fixed readonly authority file in a packed store. It checks the bounded capsule payload against its SHA-256 seal and verifies native graph, semantic and inventory records before creating an exclusive disposable native view outside the packed root. It rejects mixed roots and a corrupt authority. The lease lives for a CLI invocation or an MCP server process. Native writes and input-path imports directed at that packed root fail before materialization. The normal native store route remains available for unrelated or mutable work.

The ordinary CLI `sweep-export <binary-id>` can replay the exact completed plan. It verifies the ID and discovery limits, performs no new analysis, and requires an output outside the packed root. The experimental path-to-capsule producer is selected only by `CUTS_BENCH_AUTO_CAPSULE_STORE=1` for eligible inputs and a fresh store. It returns the normal CLI sweep JSON. The MCP store serves the same bounded persisted readers under their usual names, with one pinned lease across concurrent clients. Two HTTP clients simultaneously verified both ordinary responses and capsule-backed reads. Unapproved reads and mutations, path imports and malformed authority were rejected. Ordinary MCP import worked on a normal store.

The first routing binary `dc2e2a8561af` reproduced both exact output archives and all 230 iOS saved pins through the ordinary CLI and MCP commands. The original input and standalone snapshot were absent from the reopen sandbox. Both CLI and MCP rebuilt only their private view of the sealed authority. The production source remains separate from this prototype. The CLI/MCP qualification and extended protocol receipts are SHA-256 `029308033ab6bbe7ca8bf2bfe4bdf62175c5c33a20ccd2b969938d040e8e4ec1` and `b90f8cdf30a83624e5cc73c83986a21e396fd3268c6c9feb77d8838c2a340388`.

| Actual CLI entry point, one core | Frozen native CLI | Same-build ordinary | Opt-in packed | Stock Borer | Packed wins vs Borer |
| --- | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier, first | 41.706 ms | 43.152 ms | 23.649 ms | 26.192 ms | 7 / 16 |
| CloudBookmarksAccountsNotifier, repeat | 41.853 ms | 43.384 ms | 22.876 ms | 24.137 ms | 9 / 16 |
| SafariUsageBundle, first | 94.854 ms | 100.429 ms | 67.044 ms | 103.703 ms | 15 / 16 |

Every lane ran from the verified original on CPU 26 with a fresh store and artifact-only wait4 timing. Each packed trial emitted the exact sealed capsule payload with its trailing authority digest and the exact TSV. The corresponding ordinary lanes emitted the same native reference TSV. Packed median CPU and peak RSS were 12.973 ms and 19,800 KiB for the first small cohort, 12.895 ms and 19,236 KiB for its repeat, and 54.322 ms and 21,474 KiB on medium. Small paired medians versus Borer were 0.147 ms slower and 0.768 ms faster. The small majority criterion held in one cohort. No matched pair reached 4× against Borer.

The scratch ordinary lane from this first build still used the earlier native publisher and ran slower than the current frozen native build. The combined follow-up restores the production publication source before checking throughput again. The first ranking and small repeat SHA-256 values are `3229104ee905cfd78bebc44a97a335493e087501b48509613e40e1039a966ae2` and `d9f7efd4dcaf04d0c0690ad8666cdb29b237e733429c3604fcd6218dbfb06ce7`.

### Private-directory scheduling

A separate same-binary experiment overlapped the archive file sync with the store-parent barrier by moving the archive work onto the helper that already synced the private capsule directory. Identical authority and archive digests, all detached pins and seven injected recovery outcomes passed. The timing still regressed, even though it visibly overlapped the store parent and archive syscalls.

| Original input, 16 rounds on CPU 26 | Existing two-helper directory route | Single-helper directory route | Standalone capsule | Borer | Single helper wins vs two |
| --- | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier | 22.121 ms | 23.841 ms | 19.534 ms | 19.524 ms | 1 / 16 |
| SafariUsageBundle | 68.265 ms | 73.250 ms | 68.778 ms | 103.423 ms | 2 / 16 |

The revised final publication phases increased from 9.429 to 11.109 ms on the small fixture and 9.740 to 11.620 ms on medium. The results motivated a separate experiment that moves the first private directory sync ahead of analysis instead of overlapping more final writeback. The two timing SHA-256 values are `ed589a49210368220feab91fde51361dbdc0f667d97e5f371be90aa28f26d7bf` and `9f3a907ee97cefd487d1fcc2979e638047ad77c1b372e4b372a32f2f1c217a27`.

### Early private-directory sync through the normal CLI

The combined scratch build `9bb5ae302aa2` restores the current native publisher and moves the packed store's private directory sync before analysis. It creates the private directory and the empty readonly-named authority, syncs the directory in a scoped helper, and writes the verified capsule and seal through the same ext4 file descriptor. It joins the helper and the file sync before installing the store with a no-replace rename. The store parent is synced before the requested archive is published. The CLI reports the persisted sweep after the store becomes durable, including when the following archive publication fails. Debug traces and seven injected failure and race cases confirmed the ordering and cleanup in the storage proof.

The alternative is enabled by `CUTS_BENCH_PRESEAL_STORE_DIRECTORY=1` with the existing packed producer and private-draft flags. The eligibility gate leaves existing roots, other formats and large inputs on the native route. A retained input handle and version check protect the early analysis handoff. The CLI and MCP recheck the authority after store creation, and digest-only replay syncs the packed store's parent before publishing a new archive.

| Matched cohort | Current native CLI | Same-build ordinary | Late sync | Early sync | Stock Borer | Early wins vs late | Early wins vs Borer |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier, first | 42.601 ms | 40.459 ms | 22.601 ms | 22.879 ms | 24.152 ms | 12 / 20 | 10 / 20 |
| CloudBookmarksAccountsNotifier, repeat | 39.263 ms | 40.569 ms | 24.459 ms | 21.090 ms | 18 / 20 | 3 / 20 |
| SafariUsageBundle, first | 100.890 ms | 97.142 ms | 69.624 ms | 66.972 ms | 102.501 ms | 13 / 20 | 20 / 20 |

Each cohort used balanced five-lane rounds on physical CPU 26, WSL2 ext4, warmed original input, fresh destinations, and artifact-only child wait4 from startup through durable exit. The repeat used a new order seed. Early-sync paired median gains against late sync were 0.713, 2.826 and 3.186 ms. Early sync's paired median against Borer was 0.014 and 1.729 ms slower on the small fixture and 34.585 ms faster on medium. Late sync won 11 of 20 against Borer in the first small cohort and one of 20 in the repeat. The repeat's 4× ceiling was 4.729 ms, compared with 7 ms for the rounded median final export phase alone. Every matched Borer comparison missed 4×.

| Matched cohort | Early CPU | Early peak RSS | Borer CPU | Borer peak RSS | Cuts Anything rows | Verified starts, both tools |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier, first | 12.930 ms | 19,592 KiB | 17.095 ms | 46,222 KiB | 36 | 6 |
| CloudBookmarksAccountsNotifier, repeat | 12.639 ms | 19,542 KiB | 13.507 ms | 46,622 KiB | 36 | 6 |
| SafariUsageBundle, first | 54.849 ms | 21,300 KiB | 94.207 ms | 46,866 KiB | 194 | 65 |

Twelve balanced eight-core MobileSafariSettings rounds used seven Cuts Anything workers and Borer's default worker selection. The flag-on build correctly selected the ordinary native route. It finished in 526.780 ms with 1.919 s CPU and 57,408 KiB peak RSS, winning all 12 against Borer's 561.809 ms, 3.359 s CPU and 147,824 KiB. Its paired median was 51.958 ms faster than Borer. The current native control finished in 504.351 ms with 1.935 s CPU and 56,620 KiB. The flag-on build won five of 12 against the native control, with a 4.274 ms paired median slowdown. Both Cuts Anything lanes reproduced all 4,138 output rows and both tools recovered all 1,989 verified starts. Detached CLI and MCP validated all 4,138 saved pins. An untimed native fallback trace counted three authority-marker metadata calls among 31,408 metadata calls and also reproduced the exact archive. The trace measured counts only.

The combined CLI reproduced the exact archive and all 230 saved graph and semantic pins through ordinary commands for both packed modes. A digest-only replay sandbox held only the packed authority and published zero new analysis. Two independent stdio processes and two HTTP clients made four rounds of concurrent MCP reads from one immutable authority with byte-identical results. Shutdown removed all private leases. Both authorities stayed byte-identical. Path imports, malformed or mixed state, unsupported reads and mutation were rejected in the packed gate. Ordinary native import worked. With the production-style flags on, the existing native root and its sentinel persisted and digest-only replay published zero new rows. A 27 KiB Linux x86-64 ELF fell back and matched the flag-off control. Cross-format detached reads preserved 3,254 macOS Mach-O, 4,899 Windows PE and 5,133 PS2 ELF rows for both one and seven workers.

The combined CLI, MCP and standalone capsule executable SHA-256 values are `4f21eeff44ca2ef030f0f20d5e162d04422bc798dac39f884e5848afe62e1a99`, `a935e7cc59a1d55a9d1bf83db43796aad6c6d509ae9b9b99e523931818e51b89` and `6784b7922c9fa4cab1447e684a022fc2974bb20e593c38580a7d8547d6d05bb0`. Stock Borer is 0.3.0-dev, SHA-256 `7c160f4d5dc067855576567774b328539315986dd8aab5950176d8974c20cf6a`. The first timing, repeat timing and large fallback receipts are `ac92fdfa3c8c2085f896f1bdf743fd37c78e6424d5f43ea93a0a001a44b08da8`, `1f16d0a0b6d9f516705eecaa0c2d97f297284857bddbeda7ab34c36887ebfd1f` and `601b60756ac7a7cfadcebdf88049b17c070c5ae658240afb558e139418cc779b`. The storage fault, combined reopen, concurrent MCP and cross-format receipts are `4a5be39daaaaf200155424ba59f28a3efb98f4ebded0eac193763491d57f1bfc`, `7f8b4e95682d8a477bab05f99e881d4b77b75862f68d173d1136e194144d8533`, `37f03e69dc7bfd881716b1425a85fdc2344c04bce48ea48650ba8c9d6b34d554` and `080f48c8ab47be3bc6064fbbb254c3febf213a49d0066ef9e76e425e9e90f1d9`.

Both the frozen source and the full-suite checkout passed `cargo fmt --all --check`. The full release suite passed 1,669 tests across 45 targets, with 20 ignored and three filtered. The suite used a sibling checkout with one test-only `ContainerIndex` fixture initialized to `memory: None` after the original test compile caught the missing field. The frozen runtime sources and binaries were unchanged. The passing log and test-only patch SHA-256 values are `3082d019879f7b09d4ed8bb99ad2ef00ee582e9ff51de8460616bf16c8345253` and `ec5695d0a24e9c20fa10c982405d3a7765390b3a3b25909de91a7f721958ff0f`.

In the small repeat, Cuts Anything process CPU exceeded one-quarter of the matched Borer wall time in all 20 pairs. With one core and no publication wait, the 4.729 ms median target would still require 62.6% less CPU. A single checkpoint with a verified native archive view could reduce the public operation to a file barrier and its parent barrier. The separate TSV requested by the existing command requires its own data and post-link parent barriers, and the fault gate requires it to follow a durable store. Earlier measurement put the whole memory-draft capsule assembly at 0.538 ms wall. Removing duplicate assembly reads and copies by itself leaves most of the measured CPU gap.

The early sync and packed producer remain isolated experiments. The small fixture needs a repeatable paired lead and the 4× target is open.

## Lower compression effort in the private draft

Scratch build `545196b64a12` removes one dispatch inference whose result current function-bounds profiles discarded after their normal refinement. It also adds an independent `CUTS_BENCH_DRAFT_FAST_DEFLATE=1` switch. The switch selects deflate level 1 instead of 6 for native packs and instead of 9 for result batches, scoped to the process's exclusive draft. The ordinary native store path still uses its standard levels. The codec, reader limits, public store and TSV barriers, and no-replace publication are identical. This experiment changes the physical compressed bytes and their digests.

The standard setting reproduced the prior authority bytes on both originals. The lower-effort setting made the authority 102,637 bytes instead of 96,024 on CloudBookmarksAccountsNotifier and 259,482 instead of 218,847 on SafariUsageBundle. Snapshot, plan, and inventory members remained byte-identical. The independently sealed authority and each member hash checked against their new bytes. Both modes produced the exact prior TSV, including every graph and semantic ID. With the original input and standalone snapshot absent, the ordinary CLI and MCP readers verified all 230 saved pins and exported the same TSV without new analysis. The lower-effort authority also passed corrupt-input rejection and a four-client concurrent MCP check in four read rounds.

| Original iOS fixture, one core | Native Cuts Anything | Frozen packed | Same build, standard levels | Same build, level 1 | Stock Borer | Level 1 wins vs standard | Level 1 wins vs Borer |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier, first | 39.499 ms | 22.543 ms | 22.305 ms | 20.196 ms | 26.360 ms | 13 / 20 | 17 / 20 |
| CloudBookmarksAccountsNotifier, repeat | 38.703 ms | 22.273 ms | 21.214 ms | 21.268 ms | 19.771 ms | 10 / 20 | 7 / 20 |
| SafariUsageBundle, first | 99.271 ms | 68.232 ms | 67.378 ms | 67.183 ms | 102.730 ms | 11 / 20 | 17 / 20 |

Each cohort ran 20 position- and pair-balanced five-lane rounds on physical CPU 26, WSL2 ext4, warmed original inputs, fresh destinations and artifact-only child wait4. All outputs matched each lane's qualified authority and archive. Both tools recovered all six and 65 independently verified starts. Cuts Anything had 36 and 194 rows. The small repeat used a different order seed. Level 1's paired median compared with the standard setting was 0.659 ms faster, essentially tied, and 1.630 ms faster. Level 1's paired median against Borer was 6.273 ms faster, 1.065 ms slower, and 35.266 ms faster. None of the Borer pairs reached 4×. Differences between the frozen and new executables do not isolate the individual contribution of dispatch cleanup.

| Matched cohort | Level 1 CPU | Level 1 RSS | Standard CPU | Standard RSS | Borer CPU | Borer RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier, first | 12.357 ms | 19,548 KiB | 12.696 ms | 19,650 KiB | 20.535 ms | 44,714 KiB |
| CloudBookmarksAccountsNotifier, repeat | 12.567 ms | 19,554 KiB | 12.567 ms | 19,564 KiB | 13.535 ms | 46,778 KiB |
| SafariUsageBundle, first | 54.467 ms | 21,290 KiB | 55.500 ms | 21,362 KiB | 94.374 ms | 46,814 KiB |

The CLI/MCP executable SHA-256 values are `3a9940d24ee8b2a3d0bc93b296fab6573bdd3f6c6a68edbfcc2838c655b50527` and `3b7e7b836af87a2ea3bf647aaedeedbaa9ce96a46dc5db2d242612d16540b720`. First and repeat timing receipts are `4fed670df1b7ed284761f9e77586cf405e930a7fd7a582dcac6ac94fa018dd0c` and `c42881dcfd593a42759279affc748361b1270d6314a81b131f4c64d8e34518ce`. The detached and concurrent protocol reports are `b5dec87ef2d05f4436f9d7963a70b778ce33b929b3aa40a902d5bcacb837f731` and `93b40c8aa9fa9177c91093242b98ff71c7529fe3320fb4bcf7f41892a8c58693`.

Lower effort stays experimental. The larger store buys little repeatable CPU or wall time on the small fixture. The first small lead did not repeat.

The first scratch build passed `cargo fmt --all --check` and 1,669 release tests across 45 targets, with 20 ignored and three filtered. With the experimental flags enabled, its macOS ARM64 Mach-O, Windows PE32+ and PS2 ELF inputs still used native stores. Both one and seven workers reproduced all 13,286 earlier rows across the three formats. The original and standalone snapshot were absent during detached CLI and MCP verification. The cross-format receipt and full test log are SHA-256 `21aba1b24b23482caec8c60f79c45d4a51a97e367ef6b7fcad01409d6c864bb6` and `57ac61fdb413e9b09c8e1bb2bd5ed5f7838ed654ac55f3f27d1b4380651b08bb`.

## Inline the already-deferred draft barriers

Build `b5055e88a090` supports an independent `CUTS_BENCH_DRAFT_INLINE_BARRIERS=1` switch. An exclusive draft already defers filesystem barriers, so the switch advances the same private stages in the current thread. The private archive continues through the checked tee and the final authority and requested TSV still have their separate public durability barriers. With standard compression, the authority and archive remain byte-identical to the prior build. With level 1, they remain byte-identical to the first level 1 build. An untimed syscall trace counted seven versus three successful thread creations on CloudBookmarksAccountsNotifier and twelve versus three on SafariUsageBundle. All four outputs still used five actual file or directory sync calls. Every saved pin survived detached CLI and MCP validation in both modes. Four concurrent MCP readers returned the same pages.

This build also preserves normal automatic worker selection and custom deadlines in opt-in mode. When a private plan exceeds 256 candidates, both capsule routes select ordinary export before publishing a public name. An independent Mach-O with 300 explicit starts exercised both fallback routes. The archives matched the ordinary control. With the same input and an injected preseal directory sync failure, the command correctly reported an I/O error, neither public path appeared, and the ordinary route did not start.

| Original iOS fixture, one core | Standard compression | Inline barriers | Low effort | Both switches | Stock Borer | Inline wins vs standard | Inline wins vs Borer |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier, first | 20.903 ms | 20.814 ms | 20.592 ms | 21.883 ms | 22.721 ms | 11 / 20 | 13 / 20 |
| CloudBookmarksAccountsNotifier, repeat | 21.548 ms | 20.958 ms | 20.535 ms | 21.278 ms | 20.241 ms | 11 / 20 | 7 / 20 |
| SafariUsageBundle, first | 67.686 ms | 67.247 ms | 65.592 ms | 66.923 ms | 102.992 ms | 12 / 20 | 20 / 20 |

The balanced five-lane order repeated on CPU 26 with the same fresh-store and artifact-only wait4 timing. Every trial produced the qualified archive and authority. The standard inline variant's paired median gains against the same-build standard control were 0.031, 0.253 and 0.230 ms. Enabling inline barriers on the low-effort variant won six of 20 in both first cohorts and ten of 20 in the small repeat. Every Cuts Anything variant lost the small repeat by both median and paired majority. The inline variant's median CPU/peak RSS were 12.889 ms/19,786 KiB, 12.860 ms/19,670 KiB and 55.712 ms/21,480 KiB, respectively. Borer recorded 17.343 ms/46,084 KiB, 13.387 ms/47,056 KiB and 94.214 ms/46,946 KiB. The output had 36 and 194 Cuts Anything rows, with six and 65 verified starts in both tools. No matched Borer pair reached 4×.

On eight physical cores the flag-on binary correctly chose ordinary native export for all 4,138 MobileSafariSettings rows, at 514.878 ms, 1.920 s CPU and 57,570 KiB peak RSS. The native control ran at 518.226 ms, 1.951 s CPU and 56,638 KiB, with the flag-on binary winning eight of 12. Borer ran at 574.310 ms, 3.536 s CPU and 152,394 KiB. The flag-on build won 12 of 12 against Borer, with a 57.451 ms paired median lead. Both tools recovered all 1,989 verified starts. All 4,138 saved pins passed detached CLI and MCP verification. The archive was byte-identical to the earlier native reference.

The CLI and MCP SHA-256 values are `961436b0ed584c8372448a25b8796ed9f59da068ccb3a8e69f85d9ac77a1bfe5` and `06d548298779d73f01042a78e52501c356f58f16f48545795c618f7e184eccc8`. The first and repeat timing reports are `a358f3af4c491d60eb4f3fd0220fb1d17db688c94a589dfaa8e6b9cec8e25eac` and `ebea9cc744c5358f9fad450284c2eec82411902beb4cc16fe3b2ec3add6fef96`. The eight-core report is `1fddfa1bfff93a674f8b268085a9c8cc4c2c2017821b0bc0053ef4d84855efe3`. The detached output, concurrent MCP, eligibility, and syscall count reports are `a45418908361cffdb639a5440cd13104caeab3a7a16b3c7d508ef12f0854b6a5`, `0b96a44285ce0982a1781399cca16411ff27ee8bf674991f8456bb13e8f6c261`, `6c1dea73425a5985f061783bc939b696a3470ee0a635b2d619988935a1dbd2e8` and `9a08bdcc7869c48317f98a86ec105472252ef72d1a0e404462a6d072e4d3ceac`.

The independent inline storage gate checked the retained authority writer and the store-parent barrier before TSV linking. Actual EIO on the private file or directory left both public names absent and a fresh retry reproduced the exact bytes. EIO on the authority parent, archive write or archive link prevented TSV publication. The final TSV-parent failure returned an error with both exact files visible and TSV durability unconfirmed. CLI and MCP verified all 36 saved hashes offline after both TSV publication faults. The fault receipt is `1713c05b62f39a33403074eade3c0b250d7595001ceef1a4a5b4ac5f5be7a899`.

The inline build passed formatting and all 1,669 release tests across 45 targets, with 20 ignored and three filtered. Its test log SHA-256 is `0c8d4b17cb3dbbebd6124aa1512abfdf9e99ce8737c9d13ddcfbec571b279735`. The dispatch-only production commit `56f5238` independently passed formatting, 1,339 release library tests and 13 function-graph tests, with 11 ignored and zero failures. Its LF-normalized analysis source matched both scratch builds. The production-only test log SHA-256 is `728b4316d8ec851002fa2d1681d74cf30a03aa0671366f473b8f6222739398e9`.

The packed publisher, compression and helper changes remain opt-in scratch experiments. The production change removes the unused inference while preserving current refinement and the legacy entry-only path. The small fixture still needs a repeatable lead. The 4× goal remains open.

## Reduce repeated input and progress work

Scratch build `8088d180b876` retains the previous preseal publication and inline private barriers. Three independent changes target the small fixture. The CLI serializes its progress event into a byte buffer before writing the full line. The private input path bypasses sampling and its throwaway path cache only for the exact active draft and an absent store root. It still captures the regular file with the normal bounded writer, computes the binary digest from the copied bytes, and seals a readonly snapshot. The manifest path passes the same authenticated plan to progress and runner setup only for a newly created plan with all its candidates pending. It still validates candidate address chunks and verifies the final archive. Two scratch flags control the private paths, `CUTS_BENCH_DRAFT_DIRECT_INPUT=1` and `CUTS_BENCH_DRAFT_REUSE_PLAN=1`. A diagnostic flag restores the original fragmented progress write in the same binary.

| Untimed syscall observation, both iOS originals | Existing path | Experimental path |
| --- | ---: | ---: |
| Writes on stderr per packed progress event | 40 | 1 |
| Sealed manifest opens before first claim | 2 | 1 |
| Opens of the original input in the packed path | 3 | 2 |
| Seeks on the original input | 16 | 0 |
| Private path-cache syscalls | 9 | 0 |

Direct capture read 188,416 fewer bytes from each original. The regular native import still used its path cache with all scratch flags enabled. Both original inputs also passed via symbolic-link aliases. Progress fields matched apart from elapsed time. All six packed variants produced the same physical authorities, archive hashes, graph and semantic IDs, and detached CLI/MCP results. Four concurrent MCP clients used the combined packed stores successfully.

The patched binary kept the ordinary path on macOS ARM64 Mach-O, Windows PE32+, and PS2 MIPS ELF. One and seven workers each reproduced all 13,286 earlier rows across those three formats, with detached CLI and MCP integrity. On a shared ordinary SafariUsageBundle store, two CLI processes published 32 rows each. A third resumed and published the remaining 130, then detached replay reproduced the exact 194-row archive with zero new publications. The existing-root and x86 ELF fallbacks passed. The cross-format and shared-store report is SHA-256 `54db57b5ba20449777514d1cf71e38245624349528b8e7f83e7d67c0597f4d65`.

The CLI/MCP identities are SHA-256 `306c1ff5a60ea8c875ccedd0bac79eeffc869a1ce148e5705e74571862121f4b` and `6bd59d6a2a116697663f4aed08d8165031505bdaec19a8470d15522042cc6cd9`. The archived output, concurrent protocol, input trace and progress/manifest trace reports are `cf4d7631ee00b4caae49c1fcc7c4eac9c24697393a714a330fcb2e605f2abca9`, `4e8cb5ddeee12574e3e7c0fcc7e8a7080959bcc518c9f486765b80af5875df5c`, `760c4a20685a031ab457b42aa091ee10de2844dc6e9c5c970d8b8302baaa5539` and `51da9a6d3d1893650fac5e696688c5e7c1a07bbf8722587d077c3b2b15e5c886`.

### Publication with the bytes already prepared

A separate Rust probe uses the exact 96,024-byte CloudBookmarks authority and 30,810-byte TSV in memory. It exercises the same writer handles and ordered public checkpoints. It excludes analysis, record encoding and hashing, input reads, progress output and process startup. Qualification injected eight EIO or race cases per main mode and checked exact detached CLI and MCP replay after the TSV-link fault. All five sync calls in the successful path use the expected file or directory. This diagnostic has its own timer and was kept outside the competitive runs.

| Publication mode on CPU 26, same ext4 filesystem | Trials | Median | Minimum | At or below 5 ms |
| --- | ---: | ---: | ---: | ---: |
| Include fresh destination setup and preseal | 24 | 9.863 ms | 9.082 ms | 0 |
| Start after private directory preseal | 24 | 8.972 ms | 6.884 ms | 0 |
| Start after preseal and seven milliseconds of idle time | 24 | 8.616 ms | 6.586 ms | 0 |

The fastest mode spent medians of 2.660 ms on the authority body barrier, 3.871 ms on the authority-parent barrier, and 2.140 ms on the TSV-parent barrier. The private TSV write and file sync overlapped authority work. Median elapsed time from the authority checkpoint to the TSV link start was two microseconds in this diagnostic. It confirms the current two-output publication path alone exceeded the approximately 5 ms fourfold budget on this host. The fault and timing receipts are `34244d9fc1b1fb8658f326ea7f6e9430f957c7a673f8efc29e6fcdc4c850fdff` and `19fde035ff508d7e497a8c9267ac5afceb685130782afcf0d68991a11b193015`.

A separate SCCP candidate keeps original graph and value identities on a no-change pass and charges the same traversal work. Its differential check compared output, budget state and exhaustion at 129 tested budget levels. The release library passed 1,340 tests, with 11 ignored. Both original iOS TSVs were byte-identical to the archived references. This is an untimed qualification of a separate scratch change. Historical sampling attributed about 1.1 ms of SafariUsageBundle user CPU to all SCCP, which bounds expectations for the narrower change.

### End-to-end repeats with the setup variants

Twenty balanced five-lane rounds per fixture and cohort used CPU 26, warmed originals, fresh ext4 stores, standard compression, identical inline private barriers, and artifact-only wait4. The repeat used a different order seed. The combined lane enabled both private setup optimizations and the buffered progress write. The old-setup lane disabled all three in the same executable.

| Matched original fixture, one core | Old setup | Buffered progress only | Capture and manifest only | Combined | Stock Borer | Combined wins vs old setup | Combined wins vs Borer |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier, first | 20.422 ms | 21.682 ms | 21.486 ms | 20.772 ms | 21.585 ms | 7 / 20 | 11 / 20 |
| CloudBookmarksAccountsNotifier, repeat | 21.059 ms | 21.240 ms | 21.518 ms | 21.743 ms | 20.193 ms | 10 / 20 | 9 / 20 |
| SafariUsageBundle, first | 68.671 ms | 67.018 ms | 67.214 ms | 68.008 ms | 104.615 ms | 11 / 20 | 20 / 20 |
| SafariUsageBundle, repeat | 67.375 ms | 68.337 ms | 68.163 ms | 67.765 ms | 104.390 ms | 10 / 20 | 19 / 20 |

The combined small paired medians compared with the old setup moved 0.345 ms slower and 0.089 ms faster. They moved 0.584 ms faster and 0.497 ms slower against Borer. The combined medium paired medians beat Borer by 34.770 and 37.326 ms. The pure input and manifest change did not establish a repeatable wall-time gain. All 400 matched tool executions matched their qualified artifact and coverage rules. No Borer pair reached 4×. The first and repeat receipts are `8885793c05ec1e19fb19d046cbb54e4a0038e23e6079aca90bf69c952f27db05` and `0baa9d7cb275f8e8a5d6b88ed19aeeafcb63a01e907557b02f509795697e95c3`.

| Matched cohort | Combined CPU | Combined peak RSS | Borer CPU | Borer peak RSS | Cuts Anything rows | Independently verified starts, both |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier, first | 12.439 ms | 19,790 KiB | 15.665 ms | 46,404 KiB | 36 | 6 |
| CloudBookmarksAccountsNotifier, repeat | 12.925 ms | 19,788 KiB | 14.292 ms | 47,010 KiB | 36 | 6 |
| SafariUsageBundle, first | 57.154 ms | 21,358 KiB | 94.646 ms | 47,102 KiB | 194 | 65 |
| SafariUsageBundle, repeat | 56.174 ms | 21,380 KiB | 95.188 ms | 47,304 KiB | 194 | 65 |

In 12 matched eight-core MobileSafariSettings rounds, the experimental flags correctly selected the ordinary path. The flagged build finished in 542.606 ms with 1.985 s CPU and 57,408 KiB peak RSS. Stock Borer finished in 595.513 ms with 3.632 s CPU and 152,040 KiB, with Cuts Anything winning 10 of 12 and a 53.632 ms paired median lead. The native Cuts Anything control finished in 539.723 ms, 2.010 s CPU and 58,188 KiB, with the flagged build winning five of 12 and a 3.551 ms paired median slowdown. Both tools recovered all 1,989 verified starts. The identical native output and the detached CLI and MCP proof cover all 4,138 saved rows. The cohort receipt is `8f33d746fa5d119bf7b71078b159671e5625b22c590100d7a2c6d95fb18bf3dd`.

The setup build passed formatting and the full release suite with 1,669 tests passed, 20 ignored, three filtered and zero failures. The log SHA-256 is `9bf270a0d90ba8e7394c9bbc90eddbf83a5e08a36dabc517ab192c0d9c3f3f2f`. The independently built production-only CLI with buffered reporting matched all deterministic native store files and the exact TSV on the 36-row original, and matched report and progress fields after timing normalization. Two progress events used two successful stderr writes instead of 80, without changing publication order. Its binary and gate SHA-256 values are `3c0f38a2ec2c6839388a0d150afe229a444684cec0110f687e6b18ebf6e83d95` and `aaec615f03ad1f7c87fb1a9e6e2de62284bec9659ea5795e7f27ef623fbd7854`.

Buffered progress is integrated in `51cad67`. Private direct input, manifest reuse and SCCP remain scratch candidates. The tagged Borer lead on the small fixture failed to repeat, and the durable two-output 4× target remains open.

## Publish the packed store as one regular file

Scratch build `afe99f2bd438` supports `CUTS_BENCH_FLAT_CAPSULE_STORE=1` for the existing eligible packed producer. The requested store path becomes the readonly, sealed authority file. It has the exact bytes of the original authority marker. The requested TSV remains a separate file, and the normal CLI and MCP select the packed reader at that store path. The producer writes the body and footer through the same private writer, retains it across sync and no-replace installation, and syncs the pinned parent before the progress event and TSV link. The completed round has four actual publication syncs, with the TSV data barrier overlapping store work.

The reader's ordinary and missing-directory probe remains unchanged. A file path takes the flat branch after the directory marker probe returns a non-directory condition. It resolves aliases, checks the header, and pins the readonly authority and parent descriptors. It authenticates the bounded body and footer and checks the pinned identity and file version before restoring the private view. Foreign files retain the ordinary error route. File-backed stores supply the existing read-only tool subset, with no change to the wire protocol. Both flat and directory-packed stores reproduced all 230 saved rows, including graph and semantic IDs. Detached CLI replay published zero new analysis. On each original, two stdio and two HTTP clients returned identical saved rows concurrently. Successful shutdown removed their temporary views. Valid symbolic and hardlink aliases replayed correctly, and the corruption, truncation, writable-file, mutation and collision gates passed. The split-parent test independently reproduced the exact store and TSV on both originals and reopened the TSV with the original unavailable.

The exact build passed ten fault and collision cases. Authority writer and install failures left both public paths absent and a fresh retry reproduced the exact artifacts. An authority parent failure left the readonly authority visible and withheld the durable progress event and TSV. Archive write or link faults preserved the authority and withheld the TSV. A final TSV parent failure returned an error with both exact paths visible and TSV durability unconfirmed. Independently inserted regular file, directory and symbolic-link incumbents kept their names and contents. After the TSV-link and TSV-parent faults and a competing TSV, detached CLI and MCP reproduced all 36 saved rows from the authority alone. The named writer confirms the installed inode after the no-replace operation. These tests qualify the normal workflow against actual I/O failures and no-replace collisions at both requested paths.

### End-to-end comparison

Each small and medium cohort ran 20 position- and pair-balanced five-lane rounds on physical CPU 26 under WSL2 ext4, with warmed original input, fresh outputs, standard compression, and artifact-only wait4. The packed variants share one executable and the preceding inline and private setup options. The repeat used a fresh order seed. Output archives and physical authorities matched their validated SHA-256 values in every packed trial.

| Original fixture, one core | Native Cuts Anything control | Directory, late sync | Directory, early sync | File-backed | Stock Borer | File wins vs early directory | File wins vs Borer |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier, first | 42.053 ms | 22.878 ms | 21.313 ms | 21.081 ms | 26.064 ms | 11 / 20 | 15 / 20 |
| CloudBookmarksAccountsNotifier, repeat | 40.139 ms | 21.748 ms | 20.400 ms | 20.318 ms | 19.654 ms | 8 / 20 | 9 / 20 |
| SafariUsageBundle, first | 95.635 ms | 67.190 ms | 68.699 ms | 68.771 ms | 105.935 ms | 12 / 20 | 19 / 20 |
| SafariUsageBundle, repeat | 93.868 ms | 68.225 ms | 66.679 ms | 65.982 ms | 102.972 ms | 8 / 20 | 20 / 20 |

File-backed paired medians against Borer were 4.154 ms faster and 0.426 ms slower on the small fixture, and 35.558 and 34.987 ms faster on medium. Against the presealed directory they were 0.210 ms faster and 0.765 ms slower on small, and 0.733 ms faster and 0.488 ms slower on medium. The switch improved both absolute small medians slightly. It did not establish a repeatable paired lead against the presealed directory or Borer. No Borer pair reached 4×.

| Matched cohort | File-backed CPU | File-backed peak RSS | Borer CPU | Borer peak RSS | Cuts Anything rows | Verified starts, both |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier, first | 11.661 ms | 20,094 KiB | 19.324 ms | 45,992 KiB | 36 | 6 |
| CloudBookmarksAccountsNotifier, repeat | 11.830 ms | 19,902 KiB | 13.755 ms | 46,428 KiB | 36 | 6 |
| SafariUsageBundle, first | 54.568 ms | 21,850 KiB | 95.946 ms | 46,964 KiB | 194 | 65 |
| SafariUsageBundle, repeat | 54.302 ms | 21,894 KiB | 94.404 ms | 47,290 KiB | 194 | 65 |

MobileSafariSettings ran 12 balanced matched rounds on eight physical cores. The file-backed flag correctly selected ordinary native storage. The flagged build finished in 512.393 ms with 1.907 s CPU and 57,644 KiB peak RSS. Borer finished in 578.348 ms with 3.465 s CPU and 149,992 KiB. Cuts Anything won 10 of 12 pairs, with a 50.666 ms paired median lead. The native control finished in 504.240 ms with 1.912 s CPU and 56,340 KiB. The flagged build won four of 12 against the native control, with a 6.923 ms paired median slowdown. Both tools recovered all 1,989 verified starts, and all 4,138 saved pins were verified after detaching the source and standalone snapshot.

The CLI/MCP binary SHA-256 values are `3c91da6715f580c8aec5658c73fe90ab8ddf07ee673259811697ff9f150db8f7` and `5e72f5855dbe867ca4d574c036c4e9649f666250c7014f1bd21bd97edb290481`. The first, repeat and eight-core timing reports are `a1d60f9a6d4ef87ca4f3e42c448219cf562925d2ff79f3220558ece91659e236`, `5b4aae7a3f4cebe603ecd537bb63d0121f8bba86fdfcbcde10fd37118709c461` and `f58ac30770ff8557a522be0ef1ec160f3a4297482de0ebedb8fb22942097277b`. The output, independent CLI, MCP concurrency, split-parent and fault reports are `ae481cd650ae08ec7a20208ce8b8727ac54c6f90a334f448501ec09221dd6c1f`, `c1784f63f8e2e8e1eb8f34797eff4e263987659c0c159f77e068c4297a4f3340`, `203239b807ca4f520e190e66daac31a46269031074dba2afe69f35dd8d61e23a`, `c21f87d6eef18c72ba9cff9f0b8f3bda4eff267bd6a1dd78f7ffff4a1c11e9ee` and `d2da81e237a4dbd3f6fe235b1692f30cd43f8111dad305e15c79c35ab25eccbf`.

### File-backed publication with no analysis

One exact-extraction probe exercised all four publication lanes in the same Rust executable, with already computed original 96,024-byte authority and 30,810-byte TSV. The timer excludes process startup, analysis, input loading, encoding and hash verification. It includes the first relevant writer setup for the fresh lanes. All 96 trials preserved output hashes and the authority checkpoint before the TSV link.

| Publication-only lane, CPU 26 | Trials | Median | Minimum | At or below 5 ms |
| --- | ---: | ---: | ---: | ---: |
| File, unopened destinations | 24 | 7.124 ms | 6.429 ms | 0 |
| Directory, unopened destinations | 24 | 8.783 ms | 8.418 ms | 0 |
| File, preopened destinations | 24 | 6.874 ms | 6.326 ms | 0 |
| Directory, private directory already synced | 24 | 8.073 ms | 6.258 ms | 0 |

The file store cut median fresh publication time by 1.659 ms, or 18.9%. The fastest file-only trial remained above the 4.913 ms end-to-end budget for 4× against Borer in the repeat. This tests the current two-output persistence sequences on the benchmark host. The publication-only timing and structural reports are `9bea3b0ebebe3287b38675bb85d18c0befc7469e2dc7369ce567c0037d1b56d2` and `bf8416154c3c977debc8cded64e0a7500d0ea59df3af48709362e33ca6dbb43f`.

The exact scratch build passed formatting and 1,669 release tests across 45 targets, with 20 ignored, three filtered and zero failures. The flat flag still selected the native path for macOS ARM64 Mach-O gofmt, Windows x86-64 PE private game DLL, and PS2 R5900 ELF HOEPS2. Both one and seven workers produced byte-identical archives at 3,254, 4,899 and 5,133 rows. Detached CLI and MCP verified all pins. Two concurrent native CLI clients also published 32 rows each to a shared SafariUsageBundle store and a third published the remaining 130. Both detached readers verified the resulting 194 rows with zero new publications. The release test and cross-format report SHA-256 values are `561606d738a9e6b4aee12010e322f4b1f0e36943b5ddc352e8dd3b7d24ee3240` and `481aa1ad45e8e1299eeca38c738af80693dbfd988c4e62503d63694aa4558a8a`.

A separate untimed capability probe confirmed the current benchmark ext4 sandbox could install an unnamed file using its original writer descriptor, including with effective capabilities dropped. The probes retained the readonly mode, no-replace collision behavior and original writer and parent barriers. This qualifies the host mechanism for a separate test. It supplies no timing result. The probe also passed as UID 65534 with capabilities dropped. The default, capability-drop and nonroot reports are `b484c032e09d1d58185025e5fde3f7f197d33c4d0e76cd9216a163c1a4bbaaed`, `4a12aead295d0ad85c81d1e46b208d481c1c93201452afc2e631dbebc0d5bcdc` and `814b962c44b6d4ffac65dd2469951ed1a13a2ca02884fdaa792cb1928a3d7246`.

The file publisher remains opt-in scratch work. CloudBookmarks still needs a repeatable lead. The 4× target remains open.

## Publish directly from an unnamed writer and test two analysis workers

Scratch build `8a98981a9205` adds `CUTS_BENCH_UNNAMED_CAPSULE_STORE=1` for the eligible packed path. The output is still a readonly regular capsule file at the requested store path. The Linux x86-64 writer opens an unnamed inode relative to the pinned parent, writes the original body and seal through that descriptor, changes the mode to 0400, and syncs the file. It links that inode without replacement and syncs the pinned parent before releasing durable progress or the independent TSV. The normal file-backed readers and their bounds remain in use. Unsupported filesystem or link mechanisms can use the named file writer only before publishing the store. The timed unnamed lane sets `CUTS_BENCH_UNNAMED_REQUIRED=1` so an unavailable mechanism fails the trial explicitly.

An exact syscall trace confirmed that the anonymous writer was synced with no staged authority name, that the original descriptor supplied the no-replace link, and that the authority parent's barrier finished before durable progress and TSV publication. Blocked and failed authority barriers withheld progress and TSV. Injected writer failure left both public names absent. An authority-parent EIO left the already linked exact authority and withheld progress and TSV. Late regular and symbolic-link collisions preserved the incumbent. Injected open and link unavailability used the named fallback only when the experiment allowed it. The CLI, fault, concurrent MCP and cross-format reports are SHA-256 `20b9befde18ce1485316e90183e8126957267a96ec7db49dbd92f9c33e65b7b4`, `e57f047b5b86bb2cc6f17ab2e5b872145d9716cb8acf189340ecb9c8782dc813`, `059de3eb3eb0b0490a8c25cc77a58192a5533ca34e4ec8d3eb20a8f45d4849e5` and `017e0bd2d9c4a2d6453794924238f896260c4919a862832eb016044d9c234a50`.

The one-worker capsule and TSV matched prior named file bytes on both original inputs. All 230 saved pins remained readable with originals detached, and two stdio and two HTTP clients read each fixture concurrently without changing the authority. Native fallback reproduced 3,254 macOS ARM64 Mach-O, 4,899 Windows PE and 5,133 PS2 ELF rows through fresh and detached CLI and MCP. The unsupported small Linux ELF and incumbent ordinary iOS store checks also passed.

The independent `CUTS_BENCH_TWO_WORKER_CAPSULE=1` flag admits an explicit two-worker request while keeping all earlier packed size, format, freshness and lifetime checks. Untimed two-worker commands retained the normal store path when the switch was absent, under a custom deadline, and on a 300-candidate input that exceeded the packed limit. Exact outputs matched the respective native controls. The eligibility receipt is `63e9190d5d9f4e43bb429ea3d0a3de23a81d71794587929fcaaa4ed63f1b4f0b`. This retains the same worker queue, candidate deadlines, checked fresh archive and per-function analysis. The initial one- and two-worker qualification reproduced all prior archives and produced the same sealed store bytes. Some subsequent two-worker SafariUsageBundle runs assigned the same result rows to different physical groups. Each observed store still had the original snapshot, plan and inventory bytes. The timing driver authenticates the footer and every member hash, then reopens every distinct two-worker store from an empty input mount. It checks all detached CLI pins, zero new publications, and the exact CLI and MCP TSV. The measurements remain tied to exact pinned graph and semantic IDs. The first qualification and the original two-core preflight are `9eb7f4f661f8db29ec540463130c5e79785c95b6bdaf4adab042c9b996b93401` and `b58c178d810a4dfeaf5686fb2d4489e37aba003ba334f169cee88d116d525a0f`.

### Matched one-core and two-core runs

Each original iOS cohort used 20 position- and pair-balanced five-lane rounds, warmed original input, fresh stores, WSL2 ext4 and artifact-only wait4 from process startup through durable exit. The single-core cohorts used physical CPU 26. The two-core cohorts pinned each tool to physical CPUs 26 and 28, which report distinct cores and sibling groups. Stock Borer could use both CPUs. The two-core Cuts Anything lanes reported the requested worker counts. The one-core driver retained its existing core-idle sampling. The two-core driver pinned the mask and recorded host I/O pressure for each round. Worker-count claims use same-mask trials. The archive checks covered all six and 65 verified starts and all 36 and 194 Cuts Anything rows. An aggregation error interrupted the first two-core run after completing the small case. The driver repaired the report by checking all 20 saved rounds, their original order and output files before retaining them. No timing measurements were recreated.

| Original fixture, one core | Native control | Presealed directory | Named file | Unnamed file | Stock Borer | Unnamed wins vs named | Unnamed wins vs Borer |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier, first | 40.562 ms | 21.914 ms | 22.944 ms | 22.446 ms | 22.435 ms | 12 / 20 | 10 / 20 |
| CloudBookmarksAccountsNotifier, repeat | 38.999 ms | 21.409 ms | 21.077 ms | 20.487 ms | 22.776 ms | 13 / 20 | 14 / 20 |
| SafariUsageBundle, first | 96.596 ms | 67.956 ms | 67.014 ms | 67.641 ms | 102.812 ms | 11 / 20 | 20 / 20 |
| SafariUsageBundle, repeat | 98.160 ms | 68.318 ms | 67.982 ms | 66.776 ms | 108.841 ms | 12 / 20 | 19 / 20 |

| Original fixture, two cores | Native, two workers | Named file, two workers | Unnamed file, one worker | Unnamed file, two workers | Stock Borer | Two-worker unnamed wins vs one | Two-worker unnamed wins vs Borer |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier, first | 36.984 ms | 17.282 ms | 24.731 ms | 17.195 ms | 17.136 ms | 18 / 20 | 9 / 20 |
| CloudBookmarksAccountsNotifier, repeat | 36.212 ms | 18.869 ms | 24.329 ms | 18.674 ms | 16.128 ms | 19 / 20 | 3 / 20 |
| SafariUsageBundle, first | 75.630 ms | 48.979 ms | 77.805 ms | 47.430 ms | 63.966 ms | 19 / 20 | 18 / 20 |
| SafariUsageBundle, repeat | 69.945 ms | 42.989 ms | 72.136 ms | 43.686 ms | 59.802 ms | 20 / 20 | 20 / 20 |

The unnamed writer on one core won a paired majority against the named file in all four cohorts. Paired median gains were 0.254 and 0.709 ms for CloudBookmarksAccountsNotifier, and 0.778 and 1.277 ms for SafariUsageBundle. The writer by itself did not give CloudBookmarks a repeatable lead over Borer. The one-core CloudBookmarks repeat won 14 of 20 against Borer. The first cohort split the pairs and its median trailed by 0.011 ms. Two workers on the same two-core mask saved 6.309 and 5.420 ms on the small paired medians and 29.912 and 28.640 ms on medium against one Cuts Anything worker. Shared hardware also helped Borer. Cuts Anything's two-worker medium beat Borer by paired medians of 16.335 and 15.642 ms. Its two-worker CloudBookmarks was slower by 0.049 and 2.340 ms. No matched Borer pair reached 4×.

The first and repeat two-core cohorts each produced one physical CloudBookmarks layout and produced four and three SafariUsageBundle layouts, respectively. Every layout passed detached source-free CLI integrity pagination and byte-exact CLI and MCP replay with zero new publications. This includes the two-worker archive whose result and pack headers differed after the initial one-layout preflight.

| Matched cohort | Unnamed Cuts Anything CPU | Cuts Anything peak RSS | Borer CPU | Borer peak RSS |
| --- | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier, one core, first | 12.537 ms | 19,126 KiB | 17.140 ms | 46,398 KiB |
| SafariUsageBundle, one core, first | 56.271 ms | 20,888 KiB | 96.156 ms | 47,084 KiB |
| CloudBookmarksAccountsNotifier, one core, repeat | 12.424 ms | 19,100 KiB | 18.239 ms | 46,710 KiB |
| SafariUsageBundle, one core, repeat | 56.161 ms | 20,920 KiB | 98.230 ms | 47,906 KiB |
| CloudBookmarksAccountsNotifier, two cores, first | 12.639 ms | 20,010 KiB | 14.985 ms | 46,968 KiB |
| SafariUsageBundle, two cores, first | 59.411 ms | 21,930 KiB | 96.283 ms | 50,212 KiB |
| CloudBookmarksAccountsNotifier, two cores, repeat | 12.646 ms | 19,312 KiB | 12.569 ms | 47,214 KiB |
| SafariUsageBundle, two cores, repeat | 59.667 ms | 21,858 KiB | 93.779 ms | 50,812 KiB |

On eight physical cores the anonymous and two-worker flags left the 4,138-row MobileSafariSettings on the ordinary native route. The flagged build ran in 523.494 ms, with 2.011 s CPU and 56,614 KiB peak RSS. The native control ran in 537.018 ms, with 2.036 s CPU and 56,184 KiB, and the flagged build won six of 12 against it. Borer ran in 585.677 ms, with 3.576 s CPU and 155,938 KiB. The flagged build won all 12 against Borer, with a 46.910 ms paired median lead. Both tools recovered all 1,989 verified starts, and detached CLI and MCP verified every saved pin of the exact archive.

The CLI/MCP binary identities are `966d3948bda9da8791ff8af32805c08d19a3299e13f7d38dc5365a6ceaed7682` and `43af4bb546142c8e700eceee0a5d4a2e12895563e6515900b93e5283e16bb96e`. The one-core timing receipts are `77fe8f6bc56ce49b0d933f941fe8bb9f1c475c7d70479874e8a0e490d0c4debd` and `65501451b0d7eb36653be5b758875cac5fe8bda36a452a5c6b97fd77116353a3`. The two-core receipts are `96417d3d10bf6f7a1e25b215362718c7aaf2baa90600427673fc716a7e494d69` and `f8e1a8f80df53e25cb8f9fd11ca6d2591affa7ed331de5bd4d2d0d4831291b09`. The eight-core receipt is `a8aec37a3fea71d18741a9ba741e690829bc1e1d6eb20913997d801ac841df47`.

### Isolate the anonymous writer's publication cost

The separate exact-source probe used the verified 96,024-byte CloudBookmarks authority and 30,810-byte TSV in memory, the same executable for both writer types, fresh output paths and CPU 26. Its timer excludes input capture and analysis, decompression, artifact encoding and startup. All 96 trials matched the output hashes and retained four ordered syncs.

| Publication-only lane | Median | Minimum | Unnamed wins vs named |
| --- | ---: | ---: | ---: |
| Named, fresh | 7.377 ms | 6.649 ms | |
| Unnamed, fresh | 7.346 ms | 6.900 ms | 11 / 24 |
| Named, preopened destinations | 7.200 ms | 6.476 ms | |
| Unnamed, preopened destinations | 7.081 ms | 6.601 ms | 13 / 24 |

Fresh unnamed was 0.167 ms slower by paired median and had a 12.887 ms p90 compared with 9.790 ms for fresh named. The preopened unnamed lane improved its paired median by 0.015 ms. Every trial exceeded 5 ms before any analysis. The proof and raw timing receipts are `cbee255cce8b613609419e516a612937710c1674215d96dfa3625a4aad3fa5ba` and `6c9f32e759aa96ccf7f1ce28ca3ec35bba2c788c8ebd3488646b88100d5d893d`.

The exact scratch build passed formatting and 1,669 release tests across 45 targets, with 20 ignored, three filtered and zero failures. The release test log is `05688b3fda9b0dca42e13526d48abfd40d5d7db7572bf75ab1cfd48d18eeb546`. This turns the two-worker aid and anonymous writer into qualified experiments. Both remain opt-in scratch work because the small lead is inconsistent and the publication-only advantage did not reproduce.

## Reuse register lookups and avoid unnecessary JSON sizing

The register changes have two parts. Register widths can be read from a borrowed name without allocating a temporary owned slice. SSA construction uses slots for standard AArch64 integer and vector roots and the stack pointer. Other names retain exact spelling and width and use borrowed lookups. All paths still assign variable IDs through the same first-seen list. The changes do not alter candidate selection, analysis limits, graph semantics or stored output.

The source-line experiment independently proves that a group fits within the old JSON size limit before encoding the compact chunk. It uses conservative bounds for escaped text, stack entries, source spans and tokens. When it cannot prove a group fits, it runs the old serializer-based sizing pass. Both routes use the same compact chunk encoder and hashes. The held-out release check ran both settings in separate processes and compared artifact IDs, entire standalone packs, batch chunks, manifests and paged reads. It covered line-count cuts, escape-heavy text, token and source evidence, the exact 256 KiB cutoff and rejection one byte over the cutoff. The signature SHA-256 was `c2c0b6694ef3ae5eb1dfd45db3c260eb1173baef52f160e3a0bb060a149c2923` in both settings.

Before the end-to-end timing, a diagnostic sampled user cycles of frozen 8a98981a9205 with the existing unnamed file route. It used 60 qualified CloudBookmarks and 32 SafariUsageBundle runs. A scratch symbol directory supplied the exact executable at its in-process mapped path. The nearest named frames attributed 9.261% and 17.287% of weighted cycles to graph analysis, 6.384% and 11.713% to SSA, and 0.304% and 0.680% to the JSON line sizing pass. Unattributed shares were 29.575% and 14.036%. This is attribution on the old executable and not a causal speedup estimate. The symbolized receipt is `a01aadcbd05d15ad27c8243f29867dffc96ddad5e1c45cea0354e93cdf35b9e0`.

Frozen prototype `9253bd9a68df` reproduced the exact original small and medium archives. Independent replay matched 460 recovered IR and SSA documents across 469 pages with neither original nor standalone snapshot. Concurrent MCP checks used both stdio and HTTP on both original iOS fixtures. Native fallback preserved all 13,286 earlier macOS Mach-O, Windows PE and PS2 ELF rows, as well as the unsupported small ELF and incumbent ordinary iOS store cases. The initial exact archive, two-core preflight, semantic documents and native fallback receipts are `338a8d98f0dd19dd6a703999738cd0c1ed17f9fba4a4dcfc9ce32f2c83c544e2`, `084219f632b11e73e00960ba50c16cb7447f08235261680802bb75cc9d41cf27`, `fdfae1c105a666d36b35cf2e2155832f729b195d80e4d66c0f6dd639de7a9b89` and `38d34a450abbef3cf8d4c76636a37f15ee112c11808f52073bb3414c12876e74`.

### Paired wall time and CPU

Each small and medium cohort ran 20 position- and pair-balanced five-lane rounds on the same assigned WSL2 physical cores. One-core runs used CPU 26. Two-core runs used CPUs 26 and 28 for every lane, with two Cuts Anything workers and stock Borer free to use both CPUs. The matched inputs stayed warm and the stores started fresh. The artifact-only wait4 timer includes startup and durable exit. The baseline, register and combined lanes use the same unnamed-store setup. The register and combined lanes are the same executable with the source-line switch disabled or enabled. The native control retains its ordinary path. Exact archive checks include all 6 and 65 independently verified starts, with 36 and 194 Cuts Anything rows. All observed two-worker physical layouts passed detached CLI integrity and exact CLI and MCP replay.

| Cohort | Native control | Packed baseline | Register changes | Register and line changes | Stock Borer | Register wins vs baseline | Register wins vs Borer |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier, one first | 41.656 ms | 22.407 ms | 22.115 ms | 21.288 ms | 22.862 ms | 9 / 20 | 9 / 20 |
| SafariUsageBundle, one first | 101.882 ms | 68.167 ms | 65.029 ms | 64.559 ms | 103.840 ms | 16 / 20 | 18 / 20 |
| CloudBookmarksAccountsNotifier, one repeat | 42.057 ms | 21.525 ms | 20.694 ms | 21.334 ms | 20.311 ms | 13 / 20 | 10 / 20 |
| SafariUsageBundle, one repeat | 98.083 ms | 72.437 ms | 65.536 ms | 66.407 ms | 103.684 ms | 19 / 20 | 20 / 20 |
| CloudBookmarksAccountsNotifier, two first | 34.789 ms | 18.618 ms | 18.216 ms | 18.729 ms | 16.960 ms | 13 / 20 | 7 / 20 |
| SafariUsageBundle, two first | 72.716 ms | 46.056 ms | 43.515 ms | 44.330 ms | 59.574 ms | 15 / 20 | 20 / 20 |
| CloudBookmarksAccountsNotifier, two repeat | 40.864 ms | 18.900 ms | 18.887 ms | 18.422 ms | 16.719 ms | 9 / 20 | 2 / 20 |
| SafariUsageBundle, two repeat | 74.905 ms | 44.548 ms | 44.038 ms | 44.114 ms | 57.494 ms | 10 / 20 | 17 / 20 |

| Cohort | Baseline CPU | Register CPU | Combined CPU | Borer CPU | Register peak RSS | Borer peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier, one first | 12.522 ms | 12.149 ms | 11.944 ms | 15.100 ms | 19,788 KiB | 46,500 KiB |
| SafariUsageBundle, one first | 56.330 ms | 53.748 ms | 53.636 ms | 95.721 ms | 21,534 KiB | 47,240 KiB |
| CloudBookmarksAccountsNotifier, one repeat | 12.539 ms | 11.992 ms | 12.151 ms | 13.940 ms | 19,746 KiB | 46,390 KiB |
| SafariUsageBundle, one repeat | 57.517 ms | 54.343 ms | 55.094 ms | 95.444 ms | 21,538 KiB | 47,194 KiB |
| CloudBookmarksAccountsNotifier, two first | 12.812 ms | 12.078 ms | 12.553 ms | 13.344 ms | 19,924 KiB | 46,756 KiB |
| SafariUsageBundle, two first | 58.922 ms | 56.784 ms | 56.910 ms | 92.553 ms | 22,440 KiB | 50,798 KiB |
| CloudBookmarksAccountsNotifier, two repeat | 12.665 ms | 12.117 ms | 12.301 ms | 12.907 ms | 20,018 KiB | 47,038 KiB |
| SafariUsageBundle, two repeat | 58.489 ms | 56.306 ms | 56.770 ms | 90.558 ms | 22,502 KiB | 51,154 KiB |

The register changes reduced median CPU on both fixtures in every matched cohort. In the one-core repeat, small CPU fell 4.4% and medium CPU fell 5.5%. Their wall medians fell from 21.525 to 20.694 ms and from 72.437 to 65.536 ms. The two fixtures had 614 and 592 KiB higher peak RSS than the prior packed build in that repeat. The independent source-line switch did not produce repeatable additional CPU savings. Every observed physical layout in the two-core cases authenticated and replayed all saved rows and both exact exported archives. CloudBookmarks continues to trail Borer by paired majority. No matched Borer pair reached 4×.

The eight-core MobileSafariSettings runs used four arms and 16 balanced rounds. The baseline native build ran at 524.634 ms with 1.996 s CPU and 56,932 KiB peak RSS. The register build ran at 510.520 ms with 1.894 s CPU and 57,162 KiB, winning nine of 16 against the baseline. The combined build ran at 515.490 ms with 1.868 s CPU and 57,186 KiB. Stock Borer ran at 581.859 ms with 3.511 s CPU and 148,812 KiB. The register and combined arms each won 15 of 16 against Borer. Both tools recovered all 1,989 verified starts. The archive and detached replay gate retained all 4,138 graph and semantic pins.

The benchmark CLI and MCP SHA-256 values are `e8a2829091535570162cd39972504d2a745d0cdb64eb0afaf8ce4bf972455a41` and `7acb45179cd6ad187d88e5054136dd83425b70bffbff880f521ab13b0ea03f8f`. The one-core receipts are `36fe74df892284de30d9490cf211f72a66f9f913c89a0ba5921f213bbe18d9d0` and `ad49d5f7f7ecf7f962865441a3c5f152e2773fbd004ad8e9acb002e5e004a20a`. The two-core receipts are `b9f884791cdd2f6794ce9958ee2634d95cb72b621bc867cb879724ebcbfc2c79` and `ebd0bcee1d4eb6c788f7afed146f34d37a516498c31c1e6e022fcafda2108e8f`. The eight-core receipt is `69292414966d06601702e558c0a59b5e70c4d8c45b8df2168e9f6577c9f590e9`.

### Release qualification and the remaining 4× gap

Register width and SSA lookup changes landed in `21fb17e`. The separately built ordinary release used frozen source identity `31bbf51bdfa6`, with CLI and MCP SHA-256 values `6470ce0f8952d0f7c4a5eeb05fdeb9bfd4305099ffbf83fd9a574bf0125e6525` and `5c3521e9a2d465d24c6ac480218ab44e5384910726ef56627dd538c76ea52f5e`. Formatting and all 1,667 executed release tests passed across 44 targets, with 20 ignored and three filtered. The test log is `aac4c6f4f0f410dc78b3501b3403cce7abac851392bb51133116fb256dd8ec3a`. Ordinary fresh and detached CLI and MCP workflows verified all 4,368 iOS rows and 13,286 additional macOS, Windows and PlayStation 2 rows. The two receipts are `4bf6111c045e4a929d8a96416d20d9b74eaed79b3ac461cc652cb8ac383e4981` and `2d7054e59b0fdc557c74366f60416eaa05387b6e5b8bf337826c3262851b3e32`. The small and medium timed arms still use experimental packed storage, so their wall times apply to that experiment. The large timed arm uses the ordinary store.

The source-line change remains experimental because its incremental speed gains did not repeat. The combined ordinary trial also preserved all 4,368 iOS rows in fresh and detached CLI and MCP checks, receipt `6cdd00469353c74b83b5071b950438362e0be9d18a3e4ac38414a4988a7a3783`. The packed prototype with the line bound active passed all 1,671 executed release tests across 45 targets, with 20 ignored and three filtered. The test clone added held-out checks for the private codec and corrected a test import. Its log is `4d4635dad0f57a323c5f2d4023175cd63c38797e7e7ecd47fbb252dda2df6b`.

| Matched cohort | Register build median | Borer median divided by four | Register CPU divided by available cores |
| --- | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier, two cores, repeat | 18.887 ms | 4.180 ms | 6.059 ms |
| SafariUsageBundle, two cores, repeat | 44.038 ms | 14.374 ms | 28.153 ms |
| MobileSafariSettings, eight cores | 510.520 ms | 145.465 ms | 236.790 ms |

CPU divided by the assigned physical core count is an optimistic estimate of time required at the measured CPU cost. It assumes perfect parallel utilization and excludes time spent waiting. Even under those assumptions, SafariUsageBundle and MobileSafariSettings would need to cut CPU by at least 49% and 39% respectively to reach these target medians. For CloudBookmarks, the fastest earlier isolated unnamed publication was 6.900 ms on one core. That alone exceeded the current one-core fourfold target of 5.078 ms. A path that reaches 4× must reduce the work necessary to produce the same verified output and reduce the small-input publication cost.

### Matched ordinary release follow-up

The exact qualified `31bbf51bdfa6` release, the earlier native control `7d0ee3c59e23` and stock Borer 0.3.0-dev ran 12 position- and order-balanced rounds on each of the same unmodified inputs. Each run used a fresh ext4 destination under WSL2. Cuts Anything used two workers on physical CPUs 26 and 28 for the small and medium inputs, and seven workers on physical CPUs 0, 2, 4, 6, 8, 10, 12 and 14 for the large input. Each matched Borer run had the same CPU affinity and its default automatic worker setting. The child wait4 timer covers startup through durable export. Both tools recovered every verified start in every run. All Cuts Anything runs used the ordinary store and reproduced the earlier exact TSV.

| Original input | Earlier Cuts Anything | Current Cuts Anything | Stock Borer | Cuts Anything wins vs Borer | 4× target | Current Cuts Anything CPU | Borer CPU | Current Cuts Anything RSS | Borer RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier | 36.326 ms | 34.759 ms | 17.556 ms | 0 / 12 | 4.389 ms | 20.002 ms | 13.479 ms | 19,342 KiB | 43,760 KiB |
| SafariUsageBundle | 68.860 ms | 69.035 ms | 58.872 ms | 1 / 12 | 14.718 ms | 66.394 ms | 92.494 ms | 21,850 KiB | 47,672 KiB |
| MobileSafariSettings | 540.181 ms | 530.864 ms | 590.401 ms | 12 / 12 | 147.600 ms | 2.045 s | 3.567 s | 56,686 KiB | 148,342 KiB |

The ordinary release won seven, five and seven pairs respectively against the earlier native control. CPU was essentially flat on the small and large inputs in this follow-up and down 1.9% on the medium input. The 4× gate had zero qualifying pairs. The ordinary release remains behind on both smaller inputs. The earlier packed experiment's SafariUsageBundle lead is a separate result. The ordinary release timing receipt is `52756d97b6c7b89d0e28f8d553830fa512ece84f87759cbd9c03b249e6ce5e17`.

A separate diagnostic captured 13,163 user-cycle samples over 12 more exact ordinary MobileSafariSettings exports. Each export reproduced the pinned 4,138-row TSV. Nearest named frames attributed 17.078% to graph analysis, 11.479% to simplification, 11.396% to other decompiler pipeline work, 10.241% to SSA, 10.127% to rendering and 6.131% to derived document generation. The sample left 6.845% unattributed. These are CPU shares from sampled stacks. The diagnostic adds profiling overhead and is excluded from all timed rankings. Capture and attribution SHA-256 values are `4b4eb0fba24178cb9c9f874facd1007f12dd76388917f6068fead6e7b83fbd0a` and `de8f44d84551ffe59683d233186ff9ea07d3ddcd951361f3fb41f049d428d798`.

## Distribution build and combined CPU experiments

### Same-source distribution build

The existing distribution script built `31bbf51bdfa6` for x86-64 Linux with the default fat-LTO distribution profile and profile-guided optimization. Training used the instrumented Cuts Anything executable and the checked-in fixtures. The same-source plain distribution check reproduced the fixture rows. The installed distribution build also reproduced all 4,368 original iOS rows, saved pins and detached CLI and MCP archives.

The matched timing compared this distribution binary with the ordinary same-source release profile and stock Borer 0.3.0-dev. Each fixture ran 12 position- and pair-balanced rounds on fresh WSL2 ext4 stores, including startup through durable export. Both smaller fixtures used physical CPUs 26 and 28 and two Cuts Anything workers. The large fixture used physical CPUs 0, 2, 4, 6, 8, 10, 12 and 14 with seven Cuts Anything workers. Borer used automatic workers on the same assigned cores.

| Input | Ordinary release wall | Distribution wall | Stock Borer wall | Distribution wins vs Borer | Distribution CPU | Borer CPU | Distribution RSS | Borer RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |

| CloudBookmarksAccountsNotifier | 41.492 ms | 38.656 ms | 18.307 ms | 0 / 12 | 18.468 ms | 14.533 ms | 15,650 KiB | 43,850 KiB |

| SafariUsageBundle | 76.254 ms | 71.674 ms | 62.775 ms | 0 / 12 | 60.642 ms | 96.445 ms | 18,252 KiB | 47,438 KiB |

| MobileSafariSettings | 534.935 ms | 520.226 ms | 610.491 ms | 12 / 12 | 1,725.644 ms | 3,612.856 ms | 52,842 KiB | 145,768 KiB |


The distribution build won ten, nine and nine pairs against the ordinary Cuts Anything release, respectively. Its median CPU fell from 20.458 to 18.468 ms, 68.254 to 60.642 ms and 1.966 to 1.726 seconds. The comparison includes the distribution profile and PGO together. Cuts Anything remained behind Borer on both smaller inputs at two cores. All tools reached all six, 65 and 1,989 independently witnessed starts. No paired run reached 4×.


The training, distribution qualification and timing receipt SHA-256 values are `714f7c8bfb4a4e78261388330a7f75cced3c085848c15dbd5d6c6419d2351e10`, `c20c567ef8247f52125d542b9016e283c123e33fd0884d740d7ef5db7d869996` and `68e4e987934e23ea681bc7f7104e56b5a247d5bdf9e9ece94fd705f955ea0f79`. The CLI and MCP identities are `5a6c9ef954c973043f3ac19d359c437ed3d3e3de47b2469f2ca62e09154f832b` and `38fc4e1e16388ce58e2ebaef67014f1d83dc64d0b7c3088b09289db8d050f973`.


### Combined callee, SSA and document work

Prototype `daca09504c90` adds three changes to the `9253bd9a68df` benchmark build. The callee analysis avoids allocating AArch64 alias lists and skips the register walk when there are no eligible direct callees. HIR recount and SSA taint share operand counts, use bounded stable user adjacency only when there are unknown roots, and retain existing budget charges. Semantic staging reuses one bounded JSON digest buffer for the derived IR, SSA and optional HIR, preserving each document's byte limit and digest order. This combination does not isolate individual speed effects.

Each small or medium cohort uses 20 balanced five-lane rounds on physical CPU 26 or CPUs 26 and 28. The earlier and combined packed builds use the same unnamed writer and standard compression, with the experimental line-sizing shortcut disabled. The ordinary lanes use the existing native store. The large cohort has 16 balanced four-lane rounds on the eight matched cores and seven workers. Both packed builds take the ordinary route there. All runs start fresh and preserve the earlier exact TSV. Every distinct timed packed layout passed detached CLI integrity and exact CLI and MCP replay. No pair reached 4× against Borer.

| Cohort | Earlier packed wall | Combined packed wall | Stock Borer wall | Combined wins vs earlier packed | Combined wins vs Borer |
| --- | ---: | ---: | ---: | ---: | ---: |

| CloudBookmarksAccountsNotifier, one-first | 21.671 ms | 20.273 ms | 20.506 ms | 16 / 20 | 13 / 20 |

| SafariUsageBundle, one-first | 68.561 ms | 65.697 ms | 107.940 ms | 13 / 20 | 19 / 20 |

| CloudBookmarksAccountsNotifier, one-repeat | 22.993 ms | 20.651 ms | 21.734 ms | 18 / 20 | 14 / 20 |

| SafariUsageBundle, one-repeat | 67.858 ms | 64.887 ms | 108.272 ms | 17 / 20 | 20 / 20 |

| CloudBookmarksAccountsNotifier, two-first | 18.705 ms | 18.146 ms | 17.871 ms | 11 / 20 | 12 / 20 |

| SafariUsageBundle, two-first | 46.003 ms | 42.363 ms | 60.978 ms | 15 / 20 | 18 / 20 |

| CloudBookmarksAccountsNotifier, two-repeat | 19.196 ms | 19.035 ms | 17.468 ms | 11 / 20 | 8 / 20 |

| SafariUsageBundle, two-repeat | 46.446 ms | 43.047 ms | 61.279 ms | 14 / 20 | 19 / 20 |

| MobileSafariSettings, large-first | 535.337 ms | 531.435 ms | 586.400 ms | 11 / 16 | 16 / 16 |


| Cohort | Ordinary control wall | Combined ordinary wall | Earlier packed CPU | Combined packed CPU | Borer CPU | Combined packed RSS | Borer RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |

| CloudBookmarksAccountsNotifier, one-first | 38.923 ms | 39.958 ms | 12.728 ms | 11.718 ms | 14.848 ms | 19,338 KiB | 43,592 KiB |

| SafariUsageBundle, one-first | 96.879 ms | 97.085 ms | 56.541 ms | 52.909 ms | 99.598 ms | 21,370 KiB | 44,514 KiB |

| CloudBookmarksAccountsNotifier, one-repeat | 41.893 ms | 41.346 ms | 13.245 ms | 12.099 ms | 15.605 ms | 19,482 KiB | 44,908 KiB |

| SafariUsageBundle, one-repeat | 98.667 ms | 95.173 ms | 55.603 ms | 53.024 ms | 100.294 ms | 21,282 KiB | 44,476 KiB |

| CloudBookmarksAccountsNotifier, two-first | 36.467 ms | 36.631 ms | 13.094 ms | 12.329 ms | 14.524 ms | 19,822 KiB | 43,816 KiB |

| SafariUsageBundle, two-first | 73.834 ms | 72.461 ms | 58.409 ms | 54.721 ms | 94.660 ms | 22,302 KiB | 47,238 KiB |

| CloudBookmarksAccountsNotifier, two-repeat | 36.903 ms | 37.804 ms | 12.972 ms | 12.086 ms | 14.897 ms | 19,868 KiB | 43,792 KiB |

| SafariUsageBundle, two-repeat | 73.837 ms | 71.137 ms | 59.075 ms | 54.540 ms | 94.089 ms | 22,306 KiB | 46,920 KiB |

| MobileSafariSettings, large-first | 536.219 ms | 531.435 ms | 1,973.536 ms | 1,893.306 ms | 3,629.546 ms | 57,226 KiB | 148,882 KiB |


The packed CloudBookmarks lead now repeats at one core by both median and paired majority. At two cores it stays behind by median in both cohorts. SafariUsageBundle led at both affinities in both packed cohorts. The ordinary combined build still trails Borer on CloudBookmarks in every cohort and on SafariUsageBundle at two cores. On MobileSafariSettings it preserves the lead with the ordinary store. The packed route is a scratch implementation. Its one-core wins do not close the normal-store gap.


The combined build's packed archive, semantic document, ordinary archive and cross-format receipts are `b6b1e5a16d24f2af34ec5a05c989d289bfb2c734c0c799e27f93eddf63d3f51e`, `7b536386576a950d959127f1091c4a6b3d7ef443a9458a351b82b882074d94e4`, `0bb2f9f4479f1590078c4fa48f33f637d82d893bd5456c5f67b2e7916b1fe10e` and `14fc6ff055594c569f4e88da6474afaf2232da37356360c21a869896a1bd3153`. They include all 4,368 iOS rows, 460 IR and SSA documents, concurrent MCP reads and all 13,286 macOS, Windows and PS2 rows. Formatting and all 1,672 executed release tests passed across 45 targets, with 20 ignored and three filtered. The test clone corrected one inherited private-module import in a test. Its patch and passing log are `5d211f3ba66514a78d340b64283c77d6ff5856e7c52a90555864dce6b9de8fa7` and `de54f913c38ac04874c696ef74c691de7fa2dda21cd17d8df5bc3cf1ec9cf71b`. The frozen timed runtime sources match the test clone.


The combined CLI and MCP identities are `85cf54affda01c7e1e03d6ab9ec102b4d7d287ce0a07cfa8cb7998f7ae485bb1` and `6b1b2a75083b4ec1039fa4ac02b6b131be2905e16a72a27fa1b0a4f1c0ac384b`. The matched receipts in table cohort order are `2dce845475f7b938755c53c0058c230958f141e93c7495d3f9a130ca3c4bb3ac`, `297e63e3de819fefad30cdc2e09f086d1fb21153461a51f6cd3c7de36f9c18f5`, `bf32babf06287c261ecf5286c2e4a5f7b947d7d564c2b137e1cd8881fa4139e6`, `8ce388ee5b9a1536d9a1b1c52e6d8b98b7f0ded470c803650e4f3423cc9f554a`, `c7f472affb36a5e0a1b2df5e2529291d2c53325206ccf5d63a7953026d2cf1e4`.


### Diagnosing the ordinary large-input wait

An instrumented release reproduced the 4,138-row MobileSafariSettings archive through an ordinary store. It ran on four physical cores with SMT while the distribution build was active elsewhere, so the trace is diagnostic and separate from the rankings. The single pack preparer spent 137.5 ms in pack file sync and 190.1 ms in pack-directory and ancestry sync. The result publisher spent 384.7 ms waiting for prepared groups. In this trace result-file sync finished after pack durability in only two of 33 groups, for 0.229 ms of exposed time. Result-directory sync overlapped the next group's preparation for 81.063 of 87.482 ms. Final pack and result verification were each under 2 ms. This points to overlapping independent pack durability work as the next larger wall-time opportunity.

The overlap receipt SHA-256 is `977ac28936c38018d41f3370b54d350d35f68bb2654b27618fc97113d1e3ca1f`.

### Overlap two ordered pack preparers

The scratch CLI assigns consecutive groups to two preparers while retaining the existing two submission credits. Each preparer uses the original pack writer and durability sequence. The publisher consumes groups in submission order, even if the later pack is already durable. It publishes that group's results only after the earlier group is ready. Claims are released after acknowledged result durability. A failed earlier pack can leave a reusable later pack without exposing the later result rows.

The two eight-core cohorts ran 16 balanced rounds each with separate order seeds. They used seven Cuts Anything workers, the same input, ordinary native stores and stock Borer on the same assigned physical cores. A single candidate executable supplied the one- and two-preparer lanes. Both reproduced every original byte in the 4,138-row TSV and all 1,989 witnessed entries. Detached replay used the stock `31bbf51bdfa6` MCP reader with unchanged on-disk format.

| Cohort | Ordinary Cuts Anything wall | One preparer wall | Two preparers wall | Borer wall | Two-preparer wins vs one | Two-preparer wins vs Borer |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| First | 520.085 ms | 526.718 ms | 477.864 ms | 581.760 ms | 15 / 16 | 16 / 16 |
| Repeat | 541.509 ms | 528.583 ms | 491.050 ms | 624.622 ms | 14 / 16 | 16 / 16 |

| Cohort | Ordinary Cuts Anything CPU | One preparer CPU | Two preparers CPU | Borer CPU | Two preparers RSS | Borer RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| First | 1.919 s | 1.892 s | 1.830 s | 3.511 s | 58,304 KiB | 144,950 KiB |
| Repeat | 2.081 s | 2.045 s | 2.012 s | 3.821 s | 58,694 KiB | 145,614 KiB |

The two-preparer paired median advantage over one was 29.277 ms on the first cohort and 39.819 ms on repeat. The sweep phase fell from 434 to 409 ms and from 458 to 415.5 ms. Every candidate lane retained a median of 33 packs. Peak RSS increased by 554 and 1,390 KiB against the same-binary one-preparer lane. The 4× target remained open and none of the 32 Borer pairs reached it.

The focused suite passed 35 tests with one ignored. A blocked first pack allowed its successor pack to become durable while no result batches were visible. Injected pack data sync errors on the first and second preparers left zero and 128 durable result rows respectively. Both runs released claims and resumed to the full detached archive. Additional injected pack directory, result file and result directory sync errors also recovered to the exact archive.
First and repeat timing SHA-256 values are `b4683e3b571aab455416b05cd9b41634fceb7bc109eb849798a45c6b1cd5b69d` and `d877ba7e39fe061d0e1042819093c7d22c090373ba47a36520746491dd4f4843`. The three focused receipts are `ce8a7c231ece3f945940680a98c688f81616d45507017f5db614c823111af476`, `e52a5a664202ba4a8849f8a3866edc84c77c23d5b4fe53c17ace64e2bd030117` and `ffc06c8f024881db436715433ec5ca4276eb0d99446338340b0536bb6c8cc766`.

### Integrated native build

The callee, HIR and document-buffer changes landed in `bdb75db`. The ordered parallel scheduler landed in `5f9c8be`. It uses two pack preparers for pools of at least four workers in the existing eligible full-export path. The default stays within the previous two-group submission limit. The release qualification used exact source fingerprint `9f9bd4a1740d` and no packed-store route.

All 1,670 executed release tests passed, with 20 ignored and three filtered across 44 targets. The existing four-worker cancellation, resume, and independent-slice tests ran with the new default. The normal iOS replay verified all 4,368 pinned rows and exact CLI and MCP archives after detaching both source paths. The two-lane release passed the same three ordered-prefix and pack file EIO cases, and it recovered from pack directory, result file and result directory EIO with all 4,138 large-input pins intact. The macOS, Windows and PS2 binaries retained all 13,286 archived rows in fresh and detached workflows with both three and four workers. On the macOS ARM64 Mach-O toolchain binary, the three-worker run showed the original preparer thread and the four-worker run showed both new preparer threads. The two exports were identical.

- Full release tests SHA-256 `98a35d8907aa5bfbe24c7fcd30dd2a40723bb774be453abefb2d917a3687cc9e`
- iOS archive replay SHA-256 `6440de0295e59ce2ab8254fb295de4c4adbb92d3e3e212ac9457574affc4783e`
- Lane ordering and pack file EIO SHA-256 `c7a59751ba9898f2739615e8065f08f7ab339d7c9b5a5fa0410e3b3600866a93`
- Recoverable sync EIO SHA-256 `8fb742e3eed14d1f923d85b809dd36f415a98b40e554f84338da2f45e016d1fe`
- Three-worker cross-format replay SHA-256 `652c95e751ba18314611d139b89e10421e7ce6a66ab6a246e061d9f5d9727b61`
- Four-worker cross-format replay SHA-256 `7e3e6a6ab2db3bc7afb3b1ee9aa4bedd5224aa49c30c64dfb3eea582df01774a`
- Preparer threshold observation SHA-256 `136d691bbdf0adcdb02e5c5704bcd264e902511a97b9f0c222fd30d417844710`

The exact native build ran 16 balanced rounds per case against the prior ordinary build, its distribution variant, and stock Borer. All lanes were pinned to the same assigned physical cores within each case, used fresh ext4 destinations and matched the established output and verified-start gates. The distribution build includes PGO and fat LTO. Each comparison measures the child from startup through durable export. Cuts Anything additionally retains the authenticated result artifacts. In the ordinary lane, large MobileSafariSettings improved against the prior ordinary build in all 16 pairs and beat stock Borer in all 16. Peak RSS for the large row was 1,890 KiB higher than the prior ordinary build and 85,676 KiB below Borer. CloudBookmarks remains behind stock Borer at both affinities. SafariUsageBundle leads on one core and trails on two cores. No Borer pair reached 4×.

| Cohort | Prior ordinary wall | Prior distribution wall | Integrated ordinary wall | Borer wall | Integrated wins vs Borer | Integrated CPU | Borer CPU | Integrated RSS | Borer RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier, one core | 41.094 ms | 38.913 ms | 39.930 ms | 21.239 ms | 0 / 16 | 19.236 ms | 15.665 ms | 19,560 KiB | 44,944 KiB |
| SafariUsageBundle, one core | 98.253 ms | 92.250 ms | 97.929 ms | 113.604 ms | 13 / 16 | 64.942 ms | 103.145 ms | 21,236 KiB | 44,622 KiB |
| CloudBookmarksAccountsNotifier, two cores | 35.740 ms | 35.177 ms | 35.949 ms | 17.217 ms | 0 / 16 | 18.426 ms | 14.533 ms | 19,790 KiB | 43,846 KiB |
| SafariUsageBundle, two cores | 71.127 ms | 68.716 ms | 70.165 ms | 63.080 ms | 3 / 16 | 65.135 ms | 96.661 ms | 22,278 KiB | 46,888 KiB |
| MobileSafariSettings, eight cores | 524.084 ms | 505.726 ms | 472.713 ms | 588.266 ms | 16 / 16 | 1,866.525 ms | 3,624.327 ms | 58,556 KiB | 144,232 KiB |

The integrated CLI and MCP SHA-256 values are `934982548869fe271b244968e70a28b0cfe8f4717bfb7177a86ee44af24c6f1b` and `e1d7dd6b6af1adb753c9bdff19024f8a60152b436ea601b0875afbd9319f521c`. The matched timing receipt is `17e5e610826896e4e5373db555003332e3c59037e5f8512af589c545548aa746`.

## Cold store setup and packed distribution builds

### Observe the remaining cold work

The exact integrated ordinary build and the prior combined packed source each replayed the small original through twelve instrumented exports per route on physical CPU 24. All 36 rows and six verified starts matched in every run. The diagnostic ran while compilation was active on different cores. The ordinary store consistently made 20 sync calls. The presealed packed directory made five and the unnamed flat authority made four. All calls succeeded. Their median union of sync intervals was 28.769, 10.378 and 7.435 ms respectively. This is a syscall trace, separate from the measured rankings. Overlap and journal work can shift timings between events.

The exact ordinary control also passed a mutable-store workflow on both originals and on a fresh sweep into an incumbent directory with a sentinel. Independent CLI and MCP processes submitted two imports concurrently. A fresh server reopened both new artifacts and checked the original pinned first sweep page, pseudocode and IR. An import outside the configured root returned a failure. With the original and standalone snapshots detached, normal CLI and MCP replay verified all 36 and 194 prior rows and reproduced the exact archive.

The sync trace is `8f110e9fb095cc1bc82abbd2db68f3fd9505ae4e8e5b81971a7d2fc8801c02ed`. The small, medium and incumbent workflow receipts are `93cbc1acce626f87ed1e9318f90d8f6589c5fd994630fb364974116d0e3b4e97`, `85dee814c236fb6db22da8602c977483e2a31dc30f81806c08ea9825b2254337`, `9c13cbd832fa09da2364b6743b48073668f1b24ade9babf4f119f18d44a2a33f`.

### Does the directory layout retain the packed lead?

The existing distribution script built the exact same packed experiment source `daca09504c90` with fat LTO and PGO. Training used the instrumented project executable and checked-in fixtures. Both compressed authority layouts still contain the same authenticated native records. Independent qualification replayed all 230 original rows and their complete archives through detached CLI and MCP. It checked 460 IR and SSA documents across 469 pages and concurrent MCP readers. This qualification covers the existing immutable authority design.

Each ranked cohort used 20 balanced five-lane rounds on CPU 26 or CPUs 26 and 28, with one or two Cuts Anything workers respectively. Both packed distribution lanes ran the exact same executable. The directory lane uses its early private-directory sync. The flat lane uses the unnamed writer. The same-source non-PGO packed control uses the flat writer with standard compression. The current ordinary control is fingerprint `9f9bd4a1740d`. Stock Borer 0.3.0-dev used automatic workers on the same assigned cores. Runs used warm originals, fresh ext4 stores, and the artifact-only wait4 timer from startup through durable export. Every distinct authority and outer shape passed detached CLI and MCP replay, including different two-worker groupings.

| Cohort | Prior packed release | Packed distribution directory | Packed distribution flat | Stock Borer | Directory wins vs Borer | Flat wins vs Borer |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier, one-first | 22.448 ms | 21.496 ms | 20.333 ms | 21.880 ms | 10 / 20 | 14 / 20 |
| SafariUsageBundle, one-first | 65.093 ms | 59.440 ms | 57.641 ms | 106.744 ms | 20 / 20 | 20 / 20 |
| CloudBookmarksAccountsNotifier, one-repeat | 21.747 ms | 20.627 ms | 20.002 ms | 20.096 ms | 8 / 20 | 12 / 20 |
| SafariUsageBundle, one-repeat | 64.479 ms | 60.159 ms | 57.816 ms | 108.070 ms | 20 / 20 | 20 / 20 |
| CloudBookmarksAccountsNotifier, two-first | 18.914 ms | 18.811 ms | 17.575 ms | 17.393 ms | 6 / 20 | 10 / 20 |
| SafariUsageBundle, two-first | 43.042 ms | 40.594 ms | 39.479 ms | 60.060 ms | 17 / 20 | 20 / 20 |
| CloudBookmarksAccountsNotifier, two-repeat | 18.595 ms | 18.448 ms | 17.622 ms | 17.114 ms | 6 / 20 | 9 / 20 |
| SafariUsageBundle, two-repeat | 44.455 ms | 41.512 ms | 41.317 ms | 61.872 ms | 17 / 20 | 19 / 20 |

| Cohort | Prior packed CPU | Directory CPU | Flat CPU | Borer CPU | Directory RSS | Flat RSS | Borer RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier, one-first | 12.220 ms | 11.600 ms | 10.958 ms | 15.981 ms | 16,316 KiB | 16,290 KiB | 47,028 KiB |
| SafariUsageBundle, one-first | 52.658 ms | 47.474 ms | 46.241 ms | 98.724 ms | 17,892 KiB | 17,918 KiB | 47,222 KiB |
| CloudBookmarksAccountsNotifier, one-repeat | 12.302 ms | 11.301 ms | 10.800 ms | 14.367 ms | 16,312 KiB | 16,328 KiB | 47,518 KiB |
| SafariUsageBundle, one-repeat | 52.864 ms | 47.660 ms | 45.900 ms | 99.059 ms | 17,912 KiB | 17,936 KiB | 47,454 KiB |
| CloudBookmarksAccountsNotifier, two-first | 12.363 ms | 11.956 ms | 11.066 ms | 13.177 ms | 16,312 KiB | 16,320 KiB | 46,830 KiB |
| SafariUsageBundle, two-first | 55.304 ms | 50.105 ms | 48.832 ms | 93.454 ms | 18,878 KiB | 18,834 KiB | 50,066 KiB |
| CloudBookmarksAccountsNotifier, two-repeat | 12.262 ms | 11.789 ms | 11.258 ms | 13.483 ms | 16,296 KiB | 16,344 KiB | 46,578 KiB |
| SafariUsageBundle, two-repeat | 55.554 ms | 50.042 ms | 48.890 ms | 94.297 ms | 18,982 KiB | 18,886 KiB | 50,370 KiB |

The flat distribution path retained the CloudBookmarks one-core median and paired lead in both runs. It stayed behind by median at two cores. The packed directory led SafariUsageBundle by both criteria in all four cohorts. It did not establish a paired majority on CloudBookmarks. Distribution compilation reduced both layouts' CPU relative to the ordinary packed release in all cohorts, and their peak RSS fell roughly 2.5 to 3.0 MiB. The extra directory checkpoint remains consequential near CloudBookmarks' narrow margin. None of the matched pairs reached the 4× threshold.

The timing receipts in cohort order are `d089e77250cc84f2b1ab2e43a009090e70ebb5a4c6ceb762144d53c05f6d1fd2`, `d6668ba711c1fe9999cc8d20c5b68dbd03661e33d39d4f4d1c869e8b54f198d4`, `6fd6a416209bdc4f9daabb7424fa153885a6ef493f3c9c6d4011d7ac2575a889`, `ae925de9fb62a59bb8fa009e35a3751670ca1733344b28d9316e648cefa1cba3`. The distribution training record is `47d2b4e0ee39351edec0959e5d56474e02a2fe7b1f32d35018a3249cbfc83318`. The packed and semantic qualification receipts are `61f2de50ee81551068c1a30c9f2bbece850bdb1d25697c2033e12f8d9b34e5b0` and `e22be486da0a9566eecb00122ebbc96e1149f8b9a74c8231b67c8327e1866965`. The CLI and MCP SHA-256 identities are `0a3b47dc8c064e31700a88915db4c7b6fbbd22679b6158e65f27874fb2406a63` and `4eecae32a5b3aa6305afaa91cdd6aad023f341b8753c148f2b903b6f9d54579a`.

### Mutable bootstrap directory prototype

Scratch build `77f9b94ee224` uses the same durable presealed directory sequence around a versioned `ZWBOOT01` authority. The 56-byte outer header binds the old capsule body to a fresh bootstrap instance. At cold success the wrapper contains only the authority. Pinned reads can use a verified temporary view before activation. The first mutable use serializes activation under an interprocess lock, restores an ordinary native store, syncs the generation, installs it without replacement, and records activation before returning a writable lease. Later writes use that native generation. The activation witness rejects loss of an already activated generation. Ordinary import replies report the actual nested native snapshot path.

The route prototype is Linux-only and requires an eligible thin ARM64 Mach-O, absent destination, default limits and candidate deadline, and one effective worker. Both plain settings and the exercised in-memory draft settings passed the real end-to-end CLI and MCP gates for the two originals. They replayed by digest before activation, rejected a TSV destination inside the wrapper, and raced CLI and MCP writes. A new server reopened both writes, enforced its configured import boundary, and saw the same pinned pseudocode and IR. CLI and MCP reproduced all 230 rows after detaching the original and standalone snapshot. An additional independent copy of only the native generation, with both the bootstrap authority and all snapshots removed, reproduced the exact CLI and MCP archives. An alias and occupied-output check passed on the small input.

The exact storage implementation also recovered from injected private file, wrapper and activation sync failures in isolated tests and preserved an incumbent on a no-replace collision. The preexisting native root sentinel, two-worker request, explicit nondefault deadline and large iOS input used the ordinary route. The large fallback verified all 4,138 rows detached. An independent fallback check preserved all 13,286 macOS, Windows and PS2 rows. All 1,677 executed release tests passed across 45 targets, with 22 ignored and three filtered. The Rust test clone corrected the same inherited private-module import as the earlier packed build, with the frozen runtime source unchanged.

Both cold timing cohorts used 20 balanced five-lane rounds on physical CPU 26 and fresh ext4 destinations. The prototype default, prototype in-memory draft and immutable directory use the same executable. The in-memory draft uses the five existing scratch switches for private capture, plan reuse, memory workspace, inline barriers and volatile cache avoidance. The ordinary lane is the integrated native build `9f9bd4a1740d`. Timings include startup through durable export. Activation and later writes were exercised separately. All timed runs retained the six or 65 independently verified starts, and every scratch marker authenticated the exact prior inner authority. Detached replay separately checked every store shape.

| Cohort | Current ordinary | Bootstrap default | Bootstrap memory | Immutable directory | Borer | Bootstrap memory wins vs Borer |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier, matched-first | 43.478 ms | 30.592 ms | 22.309 ms | 22.788 ms | 20.159 ms | 5 / 20 |
| SafariUsageBundle, matched-first | 96.749 ms | 77.156 ms | 65.033 ms | 65.083 ms | 108.839 ms | 20 / 20 |
| CloudBookmarksAccountsNotifier, matched-repeat | 40.417 ms | 30.205 ms | 22.165 ms | 22.315 ms | 20.319 ms | 6 / 20 |
| SafariUsageBundle, matched-repeat | 97.390 ms | 77.052 ms | 66.554 ms | 64.551 ms | 108.524 ms | 19 / 20 |

| Cohort | Current ordinary CPU | Bootstrap default CPU | Bootstrap memory CPU | Immutable directory CPU | Borer CPU | Bootstrap memory RSS | Borer RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier, matched-first | 19.640 ms | 20.092 ms | 12.431 ms | 12.415 ms | 14.198 ms | 19,690 KiB | 47,048 KiB |
| SafariUsageBundle, matched-first | 64.002 ms | 64.203 ms | 52.989 ms | 53.210 ms | 97.762 ms | 21,428 KiB | 47,212 KiB |
| CloudBookmarksAccountsNotifier, matched-repeat | 19.162 ms | 19.882 ms | 12.364 ms | 12.247 ms | 14.393 ms | 19,732 KiB | 47,040 KiB |
| SafariUsageBundle, matched-repeat | 63.943 ms | 63.772 ms | 53.280 ms | 52.834 ms | 98.460 ms | 21,516 KiB | 47,914 KiB |

The in-memory bootstrap reduced its CloudBookmarks median by 45% against the current ordinary store on repeat. It still lost by median and paired majority to Borer on that input in both cohorts. SafariUsageBundle led in both cohorts. The wrapper's median paired overhead relative to the immutable directory varied by fixture and run. The bootstrap remains a scratch route. Its matched results cover one worker, and no paired comparison reached 4×.

- First and repeat timing SHA-256 `93381965efd3944498e4787c77545aa2681c0fddef0b8562f0c9a6de18589c46`, `beca9d032c3909066d4e0b30737d0cbd06bfbef2e4e8efad788676c8f519a1a8`
- Default and tuned mutable workflow SHA-256 `6dc472fceeb510edce962b416ad58c3011f706259522259a70188d640cf743e3`, `747f1cb8ccfc296509304cc9dfe65e2d44100302fe483a5377c08e5517be5138`, `b34f10456d1292155ba7735383bc11d82f653dea0413682066f02628c6457d95`, `d9aab1ac116343aa69b5d3c56f2378c0686f5cab3d7e8197daa80700c31fad4e`
- Alias, fallback and full release tests SHA-256 `735a0bb0f00cf494db1c6c4eb297407af755098f567c8ef985512af50f2d08c6`, `ee1552d1a4e41df2a97a6ca06c6714f0f13f2f0d7765eb2acd3c7e3ae8a9a67c`, `f4b00484fa7d2147b650177b6ec667bf1fdb544238ea3385902a359fcd315971`, `bd84c852d90cd75b1ee519d760739915fe1e014c19a438aedf72822047351802`

The CLI and MCP identities are `63063b921ecd54088c7e138bdb8b291d3a0cebf905002f36e304b38922f59e15` and `991ba4548412e1fea3a168fc7b80868e30f405a28e046ae5b0afce169ba9ef9a`.

### Move the ordinary pack checkpoint earlier

A separate native experiment moves the first pack's ancestor-directory sync alongside analysis while retaining the pack-leaf sync after link and the result sync before progress or TSV publication. Exact tracing observed 2.300 ms of ancestor sync overlap a worker snapshot open. In two independent 24-pair one-core cohorts, the on/off wall medians were 40.211 / 39.747 ms and 39.828 / 39.779 ms. The on lane won 10 and 15 pairs respectively. The paired medians changed from 0.963 ms slower to 0.654 ms faster. All 36 original rows and detached artifacts matched, and replacement, sync failure and canonical fallback tests passed. The experiment remains isolated because the wall-time gain did not repeat.

The two checkpoint timing receipts are `26020c970766793b7b53b6e5b39abe4dce1a8b74a16acbff5b466cddcfc8bb05` and `4d58ef1b751dd9710bd90e659b72fca26d8d5c3075fd3c085a82f2ab66bb20bf`.

### Coalesce sampled snapshot reads

An isolated Rust patch coalesced contiguous verification pages while preserving the V2 digest, its original sampling limits, and each typed error. The trace model predicted 48 to 28 seek/read pairs on CloudBookmarks and 72 to 28 on SafariUsageBundle. The release test suite passed 1,672 tests with 20 ignored. The two tested plans reproduced all 17 archived CloudBookmarks witness records, and a detached CLI and MCP run preserved all 4,368 original rows and pins.

The matched ordinary-store trial used 18 position-balanced triples per case on an AMD Ryzen 9 9950X3D under WSL2, one or two physical cores for the smaller cases and eight for the large case. It used warmed originals, fresh ext4 destinations, stock Borer, and the same verified-start and exact archive gates. Timing covers child startup through durable exit.

| Input and physical cores | Prior Cuts Anything wall | Coalesced wall | Borer wall | Coalesced wins vs prior | Coalesced wins vs Borer |
| --- | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier, one | 38.934 ms | 39.218 ms | 20.256 ms | 7 / 18 | 0 / 18 |
| CloudBookmarksAccountsNotifier, two | 35.890 ms | 36.189 ms | 17.307 ms | 9 / 18 | 1 / 18 |
| SafariUsageBundle, one | 96.269 ms | 95.866 ms | 107.764 ms | 9 / 18 | 13 / 18 |
| SafariUsageBundle, two | 72.213 ms | 73.227 ms | 61.423 ms | 9 / 18 | 2 / 18 |
| MobileSafariSettings, eight | 475.175 ms | 481.780 ms | 583.739 ms | 7 / 18 | 18 / 18 |

On the large input, median CPU rose from 1.782 to 1.814 s and peak RSS from 57,518 to 58,288 KiB. The candidate won at most nine of 18 pairs against the prior Cuts Anything release. It remains outside the next bootstrap build. No measured pair reached 4×.

- Candidate `59cc47fed624` CLI SHA-256 `4e3fbe8987b77de15135d182b6bf84100593693a5e3aa9bb10b9bada439fddb3` and MCP SHA-256 `a31c45d251ca5fb3de9a5abbb56cc04c7b02deb762682aeb993dad31eb4b1153`
- Full matched timing SHA-256 `a8dd65f8f7b21be9b3ed2121eb9a35553e5958bd414921c236f1f06502635603`
- Detached proof and full test log SHA-256 `6e924e9fbaeb1bc856acca9b05a682e1713e6ab14f7b99d47992b546afdf82ac` and `cae7a41992cfd5f6ea83bce0771135f474195239b3eeb4c3561de480083c95f7`

### Select the private draft policy without tuning switches

Scratch build `cfc70b9e37e5` replaces the bootstrap's tuning switches with a typed policy scoped to its private directory. A Linux descriptor and mount check selects a writable, system-owned tmpfs. Other environments use an unpublished directory beside the destination. The explicit one- and two-worker CLI routes select this experimental bootstrap. Implicit workers, explicit three workers, a custom deadline, an incumbent destination and the larger input use the ordinary store. The large native fallback also includes the two-preparer scheduler.

Untimed checks on both worker counts preserved all 230 authentic small and medium pins. A new CLI process replayed the sealed store before activation. Concurrent CLI and MCP imports both survived activation and reopened from a fresh process. Detached runs verified the hydrated native graph and semantic pins with both the original source and bootstrap wrapper absent. On MobileSafariSettings, blocking the first pack kept all result rows unpublished while its successor pack became durable. Injected pack-file sync failures retained 0 and 128 rows and released claims. Pack-directory, result-file and result-directory failures also resumed to the exact 4,138-row offline CLI and MCP archive.

The ranked arms used warm original files and fresh ext4 destinations with child startup through durable exit. The normal CLI carried no tuning switches. Each row is a separate physical-core budget on the same WSL2 host. The one-core cohorts also included the previous switch-tuned bootstrap. All arms met their established output and independent start gates. The verification checked every authenticated member on every bootstrap trial and reopened every distinct capsule layout offline afterward.

| Input and physical cores | Verified starts | Typed wall | Ordinary wall | Borer wall | Typed wins vs Borer | Typed / Borer CPU | Typed / Borer peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier, one | 6 | 20.382 ms | 39.423 ms | 21.019 ms | 10 / 16 | 12.423 / 15.784 ms | 19,718 / 47,240 KiB |
| CloudBookmarksAccountsNotifier, two | 6 | 18.885 ms | 35.746 ms | 16.956 ms | 3 / 18 | 12.527 / 12.593 ms | 19,960 / 46,680 KiB |
| SafariUsageBundle, one | 65 | 65.936 ms | 91.325 ms | 108.569 ms | 15 / 16 | 53.682 / 97.961 ms | 21,428 / 47,604 KiB |
| SafariUsageBundle, two | 65 | 44.246 ms | 68.182 ms | 59.215 ms | 18 / 18 | 54.671 / 91.823 ms | 22,588 / 50,398 KiB |
| MobileSafariSettings, eight | 1,989 | 470.498 ms | 480.058 ms | 579.223 ms | 18 / 18 | 1.753 / 3.532 s | 59,120 / 150,852 KiB |

The small one-core result passes the wall and paired gates in this cohort by a median difference of 0.637 ms and a paired median difference of 0.244 ms. It requires an independent repeat. The small two-core result still favors Borer. None of the Borer pairs reached 4×. A separate constrained-mount cohort reproduced an ENOSPC failure before authority or TSV installation in all four small and medium worker-count combinations. That failure blocks a default deployment of this exact build.

- One-, two-, and eight-core timing SHA-256 `e1189c38756152aa3ab2ad636827ece53c8f464d328c85b3c495743c86caae32`, `2d43fcc844ed9ef7a286d020ff9d818354e186dde6f2e1526a83b0564c565c23`, and `05c4b79e12aa7caf119eeaab03e66891f889761a9605f8f07a9138bb76449dd9`
- No-switch, one-worker small and medium workflow SHA-256 `17cfa9220e2ac886df0eb4b29ea37823589d040f4fbab682e697fe8769de60b1` and `250336d2ee76217076b28e10f1b79c43ab44aab4b5b3848e5f32382c14e3318e`
- Ordered prefix and retry SHA-256 `6691ed239550524add1ecc7aa5f26308ba817e4e28469e437244d7cfc4d678fe` and `9bcd51fd1f70a0a259617fb1695060add883b40f3347ba63bb978c4b1a656f3e`
- Fallback eligibility and constrained mount SHA-256 `4273dc6aecb7bc687bd0625c878f61b8afde0827917570fefeeb95551ed8b42e` and `11071ba40c3d6fe5e4b3b9d70b7bf129701a37d24cd7ddd5844599960c5a8e30`

The `cfc70b9e37e5` CLI and MCP SHA-256 values are `bfd554015ead69491688be39674f7bb64c6ec33a479b1a0bae94275375fb4230` and `e5672b87f498baf1f333af373b83fc88fda5a8d5636a680596eb451a05c95544`. A four-worker cross-format check preserved all 13,286 macOS, Windows, and PS2 rows, with receipt `d46bc86f7af5132501dca22add495b85e06707fbb6e7c638e62a66bb7ca889b1`.

### Retry bounded private preparation on destination storage

Scratch build `ba5f14db04ea` retries private prep once beside the destination after a typed resource exhaustion on verified tmpfs. Both the authority and TSV use the original publication barriers after preparation returns. Bubblewrap mounted real 4 KiB and 16 KiB tmpfs filesystems for the original 70,560-byte CloudBookmarks and 96,944-byte SafariUsageBundle. The initial version failed on every run. The recovery version succeeded with either one or two workers on each original, leaving the expected bootstrap authority and exact, independently witnessed export. All 460 result rows across the four runs reopened offline with matching pins. The regular one-worker workflow again proved concurrent CLI and MCP mutations and detached native replay.

| Input and physical cores | Verified starts | Recovery wall | Ordinary wall | Borer wall | Recovery wins vs Borer | Recovery / Borer CPU | Recovery / Borer peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier, one | 6 | 21.484 ms | 40.085 ms | 19.861 ms | 8 / 16 | 12.528 / 14.323 ms | 19,514 / 47,188 KiB |
| CloudBookmarksAccountsNotifier, two | 6 | 20.532 ms | 42.311 ms | 17.065 ms | 5 / 18 | 12.874 / 12.957 ms | 19,672 / 47,094 KiB |
| SafariUsageBundle, one | 65 | 69.668 ms | 106.172 ms | 107.591 ms | 15 / 16 | 52.999 / 98.411 ms | 21,430 / 47,412 KiB |
| SafariUsageBundle, two | 65 | 44.417 ms | 72.208 ms | 60.661 ms | 18 / 18 | 55.416 / 91.893 ms | 22,332 / 50,668 KiB |
| MobileSafariSettings, eight | 1,989 | 492.500 ms | 500.646 ms | 584.602 ms | 18 / 18 | 1.757 / 3.531 s | 58,792 / 146,946 KiB |

The separate seed and exact source build reproduced the SafariUsageBundle and MobileSafariSettings leads. CloudBookmarks fell behind Borer again even with one core. No Borer pair reached 4×. A higher tmpfs capacity exercise exposed a second resource path. At 160 KiB, SafariUsageBundle reached batch publication in the private draft, where the retry on the discarded writer replaced the typed I/O error with a generic diagnostic. The recovery implementation still failed on that input and remains experimental.

- One-, two-, and eight-core timing SHA-256 `691bf6a8f6c08b825ae8d40e57b2e10bd3f0c59307fa0dea7092b355526e1838`, `5e713322776f65864fc78b55db9877b7234d3b848fb02bbe94b0337c43f4b4a1`, and `56d29485c239d6326516693d38d71f22eb3f9c2eb2bea7e19fa02fb1ff66357c`
- Constrained tmpfs and ordinary one-worker workflow SHA-256 `5c3f718d3d851981b0cb2d27282fd17cd2d2b1ed6667bde4b6de56b104f6fff4`, `61fed0aff7c21934f1472b5956ae9d801e3a0efa26d5cc6c8fe16acafd8188ea`, and `beb525e4be593072f96cff571e31b9f2694424b7cc94cfb3714181bee6cefa1d`
- CLI and MCP SHA-256 `1a37e074984132ac220111540466943fe7cef0721939ee847659205002a6a668` and `6df73efd0c582c2264240fd25006e423dd6e4e89410ccbe6280e86917ce273a6`

The `ba5f14db04ea` release test clone passed all 1,682 executed tests, with 22 ignored and three filtered. The standard test-only import correction is `5d211f3ba66514a78d340b64283c77d6ff5856e7c52a90555864dce6b9de8fa7`. The full test log is `d7b891310ab2f1fb706645a4774ec1d9b0d972c50eb1e745876cd55cc082f4be`.

### Preserve the resource error when a batch must be restaged

Scratch build `42d6efa392ba` retains the original I/O kind after a writer permanently discards its staging file. Sweep retry still treats that writer as terminal. Bootstrap recovery can now recognize space or quota exhaustion and repeat the private preparation on destination storage. Actual mounts of 4 and 88 KiB for CloudBookmarks, and 16 and 160 KiB for SafariUsageBundle, passed with both one and two workers. All eight exports matched the exact archived pseudocode and reopened all 920 saved rows with their original graph and semantic pins offline. Four additional runs bound disk-backed directories at both memory-mount candidates and passed the same checks. The unconstrained one- and two-worker workflows again verified the sealed authority, concurrent CLI and MCP mutation, and detached hydrated-native replay.

MobileSafariSettings retained the ordered publication guarantee under the same block and five fault cases. Both terminal pack failures preserved the EIO cause and stopped with the expected 0 or 128 durable rows. The other three sync faults recovered within the appropriate retry path. Every case verified the exact 4,138-row detached result. A four-worker replay of the macOS, Windows and PS2 originals preserved all 13,286 rows. These are untimed checks of `42d6efa392ba`. Its distribution timings remain pending.

With each of one and two workers, the normal MCP route matched every one of 460 IR and SSA documents, 469 pages, and 230 graph and semantic pins against the exact `9f9bd4a1740d` ordinary reference. The hydrated native route reproduced the same page and document hashes without the original files, standalone snapshots, or embedded authority. Detached CLI reproduced both TSVs with zero new publications. The release test clone passed all 1,682 executed tests, with 22 ignored and three filtered, using the same test-only import correction.

- Higher-capacity prior observations SHA-256 `3dbdcc4620681db71aca11cf4e8421c52c6f33c1f1c2a179b1b8e9935dfbc9c0` and `8ec980fa2aba96278c474ab1f45525f1d6468b5e9f0141138480b2c8f8f8957e`
- Early and late resource-recovery SHA-256 `45b67cbb38c51f7a94320351e443f3a5035012fc96f7b8b518c95ecb01c8f4ce` and `2bef11f296fc1d9ff1f643d7910839d774a40f2faaa5d56a4911edef8b3cf5d2`
- Disk-backed mount fallback SHA-256 `2344f2abea4292e16dfc969d0bce7d2c0873c68b615a6bfcda898024bbf166e9`
- Ordinary one-worker workflow SHA-256 `9ca2deafac3527d17409a008d68b4a6eca3a0f10653bef895ee9380a4f161c94` and `6cbe1af330ca7c0967bf5baf0b7ce997229b601552b80748f54be13c46caeb15`
- Ordinary two-worker workflow SHA-256 `f78e2144a129f465f45d3ec5c74c48caea6ff18b271b109136ed9c2e20ebd90d` and `d2a2d2bc773674e66a64ec15390ed33300af83a7a4458fe5f701b51d87752421`
- Ordered-prefix, retry, and cross-format SHA-256 `f2946f1fae398bcbccd01badcc76bf985b9f776bea3628edf530ccd3b53565a9`, `af4ab0c413808e453c5e0c0674f5b52f191a790a0f3e5e4c78a8c5b988089765`, and `da009e008e7b67a07463752fa18bc44358c6c2f69a890ce58fc1253fbdf557b3`
- Full semantic document replay and test log SHA-256 `45463851d5640c8ca7de84d6a01568dff1ec7b828ab34a9d9f91ce21822f1cc8` and `c6a507fc26882689f60a8803f87e4c00f2f3b0bca68bbd550bd3402153d1906d`
- CLI and MCP SHA-256 `0e39cf6cc5330413ab8ff52946d25e2bf68743235d3889261425b2dc44954789` and `5df70e99945036c763b402b8a1146ca510f1f67eb604cfb058486867dc38b392`

### Repeat the paired trials with the distribution profile

The same frozen `42d6efa392ba` source built for x86-64 Linux with the repository's fat-LTO distribution profile and profile-guided optimization. Training used the instrumented Cuts Anything build and checked-in fixtures. The distribution CLI and MCP reproduced the one- and two-worker mutating workflows and the exact 230 original pinned results without tuning switches. Both capacity tests repeated all four detached cases after retrying privately on destination storage.

Two independent position-balanced cohorts ran per budget, with stock Borer 0.3.0-dev and same-source release controls, warm original pages and fresh ext4 destinations. The one- and two-core cases used logical CPU 26 and CPUs 26 and 28, respectively. The eight-core case used logical CPUs 0, 2, 4, 6, 8, 10, 12 and 14 and seven Cuts Anything workers. The timer measured child startup through durable exit. All timed trials met the exact archive and independent start gates. Every distinct capsule layout reproduced its full archived results in detached replay. CLI whole exports on the small and medium inputs used explicit workers. The large input used the ordinary native store.

Each table cell reports the first and repeat cohort in that order. CPU and peak RSS come from the timed child.

| Original and physical cores | Verified starts | Cuts Anything wall, ms | Borer wall, ms | Cuts Anything paired wins | Cuts Anything CPU, ms | Borer CPU, ms | Cuts Anything peak RSS, KiB | Borer peak RSS, KiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier, one | 6 | 19.989 / 19.915 | 20.321 / 20.090 | 11/20 / 10/20 | 11.357 / 11.534 | 14.085 / 14.463 | 16,332 / 16,334 | 47,236 / 46,586 |
| CloudBookmarksAccountsNotifier, two | 6 | 19.883 / 18.409 | 17.476 / 16.957 | 4/16 / 4/16 | 12.172 / 12.294 | 14.545 / 13.345 | 16,398 / 16,326 | 46,578 / 47,224 |
| SafariUsageBundle, one | 65 | 59.147 / 58.315 | 107.946 / 108.272 | 20/20 / 20/20 | 47.661 / 47.264 | 99.325 / 99.436 | 17,978 / 17,906 | 47,718 / 47,488 |
| SafariUsageBundle, two | 65 | 40.998 / 41.444 | 61.090 / 61.200 | 13/16 / 15/16 | 50.200 / 49.860 | 94.665 / 94.575 | 18,992 / 18,970 | 50,584 / 50,244 |
| MobileSafariSettings, eight | 1,989 | 493.423 / 491.854 | 601.754 / 612.429 | 16/16 / 16/16 | 1,589.243 / 1,699.574 | 3,641.056 / 3,691.026 | 54,582 / 54,738 | 151,056 / 150,636 |

Both one-core CloudBookmarks medians favored Cuts Anything by less than 0.34 ms. Its second cohort split the pairs evenly, and both two-core cohorts favored Borer by wall median and paired majority. SafariUsageBundle and MobileSafariSettings met both gates in every distribution cohort. No Borer pair reached 4×. The bootstrap and these timings remain experimental. Default multicore worker selection and broader store compatibility need separate qualification.

- One-core first and repeat timing SHA-256 `afd83271cad877b011675ce121a276320e8960c1777d783c5d5c29881bd016b1` and `163eaf7abb22644ed2e46eaa1f5eff0a83d5f3f80348fccad4d9361f5e35cd7f`
- Two-core first and repeat timing SHA-256 `ee6931a95d05b269ecc189381eca41e8894740d5de08835a0743f7d538f10d82` and `ad1ddeaf5411452c02144bd31a62e9851c918ad665e4d9d60875d65cc5732b9d`
- Eight-core first and repeat timing SHA-256 `e4b9298b99adbcb292cfe71c7495ebe8847a4600c404fa9871e14535105858ba` and `f40ee0548e88fe5cf13faf011bd9236074f0474fe9833a5679cf42aec760b55a`
- Distribution CLI and MCP SHA-256 `e9219bd194e6d816d60c8d3394074d608615b2ee400fdfbded33cf75e553ef2f` and `a9a4626a3c6e9df0de3d55d4a2c6ad64601ebe4f9cef0315a59f1fcc860728a4`

### Compare streaming and buffered compact graph verification

Two isolated release builds share the same pre-install declines. Buffered `b3e73a98a974` reconstructs the unspelled graph before accepting a new compact encoding. Streaming `337625088712` compares the decoded records with the original graph as it reads them. The frozen manifests differ in only `src/graph_codec.rs`, `src/store.rs`, and `src/store/indexed_graph.rs`. The five matched cohorts used 18 position-balanced triples with stock Borer, explicit worker budgets, fresh ext4 destinations, warmed original pages, and the same physical CPUs and timing boundary as the distribution comparison. They preserved all 4,368 archived rows and all independently verified starts. Every distinct capsule layout passed detached CLI and MCP replay. The large input used the ordinary store.

| Input, cores and cohort | Buffered / streaming / Borer wall, ms | Buffered / streaming CPU, ms | Buffered / streaming peak RSS, KiB | Streaming wins vs buffered | Streaming wins vs Borer |
| --- | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarks, one, first | 20.362 / 20.851 / 21.405 | 12.595 / 12.900 | 19,622 / 19,746 | 7/18 | 9/18 |
| CloudBookmarks, one, repeat | 21.301 / 20.288 / 19.972 | 12.594 / 12.472 | 19,668 / 19,678 | 12/18 | 7/18 |
| CloudBookmarks, two, first | 19.902 / 19.735 / 17.084 | 12.905 / 13.260 | 19,892 / 19,848 | 7/18 | 1/18 |
| CloudBookmarks, two, repeat | 19.515 / 19.649 / 17.390 | 13.113 / 13.548 | 19,900 / 19,944 | 10/18 | 1/18 |
| SafariUsageBundle, one, first | 67.283 / 66.763 / 111.877 | 55.325 / 54.747 | 21,340 / 21,418 | 8/18 | 17/18 |
| SafariUsageBundle, one, repeat | 66.467 / 66.808 / 109.661 | 54.453 / 54.717 | 21,368 / 21,270 | 8/18 | 18/18 |
| SafariUsageBundle, two, first | 44.107 / 46.053 / 62.400 | 55.045 / 56.477 | 22,376 / 22,314 | 6/18 | 15/18 |
| SafariUsageBundle, two, repeat | 46.061 / 45.262 / 60.764 | 56.157 / 56.111 | 22,392 / 22,382 | 7/18 | 13/18 |
| MobileSafariSettings, eight | 495.653 / 490.139 / 597.520 | 1,880.085 / 1,850.105 | 58,690 / 59,200 | 11/18 | 18/18 |

CloudBookmarks improvements changed direction across cohorts and two-core CPU rose in both. The small-input candidate remains buffered. The single large cohort showed a 30 ms median CPU reduction and a 5.5 ms wall reduction with streaming. Large-input attribution still needs a repeat.

- One-core timing SHA-256 `b833d21ee83259241039cea97e7b23458ad57d12d2f60c2f956a1a0fa2989804` and `5255f0e5baaa4b4b37a312ada97b473501e72aed8aa8a70c2e5221eb2cdcd7ad`
- Two-core timing SHA-256 `2280bf2232a6c53bc1582ff83e257ef1d1934829b4dbe6193994cea24640d515` and `ff7195413dd374db644233b8a5a980e1ea5a3d594649a1c8fad989622d62d34f`
- Eight-core timing SHA-256 `0b11f2c5881d428cd8b755918ea649a01a0e0eb1839981ef87159d8204af122a`

### Decline compact publication when private verification cannot complete

A one-shot EINTR on the private CloudBookmarks result link made the sweep retry finish without its verified export stream. The prior automatic route stopped with a missing-stream error. The revised route discarded the private attempt, completed through the ordinary native store, and reproduced all 36 exact detached results and all six witnessed starts. Combining the same interruption with a hard authority-directory sync error left both public outputs absent and preserved the I/O error. The legacy benchmark route retained its prior missing-stream failure, while the unfaulted revised route installed the bootstrap and replayed all 36 records. The five-lane untimed receipt is `1bc90f737cf599aeb5c85cb2fe7a848a07dd851351f63cd7602622da85390fc2`.

The separate qualification-only build `fcad9ab038ed` limits the aggregate members to 100 KiB and the TSV to 16 KiB. CloudBookmarks' 94,560 member bytes fit and its 30,810-byte TSV exceeds the test cap. SafariUsageBundle's 215,528 member bytes reach the earlier member cap. The automatic route produced the exact ordinary archive on both inputs and authenticated all 230 rows offline. Both legacy benchmark invocations left the outputs absent with the original bound diagnostic. The capacity-controlled binary was excluded from timing. The receipt is `917f6586f73094969ff9d4a82ac783becc37e639a63766575e2d613609022770`. The buffered production-shape test clone passed all 1,682 executed tests, with 22 ignored and three filtered, using the same test-only import correction. Its log SHA-256 is `1b20e8da009b85bbe791d965515e23eebe34999d4d60bcd0ede6aac66687c758`.

### Reuse the descriptor from the format probe

Scratch release `f370d1a44183` uses the admitted regular descriptor when the named input version still matches. Its format check uses the first bytes actually copied into the hashed snapshot. An independent scratch-path test observed two source opens on the baseline and one on the candidate. When the path changed between admission and capture, both reopened it and analyzed the new original bytes. All four cases reproduced their exact archives and detached result pins. The regular one- and two-worker CLI and MCP workflows and eight real capacity-recovery runs also passed. The source-identity receipt is `a08ca507f40f485a134aedec21616310eb7f78891e44ee8ca159d7e8f54a9b5e`.

Separate 18-triple cohorts used the unchanged buffered `b3e73a98a974` control, stock Borer, fresh ext4 destinations and the same physical core and archive gates. The values below are median wall times.

| Input, cores and cohort | Reopened / reused / Borer wall, ms | Reused wins vs reopened | Reused wins vs Borer |
| --- | ---: | ---: | ---: |
| CloudBookmarks, one, first | 21.740 / 22.114 / 20.636 | 6/18 | 8/18 |
| CloudBookmarks, one, repeat | 22.326 / 21.923 / 20.273 | 13/18 | 9/18 |
| CloudBookmarks, two, first | 19.545 / 19.748 / 17.437 | 7/18 | 4/18 |
| CloudBookmarks, two, repeat | 19.994 / 20.095 / 18.013 | 9/18 | 3/18 |
| SafariUsageBundle, one, first | 65.420 / 64.996 / 108.886 | 11/18 | 18/18 |
| SafariUsageBundle, one, repeat | 65.399 / 65.711 / 107.013 | 7/18 | 18/18 |
| SafariUsageBundle, two, first | 46.391 / 46.383 / 62.275 | 9/18 | 17/18 |
| SafariUsageBundle, two, repeat | 45.739 / 46.381 / 61.527 | 6/18 | 17/18 |
| MobileSafariSettings, eight | 496.730 / 499.732 / 607.201 | 10/18 | 18/18 |

The 0.1 ms differences in CloudBookmarks CPU changed direction at one core and slightly favored the original capture at two cores. The reuse route remains an isolated experiment. All per-input CPU and RSS medians, independent witnesses and exact tool identities are in the receipts.

- One-core timing SHA-256 `7495d4d72353cac0d2df5d5455be1dcac053f9ffb8a9b0c4a223ff7f8c76aa63` and `6654b5371312f3040f91a8b496a47d731532aee977197a1c7236548a3e16745f`
- Two-core timing SHA-256 `b3e4c7aeb4bf71c6ef74ad302e6f33494c8965fe6b588f077b7f4bd17181cc89` and `fae6266f50ebf4e424ee0016b8c1efd1a9bedf8671bf0d937a56a21509cba218`
- Eight-core timing SHA-256 `33f5c44e817e95598de08bcf992486e512922062dc511c83b074a98bb0c7a6f8`

### Cross worker counts on the same two cores

Two 18-triple cohorts held the exact distribution binary, Borer build, physical CPUs 26 and 28, fresh ext4 destinations, and coverage checks fixed. Only the explicit Cuts Anything worker count varied. One worker took 23.513 and 22.712 ms on CloudBookmarks. Two took 18.795 and 18.484 ms, winning 17 and 16 pairs against one worker. Stock Borer took 17.690 and 17.851 ms, and the two-worker route won five and nine peer pairs. On SafariUsageBundle, two workers took 41.181 and 42.114 ms against 62.653 and 63.808 ms for one and 62.917 and 62.250 ms for Borer. The two-worker route won 16 pairs against each comparator in each cohort.

The small two-worker lane also reduced median CPU from 14.545 and 14.783 ms to 12.289 and 12.379 ms. The same physical CPU allowance gives two workers the stronger default on these fixtures. No peer pair reached 4×. The receipts are `64aefdcdada4a6a9029308967f380e5649f4945355140c201c47dfacc4b563a8` and `a6273e815c929f0cdd7ed034bb4f100501a43656c810a542c8fb094119d553e1`.

### Profile user cycles on the small original

Four independent sampling blocks ran 36 fresh CloudBookmarks exports each on the symbolized release of `42d6efa392ba`. The capture checked all six witnessed starts and all 36 rows in all 144 runs and repeated detached replay. Application symbols were checked against the captured ELF build ID. Samples excluded kernel and off-CPU time. Blocks recorded 358–502 events and 79–84% named application weight, below the predefined thresholds of 1,000 events and 85%. Much of the unnamed application weight came from loader activity before named Cuts Anything frames appeared. These measurements point to hypotheses for a controlled experiment.

The two-core graph-analysis slice gained about 0.86–0.88 million sampled weighted cycles per export at both sampling periods. Non-returning-target analysis overlapped that slice. The strongest trace traversed instruction text decoding inside a non-returning-target proof. The current proof cache belongs to each worker image. The data motivates counting repeated requests across workers before attempting to reuse those proofs.

The profile capture and summary SHA-256 values are `62e3ad3cb59ef8e87e8ef8be4f1148005d60e9d4b36b4c93947455f7bf1ec8ff` and `aaee78f09fd7c7d4ea79b4143ea4366ac2e064ccc29d8c0a69288c70f675ed31`.

### Store existing raw segments in a private bootstrap

Release `97bd422c9ac1` uses the existing raw-segment encoding and CRC when `CUTS_BENCH_BOOTSTRAP_RAW_PACKS=1` is set for a verified private bootstrap. Both lanes use the same CLI and MCP binaries. The compressed control sets no switch. The large input enters the ordinary native route in both lanes and serves as a control for the unchanged format.

Independent comparison of four actual cold authorities decoded every compressed segment and checked the corresponding raw bytes, CRC, coordinates and artifact IDs. CloudBookmarks avoids 13 deflate streams and grows from 96,080 to 176,595 bytes. SafariUsageBundle avoids 39 and grows from 218,903 to 712,125 bytes. The compressed and raw forms matched all 97,702 and 582,217 logical column bytes, respectively. The old `42d6efa392ba` CLI passively replayed both raw authorities and its MCP hydrated them. The older `9f9bd4a1740d` CLI and MCP reopened the hydrated native store with all source snapshots and the wrapper absent. The two readers matched all 230 graphs, both exact TSVs, and all 460 IR and SSA documents over 469 pages.

Each row uses 18 position-balanced triples, fresh ext4 outputs, the same physical CPUs per case and an identical stock Borer export lane. All 4,368 results and 2,060 witnessed starts passed their archive gates. Every distinct physical layout reopened offline.

| Input, cores and cohort | Compressed / raw / Borer wall, ms | Compressed / raw CPU, ms | Compressed / raw peak RSS, KiB | Raw wins vs compressed | Raw wins vs Borer |
| --- | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarks, one, first | 21.279 / 20.969 / 20.656 | 12.787 / 12.255 | 19,606 / 19,456 | 10/18 | 8/18 |
| CloudBookmarks, one, repeat | 20.736 / 19.865 / 20.387 | 12.475 / 11.982 | 19,602 / 19,218 | 10/18 | 12/18 |
| CloudBookmarks, two, first | 19.103 / 18.781 / 17.346 | 12.496 / 12.424 | 20,074 / 19,746 | 10/18 | 4/18 |
| CloudBookmarks, two, repeat | 18.552 / 18.337 / 16.911 | 12.677 / 12.331 | 19,852 / 19,614 | 10/18 | 4/18 |
| SafariUsageBundle, one, first | 66.699 / 66.318 / 110.465 | 53.852 / 53.704 | 21,350 / 21,848 | 11/18 | 17/18 |
| SafariUsageBundle, one, repeat | 67.097 / 67.034 / 111.394 | 54.647 / 54.282 | 21,502 / 21,864 | 9/18 | 17/18 |
| SafariUsageBundle, two, first | 44.195 / 44.579 / 61.103 | 55.197 / 55.794 | 22,422 / 23,060 | 7/18 | 18/18 |
| SafariUsageBundle, two, repeat | 43.247 / 43.667 / 60.635 | 55.146 / 54.825 | 22,488 / 23,108 | 10/18 | 18/18 |
| MobileSafariSettings, eight | 487.590 / 480.397 / 598.059 | 1,792.879 / 1,804.380 | 58,664 / 58,770 | 10/18 | 18/18 |

CloudBookmarks saved 0.532 and 0.493 ms of median one-core CPU. It beat Borer by both gates in only one of the four small cohorts. Expanded authority size and the slower SafariUsageBundle medians at two cores remain relevant tradeoffs. The large row reflects variation between identical native paths. No Borer pair reached 4×. The raw switch remains experimental.

Qualification-only build `5e1c1247eb27` sets a 128 KiB aggregate member limit. Both compressed CloudBookmarks writes fit. Both raw candidates exceed the private limit and retry through the ordinary native path. The two fallback stores again contain deflated graph and semantic segments despite the process retaining the raw switch. All four runs reopened their exact 36 records and witnessed starts offline. The cap-controlled artifacts were excluded from timing. The separate raw writer and draft scoping tests passed.

- One-core timing SHA-256 `462b2a2f9cfd4e4599689f4ae262dc654c661627c71d4a28603870ee985a1c09` and `2415ec6535f91baf119d795e062955ddf5cf3d771d2d7be002a3cc423555c8da`
- Two-core timing SHA-256 `8aa3af0054ceb63672b9bcf6dccf9316117f3ac8fc11d2d7f5272c73b01a8c67` and `f7d5facf8184f0974fa59c531fa6362c2857fba2deaccb285030f04822808118`
- Eight-core native control SHA-256 `8d760e3e0533e25f7bb655bbe48e2c1f6d24c54fabfa3a410eca8de3d09111a8`
- Small and medium wire proofs SHA-256 `b41900405d9b4a6eb6bb638f935898a619ae642e9fe4269ccece1549d0a28571` and `e4a9b7a33c728be66d3a4bd0593da8df77d6b8d4dcdd16fbce5440cabe5d5eca`
- Older-reader compatibility SHA-256 `4c9bad7d79167ce4b7886bad89b4b05085c1684067c4b39ae105154c7e99c823`
- Capacity-control and raw writer test SHA-256 `ff2bc931ed9edd3be4447afc7cd5f9ee5edc41b2464dad138143eb3663f06487` and `505b58395c780a67cc9b4762897eea6af150d4695a3579f46ed344235b59e532`
- CLI and MCP SHA-256 `d03400c44e06da2e144165460c5047e2957fcf1631cdbd9972431107e324ba37` and `d841ec74172c1fb29b4a9b6b5bbacbd459a8135acfa5e71c54a616656580affe`

### Share the no-return proof memo across exact native captures

Release `3cc0f15647d4` reused the existing depth-keyed proof memo across worker images on the same verified ARM64 Mach-O snapshot. Public reads and graph semantics stayed unchanged. The focused replay gave the two worker images alternating entries from all 36 CloudBookmarks graphs and compared their exact graph bytes. Separate caches missed 7 and 23 times. The shared cache missed 29 times. There was one duplicated key and its result was a negative proof. The alternating replay measures duplicate keys under a deterministic assignment. Timed cohorts used the normal worker scheduler.

The exact one- and two-worker CLI and MCP workflows passed. All 4,368 iOS rows and their witnessed starts replayed exactly across five 18-triple cohorts. The macOS, Windows and PS2 originals retained all 13,286 rows in four-worker detached replay. On CloudBookmarks, the shared one-core lane took 21.908 and 21.095 ms against 21.680 and 20.496 ms for local caches. On two cores it took 19.450 and 18.834 ms against 19.129 and 19.053 ms. CPU rose in all four small cohorts. The large candidate saved 26.7 ms of median CPU, while wall medians differed by less than 1 ms. The shared memo stays outside the current small-input candidate.

- One-core timing SHA-256 `400a97e0c98085f1537a18396fe30519f8c801fcb8e820508858ec3c9f5bdda3` and `85fb687a404e58a7a70d5ec4af91b2f6c1a4dc19d5fbc32720248b9675bcd3cb`
- Two-core timing SHA-256 `69553f63e83dc46607be9ea641bd13bfc9561ef53ab070a6f3ff70eb8b3a945b` and `f6e75cef69f8cee72bf32e4259acbe753f5ae266fa0a06d2b71cbfa2917dd08c`
- Eight-core timing and cross-format SHA-256 `6072bb33d393c7ca7370d6a5598b0848abd381fde8a1b8fd60269686e57bd9fc` and `ddef404bb69dcdce789ba72669d56b059187e5551d30745d490368eb308a1f7a`
- Witnessed overlap replay SHA-256 `3ba5d6d63673036aba4df1b479cd7580ca902ff6cb9e328424fe9ef3deae9052`

### Stop private proof traversal at a definitive reachable return

Release `aeef306e2b74` trials a cutoff for private AArch64 no-return proofs on an owned, checked snapshot. In the initial traversal, a reachable return settles the proof only before a call has been accepted. A provisional call followed by a return may have its continuation removed by refinement. Once the cut map is fixed, a reachable return is decisive. The public graph traversal uses the original path. Two focused cases checked these distinctions and all 13 integration tests for function graphs passed.

With the raw-pack switch enabled, both worker counts reproduced all 230 exact small and medium graphs, both TSVs, and all 460 IR and SSA documents. The original reader, current candidate and two older readers reproduced the same detached records. All 13 and 39 raw segments per input passed their CRC and authenticated byte checks. All four inner raw capsules matched the qualified raw-only reference byte for byte. The ordinary large fallback reproduced all 4,138 pinned results. The macOS, Windows and PS2 control exports also preserved all 13,286 rows. These are correctness results. The separate timing cohorts compare the exact raw-only and early-return builds.

- Focused and graph integration test SHA-256 `a67df2ed3669421241c7e9ab54fa71d7e0ca087514400eb174cc8e4904bc9acb` and `97762c5d3db642283cb312022a034929416b30d1584ad5d0160aee1b5aa2495b`
- One- and two-worker semantic replay SHA-256 `d17ed5e5cfcb0eec07274a6dca86020a691c474bd363e5d5f86fa07bae1ef3ea` and `27489d736ffdce8e2e1ef15dd56d3016080ebd26213fdd7f8d1080b3a2e14e1d`
- Physical pack, large fallback and cross-format SHA-256 `eca276a781689b594ae44b14e32885c4b66f8b1756dee1c0db4f144c59c74de3`, `aa0eb826a6da6ab3bcd0bb36fee78e906f57ef008878e16e82b3bc58bfb88135`, and `ad21fceb63a14dfa885eac498732a590395db0e4ec80b2fe704e6b4362bed99d`

### Rank raw pack storage in the PGO distribution

The exact `97bd422c9ac1` source built with the standard dist fat-LTO and PGO script for Linux x86-64. Training followed the checked-in ordinary sweep script. The matched runs hold both executables fixed between compressed and raw. Only the typed private raw switch changes on eligible inputs. All runs use warm originals, fresh ext4 output, the same physical cores within a cohort, and position-balanced triples. Each cohort has 18 paired runs per arm. Both branches meet the same independently witnessed starts, exact exports, and detached integrity checks. The large input remains on the ordinary native path on either setting.

Cells with two observations report the first and repeat cohorts in that order. Peak RSS is recorded in KiB.

| Input and cores | Compressed wall, ms | Raw wall, ms | Borer wall, ms | Raw CPU, ms | Raw peak RSS | Raw paired wins vs compressed | Raw paired wins vs Borer |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarks, one | 21.278 / 19.295 | 21.194 / 19.626 | 21.252 / 19.949 | 11.626 / 11.346 | 15,912 / 16,052 | 10/18 / 9/18 | 9/18 / 9/18 |
| CloudBookmarks, two | 18.229 / 17.705 | 18.220 / 18.161 | 17.325 / 16.883 | 11.679 / 11.329 | 16,234 / 15,912 | 10/18 / 6/18 | 7/18 / 4/18 |
| SafariUsageBundle, one | 59.329 / 59.929 | 59.082 / 58.973 | 108.518 / 109.169 | 47.907 / 47.605 | 18,368 / 18,312 | 7/18 / 13/18 | 18/18 / 18/18 |
| SafariUsageBundle, two | 41.368 / 41.772 | 41.324 / 40.608 | 61.344 / 61.751 | 49.257 / 49.832 | 19,508 / 19,366 | 9/18 / 10/18 | 15/18 / 17/18 |
| MobileSafariSettings, eight | 487.509 | 474.708 | 592.554 | 1,667.609 | 54,890 | 11/18 | 18/18 |

The raw lane led both CloudBookmarks one-core medians by 0.058 and 0.323 ms and split both sets of paired runs. Borer led by both criteria in both two-core cohorts. The distribution results leave the CloudBookmarks speed gate open. The large wall difference between settings reflects two runs of the same ordinary path.

Both worker widths matched all 230 graphs, all 460 IR and SSA documents, both TSVs, and the raw-only release's exact inner capsules. Current CLI and MCP, older wrapper readers, and older native readers passed replay after detaching the original, snapshots and authority as appropriate. All CLI replay paths published zero new rows. The one- and two-worker qualification receipts are `a3b04299e4477e5a5c8f1cb5a6bdfbe6b947f7b9176546baa60c9a9d0a3f5e0e` and `15d338bceaa3ecd41c10e14ccc947fed9bb6171e6c4ceb38b1b36e4ec6153103`.

- One-core timing SHA-256 `ea5a48043d86071ac54fdf528402d8c6b4e1af4aee51eb2e85a23fd727c216ed` and `20c40df1d64baa1a929b7bf4ed801eab6ad748bd5722d1cb26a035768504231f`
- Two-core timing SHA-256 `0bca3b773c6b502c99228160433016ec63810632c940eb45ca81343ba9226cf8` and `7f7075ad6b1034d5656157a56977a29fd143be7b02cdaaec3ab920eedb02ddb8`
- Eight-core timing SHA-256 `0ede2f054807a9128589e1054703290fce9d3bcc08d8a63e629ff548ee9dc8e2`
- CLI and MCP SHA-256 `dda2fc10c94d17e1a21012a69b7944dd4e1a144c367e2e565a75cc8ccbbd6465` and `dd654379be47b98f1e0f3d135f2b4fcebc8ec692534a77ee1161adb50f63eefe`

### Measure the private-return cutoff separately

The release comparison changes only `analysis.rs` from the raw-only release. Both Cuts Anything arms use raw packs on the two small originals and the regular native store on the large input. The two builds passed the same exact exports and detached pin gates in five 18-triple cohorts. The current return shortcut remains outside the raw-only candidate.

| Input and cores | Raw control wall, ms | Private cutoff wall, ms | Borer wall, ms | Cutoff CPU, ms | Cutoff peak RSS, KiB | Cutoff paired wins vs raw control |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarks, one | 22.018 / 22.939 | 22.401 / 22.634 | 20.778 / 21.676 | 12.576 / 12.715 | 19,592 / 19,522 | 9/18 / 9/18 |
| CloudBookmarks, two | 19.538 / 19.776 | 19.573 / 20.307 | 17.642 / 17.865 | 12.918 / 12.876 | 19,944 / 19,834 | 7/18 / 8/18 |
| SafariUsageBundle, one | 67.074 / 66.299 | 67.139 / 68.425 | 108.262 / 109.003 | 55.277 / 55.783 | 22,188 / 22,086 | 9/18 / 6/18 |
| SafariUsageBundle, two | 45.614 / 47.382 | 45.585 / 45.465 | 62.392 / 61.477 | 56.187 / 55.971 | 23,266 / 23,216 | 11/18 / 11/18 |
| MobileSafariSettings, eight | 480.701 | 493.209 | 602.725 | 1,770.434 | 59,182 | 8/18 |

CloudBookmarks CPU rose in all four cohorts. SafariUsageBundle improved with two workers, while one worker used more CPU and both wall medians rose. The large native path used comparable CPU and the earlier release had the better wall median. All 18 large pairs still favored Cuts Anything against Borer.

- One-core timing SHA-256 `30ce71377cdabeecc6b186fb5ecae85f7e01a19c5004e1c60ee0135a8d76057a` and `1ad7999295ff6800ae640d8594a8e27643610d2b66079d9f8b283b244bbd3687`
- Two-core timing SHA-256 `af00f38bba84598af784fdd8fa699b37701820e249dc5d70fbb492e3961e4594` and `f042a4348efb08823a8ae3b84c21580294764f54f6f9b636384c08dfedf66ace`
- Eight-core timing SHA-256 `b259cae26abe1abf9558d5508783b562a1479f6e515ba333cfc4eb4736d804f3`

### Add independent Mach-O cold exports to distribution training

The standard training run covered import, preparation, sweep and paging. It never created a compact bootstrap through cold `sweep-export`. A supplement used the exact existing `97bd422c9ac1` instrumented executable for 48 fresh exports. It used the checked-in chained-fixup library, a library linked from the checked-in iOS object, and a generated control-flow library with 72 functions. Their exports contained 3, 10 and 72 rows. Each input used four runs per combination of one or two workers and compressed or raw packs. All 48 produced a bootstrap and exactly matched the independent pilot export. A second fixture build reproduced every training input byte for byte. The three original speed-test binaries were held out. The merge combines the new counts and the original profile with unit weight. Runtime source and release configuration stay identical. Training receipt SHA-256 is `ca2b8f9c4571f99a9be360a23173a993d08f7607100feda8be37658f89a63d47`.

The supplemental profile and original profile used byte-identical runtime source and matched fresh ext4 stores on WSL2, with warm inputs. Each cohort contains 18 position-balanced triples against the same stock Borer 0.3.0-dev binary. One core pins CPU 26. Two cores pin CPUs 26 and 28. Eight cores pin the even CPUs from 0 through 14. In both Cuts Anything arms, raw cohorts set the same private pack switch and compressed cohorts use the default. MobileSafariSettings uses the ordinary store. Wall time measures startup through durable exit. Every lane reached all 6, 65 and 1,989 independently verified starts, respectively. Both Cuts Anything profiles preserved and reopened all 36, 194 and 4,138 saved rows, respectively, with exact graph pins and pseudocode text after detaching the original and snapshot.

Each timing cell lists the supplemental profile, original profile and Borer, in that order. Pair counts compare the supplemental profile with the original profile and Borer, respectively.

| Input and cores | Packs | Seed | Wall, ms | CPU, ms | Peak RSS, KiB | Paired wins |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarks, one | compressed | 259627 | 20.825 / 20.908 / 21.932 | 11.211 / 11.556 / 14.919 | 15,438 / 15,566 / 46,420 | 7/18 / 9/18 |
| SafariUsageBundle, one | compressed | 259627 | 57.783 / 59.300 / 106.478 | 46.378 / 47.206 / 96.744 | 17,266 / 17,244 / 47,050 | 14/18 / 18/18 |
| CloudBookmarks, one | compressed | 263867 | 19.933 / 20.101 / 18.535 | 11.170 / 11.302 / 13.838 | 15,406 / 15,508 / 47,004 | 7/18 / 6/18 |
| SafariUsageBundle, one | compressed | 263867 | 58.320 / 59.071 / 107.558 | 47.267 / 47.306 / 98.298 | 17,332 / 17,202 / 47,274 | 7/18 / 18/18 |
| CloudBookmarks, two | compressed | 267979 | 17.817 / 19.036 / 17.892 | 11.740 / 12.126 / 12.790 | 15,744 / 15,654 / 47,176 | 13/18 / 7/18 |
| SafariUsageBundle, two | compressed | 267979 | 40.213 / 40.652 / 59.703 | 49.376 / 49.778 / 92.730 | 18,408 / 18,148 / 50,920 | 10/18 / 16/18 |
| CloudBookmarks, two | compressed | 272123 | 17.271 / 19.332 / 16.885 | 11.984 / 12.605 / 13.045 | 15,746 / 15,590 / 47,044 | 13/18 / 6/18 |
| SafariUsageBundle, two | compressed | 272123 | 41.772 / 40.891 / 60.745 | 48.804 / 49.046 / 93.141 | 18,332 / 18,154 / 49,806 | 8/18 / 15/18 |
| MobileSafariSettings, eight | ordinary | 276311 | 459.872 / 456.836 / 600.744 | 1,653.881 / 1,617.049 / 3,664.597 | 55,124 / 54,210 / 148,502 | 7/18 / 18/18 |
| CloudBookmarks, one | raw | 242771 | 20.611 / 20.679 / 20.476 | 11.173 / 11.536 / 14.970 | 15,106 / 15,270 / 47,164 | 11/18 / 10/18 |
| SafariUsageBundle, one | raw | 242771 | 59.045 / 58.835 / 107.547 | 47.078 / 46.747 / 98.426 | 17,848 / 17,748 / 47,522 | 8/18 / 17/18 |
| CloudBookmarks, one | raw | 247049 | 21.142 / 21.161 / 20.609 | 11.434 / 11.726 / 14.465 | 15,144 / 15,266 / 47,830 | 8/18 / 9/18 |
| SafariUsageBundle, one | raw | 247049 | 58.996 / 59.833 / 105.327 | 47.069 / 47.461 / 99.421 | 17,882 / 17,728 / 47,246 | 14/18 / 18/18 |
| CloudBookmarks, two | raw | 251233 | 17.452 / 17.419 / 16.962 | 11.777 / 11.808 / 13.309 | 15,450 / 15,344 / 47,094 | 7/18 / 7/18 |
| SafariUsageBundle, two | raw | 251233 | 41.181 / 41.320 / 60.635 | 49.133 / 49.966 / 93.050 | 18,934 / 18,890 / 50,660 | 10/18 / 17/18 |
| CloudBookmarks, two | raw | 255461 | 17.697 / 17.555 / 16.371 | 11.490 / 11.733 / 12.950 | 15,456 / 15,358 / 46,778 | 9/18 / 6/18 |
| SafariUsageBundle, two | raw | 255461 | 39.863 / 40.095 / 60.068 | 48.903 / 49.269 / 93.267 | 18,920 / 18,766 / 50,626 | 12/18 / 17/18 |

The supplemental profile lowered CloudBookmarks CPU medians in all eight small-input cohorts. With default packs and two cores, it won 13 of 18 pairs against the original profile in each repeat. Every CloudBookmarks cohort fell short of at least one gate. One raw two-core pair at seed `255461` reached 4.39× when Borer took 78.926 ms against its 16.371 ms median. No cohort met the 4× gate. SafariUsageBundle and MobileSafariSettings retained both gates against Borer in every cohort covering those inputs. This is an experimental distribution profile.

CloudBookmarks won 60 of 144 total pairs. Its reported final export phase alone exceeded one-quarter of the paired Borer wall time in 132 pairs. Dividing measured process CPU by the pinned physical core count gives an optimistic compute floor at the same amount of work. That floor exceeded one-quarter of Borer wall time in 131 of 144 CloudBookmarks pairs, 139 of 144 SafariUsageBundle pairs, and all 18 MobileSafariSettings pairs. These limits describe the measured work. They exclude any additional CPU and publication savings an implementation change could achieve.

The supplemental build also passed both one- and two-worker raw-pack qualification runs. Each replay covered 230 graphs, 460 IR and SSA documents, and both exact TSVs through current CLI and MCP and the older wrapper and native readers. Receipt SHA-256 values are `e746acc4346466b45c88789ef2026939644464166de75c5505efaa1f65c54f9e` and `63b6764d5166abcada2afa26cd6f9f62df25b1022887bc01c029c1ec1135cb53`.

- Stock Borer executable SHA-256 `7c160f4d5dc067855576567774b328539315986dd8aab5950176d8974c20cf6a`
- Supplemental CLI and MCP SHA-256 `cec555368bfbdc0bf2cca3f3112733d2727ab81db58107f895e2cea2bc3cfad4` and `6b90045efd96deffc6e2e41063df53c289cac2c6931df7b34162e491da590fd2`
- Supplemented profile SHA-256 `5619735566b8c87f5bb07bcc43abe0f64da6116bb6b2ba345e9ce40eb118efcf`
- Cohort receipt SHA-256 values by seed
  - compressed, eight cores
    - 276311 `a4eb023495c28e06f643d570579663111fd023dec828834480a411e06c70473a`
  - compressed, one core
    - 259627 `861ec0b459fb90265ca10ff7c8afb0099987f517b609ae0e86f1bdb806918829`
    - 263867 `61253e4e08aa3f0bbac3cc88be271e2b274b3ae2064918561059503eaa0e6f97`
  - compressed, two cores
    - 267979 `28a03686168fb56e40c388aad6ae9d4d391a3f64165124e092df05ae1b6fb477`
    - 272123 `7a8c70469f1e467dc4bbb34597290988b4fdc213ce57cbbd6d1297776f708aac`
  - raw, one core
    - 242771 `a64ba9385e12ab63a4ab53682b1d1d3c5f012dcce0620ed9628cf7a21ccf90c3`
    - 247049 `4a64bbe3dcc74940de508e8592ea779b934bdc79962e351dcbbaadd1b4d368bf`
  - raw, two cores
    - 251233 `2d74ad9f49a00a9041de1fc01a3a1f7813717b78d9fe5aa478e3011905c43c37`
    - 255461 `025c79adba92c2cfa4e33e1c63aee0b2c254e967f5cdff6e2a3c00343f7565bb`


### Isolate newer x86-64 code generation

The same `97bd422c9ac1` Linux x86-64 source and merged profile built with Rust 1.100.0 and fat LTO. The trial adds `-Ctarget-cpu=x86-64-v3` to the ordinary compiler flags. LLVM reported four profile hash mismatches with zero sampled counts discarded. The generic executable and stock Borer stayed fixed. The default compressed and ordinary stores used warm sources, fresh ext4 stores and separate one-, two- and eight-core WSL2 cohorts with 18 balanced triples each. The eight-core cohort passes seven sweep workers. The diagnostic wrapper's small synthetic tests finished on CPU 24 during the initial two-core cohort, so a third two-core cohort used a fresh seed after those tests ended.

The new CLI and MCP reproduced all 4,368 original rows with exact detached graph pins and pseudocode. All three tools reached the six, 65 and 1,989 independently verified starts. Separate raw-pack qualification with either one or two workers matched all 230 graphs, 460 IR and SSA documents, and both TSVs. The current and older readers reopened the saved artifacts offline.

Each cell lists the x86-64-v3 build, generic build and Borer, in that order. Paired wins compare the x86-64-v3 build with the generic build and Borer, respectively.

| Input and cores | Seed | Wall, ms | CPU, ms | Peak RSS, KiB | Paired wins |
| --- | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarks, one | 282047 | 20.921 / 20.632 / 20.244 | 11.341 / 11.494 / 13.996 | 15,428 / 15,068 / 47,252 | 10/18 / 10/18 |
| SafariUsageBundle, one | 282047 | 56.853 / 59.239 / 106.707 | 45.606 / 47.811 / 97.917 | 17,294 / 16,932 / 47,290 | 14/18 / 18/18 |
| CloudBookmarks, one | 286211 | 20.226 / 20.861 / 20.232 | 11.208 / 11.464 / 14.241 | 15,456 / 14,984 / 47,170 | 12/18 / 12/18 |
| SafariUsageBundle, one | 286211 | 58.584 / 57.192 / 106.933 | 46.438 / 46.397 / 98.314 | 17,340 / 16,880 / 47,324 | 10/18 / 17/18 |
| CloudBookmarks, two | 290359 | 18.599 / 18.450 / 17.382 | 12.077 / 11.806 / 14.083 | 15,710 / 15,246 / 47,080 | 9/18 / 7/18 |
| SafariUsageBundle, two | 290359 | 39.620 / 41.043 / 61.085 | 48.647 / 48.681 / 94.415 | 18,404 / 18,018 / 50,366 | 10/18 / 18/18 |
| CloudBookmarks, two | 294479 | 18.112 / 18.455 / 16.927 | 11.876 / 12.149 / 12.835 | 15,670 / 15,262 / 46,690 | 8/18 / 5/18 |
| SafariUsageBundle, two | 294479 | 41.081 / 41.106 / 60.389 | 49.129 / 49.743 / 93.963 | 18,334 / 17,986 / 50,534 | 11/18 / 16/18 |
| CloudBookmarks, two | 302681 | 18.442 / 18.168 / 17.270 | 12.329 / 12.094 / 14.211 | 15,766 / 15,296 / 47,314 | 5/18 / 5/18 |
| SafariUsageBundle, two | 302681 | 40.649 / 40.831 / 59.883 | 48.581 / 50.020 / 93.589 | 18,444 / 18,024 / 50,754 | 12/18 / 18/18 |
| MobileSafariSettings, eight | 298543 | 480.826 / 462.150 / 603.884 | 1,579.043 / 1,609.534 / 3,664.134 | 55,560 / 54,644 / 151,224 | 6/18 / 18/18 |

CloudBookmarks won a paired majority in both one-core cohorts. Its median was 0.677 ms slower in the first and 0.006 ms faster in the second. It lost by both criteria in all three two-core cohorts. SafariUsageBundle and MobileSafariSettings retained both leads over Borer. The candidate increased peak RSS in every cohort and slowed the large export against generic Cuts Anything. All 18 large pairs still favored the candidate against Borer. The generic distribution remains the control.

- x86-64-v3 CLI and MCP SHA-256 `e03fc679199bc1335227e307d689b640ff177a7f7e6df7e27c4644a0dc94bd7f` and `5ada9bbf50039c6ee6c41a9f8240c3f39bbd441bc90ad6614bab0473b2ff4e6c`
- One- and two-worker semantic receipt SHA-256 `a68ffd4ca4d04e288331b48e76a0a3487f72634a0624398bd1f8d0e4c38fc3c3` and `479fa735cdfd284e31fc77cb4456f7b5bb2eb324d2c365c4342436c322227fcb`
- Timing receipt SHA-256 values by seed
  - 282047 `90d1fc4a13abe1d84cbc794fb6a85051b6838f8f224fbe4f03003df99bef6f0d`
  - 286211 `a6f711e176b2a5294dfbe95e80d922a1402c6fe755bb7e7844775e22d31d4373`
  - 290359 `5eaf75a5531496add4cd22a3f2f14cd4fe78d313fc01e10a2efcac939b0c3719`
  - 294479 `462028e2dfa2ba6b485639516aa63b22a9e259b8c4389580df519c21d7a2489a`
  - 302681 `4881c80a2a90a08c451c84cf2209d4aa3a535a8ecb0b7775aa4f623a6b7c5e3a`
  - 298543 `8443243de0d9b4519cb0ae1f281051eae8bd23d616444e4c91061048f5405c69`

### Separate CloudBookmarks child work from capture barriers

A diagnostic wrapper keeps Borer's executable, arguments, output and sync order. It adds monotonic timestamps and emits the phase record after both barriers. Twelve balanced triples per core width compare the diagnostic wrapper, the stock wrapper and generic Cuts Anything. All arms reproduce the reference text and six independently witnessed function starts. The timed wrapper still starts above process launch and ends at durable exit. The diagnostic is separate from the ranked cohorts.

| Physical cores | Borer child wall | Borer output file sync | Borer parent sync | Cuts Anything final export |
| --- | ---: | ---: | ---: | ---: |
| 1 | 15.006 ms | 2.601 ms | 0.001 ms | 8 ms |
| 2 | 12.319 ms | 2.693 ms | 0.001 ms | 9 ms |

The diagnostic wrapper's paired median overhead was +0.303 ms on one core and −0.129 ms on two. Stock Borer wrote its final 6.9 KB C file before the capture wrapper synced it. Cuts Anything retained a compact store with graph and semantic records alongside its exact 30.8 KB TSV. Cuts Anything's final phase includes post-sweep assembly and both durable publication sequences. The phase timings identify the expensive end of the current CLI path. They measure different retained outputs and checkpoint behavior.

- Diagnostic wrapper and phase receipt SHA-256 `eb3612be2bd3e8c1032cb77c50b982a69a8e6924306379070d247c23d6759795` and `8965684b26f4555babf8cdb7732e5b1cac0d59321e13db0c0b0266d6e201ad3c`

### Recover when the automatic bootstrap rename is unsupported

Release experiment `ff5e1c3b25d2` tests the compact store on systems where the final checked no-replace directory rename reports ENOSYS or EOPNOTSUPP. Both output paths remain pinned and absent. The private sync jobs finish before the ordinary route can run. A simultaneous private archive I/O failure retains its original error. The same operation in the legacy capsule route keeps its original failure behavior.

Eighteen fresh cases on the original CloudBookmarks input verified success, collisions, pre-install errors and recoverable post-install errors. The three successful fallback cases reopened the exact 36-row native store after detaching the original and snapshot. Installed authorities from the two post-install parent sync failures reopened with zero new published rows and the exact TSV. The private body and directory I/O cases kept both final destinations absent. The tests also verified hard errors for EINVAL and EIO during rename, an actual no-replace collision, and both late-incumbent paths.

- Release CLI and MCP SHA-256 `6c6a37f8a56b2a7b872fc8c0de92955bb8f898f9cf6c5dd233e2b93844c96e4e` and `41d713c7dbd4ec0ca530a23821a4bed00416f99bf2fe256e60be5e79f7d3ecc5`
- Fault summary SHA-256 `fddc86786640f0e0bc80609b48971433b5b976471989967ec63a7faff1f84bf6`

All 1,683 executed release tests passed across 45 targets, with 22 ignored and three filtered. Formatting passed on the frozen runtime. The test clone corrected the inherited private-module import under its test configuration. The full test log SHA-256 is `8befb8c73894a21869dec7ad1da52a7654582cbfec7a93ca2c468101311e01e1`.

### Pack relative relocations in the Linux CLI

This linker-only experiment uses the same `97bd422c9ac1` source, merged PGO profile and fat-LTO build settings as the frozen generic control. The final CLI adds `-Wl,-z,pack-relative-relocs`. The MCP binary stays byte-identical. All 14,712 relative relocation targets survive in ELF RELR, and total RELA and RELR records shrink from 355,728 to 7,288 bytes. PIE, eager binding and RELRO remain enabled. The CLI now declares the glibc 2.36 loader ABI for RELR, compared with the generic binary's glibc 2.34 minimum.

Five independent fresh-store cohorts use the default compressed or ordinary store, warm originals, physical CPU affinity, and matched stock Borer. Each has 18 position-balanced triples. The three tools reached all 6, 65 and 1,989 independently verified starts. The Cuts Anything builds matched all 36, 194 and 4,138 saved graph and pseudocode rows, respectively, with exact replay after detaching the source and snapshot. Additional raw-pack replay matched 230 graphs and 460 IR and SSA documents with both one and two workers.

Each timing cell lists the RELR CLI, generic CLI and Borer, in that order. Pair counts compare RELR with the generic CLI and Borer, respectively.

| Input and cores | Seed | Wall, ms | CPU, ms | Peak RSS, KiB | Paired wins |
| --- | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarks, one | 315071 | 21.196 / 21.344 / 20.013 | 11.638 / 11.453 / 14.069 | 15,012 / 15,840 / 47,162 | 10/18 / 9/18 |
| SafariUsageBundle, one | 315071 | 58.866 / 58.913 / 107.804 | 46.671 / 46.606 / 99.077 | 16,862 / 17,642 / 47,426 | 8/18 / 18/18 |
| CloudBookmarks, one | 319243 | 20.970 / 20.961 / 20.654 | 11.678 / 11.475 / 14.523 | 15,024 / 15,912 / 47,080 | 9/18 / 8/18 |
| SafariUsageBundle, one | 319243 | 61.790 / 58.585 / 108.988 | 48.349 / 46.314 / 100.010 | 16,862 / 17,506 / 47,482 | 5/18 / 18/18 |
| CloudBookmarks, two | 323393 | 16.890 / 16.928 / 17.192 | 11.931 / 11.936 / 13.526 | 15,236 / 16,038 / 47,274 | 9/18 / 13/18 |
| SafariUsageBundle, two | 323393 | 40.863 / 40.567 / 59.812 | 49.238 / 49.019 / 93.498 | 18,026 / 18,740 / 50,690 | 10/18 / 17/18 |
| CloudBookmarks, two | 327541 | 17.671 / 17.876 / 17.330 | 12.045 / 11.957 / 13.973 | 15,328 / 15,918 / 47,306 | 8/18 / 6/18 |
| SafariUsageBundle, two | 327541 | 42.582 / 40.956 / 62.254 | 49.718 / 48.805 / 94.483 | 17,996 / 18,848 / 50,464 | 7/18 / 18/18 |
| MobileSafariSettings, eight | 331721 | 448.510 / 455.557 / 585.512 | 1,581.032 / 1,602.145 / 3,578.505 | 54,888 / 55,738 / 152,794 | 11/18 / 18/18 |

The RELR CLI reduced peak RSS in all nine input comparisons against the generic CLI. Both CloudBookmarks one-core medians remained behind Borer. In its first two-core cohort, RELR took 16.890 ms against Borer's 17.192 ms and won 13 pairs. The repeat took 17.671 ms against 17.330 ms and won six pairs. CPU use on the small input rose slightly in three of four cohorts against generic Cuts Anything. SafariUsageBundle and MobileSafariSettings retained both leads over Borer. RELR stays an optional distribution experiment.

- RELR CLI SHA-256 `5d7127d0b5a22b24824c82b2ccdeca43ddcc2658733f5301750d67aa5e61b498`
- One- and two-worker semantic receipt SHA-256 `c5b8f4c013f504fcffb84b472436192955337bbdf3e3fc9fdaf1976e5f30abe5` and `be93f5ec806c17cd98ea9c3c8e3dfdc8cb12778d72981a16896c70d918a42c2b`
- Timing receipt SHA-256 values by seed
  - 315071 `bc69fe5207d0b0480616dd7fe0440a7181e9b141133067b9b8ec8ff307415f8f`
  - 319243 `730f6b7c1f4d0e78849d4b29b98952b0ed158f08740f4145d54f4aacaf520cbd`
  - 323393 `d750bc5d82ee468dbad30347ebd6169570c843532646451ab18005cd841f1ccf`
  - 327541 `5fd961835aa7f54545991f754f0c15fc6f466fd25a4ff74ece2bea256322bd4c`
  - 331721 `0e36570bf1f0ff7ee03b32fb8510b3cd80185431564a4fc1697b7ec5036b9070`


### Use the compact path for eligible default CLI exports

The `c359e0e0b1f0` experiment extends the compact path to default `sweep-export` runs with the same bounded image, plan and destination eligibility. It caps automatic compact runs at two workers. A decline receives the original ordinary worker options. An explicit request for one or two workers can still select compact publication, and explicit three stays on the ordinary path. The change is isolated to CLI dispatch.

With three or eight pinned physical cores, both authentic small and medium inputs used the compact route and reopened their exact 230 graph pins, 460 IR and SSA documents and both TSVs after detachment. Prior readers accepted both compact and activated stores. The 4,138-row large iOS input and the 3,254-row macOS and 4,899-row Windows controls all used seven ordinary workers and preserved their exact detached archives. A custom deadline and an existing store also used seven ordinary workers. An occupied output was preserved and the new store stayed absent. Formatting and both CLI unit tests passed.

Four 18-triple cohorts measured the ordinary no-`--workers` command under three and eight physical cores. Both Cuts Anything arms are ordinary Linux release builds. The control is `ff5e1c3b25d2`. Every arm used warm originals, fresh ext4 outputs and the shared inner wait4 timer from process start through durable exit. All arms reached the independently verified six or 65 starts, and both Cuts Anything outputs preserved all 36 or 194 saved rows. Every distinct candidate capsule layout was retained for inspection.

Each timing cell lists the default compact candidate, its previous default and stock Borer. Paired wins compare the candidate with its previous default and Borer, respectively.

| Original and cores | Seed | Wall, ms | CPU, ms | Peak RSS, KiB | Paired wins |
| --- | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarks, 3 | 335879 | 19.149 / 37.116 / 17.891 | 16.182 / 22.187 / 14.923 | 20,150 / 20,310 / 48,532 | 17/18 / 3/18 |
| SafariUsageBundle, 3 | 335879 | 46.408 / 74.248 / 46.514 | 63.620 / 73.855 / 94.635 | 22,674 / 22,928 / 54,510 | 18/18 / 10/18 |
| CloudBookmarks, 3 | 340061 | 20.982 / 37.566 / 17.745 | 15.924 / 21.518 / 13.582 | 20,068 / 20,366 / 48,596 | 16/18 / 4/18 |
| SafariUsageBundle, 3 | 340061 | 46.561 / 73.238 / 47.016 | 63.575 / 74.019 / 94.980 | 22,684 / 22,936 / 53,968 | 17/18 / 10/18 |
| CloudBookmarks, 8 | 344239 | 20.439 / 34.491 / 17.976 | 15.969 / 24.023 / 18.191 | 20,090 / 21,098 / 55,436 | 16/18 / 3/18 |
| SafariUsageBundle, 8 | 344239 | 47.023 / 57.943 / 30.126 | 65.191 / 85.612 / 105.179 | 22,712 / 27,736 / 76,832 | 16/18 / 1/18 |
| CloudBookmarks, 8 | 348407 | 20.476 / 35.163 / 17.730 | 16.185 / 23.659 / 17.417 | 20,140 / 21,066 / 56,804 | 17/18 / 4/18 |
| SafariUsageBundle, 8 | 348407 | 47.017 / 57.536 / 29.930 | 65.132 / 84.790 / 108.267 | 22,692 / 27,670 / 76,056 | 16/18 / 1/18 |

The earlier default took 34.49–37.57 ms on CloudBookmarks. The candidate took 19.15–20.98 ms, a 1.69–1.94× median improvement. Borer still led every CloudBookmarks cohort by both criteria. SafariUsageBundle improved by 1.22–1.60× against the previous default. It led Borer narrowly on three cores in both repeats, with ten of eighteen paired wins each. With eight cores, Borer took 29.93–30.13 ms against the two-worker compact path's 47.02 ms. Wider compact execution and a repeatable CloudBookmarks lead remain open. This scratch build is experimental.

- Candidate CLI and MCP SHA-256 `a988140e61028870df01897bcee308d80a2a4bc47e70da3dbfdc0f08a4a527b8` and `5f82f1a6d8d618b25711574cb2352cc4bcd919b06d43aadb2b2e1c1ed5d3bcc8`
- Untimed replay and CLI test SHA-256 `b068b928d2360c67d6017956e0ca7cc83f071d68540bb89bb31b31b90e376a4e` and `18e0a0761f515ee14678663e85d1761ba26a23c0c27071c0d72acba326297a5f`
- Timing receipt SHA-256 values by seed
  - 335879 `a7606134fd1b3ad16676827d286c5b3d033f38a85bd0b71eeb714b8044fe48f0`
  - 340061 `de3999166f241e0737366432b3ee2122ddba82a7da11e7dae55c97d85dee2a3f`
  - 344239 `6bb7a87031a4238e3c505799dade7cf7a0feb63c423f72fb24be7acd18e4de87`
  - 348407 `b133a75f6ee1008619c1957b64945cc34cf73a0ef2ea0c9e8d611e5aad3e8258`


### Retain the private ordered TSV in a bounded buffer

Release experiment `b378aaf1d70b` retains the ordered export in an 8 MiB bounded writer when `CUTS_BENCH_RETAINED_COMPACT_EXPORT=1` is enabled on a verified memory-backed private bootstrap. The same sealed plan, result and pack checks precede the same public authority and TSV publication. The file-based writer remains available for ordinary stores and destination-local recovery. A syscall trace on the original CloudBookmarks verified the missing private TSV link and reread. The final TSV and entire inner authority stayed byte-identical with either setting.

Untimed tests matched 230 graphs, both TSVs and 460 IR and SSA documents across current CLI and MCP and older readers on one and two workers. The retained route passed 19 export, collision, fallback and durability fault cases. Eight genuine tmpfs exhaustion cases at 4, 16, 88 and 160 KiB recovered through destination-local storage and reopened 920 exact detached results. Graph and pseudocode were checked with the original input and snapshots removed.

Five 18-triple cohorts measure the same release binary with the retained flag off and on, alongside stock Borer. They pin the same physical cores, warm original files and fresh ext4 stores with startup through durable exit. The three arms reached all 6, 65 and 1,989 independently verified starts. Both Cuts Anything arms reproduced all 36, 194 and 4,138 saved rows, respectively, and validated detached replay. The large case uses the ordinary native path in both settings.

Each cell lists retained TSV, private-file TSV and stock Borer. Paired wins compare retained TSV with the private file and Borer, respectively.

| Input and cores | Seed | Wall, ms | CPU, ms | Peak RSS, KiB | Paired wins |
| --- | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarks, one | 352609 | 21.306 / 21.740 / 20.490 | 12.687 / 12.706 / 14.896 | 19,706 / 19,622 / 47,386 | 12/18 / 8/18 |
| SafariUsageBundle, one | 352609 | 66.880 / 65.796 / 109.599 | 53.953 / 53.222 / 100.638 | 21,426 / 21,432 / 47,604 | 6/18 / 15/18 |
| CloudBookmarks, one | 356773 | 21.249 / 22.153 / 20.633 | 12.480 / 12.550 / 14.529 | 19,620 / 19,648 / 47,534 | 11/18 / 6/18 |
| SafariUsageBundle, one | 356773 | 66.322 / 66.398 / 111.845 | 53.410 / 52.963 / 102.320 | 21,392 / 21,470 / 47,040 | 11/18 / 17/18 |
| CloudBookmarks, two | 360911 | 19.976 / 19.313 / 16.994 | 12.734 / 12.922 / 13.368 | 19,852 / 19,962 / 47,110 | 6/18 / 2/18 |
| SafariUsageBundle, two | 360911 | 45.559 / 47.502 / 64.376 | 56.149 / 55.862 / 98.388 | 22,434 / 22,482 / 50,910 | 11/18 / 15/18 |
| CloudBookmarks, two | 365077 | 19.072 / 20.483 / 17.690 | 12.518 / 13.305 / 14.503 | 19,932 / 19,950 / 47,256 | 12/18 / 7/18 |
| SafariUsageBundle, two | 365077 | 44.295 / 46.219 / 64.182 | 55.408 / 56.179 / 98.319 | 22,446 / 22,462 / 50,224 | 11/18 / 15/18 |
| MobileSafariSettings, eight | 369247 | 581.351 / 562.717 / 639.615 | 1,931.094 / 1,905.768 / 3,847.203 | 58,972 / 58,560 / 150,994 | 8/18 / 18/18 |

On one core, CloudBookmarks improved by 0.434 and 0.904 ms versus the private-file control with 12 and 11 paired wins. Its two-core effect varied by cohort. All four CloudBookmarks medians still trailed Borer. SafariUsageBundle improved by about 1.9 ms in both two-core cohorts, winning 11 pairs each against the private file. It also retained its lead over Borer. The ordinary MobileSafariSettings lane won all 18 pairs against Borer. The one 4× pair was seed 356773 round 10, when Borer took 81.493 ms and the retained candidate took 19.222 ms. No cohort reached the 4× gate.

- CLI and MCP SHA-256 `13654a045babdfecec1681f851255e125fef44bbae46fb13dc3bd4ec8746f39d` and `f77226f120cf4f47283c10582ceed1deba70ca8d233cae6a2f62de172e6d03a9`
- Trace SHA-256 `a0d1a0758f0346b40fbcf97e20230f5d512430f2c013813371215858d944840d`
- One- and two-worker semantic SHA-256 `7eaf07bb3bd42578cd9dfddd715e183128b1bb218ecf6fd3d929b701f3256827` and `e91f750bad6d4549b43bf2afb47535e6620f04b2f471e17e6b536827ab415b6c`
- Fault and capacity SHA-256 `0e35c426073f7dd2a8d42d64240e51de51b6dd25fdc5a41c9bc4f6bbd2ae344f`, `fa14a8f906c151320471d7bd7f01ae1e71fd27ba7a520be2b618b57d63e630e6` and `ac2ca2e23272929d37ca9723ce3198929442d1d116968d0f44fb066daa83bbd6`
- Timing receipt SHA-256 values by seed
  - 352609 `bbea155fa727d8c8b67faa8f904863a3943a07c4ad58e543a0ca90ab9c694f07`
  - 356773 `4c0b5944aa9b4f673a6bd05dd9bf1e270aeedf70a0bcba84dbb627840abb96e4`
  - 360911 `c2ce7d8672b5d37b5aabadbb5b94e1982f480601eee4eea84d12a515e06dcc04`
  - 365077 `9f2a7638493cec717e49491fa9895eb2b2bb4605a46bfd48673f3c6c10131aa8`
  - 369247 `2aafe4940795541652a84cb86313b6550ee4c49ad842a399a0ef95a9b23b03bd`


### Scale eligible implicit compact exports by bounded plan size

Experiment 97777dd4a27c assigns up to one available worker per planned 32-candidate batch after accepting the compact plan, with a target minimum of two if available. The 256-candidate cap bounds automatic width at eight. Explicit one and two remain compact-eligible, explicit three and above select ordinary storage, and ordinary fallback keeps the original worker settings. Public synchronization and publication order stay the same.

Untimed qualification reproduced 230 graphs, 460 IR and SSA documents and both exact archives through current and prior CLI and MCP readers. The 4,138-row large iOS and 8,153-row macOS and Windows controls kept their ordinary outputs, and explicit workers, deadlines and collision checks passed. A separate eight-core postflight replayed 14 distinct candidate layouts with the source absent and rechecked all 72 archived Borer C files.

Both Cuts Anything arms use the ordinary Linux release profile. Three 18-triple cohorts compare the implicit adaptive and two-worker defaults with stock Borer under warm inputs, fresh ext4 stores and pinned physical cores. Every arm reached all six and 65 verified starts. Both Cuts Anything arms kept all 36 and 194 exact saved rows. Timing cells list adaptive, two-worker default and stock Borer in that order. Paired wins compare adaptive with each of the other arms, respectively.

| Input and cores | Seed | Wall, ms | CPU, ms | Peak RSS, KiB | Paired wins |
| --- | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarks, 3 | 373409 | 20.544 / 20.664 / 19.111 | 17.159 / 17.714 / 14.350 | 20,208 / 19,464 / 49,408 | 11/18 / 5/18 |
| SafariUsageBundle, 3 | 373409 | 51.274 / 49.612 / 51.157 | 67.674 / 68.105 / 101.127 | 22,594 / 22,068 / 53,998 | 7/18 / 7/18 |
| CloudBookmarks, 8 | 377551 | 22.102 / 21.500 / 19.043 | 16.525 / 16.709 / 21.414 | 20,174 / 19,488 / 57,390 | 8/18 / 4/18 |
| SafariUsageBundle, 8 | 377551 | 33.498 / 48.099 / 30.974 | 77.251 / 65.779 / 107.697 | 27,384 / 22,108 / 76,226 | 14/18 / 6/18 |
| CloudBookmarks, 8 | 381707 | 21.017 / 20.557 / 19.415 | 16.494 / 16.395 / 20.574 | 20,152 / 19,562 / 56,438 | 10/18 / 5/18 |
| SafariUsageBundle, 8 | 381707 | 32.444 / 48.187 / 31.241 | 76.022 / 64.965 / 110.452 | 27,322 / 22,008 / 76,456 | 17/18 / 5/18 |

The eight-core SafariUsageBundle run improved from 48.10 and 48.19 ms to 33.50 and 32.44 ms, with 14 and 17 paired wins against the previous default. Stock Borer led both at 30.97 and 31.24 ms and won 12 and 13 pairs. Borer also led CloudBookmarks in every cohort. The CLI and MCP SHA-256 values are `b7dc8aa2844e68ec2550cc5a3844c2a30b3701be5f366f2069b9275560f17493` and `f9c4d592fbd3a7b2228a751a0dad27bcf82d6e74d233a66918da3ef5bedf005d`. The qualification and postflight SHA-256 values are `b4ccb51c20445999b76df22e447d7c8e333ea11e1611a7d4b5e7fe225fb5bddc` and `2f603d2f0539f20706e2518479b311a50338d0f3d1ce882db4bb52e23bcdbc34`.

- Timing receipt SHA-256 values by seed
  - 373409 `978c12d14205b31f40c558dd3f0feab5ea2238005f0480034d98a92b9791399a`
  - 377551 `46748ee547cd995410c127a1f68f8ca71e782528c1b9fbded45a8c55ccde33fd`
  - 381707 `725fc5438bc1c1af660c563074ef079b7e84a9f0a0ece9c205e08dea4c4c422b`


### Qualify adaptive scheduling in the optimized distribution

The Linux x86-64 build of 97777dd4a27c uses Rust 1.100.0, fat LTO and the same stored profile bytes as the frozen 97bd422c9ac1 distribution. Its training held out the three timed originals. LLVM reported eight profile mismatches, with potentially nonzero counts discarded for four modified command and capsule functions. The comparison exercises the transferred profile.

Two independent 18-triple cohorts use the default CLI on eight physical cores. Adaptive selected two CloudBookmarks workers and seven SafariUsageBundle workers. The prior default used seven ordinary workers. Every arm met the six and 65 witnessed starts. Both Cuts Anything builds preserved exact 36- and 194-row exports. Postflight reopened all seven distinct adaptive layouts with previous and current readers and rechecked all 72 Borer C exports. The large iOS, macOS and Windows ordinary controls preserved 12,291 exact rows in untimed validation.

Five further 18-triple cohorts fix one or two workers for the smaller originals and seven workers on eight cores for MobileSafariSettings. Both Cuts Anything builds preserved all 4,368 exact saved rows and their detached integrity pins. All arms reached the original six, 65 and 1,989 verified starts, respectively. The trials use warm inputs and fresh WSL2 ext4 stores with identical core affinity within each cohort. Each cell lists adaptive, prior distribution and Borer. The paired wins compare adaptive with each in that order.

| Input and cores | Seed | Wall, ms | CPU, ms | Peak RSS, KiB | Paired wins |
| --- | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarks implicit, eight | 421837 | 18.165 / 36.641 / 18.415 | 13.926 / 21.762 / 20.277 | 16,056 / 16,732 / 53,686 | 17/18 / 8/18 |
| SafariUsageBundle implicit, eight | 421837 | 29.192 / 55.090 / 29.420 | 65.106 / 75.810 / 100.795 | 23,452 / 23,428 / 71,740 | 18/18 / 12/18 |
| CloudBookmarks implicit, eight | 427721 | 17.749 / 34.763 / 17.643 | 14.005 / 21.899 / 17.674 | 16,148 / 16,782 / 53,538 | 18/18 / 7/18 |
| SafariUsageBundle implicit, eight | 427721 | 28.157 / 55.587 / 29.806 | 66.031 / 75.394 / 106.066 | 23,382 / 23,230 / 72,684 | 18/18 / 15/18 |
| CloudBookmarks, one | 406711 | 20.176 / 20.833 / 21.112 | 11.633 / 12.133 / 15.278 | 15,676 / 15,000 / 44,998 | 14/18 / 15/18 |
| SafariUsageBundle, one | 406711 | 60.475 / 61.280 / 114.310 | 48.056 / 47.744 / 102.509 | 17,360 / 16,836 / 44,532 | 11/18 / 17/18 |
| CloudBookmarks, one | 410879 | 20.940 / 19.948 / 20.944 | 11.341 / 11.402 / 14.912 | 15,608 / 14,986 / 43,636 | 5/18 / 9/18 |
| SafariUsageBundle, one | 410879 | 59.838 / 59.878 / 110.497 | 47.257 / 47.604 / 100.500 | 17,356 / 16,884 / 44,580 | 7/18 / 16/18 |
| CloudBookmarks, two | 415039 | 18.795 / 19.921 / 17.430 | 11.530 / 12.020 / 13.719 | 15,972 / 15,290 / 43,900 | 13/18 / 6/18 |
| SafariUsageBundle, two | 415039 | 41.498 / 42.498 / 60.592 | 48.533 / 48.789 / 91.871 | 18,514 / 17,978 / 46,720 | 8/18 / 17/18 |
| CloudBookmarks, two | 419209 | 19.188 / 19.265 / 17.391 | 11.643 / 11.733 / 12.986 | 15,956 / 15,314 / 43,784 | 8/18 / 1/18 |
| SafariUsageBundle, two | 419209 | 41.380 / 40.546 / 60.648 | 48.947 / 48.102 / 92.811 | 18,464 / 18,016 / 46,656 | 9/18 / 18/18 |
| MobileSafariSettings, eight | 431881 | 490.361 / 487.769 / 594.675 | 1,585.396 / 1,603.804 / 3,611.758 | 55,314 / 54,954 / 147,516 | 7/18 / 17/18 |

SafariUsageBundle beat Borer by median and paired majority in both default eight-core cohorts and all four fixed-width cohorts. Its default eight-core medians were 29.192 and 28.157 ms, with 12 and 15 paired wins. MobileSafariSettings took 490.361 ms compared with 594.675 ms and won 17 pairs. CloudBookmarks failed to establish a repeatable lead by both criteria. The distribution stays experimental.

- CLI and MCP SHA-256 `e0b1473f6245ec4cff139efae6068d52e06581a17f9e6569a73a8edc3958f014` and `746e93d1b930f2f4180f0b254cd6aa81433ee5c169d099a68b3931420779b765`
- Qualification and postflight SHA-256 `a3e4af2bfeb178939486e389bf0edba100312c1f044ba832b7d9b3475ef2a1f8` and `bea246301439457aa2cc5b136c27a84493dda7a1c80ced7a3f9b29f80360fd51`
- Timing receipt SHA-256 values by seed
  - 421837 `27cca4789be2d9be2517335b572bf42fbf3b68d9be3e7a6a261c940d2cfcc4bc`
  - 427721 `913aaa8f9a0d0f5d587cf3c395805b37c087b22c4776042687b8aa4cdb63d869`
  - 406711 `98fe580f25e032aba0c6a1f0bb6aa6dddb983f9e4c196970a97c7874e880059e`
  - 410879 `94fd6bb44a1c6073902250eab745013bd8346a97ab4519638d71d5de870e2fe7`
  - 415039 `11a065dd5824abf1e4c3857ce0e9ec0e9c415e02d4824c79bade66cbfe97cca7`
  - 419209 `a8b07f26a110418b05aa5ac9cc6e888b85024f276f0f9925fe164ce773006471`
  - 431881 `6baaf33485b1bf644c9a55f6b8a162cca96e2f059c6d52423a319b5706b89925`



### Verify the exact member bytes once during compact assembly

Experiment 1949f8966e42 carries the checked pack and result bytes directly into the compact capsule using the retained export switch. The CloudBookmarks trace reduced pack opens from two to one and batch opens from four to two. The TSV and inner capsule matched the file path byte for byte. Current and older CLI and MCP replay covered 230 graphs, 460 IR and SSA documents and both TSVs.

An injected verification mismatch on the last pack or result read caused checked ordinary fallback with all 36 exact results. The fixed variant preserved collector snapshot read errors and digest failures, with both public outputs absent. Twenty-one fault cases and eight genuine tmpfs exhaustion cases passed. The exhaustion cases recovered through destination-local storage and reopened 920 exact results. All 1,683 executed release tests passed across 45 targets, with 22 ignored and three filtered. The test clone corrected an inherited test-only import.

Five matched 18-triple cohorts use the exact same release with the switch on and off, and stock Borer. The ordinary large input follows the same code in both settings. Each cell lists verified read, file path and Borer. The paired wins compare verified read with the file path and Borer, respectively.

| Input and cores | Seed | Wall, ms | CPU, ms | Peak RSS, KiB | Paired wins |
| --- | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarks, one | 385879 | 21.975 / 21.580 / 20.115 | 12.356 / 12.399 / 14.259 | 19,726 / 19,618 / 43,820 | 8/18 / 8/18 |
| SafariUsageBundle, one | 385879 | 65.371 / 64.188 / 108.411 | 53.391 / 52.602 / 99.134 | 21,368 / 21,346 / 44,198 | 7/18 / 18/18 |
| CloudBookmarks, one | 390047 | 21.662 / 21.709 / 20.947 | 12.358 / 12.642 / 15.191 | 19,558 / 19,646 / 44,694 | 12/18 / 7/18 |
| SafariUsageBundle, one | 390047 | 66.572 / 66.625 / 107.570 | 54.296 / 53.482 / 97.986 | 21,418 / 21,360 / 44,578 | 8/18 / 18/18 |
| CloudBookmarks, two | 394207 | 17.467 / 17.178 / 17.209 | 12.963 / 12.882 / 12.555 | 19,854 / 19,884 / 43,866 | 7/18 / 10/18 |
| SafariUsageBundle, two | 394207 | 45.045 / 43.239 / 63.454 | 55.807 / 55.266 / 95.204 | 22,436 / 22,430 / 46,506 | 5/18 / 16/18 |
| CloudBookmarks, two | 398369 | 19.514 / 20.519 / 18.223 | 13.540 / 13.872 / 14.439 | 19,838 / 19,866 / 43,846 | 10/18 / 3/18 |
| SafariUsageBundle, two | 398369 | 43.844 / 45.475 / 60.991 | 55.345 / 55.478 / 93.503 | 22,430 / 22,386 / 46,582 | 10/18 / 16/18 |
| MobileSafariSettings, eight | 402541 | 514.114 / 507.821 / 600.690 | 1,818.391 / 1,799.548 / 3,594.774 | 58,602 / 58,698 / 146,942 | 9/18 / 16/18 |

The smaller read count did not establish a repeatable wall-time gain. All four CloudBookmarks medians stayed behind Borer. The two-core paired majority from one run did not repeat. This route stays opt-in.

- CLI and MCP SHA-256 `907b2ef020e5be8df90146b1f6a708aef41e34a002eb8ccef1de62875c2350e0` and `1e02a6ca45cd70b6f3a1f3c54d93055f10ad9d0e396aeae842c1b8aea211f719`
- Snapshot fault and full release test SHA-256 `ed2a299420b782625a68b5147a1134fc7f1b5a75778eab3b8d5d172829b5db36` and `490973623a409345c51187abd26895aab5afc76114c20f7eff594dacad8926b2`
- Timing receipt SHA-256 values by seed
  - 385879 `34ed18e82fa5833fa7fda5a8e12fd7f068b7cd00045d64d3932869be60fc88e9`
  - 390047 `ae6fe803e8897b47c1391039f622c85c58135e74b6e274669eb2c5668398618f`
  - 394207 `a48c00767efdc21a1a2a7c4d89b3386f9afebd312c39c37688a691098a3c30d2`
  - 398369 `5c98267760773613543fdc55f8ec211e83b051f4063ee6b8c2167465b96df1b7`
  - 402541 `7c736ff348f4d975b6bcde50542c2bafa1d492625b4b3f31bd8d1aea2c4063b5`

The verified read fixed-width seed 390047 round 11 produced an individual fourfold pair at 22.676 ms versus 98.883 ms.


### Write a complete private compact group without scratch pack files

Release experiment ab34e61d9ddf uses the retained archive and private bulk switches to encode one complete compact group in bounded memory. Both routes use the same result and pack encoders and preserve the public authority and archive sync order. On 36-row CloudBookmarks, traced one- and two-worker bulk runs removed the one private pack link and both private result-batch links. The exact inner authority and final TSV matched the file-backed control. The 194-row SafariUsageBundle used the verified file-backed path under both switch settings.

Current and older CLI and MCP reproduced all 230 graphs, 460 IR and SSA documents and both original TSVs with the original and snapshots detached. Twenty public fault and control cases preserved the documented destination and error states, including both unsupported rename fallbacks. Six real tmpfs exhaustion cases recovered through destination-local storage and reopened 848 exact results. The independently pinned macOS, Windows and PS2 controls reproduced 13,286 saved rows through the ordinary store. All 1,683 executed release tests passed across 45 targets, with 22 ignored and three filtered. The test clone corrected an inherited test-only import.

Five 18-triple cohorts compare the exact same release with the bulk switch on and off. Both Cuts Anything lanes use the retained archive and verification path. The stock Borer lane uses the original durable capture. Inputs are warm and outputs are fresh on WSL2 ext4, with matched physical CPU affinity and startup through durable exit. All lanes reached the 6, 65 or 1,989 verified starts. Both Cuts Anything lanes preserved all 36, 194 or 4,138 exact saved rows and detached pins.

Each timing cell lists private bulk, verified file-backed, and Borer. Paired wins compare private bulk against the file-backed route and Borer.

| Input and physical cores | Seed | Wall, ms | CPU, ms | Peak RSS, KiB | Paired wins |
| --- | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarks, one | 437713 | 19.405 / 20.024 / 20.115 | 11.643 / 12.180 / 14.166 | 19,878 / 19,986 / 47,072 | 12/18 / 14/18 |
| SafariUsageBundle, one | 437713 | 65.031 / 66.936 / 108.057 | 52.879 / 53.746 / 98.667 | 21,782 / 21,798 / 47,774 | 10/18 / 17/18 |
| CloudBookmarks, one | 441871 | 19.941 / 19.814 / 20.562 | 11.905 / 12.046 / 14.283 | 19,870 / 20,038 / 47,456 | 10/18 / 12/18 |
| SafariUsageBundle, one | 441871 | 65.039 / 64.390 / 109.676 | 53.864 / 52.546 / 98.825 | 21,896 / 21,856 / 47,372 | 5/18 / 17/18 |
| CloudBookmarks, two | 446041 | 18.234 / 18.876 / 16.801 | 12.255 / 12.640 / 13.779 | 19,994 / 20,334 / 46,632 | 11/18 / 7/18 |
| SafariUsageBundle, two | 446041 | 43.041 / 43.441 / 60.155 | 54.812 / 55.577 / 93.400 | 22,900 / 22,828 / 50,614 | 11/18 / 17/18 |
| CloudBookmarks, two | 450199 | 18.142 / 19.185 / 16.738 | 12.131 / 12.538 / 13.058 | 19,940 / 20,358 / 47,198 | 11/18 / 5/18 |
| SafariUsageBundle, two | 450199 | 44.021 / 42.759 / 60.179 | 54.394 / 54.700 / 92.116 | 22,896 / 22,856 / 49,956 | 7/18 / 15/18 |
| MobileSafariSettings, eight | 454367 | 482.583 / 482.694 / 599.145 | 1,828.100 / 1,821.740 / 3,600.679 | 59,082 / 59,292 / 147,404 | 7/18 / 18/18 |

CloudBookmarks on one core took 19.405 and 19.941 ms against Borer's 20.115 and 20.562 ms, winning 14 and 12 pairs. Both two-core medians improved against the same-build control, with 11 paired wins each, and both still trailed Borer. SafariUsageBundle and MobileSafariSettings retained their lead on the same release. The large control took 482.583 ms against Borer's 599.145 ms and won all 18 pairs. The two experimental flags were required for the private route.

- CLI and MCP SHA-256 `bac4d32f1af15685238e3d715e4cff30e35a21c522eadef69942f92d04b340eb` and `5a1255fe6edb303ec0eac564d10d621410f6d64e4f8e339e89ea0f4800c5e7a0`
- Trace, cross-format and release-test SHA-256 `19ce06d17f81950b88b674ec59b3293754f9aae9395e7607e029e575669e3167`, `4aaf26e2e8e79b17a56305abb486ed4a700965909e2f95e45e800bc1e5e46d5d` and `552b2adaa13261aaacd57852e6a601f107f13441ba775ee39eeeff8c55f4322a`
- Fault and capacity SHA-256 `a8a2a561ba9e1fabf48904cf88bd5c24b51d06ff1a4c4d633b752c17db403d95`, `050afd9fa5cabb0b05ba0eea19ef21bb703ee8ea6e68113bd28f2487960a7619` and `84265b44048478fce1be5e898ebbeae2c1d9140c953f0dff0bf6d731d5199714`
- Timing receipt SHA-256 values by seed
  - 437713 `254c55549691078026c304b9fd480810e7338ab1ea806ca2a12661b0ad8175b8`
  - 441871 `3bf09746a6bbba103d2ce627a3b63541147035dd5c22d73c5fdd06d3d3ae58a3`
  - 446041 `7c5a72731c6947f13ba5b6dd9983bec88eea979eee15892196c4e4a8eb88bd15`
  - 450199 `dd5c945d62d43ba1e9ee447d416445032b4e1935e8f5327dd98986b5cf89ffbb`
  - 454367 `cb3aad6ad7d730208b49a19c9172840d26d8aa2d879feb4edc71d22a790b0c49`


### Combine the private writer, owned callee reads and adaptive scheduling

Distribution 114467902cec compiles the integrated source with the same Linux x86-64 fat-LTO profile trained on independent artifacts. The historical profile excludes the three named iOS originals. LLVM discarded potentially nonzero weights from several changed routines, including the sweep runner. The experiments use two Cuts Anything lanes of this exact binary. The control has the switches unset. The tuned lane enables retained export, the private bulk writer and the owned compact callee input. Its implicit runs also enable light scheduling batches. Fixed-width runs use the same explicit worker flags in both lanes without changing automatic batching.

On eight cores, implicit CloudBookmarks used three workers in the tuned lane and two in control. SafariUsageBundle used seven in both. All current and older CLI/MCP readers matched the original 230 graphs, 460 IR and SSA documents and the exact TSVs. The retained trace reduced snapshot opens from 20 to 12 on both smaller originals with one and two workers and kept the final checked input open. Injected late snapshot I/O and digest failures retained their causes and left both public destinations absent. All 1,685 executed release tests passed across 45 targets, with 22 ignored and three filtered. The test clone corrected the inherited test-only import.

Two implicit and five fixed-width 18-triple cohorts use fresh ext4 stores, warm originals and matched physical core masks in WSL2. Stock Borer uses the frozen durable wrapper. Each lane reached the original verified starts and each Cuts Anything lane preserved all 36, 194 and 4,138 saved rows, respectively. Postflight verified 144 Cuts Anything export and wrapper pairs and 72 stock Borer C exports. Distinct implicit capsule layouts reopened after detaching their sources and snapshots.

Each timing cell lists tuned, same-binary control and stock Borer. Paired wins compare tuned against the control and Borer, respectively.

| Input and cores | Seed | Wall, ms | CPU, ms | Peak RSS, KiB | Paired wins |
| --- | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarks, eight implicit | 421837 | 17.539 / 17.740 / 17.738 | 14.362 / 14.175 / 19.498 | 16,146 / 16,326 / 56,600 | 13/18 / 13/18 |
| SafariUsageBundle, eight implicit | 421837 | 30.269 / 30.264 / 29.528 | 66.355 / 66.559 / 103.983 | 23,644 / 23,592 / 76,630 | 10/18 / 11/18 |
| CloudBookmarks, eight implicit | 427721 | 17.951 / 19.201 / 19.118 | 14.836 / 14.543 / 19.514 | 16,140 / 16,264 / 56,806 | 16/18 / 13/18 |
| SafariUsageBundle, eight implicit | 427721 | 29.825 / 30.397 / 30.010 | 67.189 / 66.970 / 107.016 | 23,602 / 23,526 / 76,094 | 11/18 / 10/18 |
| CloudBookmarks, one | 458543 | 21.314 / 20.656 / 24.825 | 11.210 / 11.497 / 17.404 | 15,906 / 15,714 / 47,308 | 9/18 / 13/18 |
| SafariUsageBundle, one | 458543 | 59.465 / 61.013 / 111.755 | 47.018 / 48.474 / 101.479 | 17,724 / 17,518 / 47,730 | 10/18 / 18/18 |
| CloudBookmarks, one | 462713 | 19.890 / 20.367 / 20.213 | 10.848 / 11.389 / 13.877 | 15,654 / 15,902 / 47,442 | 14/18 / 12/18 |
| SafariUsageBundle, one | 462713 | 59.054 / 60.555 / 108.826 | 47.248 / 47.459 / 99.804 | 17,614 / 17,612 / 47,370 | 11/18 / 18/18 |
| CloudBookmarks, two | 466871 | 19.127 / 17.901 / 17.517 | 11.548 / 11.663 / 14.742 | 15,854 / 16,090 / 47,154 | 7/18 / 6/18 |
| SafariUsageBundle, two | 466871 | 42.163 / 40.648 / 61.213 | 48.975 / 48.519 / 93.873 | 18,710 / 18,688 / 49,960 | 7/18 / 17/18 |
| CloudBookmarks, two | 471043 | 18.035 / 18.099 / 17.476 | 11.241 / 11.820 / 13.406 | 15,784 / 16,106 / 46,978 | 11/18 / 8/18 |
| SafariUsageBundle, two | 471043 | 40.864 / 42.003 / 61.633 | 49.204 / 49.967 / 93.668 | 18,680 / 18,772 / 50,122 | 12/18 / 16/18 |
| MobileSafariSettings, eight | 475211 | 477.861 / 480.675 / 605.113 | 1,676.565 / 1,638.712 / 3,679.677 | 55,394 / 55,342 / 149,710 | 11/18 / 18/18 |

Implicit eight-core CloudBookmarks met both gates in both repeats, with 17.539 and 17.951 ms medians and 13 paired wins each. SafariUsageBundle won 11 and ten pairs, with its first median still behind Borer's 29.528 ms. Both originals won both one-core cohorts. Borer kept both two-core CloudBookmarks leads. The same build preserved the MobileSafariSettings lead at 477.861 versus 605.113 ms and won all 18 pairs. The tested paths remain experimental.

- CLI and MCP SHA-256 `d4a618f3478742bee2d17b61c92d3c77bf2d9915e3ff30debe9d330b2c06e686` and `417005e38dd50b27e159413e0dbb836d3ecef19d59fe19e19c517bcfa6839c8b`
- Trace, snapshot fault and release-suite SHA-256 `406f348602f4bb8f3f21f224ecb8b56cf7704fc721ea8c7e427636f7ed837a98`, `0c4568104b7b6159e5ef7b8d249e26d36eaf093c40e9420f4f74c4743de7349e` and `444f4ff49f3fb5394fd5625f07e7949e29c749975923a4605062821f85b22ec8`
- Qualification and postflight SHA-256 `8ab87362afcccfadf1fac7cc9491c9f8f22082bff87ef759e81dfc935473e658` and `fe86393661627569717b0927c62021f9c6d682c52b31d4e27f2ec9cb3b7f49f3`
- Timing receipts by seed
  - 421837 `d053012fefc522cdbad4bede7414d1e90fa9977eae7e951fc7c6752707c1cbb2`
  - 427721 `aee2e520d822d2fd7c1301bc571590b33577afb81c9bd7c704fcc36b6ca0f9bb`
  - 458543 `bab336becd29f59d8561a11d6325dbd450660e5897077f32f6e929d7c46dcc1a`
  - 462713 `4490e985610db5eadf9b07ae0cac428740ff63678a37f3e9ad3a1f03b6634db6`
  - 466871 `251c0cda8e4c14ccd920fea0384b3e8944e6d87ec8f65699add6ae414935cc01`
  - 471043 `e4300c443d964118cacc89815b6ab2ce6af170d2400353a032e19741f984aebe`
  - 475211 `28ba86b05b59b0834e4a7bc8dc1e1eb4360818c3b1d26fe5fc6c5d852721fc2b`

Individual fourfold pair for CloudBookmarks at seed 421837, round 5, with 18.785 ms versus 78.355 ms.
