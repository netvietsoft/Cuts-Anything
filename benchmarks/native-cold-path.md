# Cold native path import and sweep preparation

Cuts Anything `d834f5cddb71` computes the input digest while writing the durable snapshot when the store has no object pool. A store with an object pool still hashes in place and checks for an existing snapshot before copying. Whole-image export uses the already resolved snapshot path as a starting point for preparation. It rechecks that path before discovery and falls back to normal resolution if it changed. Sweep workers still verify the bytes they analyze.

## Source reads on original inputs

An independent syscall trace attributed successful logical reads to the original file. The traced commands ran with a fresh store and default discovery limits. Their complete prepare responses, sealed manifests and inventory bytes matched between `0d8b739733d0` and `d834f5cddb71`.

| Original input | Input bytes | Original bytes read, baseline | Original bytes read, candidate | Identical candidate count |
| --- | ---: | ---: | ---: | ---: |
| Windows MSHTML DLL | 24,023,040 | 48,234,496 | 24,211,456 | 74,045 |
| macOS BootabilityBrain | 6,032,784 | 12,253,984 | 6,221,200 | 13,905 |
| PlayStation 2 HOEPS2 ELF | 2,568,440 | 5,325,296 | 2,756,856 | 5,133 |
| iOS CloudBookmarksAccountsNotifier | 70,560 | 329,536 | 258,976 | 36 |
| iOS SafariUsageBundle | 96,944 | 382,304 | 285,360 | 194 |

The surviving 188,416 extra bytes in each case come from sampling for the path cache. A second pathname with identical content read the original once plus the samples on both builds and reused the existing snapshot inode. A repeated path read the same 188,416 sample bytes on both builds. These counts measure bytes returned to the process. The warm-page timing cohorts below measure end-to-end work separately.

The source set includes the Microsoft-signed MSHTML DLL from the Windows host, the previously verified original ARM64e macOS BootabilityBrain, the developer-published HOEPS2 R5900 boot ELF, and the two original arm64e iOS inputs. The Mac source comparison and iOS coverage receipts are retained privately. The [HOEPS2 artifact](hoeps2-four-tool.md) is described separately.

## Durable correctness controls

The two iOS whole-image exports kept all 36 and 194 earlier rows byte for byte, including graph and decompilation IDs. A fresh MCP process reproduced both archives with the original input and stored snapshot detached. Both older stores also reopened by saved ID with zero newly published rows.

Cold, cached-path, distinct-path, and binary-ID calls reproduced the same 36-row archive on the small iOS original. A separate replay corrupted the canonical capture in a disposable store and opened the valid alternate snapshot with `CUTS_FULL_VERIFY=1`. Two concurrent calls on distinct paths with the same bytes reproduced the same archive from a fresh shared store, with one content-addressed snapshot. Other whole-export controls preserved all 17,424 rows on gofmt, the private game DLL, HOEPS2, and MobileSafariSettings. Formatting and all 1,651 release tests passed, with 20 ignored.

## Default sweep preparation

Fifteen shuffled pairs per artifact measured startup through default `sweep-prepare` exit with logical CPU 26 of the Ryzen 9 9950X3D under WSL2, fresh private ext4 stores, warmed input pages, and offline Bubblewrap. Every trial reproduced the verified snapshot digest and identical prepare response, sealed manifest, and inventory. All three discovery responses remain partial and preserve their recorded coverage limits.

| Input | Median wall, baseline / candidate | Median CPU, baseline / candidate | Median peak RSS, baseline / candidate | Candidate won |
| --- | ---: | ---: | ---: | ---: |
| Windows MSHTML DLL | 838.02 / 824.62 ms | 795.95 / 781.11 ms | 116,308 / 114,284 KiB | 9 / 15 |
| macOS BootabilityBrain | 127.95 / 125.53 ms | 109.46 / 109.11 ms | 31,108 / 29,560 KiB | 7 / 15 |
| PlayStation 2 HOEPS2 ELF | 86.76 / 86.62 ms | 71.51 / 71.55 ms | 19,176 / 17,204 KiB | 9 / 15 |

The paired median wall changes were −7.07 ms on MSHTML, +0.92 ms on BootabilityBrain, and −0.30 ms on HOEPS2. The MSHTML median CPU fell 1.9%. The wall-time distributions overlapped on each input. These comparisons time two Cuts Anything releases through plan preparation. The preparation report SHA-256 is `89f4b0383857a93724d6b9247a4c07815a4bb6d4cd85ab9285bb64bea96b21cc`.

## Matched whole-image iOS export

The independent iOS rematch used the same timed tool definitions and verified start gates from the earlier iOS comparison. Fifteen position-balanced rounds per file ran the old release, the new release, and stock Borer on CPU 26. No run received reference addresses. The earlier iOS comparison is retained privately.

| iOS input | Verified starts, each tool | Baseline Cuts Anything wall | Candidate Cuts Anything wall | Borer wall | Candidate wins vs baseline / Borer |
| --- | ---: | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier | 6 / 6 | 44.36 ms | 43.15 ms | 26.94 ms | 7 / 0 |
| SafariUsageBundle | 65 / 65 | 120.36 ms | 113.44 ms | 106.61 ms | 11 / 0 |

Borer won all 15 pairs on each input. Against the previous Cuts Anything build, the candidate's median paired wall change was +0.20 ms on the small input and −10.44 ms on the medium input. Median preparation time on the medium case rose from 17 to 19 ms. The overall medium improvement therefore has no isolated preparation explanation in this cohort. The traced one-pass import reduction was checked separately from wall time.

The nine-entry `native-cold-path-verified.zip` contains the original-path read traces, full preparation timings, iOS paired runs and detached pin replay, cross-platform and repair controls, and release logs. Its SHA-256 is `6bdb9a31a836ed750943af4ad23f6fcdfd5a29488524443c3c0d4a4702baa1e4`.
