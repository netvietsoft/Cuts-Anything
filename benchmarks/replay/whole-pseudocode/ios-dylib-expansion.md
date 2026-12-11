# iOS whole-binary export across three inputs

Cuts Anything `66681b8f0b80` led stock Borer `0.3.0-dev` on the original 1.36 MB `MobileSafariSettings` dylib. Borer led on the two smaller inputs. Both delivered nonempty, address-attributed pseudocode at every independently corroborated code start on all three. The speed ranking measures pseudocode delivery, with separate recorded coverage for linkage stubs, partial functions, and inferred inline data.

| iOS 27.2.1 arm64e input | Verified starts delivered by each | Median wall, Cuts Anything / Borer | Median CPU, Cuts Anything / Borer | Median peak RSS, Cuts Anything / Borer | Cuts Anything paired wins |
| --- | ---: | ---: | ---: | ---: | ---: |
| `CloudBookmarksAccountsNotifier` | 6 / 6 | 44.99 / 24.12 ms | 21.22 / 14.95 ms | 20,472 / 45,140 KiB | 0 / 15 |
| `SafariUsageBundle` | 61 / 61 | 154.27 / 130.31 ms | 97.03 / 118.82 ms | 21,620 / 46,084 KiB | 3 / 10 |
| `MobileSafariSettings` | 1,989 / 1,989 | 2.445 / 3.526 s | 1.854 / 3.385 s | 34,610 / 78,374 KiB | 10 / 10 |

Every process ran on logical CPU 26 of a Ryzen 9 9950X3D under WSL2 with an offline sandbox, warmed input pages, and fresh private ext4 directories. The native timer covered startup through output publication and exit. Cuts Anything used one worker and saved a resumable store with the TSV. Borer `export --c --library` saved and synced its C export within the timer. Neither received reference addresses. Every trial reproduced the output for its own tool. The `MobileSafariSettings` wall ranges were 2.353–3.283 seconds for Cuts Anything and 3.399–3.973 seconds for Borer. The respective `SafariUsageBundle` ranges were 118.41–219.64 and 106.73–215.94 ms.

The two larger inputs come from the original iPhone18,1 iOS 27.2.1 build 24B156 AppOS cryptex. The acquisition audit verifies the IPSW member, manifest digest, APFS seal and FAT slice coordinates. The original subtype 2 inputs are 96,944-byte `SafariUsageBundle` SHA-256 `e29d9793c39fd7f0f57496869fcb24e33585a222393039e90fb95bb221aba221` and 1,357,808-byte `MobileSafariSettings` SHA-256 `021fa1957792106bb08e06124ecf076af548497be9e6b9c6d4d1e1d00165657f`. The independent reader reconciles every raw `LC_FUNCTION_STARTS` entry with LLVM 18 and records each first word and original file offset. [Small input and four-tool replay](mobile-platforms.md#ios)

## Code starts and linkage stubs

`MobileSafariSettings` has 1,990 raw start entries. The record at file offset `895756` identifies `0x6dfac`, mapped to file offset `450476`. To reproduce the distinction on the pinned local copy, inspect the dispatcher at `0x6d554` with `instructions-at` and verify its bounds against the original image. It selects one of 16 signed 32-bit offsets relative to `0x6d568`. Resolving the slots yields 11 executable destinations outside the 64-byte table. Borer describes the first table word as a one-instruction function. Cuts Anything identifies the table as inferred data and retains all 1,989 corroborated code starts.

The large Cuts Anything export has 4,138 bodies, comprising 1,989 verified starts, 1,673 Objective-C stubs and 476 authenticated stubs. Borer emits the verified starts, the 1,673 Objective-C stubs and one table-as-code row, for 3,663 total. The medium exports contain 190 Cuts Anything and 142 Borer bodies. Borer has four additional genuine Objective-C thunks at `0x4460`, `0x4820`, `0x4860`, and `0x4ba0`. Each has a source-backed unconditional tail branch and none has a direct `bl`. Cuts Anything has 52 authenticated stub bodies that Borer omits. The 61 ordinary code starts remain the matched timing gate.

The 53-entry `ios-borer-cpu26-rematch-evidence.zip` contains the small raw timings, byte-identical CLI and MCP export, and detached result verification. Its SHA-256 is `f89bae45a597d58a834d85e38b141be2dc5086fd3d4c2095975ea616c01b3c7d`. The 58-entry `ios-native-larger-cpu26-evidence.zip` contains original provenance, LLVM and inline data witnesses, and the larger trial receipts. Its SHA-256 is `1c145edacfa8582ecd976886d4737a34bc51bb13a43f95afe0e7ab76bbfb1b24`.

## Durable publication through the full sweep

Whole sweeps now share a pack commit and one directory barrier across two result batches throughout the run. Both private result payloads can sync in parallel. Their links still wait for both payloads and the pack to reach the required durability barriers. A new runner refreshes its view of a binary's pack directory so it can reuse a container linked by a process that exited before it published the result rows.

| Exact build `799e4b69df86` on CPU 26 | Median wall, Cuts Anything / Borer | Median CPU, Cuts Anything / Borer | Median peak RSS, Cuts Anything / Borer | Cuts Anything paired wins |
| --- | ---: | ---: | ---: | ---: |
| `SafariUsageBundle` | 120.27 / 133.41 ms | 87.87 / 110.66 ms | 21,938 / 45,890 KiB | 6 / 10 |
| `MobileSafariSettings` | 2.205 / 3.590 s | 1.900 / 3.473 s | 34,640 / 78,560 KiB | 10 / 10 |

The large-input wall ranges were 2.084–2.874 seconds for Cuts Anything and 3.433–5.546 seconds for Borer. Cuts Anything also won all ten pairs in the preceding publication cohort at 2.080 versus 3.404 seconds. The medium range overlapped in both cohorts. In the preceding cohort Borer led 107.57 to 125.37 ms. The medium retest establishes one cohort win, with mixed results across runs and cohorts.

The two tools reproduced their own exports in all runs. Cuts Anything preserved every tested output byte and graph and decompilation ID while reducing grouped pack counts from five to three on `SafariUsageBundle` and 129 to 65 on `MobileSafariSettings`. The physical pack grouping can differ across fresh runs. On the first grouped build, injected failures in a nonfinal result file sync and link recovered in the same call. Process kills at those points left 64 and 96 published rows. All visible pins reopened with both source and snapshot absent, and both stores then resumed to the exact 190-row export. Four mixed-version runs also reproduced the full export.

The 64-entry `ios-native-larger-799e4b69-cpu26-evidence.zip` contains the exact final timed executable identities, coverage checks, paired run receipts and raw exports. Its SHA-256 is `50cd4b7a7c83f1bb890fc4d5c6551fbe1e1c9612a9904ae50fb6e2b7229b7075`.

On CPU 22, 15 balanced small-input rounds put the final Cuts Anything at 44.51 ms versus Borer at 26.02 ms, with all six starts in every run. Cuts Anything `66681b8f0b80` took 45.68 ms in that same cohort. Both Cuts Anything builds reproduced the complete 36-row export and every durable artifact. Borer won each peer pair. The small report SHA-256 is `8c4dc588bdd0a4f01cef70d30fd6e96c76e53e390129665d2599d85a01d457a6`.

A separate ten-pair CPU 22 comparison between Cuts Anything builds isolated the medium publication change. The median fell from 114.19 to 102.99 ms, and the final build led nine pairs. Median CPU moved from 74.09 to 72.47 ms. All 20 runs reproduced the same 190-row archive. The report SHA-256 is `205e2b2720d8a6d536093352116e754a34642493afda5d8fe890cbdb286ad183`.

Formatting and all 1,648 release tests passed, with 20 ignored. The test-only follow-up supplies explicit limits to the pack reopening regression. The timed CLI and MCP binaries verified against their pre-test SHA-256 values after the run. The regression cohort reproduced 11,314 prior Windows, macOS, iOS and console export rows and their sealed plans byte for byte. The 5,133-row HOEPS2 v81 archive also matched its verified digest. The eight-input report SHA-256 is `8f98e9f59c66a8ea377d4d6699c4c6de1822f8d8516a39793f5226e12ab592c3`. [HOEPS2 v81 evidence](../../hoeps2-four-tool.md#r5900-quadword-accesses-in-v81)

The 17-entry `ios-coverage-and-performance-verified.zip` collects both CPU cohorts, the independent source audit, the crash and mixed-writer reports and the release receipts. Its SHA-256 is `c34f19b56e1aa2f7b0352b6381908007c85119cbe039174b6b5c48e98df876f1`.

## Direct Objective-C tails in SafariUsageBundle

Cuts Anything `0d8b739733d0` recovered all four original selector thunks missing from its previous sweep. Each named entry is the destination of an observed `B` from `__TEXT,__text`. The destination starts at an exact 32-byte `__TEXT,__objc_stubs` slot. The validated code loads the selector reference, loads the message-send pointer, and reaches the authenticated tail branch. [Apple linker templates](https://github.com/apple-oss-distributions/ld64/blob/main/src/ld/passes/objc_stubs.cpp)

| Thunk start | Caller branch | Selector-reference address |
| --- | --- | --- |
| `0x4460` | `0x378c` | `0xc5b8` |
| `0x4820` | `0x2c14` | `0xc6a8` |
| `0x4860` | `0x29f8` | `0xc6b8` |
| `0x4ba0` | `0x2f50` | `0xc788` |

Match the `SafariUsageBundle` digest above and inspect each caller and thunk locally with `instructions-at`. Compare the decoded destination and the selector reference with the table.

The v82 sweep reached 194 results, with 189 complete and five partial. All 190 previous rows matched byte for byte, including graph and decompilation IDs. The detached v70 replay reopened all 190 older results through the new CLI and MCP. The selected original universal slice reached the same 194 results. Its branch and thunk file offsets matched the original parent bytes at the slice base `0x4000` plus each thin-file witness offset. The saved function index rebuilt from v6, and the durable `function-at` and transient inventory routes returned all four exact entries.

The independent regression exported 29,357 prior rows byte for byte across macOS, iOS, Windows, and console inputs. That includes 13,905 BootabilityBrain rows, 3,254 gofmt rows, and 4,138 MobileSafariSettings rows. The two Mac inputs selected the v82 discovery profile, with unchanged row and artifact IDs. The earlier stock Ghidra Mac discrepancy ledgers and their inline-data exclusions remain applicable. [Mac discrepancy audit](bootabilitybrain.md#exact-stock-ghidra-address-differences)

| SafariUsageBundle tool | Verified starts | All exported bodies | Median wall | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: |
| Cuts Anything `0d8b739733d0` | 65 / 65 | 194 | 113.00 ms | 72.49 ms | 21,920 KiB |
| Borer `0.3.0-dev` | 65 / 65 | 142 | 108.39 ms | 97.77 ms | 44,938 KiB |
| Stock Ghidra 12.2 PUBLIC | 65 / 65 | 233 | 19.673 s | 16.300 s | 700,092 KiB |
| Stock RE Argo `b020f2a7be35` | 0 / 65 | 0 | Unqualified | — | — |

The coverage gate requires address-attributed pseudocode at 61 original ordinary starts and the four independently checked selector thunks. All tools receive the same original image, with no supplied start addresses. Ten randomized Cuts Anything and Borer pairs ran with warmed inputs, fresh directories, logical CPU 26 and offline capture. Borer won seven. Median paired wall advantage was 5.91 ms, with overlapping tool ranges of 102.26–169.07 and 105.16–162.23 ms. Three separate fresh stock Ghidra projects used the same logical CPU and the same coverage gate. RE Argo recognized the image and produced an empty inventory in its untimed stock run. Total text counts include other entries outside the verified gate.

Formatting passed and the release suite passed 1,651 tests, with 20 ignored. The seven-entry `ios-selector-tail-verified.zip` includes the four-tool normalized receipts, the original branch and thunk witnesses, old-plan replay, universal slice and cross-platform controls, and release logs. Its SHA-256 is `6493234462165b530d5661ce43a4a912b6e02815620589d5204d2707d53f75f0`.

## Pack directory barriers and build profile

The experimental Unix whole-image runner in `1348a2c24fc6` tested reusing a verified pack directory path. It used the full barrier on the first commit and whenever the path changed, then synced only the leaf on subsequent commits with identical ancestry. Each result still waited for the pack data and names it pinned. The experiment was reverted after the matched timing runs.

Independent syscall tracing on SafariUsageBundle recorded four full barriers on `0d8b739733d0`, covering 20 directory syncs. The new run used one full and three leaf barriers, for eight syncs. The 194-row TSV and the snapshot, inventory, manifest, pack containers, and result batch names and data matched exactly. A process kill before the second pack barrier left 64 readable rows. Resuming reproduced the exact full export. An injected I/O error retried the barrier before linking the second group's results. All 194 saved graph and decompilation pins reopened with the input and snapshot detached after both trials.

Formatting and all 1,652 experimental release tests passed, with 20 ignored. A separate regression reproduced 17,424 saved pseudocode rows and their artifact IDs on macOS gofmt, Windows private game DLL, the larger iOS MobileSafariSettings, and the HOEPS2 PlayStation 2 ELF. The independent syscall and recovery report SHA-256 is `eecb5aa77bc43706cc5df6d948791be688e40a1ad5264e7cad2af4e70a566fd8`. The regression report SHA-256 is `27ef52353d39c62300f99b9a8334e6faed3b949b7ca6f15a84b450713e9d1507`.

| Input and cohort | Baseline Cuts Anything | Experimental Cuts Anything | Stock Borer | Verified starts delivered by every timed tool |
| --- | ---: | ---: | ---: | ---: |
| Small dylib, ancestry candidate | 45.38 ms | 44.39 ms | 27.99 ms | 6 / 6 |
| SafariUsageBundle, ancestry candidate | 115.48 ms | 117.71 ms | 106.93 ms | 65 / 65 |
| MobileSafariSettings, ancestry candidate | 2.13 s | 2.18 s | — | 1,989 / 1,989 |
| Small dylib, distribution build | 46.22 ms | 45.16 ms | 25.34 ms | 6 / 6 |
| SafariUsageBundle, distribution build | 114.35 ms | 108.06 ms | 110.15 ms | 65 / 65 |

The table shows median wall time. Each small and medium row used 15 position-balanced rounds across three tools. The larger row used ten randomized two-tool pairs. Every cohort used logical CPU 26, one Cuts Anything worker, warm original pages, fresh ext4 stores and offline execution. The ancestry candidate lost eight small-input pairs and ten medium-input pairs against the release baseline. On the larger input it lost nine and tied one. The timer reported one anomalous baseline wall sample of 1.24 seconds against 1.97 seconds of process CPU. Excluding the affected pair leaves a 50 ms median paired slowdown and zero candidate wins. Both builds reproduced all 4,138 large-file rows and each stored 65 packs in every pair. Retired user instructions moved by less than 0.02% at the median. The large comparison report SHA-256 is `17147e83baaf93647ebb3589aeaf3b3077023120821c727afcd0872ed8b88f21`.

The distribution cohort compared the existing Cargo `dist` and `release` profiles on source `0d8b739733d0`. The timed `dist` CLI used fat LTO, one codegen unit, stripped symbols and the default allocator, with PGO disabled for this comparison. It was 18,985,928 bytes versus 27,378,856 bytes for release. On SafariUsageBundle, dist won 10 of 15 pairs against the release baseline. Borer won eight paired rounds against dist, whose median paired time was 1.17 ms slower despite the lower overall median. Dist used 18,740 KiB at peak RSS compared with 21,904 KiB for release and 46,340 KiB for Borer. The small dist export used 17,132 KiB, down from 20,628 KiB. Borer led all 15 small dist pairs. Every dist TSV and its stored pins matched release. A fresh release-profile MCP process reopened the dist-created artifacts on both originals with the source and snapshot detached.

Five separate small-input traces measured a median 16 ms preparation stage. Syncing the captured input file and its directory accounted for 4.62 ms. The inventory and manifest already overlap their file syncs. The remaining interval for overlapping snapshot work and discovery is bounded by the time between the existing fsync phases. The phase trace SHA-256 is `bd9bdb7798839efe75a35d89620f5d625a27cc199e0028034d70c711e52a8bf7`.

The 16-entry `ios-durability-and-build-profile-verified.zip` contains the paired results, syscall and recovery receipts, cross-platform regressions, dist build log and preparation trace. Its SHA-256 is `aad58fc3d999e5dab8245bd8bb3ff8be7b6e53b168ca327545fccb3f82d3a4f4`.
