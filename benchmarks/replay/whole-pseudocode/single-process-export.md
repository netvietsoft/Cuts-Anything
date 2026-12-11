# Single-process durable pseudocode export

`cuts sweep-export INPUT --store STORE --output functions.tsv --workers 1` prepares or resumes a native sweep, persists the graph and pseudocode pins, and writes the whole TSV within one process. The exporter streams the verified sweep and pseudocode pages. It scans the immutable batch index once and publishes the complete file without replacing an existing destination. The command reuses the durable plan prepared in the same process.

## Matched speed

| Input | Route | Trials | Median inner wall | Inner wall range | Median outer wall | Median CPU | Median peak RSS | Verified entries with text |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| iOS arm64e | Cuts Anything CLI + MCP | 7 | 126.2 ms | 111.0–159.5 ms | 214.8 ms | 69.1 ms | 19.3 MiB | 6 / 6 |
| iOS arm64e | Cuts Anything `sweep-export` | 7 | 61.3 ms | 58.2–100.3 ms | 114.9 ms | 24.5 ms | 19.5 MiB | 6 / 6 |
| iOS arm64e | Borer, native sync wrapper | 7 | 21.5 ms | 20.9–31.8 ms | 64.2 ms | 15.0 ms | 46.5 MiB | 6 / 6 |
| PS5 ELF | Cuts Anything CLI + MCP | 5 | 246.2 ms | 239.7–287.0 ms | 320.3 ms | 192.6 ms | 23.4 MiB | 58 / 58 |
| PS5 ELF | Cuts Anything `sweep-export` | 5 | 160.1 ms | 155.9–219.2 ms | 216.4 ms | 120.7 ms | 23.7 MiB | 58 / 58 |
| PS5 ELF | Borer, native sync wrapper | 5 | 496.1 ms | 482.9–527.0 ms | 570.6 ms | 475.5 ms | 53.7 MiB | 56 / 58 |

All routes used the same original iOS and PS5 inputs from the [four-tool comparison](mobile-platforms.md). Each new process ran in randomized order on WSL2 logical CPU 28 of the Ryzen 9 9950X3D, with a private ext4 store, warm input page cache, an offline sandbox, and no supplied start addresses. Both Cuts Anything routes used release `bebc36a`. Inner wall runs from launch through publishing and exit. Outer wall includes the monitor and sandbox setup. The outer timer's process polling has a coarser resolution.

The native Borer wrapper runs the same stock `export --c --library` command and syncs the C file, both captured streams and the directory. It emitted byte-identical C compared with the prior stock export, saving 11 and 83 bodies on iOS and PS5. The original Python wrapper, rerun alongside it, took medians of 40.5 and 539.5 ms. Changing the wrapper affects the timing, so the table uses the lower-overhead route. The timed Borer workload publishes the C file. Cuts Anything also publishes its resumable store.

Cuts Anything's iOS route is 2.06× as fast as its preceding workflow and still takes 2.86× as long as Borer at the same text-at-entry gate. Cuts Anything's PS5 route is 1.54× as fast as its preceding workflow at byte-identical output. Borer lags on both PS5 time and the reference count. Stock Ghidra and RE Argo results are from the prior four-tool cohort.

Across both Cuts Anything routes, the pinned TSVs and retained logical bytes are identical per case. The iOS sweep saved 36 rows and 95,422 store bytes. One of its six reference texts is partial. The PS5 sweep saved 67 rows and 402,250 store bytes. Fourteen of its 58 reference texts are partial. The delivery gate confirms text at original starts. It leaves semantic equivalence and complete discovery open.

## Matched output and original bytes

| Additional case | CLI + MCP wall, one run | Direct CLI wall, one run | Byte-identical saved text rows |
| --- | ---: | ---: | ---: |
| macOS `gofmt` | 5.690 s | 4.467 s | 3,254 |
| macOS BootabilityBrain | 16.482 s | 12.961 s | 13,957 |
| Windows Notepad | 869 ms | 687 ms | 523 |

These additional runs check output parity. The baseline uses the previous CLI+MCP build. Both `gofmt` exports delivered all 3,184 original Go function-table starts. The retained BootabilityBrain stock Ghidra comparison lists 323 candidate starts absent from the current Cuts Anything export. The exact rows are in the evidence bundle. Of those, 186 are synthetic external thunks, 13 point outside original instruction records, and 124 point to instructions inside current stored Cuts Anything graphs. All 124 original instruction bytes and their pinned graph matches were checked again. The 124 include 102 frame setups immediately after a metadata-backed `pacibsp` entry, 19 delayed frame setups and three delayed `pacibsp` instructions.

For `gofmt`, all 70 historical Ghidra-only addresses are also absent from the current export. At 67, the declared six-byte stub stride places the proposed start two bytes inside an instruction. The export has the real twelve-byte stub's entry and text in each case. The other three are original NOPs after calls to `runtime.throw`. Their addresses are `0x10004cc4c`, `0x10006bb7c`, and `0x10006bcec`. The source bytes and preceding call bytes were rechecked.

Fresh MCP processes reproduced all five archives byte for byte with empty corpus mounts and the saved input snapshots outside the sandboxes. The same release, built for Windows, reproduced the iOS and Notepad archives byte for byte on NTFS. Two simultaneous CLI processes sharing an iOS store published 36 durable rows in total and each exported all 36. Two processes targeting one destination produced one valid archive and one explicit error. An unsupported WebAssembly input reported `unsupported` through the native command and created no archive.

## Evidence

The bundle includes both timing cohorts, the recorded invocations and executable digests, one canonical archive for each input, the iOS, PS5 and Go reference scores, the exact macOS deltas, and the offline, cross-host and concurrency proofs. Every trial's archive digest can be checked against the canonical archive for its case. Original executable files and tool binaries are held separately.
