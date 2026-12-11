# Persisted ARM64 memory effects in Mach-O cleanup traces

Cleanup schema 2 records immediate-offset scalar integer loads and stores, signed and unsigned destination widths, and optional pre-index and post-index base updates. A load assigns a trace-local symbolic value that can flow into subsequent instructions and call arguments. A store records the low bytes of its source value at the symbolic address. Memory effects describe successful execution. Contents, aliasing, faults, conditional branches and callee behavior remain unresolved. The document remains partial and carries separate pinned evidence for the original instructions and LSDA.

## BootabilityBrain

A fresh MCP process reopened all 264 updated documents with the original executable and captured snapshot outside the sandbox. Independent parsing matched 3,015 original LSDA rows and each of the 4,408 modeled instruction occurrences against the source image. In paired traces, LLVM decoded 383 distinct original instruction sites behind 742 previous load and store stops. Schema 2 reached and modeled 637 of those 703 loads and all 39 stores, across 142 owner functions. It records 719 loads and 74 stores in total, including accesses reached after the previous stopping point.

| Metric | Schema 1 | Schema 2 |
| --- | ---: | ---: |
| Modeled step occurrences | 2,958 | 4,408 |
| Unsupported instruction stops | 909 | 674 |
| Calls with no recorded return | 233 | 348 |
| Step budget stops | 33 | 153 |
| Missing detached instruction stops | 14 | 14 |

The same 1,189 landing-pad traces appear in both versions. Of these, 777 are longer, 297 have the same length, and 115 are shorter. All steps shared by a pair have identical effects and bytes. The fixed document budget can allocate fewer steps to later pads after an earlier trace advances. This removed 228 previously recorded step occurrences, while the extended traces added 1,678. The most frequent new unsupported stops are `tbz` and `cbz`, occurring 489 and 130 times respectively.

Six original load and store words ran under QEMU at their original virtual addresses, with 256 inputs per site. The checks observed full register results, flags, and memory, including preservation outside the target bytes. Altering the signed load's destination width or the store's displacement caused the expected mismatches. The persisted comparator checked 64 previous stops at the six sites. It found 49 matching effects and 15 traces whose verified prefixes ended at the step budget before those instructions. The 49 effects agree with all 1,536 machine observations. The controls execute the selected instructions in isolation.

## Matched timing and compatibility

Release `036b2aa` and candidate `2fc4be2` used one `sweep-export` worker, warm input cache, fresh ext4 stores, and logical CPU 28 on a Ryzen 9 9950X3D under WSL2. Paired runs used shuffled order. Wall time includes startup, discovery, durable analysis and TSV export.

| Input | Pairs | Previous median wall | Candidate median wall | Previous / candidate median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| iOS arm64e | 7 | 54.92 ms | 52.74 ms | 19.63 / 19.73 MiB |
| BootabilityBrain | 3 | 12.989 s | 12.780 s | 58.63 / 58.64 MiB |
| macOS `gofmt` | 1 | 4.579 s | 4.695 s | 34.08 / 33.97 MiB |
| private game DLL | 1 | 5.586 s | 5.446 s | 38.71 / 38.70 MiB |
| Sectionless PS5 ELF | 1 | 173.29 ms | 152.95 ms | 23.75 / 24.10 MiB |

The two paired timing ranges overlap. BootabilityBrain retained 21,168,307 logical store bytes, up from 21,133,986. Wall time ranged from 12.856 to 13.114 seconds on the previous build and 12.558 to 13.008 seconds on the candidate. The iOS ranges were 50.94–88.79 milliseconds and 51.51–56.04 milliseconds. The single-pair cases check repeatable output. No peers were remeasured in this cohort.

All 13,957 BootabilityBrain rows and all 36 iOS rows retain identical ordinary pseudocode, result states and graph IDs. Semantic IDs changed at 264 and one cleanup owners respectively. The Go, the private game DLL and PS5 archives retain all pins and match byte for byte across builds. The independent exact-entry scorer reconfirmed 3,184 Go, 2,653 private game DLL, 58 PS5 and six iOS starts with text on both builds.

A v66 iOS plan stopped after one entry. The candidate filled the other 35 and reproduced the entire sealed v66 page, including the original graph and semantic pins. The previous 5,172-byte cleanup document reopened in six verified pages after the snapshot moved out of the store. The v67 document for the same owner preserves the trace data, increments the schema version, and adds the memory semantics declaration. Ordinary IR and SSA pages matched byte for byte.

The Linux release suite passed 1,509 tests with 20 ignored. Formatting passed.
