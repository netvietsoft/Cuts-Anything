# Register-tested branches in saved ARM64 Mach-O cleanup traces

Cleanup schema 3 recognizes `cbz`, `cbnz`, `tbz` and `tbnz` when the original instruction's displacement and fallthrough agree with the pinned instruction graph. The saved node includes the raw word and symbolic predicate. Both paths inherit the original prefix and get independent register states. A constant can exclude one arm. Symbolic tests leave either outcome possible under its accumulated conditions. A loop, a missing block or an exhausted budget terminates with an explicit reason. Unwind selection, memory contents, language actions and callee effects remain partial.

The earlier linear budget remains 32 steps per pad and 128 steps per document. The branch expansion budget is 32 units per pad and 256 per document, with at most four conditional levels. A unit covers an instruction effect or a fork. A root with no continuation budget still records its original predicate and both destinations, with a budget stop for each eligible arm.

## Original evidence and saved coverage

On BootabilityBrain, all 621 previously unsupported register-tested stops match original bytes and LLVM operands across 343 instruction sites. The pinned graph contains both original destinations at every stop. The candidate preserves every linear step in all 1,189 prior traces. A fresh MCP process reopened 264 documents with the original image and captured snapshot outside the sandbox. Independent readers checked all 3,015 LSDA rows, all 4,408 preserved steps, and the original bytes, graph edges and symbolic predicate at each branch node.

| Added evidence | Count |
| --- | ---: |
| Previously unsupported root predicates now recorded | 621 |
| Nested branch nodes | 728 |
| Additional instruction effect occurrences in arms | 5,931 |
| Owner and instruction pairs with a newly recorded effect | 1,001 |
| Roots with both arms advanced | 487 |
| Roots with one arm advanced | 11 |
| Roots with both arms limited at entry | 123 |

The 621 root tests include 489 sign-bit tests of signed byte loads into W registers, 121 zero or nonzero tests of eight-byte load results, and 11 tests of landing registers. Across all arm terminals, 908 ended at calls without recorded return edges, 934 reached a step limit, 110 reached an unsupported instruction, 16 were excluded by constants, and two reached the branch depth limit. The unsupported arm frontier is 60 `cmp`, 23 `tst`, 23 `movk` and four `adrp` occurrences.

Six original instruction words executed at their original addresses in QEMU, on 256 input values each. The original next PCs and preserved X register and NZCV observations matched the corresponding saved predicates for all 1,536 cases. A branch polarity mutation disagreed on 256 inputs. An X-to-W operand-width mutation disagreed on 33 inputs with only high-half bits set. These controls isolate the selected instructions.

## Whole export time and compatibility

Release `2fc4be2` and candidate `3e3a06c` used the same one-worker `sweep-export` route on WSL2 logical CPU 28 of a Ryzen 9 9950X3D. Runs used warmed input files, a fresh private ext4 store, an offline sandbox, and shuffled order within each pair. Timed wall includes startup, whole discovery, durable publication and TSV export.

| Input | Pairs | Prior median wall | Candidate median wall | Verified starts with text on both |
| --- | ---: | ---: | ---: | ---: |
| BootabilityBrain | 3 | 12.713 s | 13.079 s | 12,703 / 12,703 |
| iOS arm64e | 7 | 49.42 ms | 51.61 ms | 6 / 6 |
| macOS `gofmt` | 1 | 4.545 s | 4.597 s | 3,184 / 3,184 |
| private game DLL | 1 | 5.435 s | 5.486 s | 2,653 / 2,653 |
| Sectionless PS5 ELF | 1 | 148.51 ms | 148.65 ms | 58 / 58 |

BootabilityBrain wall time increased by 2.9% at the median. The ranges were 12.625–12.820 seconds and 12.981–13.180 seconds. Median CPU time increased from 12.444 to 12.690 seconds. Median peak RSS was 58.94 and 58.85 MiB. Retained logical store bytes rose from 21,168,307 to 21,289,927. On iOS, the ranges were 48.96–53.79 milliseconds and 49.08–73.25 milliseconds. The other inputs were output compatibility checks. All runs in this cohort were Cuts Anything builds.

All 13,957 BootabilityBrain rows and all 36 iOS rows retain identical ordinary text, graph pins and result status. Semantic IDs changed at 264 and one cleanup owners respectively. The other three whole archives are byte-identical across builds. The exact-entry scorer reread original metadata and entry bytes for all five inputs.

The original iOS v67 plan resumed from one published row. The candidate wrote 35 rows and reproduced all 36 full archived records. In a read-only offline sandbox with both the original and captured snapshot outside, the pinned schema 2 cleanup document and ordinary IR and SSA reopened byte for byte. The store tests also exercise schema 3 branch documents in standalone and batch packs with independent page digests.

The Linux release test suite passed 1,517 tests with 20 ignored. Formatting passed.
