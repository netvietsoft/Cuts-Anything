# Mach-O function-start precision on BootabilityBrain

The previous [four-tool comparison](bootabilitybrain.md) found that Cuts Anything v68 exported all 52 inline data addresses listed in BootabilityBrain's original `LC_FUNCTION_STARTS` table. Native sweep v69 withholds those addresses with original-byte evidence. All three candidate exports contain exactly 13,905 rows, down from 13,957. Every retained row matches the previous export byte for byte, including 12,703 independently verified code starts, result states, pseudocode and artifact IDs.

## Data evidence and limits

- **42 signed relative tables.** Every witness uses `cmp` and `csel` to constrain a live index to a verified unsigned interval before the indexed signed-word load and relative branch. All 697 slots map to aligned, decodable executable destinations outside their tables. An observed direct entry to the middle of the guarded instruction sequence disqualifies the witness.
- **Ten fixed-size literal records.** Original ARM64 vector reads cover two literal pools and eight constants or masks. The recognition uses original address materialization, register flow, literal bytes and read widths.

The screen retains candidates with conflicting direct control flow, independent symbol or runtime evidence, nonzero compact unwind, or an observed loader code pointer. The independent BootabilityBrain check verified 6,404 nonzero compact-unwind starts. Those include all 23 original FDE starts LLVM reported on this input. Independent Mach-O FDE parsing is outside the screen's current coverage. Classification is inferred from mapped bytes and available evidence. Discovery decoded-byte totals describe its initial traversal.

The screen runs on unambiguous ARM64 Mach-O instruction mappings. It limits the additional scan to 64 MiB and the remaining configured scan budget, the relative-table checks to 131,072 slots, and the stored evidence to 512 entries. A table has at most 256 slots. Reading all instruction ranges is required for the direct-control-flow check. A scan or read limit leaves candidates available and reports a diagnostic. Evidence limits leave unclassified addresses available.

## Replayed conditions and cost

Release `3e3a06c` and candidate `c739691` used the same single-worker `sweep-export` route on Ryzen 9 9950X3D logical CPU 28 under WSL2. Every run used a fresh private ext4 store, warmed input bytes, and an offline sandbox. Order was shuffled within each pair. Wall includes discovery, durable publication and whole-binary TSV export.

| Input | Pairs | Prior median wall | Candidate median wall | Verified starts with text on both |
| --- | ---: | ---: | ---: | ---: |
| BootabilityBrain | 3 | 13.021 s | 13.193 s | 12,703 / 12,703 |
| iOS arm64e | 7 | 53.26 ms | 57.34 ms | 6 / 6 |
| macOS `gofmt` | 1 | 4.558 s | 4.611 s | 3,184 / 3,184 |
| private game DLL | 1 | 5.622 s | 5.631 s | 2,653 / 2,653 |
| Sectionless PS5 ELF | 1 | 194.24 ms | 178.40 ms | 58 / 58 |

BootabilityBrain wall ranges overlap at 12.910–13.200 seconds and 12.995–13.203 seconds. Median CPU moved from 12.450 to 12.588 seconds, peak RSS from 59.45 to 61.60 MiB, and logical store size from 21,289,927 to 21,280,910 bytes. The iOS ranges were 50.17–111.80 milliseconds and 51.17–86.34 milliseconds. All four compatibility inputs reproduced every previous row and artifact ID.

## Offline and compatibility checks

A fresh MCP process reconstructed the exact candidate TSV with the original and captured snapshot outside its sandbox. It matched original first-instruction bytes in all 12,703 pinned code graphs. Eight bounded evidence pages carried all 52 classifications, whose entry locations, witness words, read bounds and original slot destinations were independently checked. The ordinary function lookup found zero exact starts at those data addresses using index v6, with the old index file still readable byte for byte. All three previously selected QEMU controls matched their original behavior on 256 inputs each.

An older release published the first row of a v68 iOS sweep. The candidate published the remaining 35 rows and reproduced all 36 archived entries and the old sealed manifest. The old pinned cleanup, IR and SSA bytes opened in a read-only offline sandbox.

A copied plan refused a changed witness digest and an out-of-range entry under a recomputed seal. Formatting passed. The Linux release suite passed 1,530 tests with 20 ignored.
