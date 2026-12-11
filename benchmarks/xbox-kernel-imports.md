# Original Xbox kernel import references

The XBE v71 sweep records a kernel import use when an unprefixed i386 near call or jump encodes an absolute memory operand that matches a slot in the executable's complete, terminated kernel import table. On-disk ordinal words, slot addresses and file offsets appear in saved graphs. The reference index keys each call or jump by that slot address. The runtime destination, function name and calling convention remain unresolved.

## Original-byte verification

Both XBE files were selected from the original NevolutionX v0.2.1 image and matched the independently extracted child digests. The comparison uses the same 1,332 inferred starts and the same decoded instruction rows per child. GNU objdump 2.42 independently checked transfer instructions at those saved graph positions. [Original inputs and loader comparison](xbox-images.md)

| Result | `default.xbe` | `evoxdash.xbe` |
| --- | ---: | ---: |
| Distinct exact slot transfers | 262 | 262 |
| Indirect calls through slots | 258 | 258 |
| Indirect jumps through slots | 4 | 4 |
| Inferred functions containing a transfer | 101 | 101 |
| Referenced kernel ordinals | 68 | 68 |
| Saved per-graph import rows | 300 | 300 |
| Other decoded indirect operands excluded | 747 | 747 |

In `default.xbe`, the call at VA `0x11414` uses slot `0x1f40e4`. The original file at offset `0x1e40e4` records ordinal 24. The indirect jump at `0x8f110` uses slot `0x1f421c`, ordinal 320. The saved graph preserves the instruction's existing indirect control flow. Other mechanisms such as loading a slot into a register before a transfer remain outside this rule.

The offline index checked 95 original slots and two negative lookups per executable. Every one of the 300 saved import rows matched its original instruction bytes and graph pin. The synthetic verifier passed 28 control cases for accepted and rejected operands and invalid tables. The published binaries and source-free stores supplied all 1,332 graph results per child for the comparison. A prior-build v70 sweep with 1,300 rows pending resumed and reproduced all 1,332 existing graph and pseudocode pins. The separate v71 plan and both generations of targeted pins reopened after removing the input snapshots. The Windows PE private game DLL reference indexes retained identical IDs with and without static data rows.

On both native Windows and Linux, the known slot `0x1f40e4` returned ten quick references and nine graph-backed references. The full primary export matched between platforms. The neighboring address `0x1f40e5` produced no kernel-slot evidence. The quick index retained its cached identity and byte layout.

The quick-only row at `0xda92a` has verified original call bytes. Its linear decode attributed it to the preceding candidate at `0xda860`, whose two paths both jump away before the call. The bytes at `0xda8b0` form a separate plausible entry after a return and padding. Targeted analysis from that address reached the verified slot-24 call, while the whole sweep never proposed `0xda8b0`. The candidate's function boundary still needs independent confirmation.

## Paired timing

Five shuffled pairs compared baseline `ec9034c0ebad` with candidate `49f05e1cfd14` on the original disc and boot XBE. The replay used fresh offline sandboxes and stores, warm input pages, one worker, and logical CPU 28 on an AMD Ryzen 9 9950X3D under WSL2. CPU 28 and its sibling were checked before each run. The boundary includes MCP startup, import, catalog paging, verified child selection, sweep and writing the entire TSV.

| Metric | Baseline median | Candidate median |
| --- | ---: | ---: |
| End-to-end wall time | 1.803 s | 1.806 s |
| End-to-end CPU time | 1.720 s | 1.696 s |
| Time to selected XBE | 37.67 ms | 38.99 ms |
| Peak RSS | 38,428 KiB | 38,480 KiB |
| Retained store | 11,132,246 B | 11,135,278 B |

Wall ranges overlapped at 1.784–1.827 s and 1.753–1.828 s. All 1,332 locations, statuses, and pseudocode bodies matched in every pair. The graph and semantic pins identify their respective profiles. The prior stock peer gate remains a format-recognition result. [Stock loader results](xbox-images.md#peer-recognition-on-the-same-inputs)

The final release suite passed 1,560 tests with 20 ignored. The exact input hashes, original-byte oracles, paired receipts, and platform replayers are in the evidence archive.

## Export discovery gap

Both XBEs carry the NXDK `.edataxb` directory. The original table has 94 address slots, 93 names, and 93 distinct executable addresses. The current sweep reaches 19 of those 93 addresses on each image and omits 74. The missing starts include `IMG_Linked_Version` at `0x8ddb0`, `IMG_LoadBMP_RW` at `0xd4300` and `IMG_LoadPNG_RW` at `0xcfc60`. The verifier followed the original name and ordinal tables and mapped each target to file-backed bytes. [NXDK export lookup](https://github.com/XboxDev/nxdk/blob/fafbe41b48fa00a31b79dd49ad1f86a30adcdd9e/lib/winapi/libloaderapi.c)

Targeted previews at all 74 omitted executable addresses per image returned pseudocode and verified original source ranges. Each image reported 19 complete and 55 partial bounded decompilations at the chosen limits of 256 instructions and 32 output lines. These addresses provide a byte-backed discovery benchmark. The whole-image tests still use the prior candidate set.

The v72 follow-up recovers these exports and traverses the code they reach. [Export discovery results](xbox-export-discovery.md)
