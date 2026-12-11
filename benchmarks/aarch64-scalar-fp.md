# Scalar AArch64 floating point on Apple Libm

The v41 native sweep lifts single- and double-precision arithmetic, fused operations, square root, width conversion, quiet and signaling comparisons, bit transfers, immediates, and conditional selects. Its IR records the relevant FPCR, FPSR, vector register, and NZCV dependencies. BTI landing pads preserve their target class in the saved effects. Exact status covers successful register and memory effects. FP traps and guarded-branch exceptions stay outside that model. [Arm A64 instruction reference](https://developer.arm.com/documentation/ddi0602/latest/) · [Rust scalar lifter](../src/aarch64_fp_ir.rs)

The input is the independently expanded arm64e kernelcache from the macOS 27.2.1 restore image, limited to its `com.apple.kec.Libm` member. A separate Mach-O reader confirmed all 55 function starts in the embedded metadata and matched every saved graph and IR instruction row against the collection bytes. The 2,228 rows include 1,861 distinct source coordinates. Both builds found the same 59 candidates and produced the same graph pins. [Firmware acquisition and provenance](real-firmware.md#macos-virtualmac21-restore) · Input geometry and source ranges

| Coverage | v40, IR 27 | v41, IR 28 |
|---|---:|---:|
| Saved functions | 59 | 59 |
| Complete functions | 0 | 5 |
| Partial functions | 59 | 54 |
| Unsupported or failed functions | 0 | 0 |
| Exact instruction rows | 1,145 | 1,879 |
| Opaque instruction rows | 1,077 | 343 |
| Partial instruction rows | 6 | 6 |
| Unexplored executable bytes / ranges | 7,304 / 22 | 7,304 / 22 |

The five complete functions are small support routines that previously stopped short of complete semantic coverage because of BTI. PAC instructions and authenticated returns account for many remaining opaque rows. Scalar rounding and float-to-integer conversions, additional vector operations, unresolved indirect successors, and an undecodable entry also remain open. The overall Libm sweep reports partial. The raw report includes every function's status and pins, all 22 unexplored ranges, and counts for each residual mnemonic. All function and range results

## Independent behavior checks

LLVM reassembled 327 distinct instruction words reconstructed from saved IR at 563 Apple instruction addresses. Two synthetic signaling compare encodings also reproduced exactly. The verifier matched the read and write bindings of 727 saved SSA effects, including rows shared by multiple function traversals.

QEMU 8.2.2 matched 52 test cases against original machine bytes, the instructions reconstructed from IR, and independently specified result bits, NZCV, FPSR, and upper register bits. Cases include signed zero, NaNs, rounding, subnormal inputs, cumulative exception flags, compare signaling, and fused arithmetic. Four cases retain the original authenticated prologue and return around the reconstructed math instruction. QEMU did not expose FPCR.NEP, so the vector merge contract was checked against Arm's pseudocode. The replay establishes agreement on the sampled instruction behavior and leaves whole-library equivalence open. Replay transcript · [Arm 2025-12 ISA specification](https://developer.arm.com/-/cdn-downloads/permalink/Exploration-Tools-A64-ISA/ISA_A64/ISA_A64_xml_A_profile-2025-12.tar.gz)

## Stored analysis and retrieval

Three alternating pairs ran prebuilt Rust release binaries on an AMD Ryzen 9 9950X3D under Ubuntu 24.04.5 in WSL2, using local ext4 and CPU affinity `20,22,24,26`. Each write trial used a fresh server and store with four general workers, three sweep workers, and three concurrent sweep clients. The input had already been read for digest verification and the OS page cache stayed enabled across trials. Stored time runs from server launch until all slices return. Export also reads all graphs, pseudocode, IR, and SSA and writes the checked capture. CPU and RSS cover the server lifetime through export. Retained bytes count the logical analysis store after moving the two input snapshots offline.

| Workload, median of three | v40 | v41 |
|---|---:|---:|
| Launch through stored sweep | 0.453 s | 0.489 s |
| Sweep after discovery | 0.355 s | 0.395 s |
| Launch through full evidence export | 0.919 s | 0.767 s |
| Server user + system CPU through export | 0.450 s | 0.380 s |
| Peak server RSS through export | 21,416 KiB | 20,260 KiB |
| Retained analysis | 7,958,620 B | 4,929,421 B |
| Warm paged pseudocode retrieval p95, 1 client | 13.26 ms | 7.46 ms |
| Warm paged pseudocode retrieval p95, 4 clients | 37.19 ms | 20.10 ms |
| Warm paged pseudocode retrieval p95, 8 clients | 92.96 ms | 46.66 ms |

The median durable sweep was 8.0% slower. Evidence export took 16.6% less wall time and retained analysis used 38.1% fewer bytes. Each retrieval trial used a new server with both snapshots offline, pre-ran the same workload, then timed 128 full, possibly paged reads per client. Every returned line was checked against the staged capture. Each latency shown is the median of the three per-trial p95 values. All stored-sweep trials and release SHA-256 values · All warm retrieval trials

On the upgrade run v40 wrote 16 results, then v41 resumed its plan and completed the remaining 43 with the original schema and pins. A new plan recorded 59 distinct semantic pins. A restart with both source snapshots offline reopened all 118 semantic artifacts and their 59 shared graphs. Upgrade replay results

The v41 build also passed both existing qualification gates on the 97-function integer AArch64 ELF. It matched all 3,936 behavior vectors and reopened all 97 results. This was one regression run. Integer ELF gate results · [Original five-engine benchmark](aarch64-whole-qualification.md)

This run compares two Cuts Anything builds with different semantic coverage. Time to a qualifying first correct answer and same-scope results from Ghidra, REA, Kuna, and Borer remain open for this artifact. [Replay instructions](replay/aarch64-fp/README.md) · [Qualification protocol](README.md)

## Same-build sweep scheduling

Eight additional alternating pairs tested two request limits on the pinned v41 build and the same ext4 host. Three clients requesting up to 16 each divided the 59 candidates into 27, 16, and 16. A limit of 20 yielded 20, 20, and 19. Median sweep time after discovery fell from 393.5 to 331.8 ms, and launch through stored output fell from 528.7 to 472.4 ms. The smaller tail improved sweep time in seven of eight pairs.

All 16 timed runs returned the same inventory, result pins, and unexplored ranges. Separate verification runs reopened all 59 results with the inputs offline and matched the full evidence captures byte for byte. The result file keeps the tracing and tmpfs diagnostics separately from the ext4 timing comparison. All scheduling measurements and offline proof

The next release adds scalar rounding and fixed-point conversion coverage and records loader acceptance on the same bytes for all four peers. [Rounding and peer results](aarch64-fp-rounding.md)
