# AArch64 floating-point rounding and conversion on Apple Libm

V43 expands integer and vector instruction coverage on the same Libm bytes. [Arithmetic decompilation results](aarch64-arithmetic.md)

Native sweep v42 lifts scalar half-, single-, and double-precision FRINT operations and conversions between floating-point and signed or unsigned W/X fixed-point values. Saved effects carry the encoded scale and rounding mode, FPCR reads, FPSR accumulation, and conditional vector merging. A W destination clears the upper half of the X register. Conversion to the zero register still records FPSR effects. [Arm floating-point instruction overview](https://developer.arm.com/-/media/Files/pdf/graphics-and-multimedia/ARMv8_InstructionSetOverview.pdf) · [Arm ISA pseudocode](https://developer.arm.com/-/cdn-downloads/permalink/Exploration-Tools-A64-ISA/ISA_A64/ISA_A64_xml_A_profile-2025-12.tar.gz) · [Rust lifter](../src/aarch64_fp_ir.rs)

The replay uses the same independently expanded macOS 27.2.1 arm64e fileset and the same Libm member as the v41 comparison. It verifies all 55 embedded function starts and all 2,228 graph and IR instruction rows against the original source offsets. Both builds saved the same 59 candidates and graph pins. [Firmware provenance](real-firmware.md#macos-virtualmac21-restore) · Input geometry

| Coverage | v41, IR 28 | v42, IR 29 |
|---|---:|---:|
| Exact instruction rows | 1,879 | 1,959 |
| Opaque instruction rows | 343 | 263 |
| Partial instruction rows | 6 | 6 |
| Complete functions | 5 | 5 |
| Partial functions | 54 | 54 |
| Unsupported or failed functions | 0 | 0 |
| Unexplored executable bytes / ranges | 7,304 / 22 | 7,304 / 22 |

The 80 new exact rows cover 21 scaled UCVTF rows, 34 FRINT rows, eight SCVTF rows, and 17 floating-point-to-integer conversion rows. Pointer authentication, authenticated returns, some SIMD operations, and unresolved control flow still leave the Libm sweep partial. The result records contain every candidate status and unexplored range. Full trial and coverage records

## Independent execution check

The replay reconstructed 56 distinct original Libm words at 91 source addresses from saved IR, reassembled them with LLVM, and checked 111 SSA effect bindings across overlapping functions. It also verified 155 synthetic encodings and their bindings, exercising all rounding modes, W/X operands, the zero register, and scale endpoints. An exact rational reference and QEMU 8.2.2 agreed on all 677 Libm and 2,014 synthetic cases. The checks cover the result bits, cumulative FPSR, FPCR, NZCV, and upper vector bits.

The real cases also exercise the previously supported single-to-double and double-to-single conversions. Two vector conversion forms occurred in three Libm rows and remained outside the replay. The hardware merge input was verified structurally against the saved effects and Arm semantics. QEMU ran with the standard clear-upper behavior. The replay covers the tested instruction behavior. Whole-library equivalence remains open. The oracle summary and replay instructions are retained in the private benchmark record.

## Durable sweeps and concurrent retrieval

Six alternating pairs used both Rust release builds on a Ryzen 9 9950X3D under Ubuntu 24.04.5 in WSL2, local ext4, and logical CPUs `20,22,24,26`. Each write trial used a fresh server and store, a warm OS page cache, four general workers, and three sweep workers. Three independent MCP clients requested slices of 16. The write timer starts before server launch and ends when all slices return. The export timer also includes retrieving and saving every graph, pseudocode, IR, and SSA artifact.

| Median across six trials per build | v41 | v42 |
|---|---:|---:|
| Launch through stored sweep | 0.535 s | 0.491 s |
| Sweep after discovery | 0.380 s | 0.361 s |
| Launch through full evidence export | 0.849 s | 0.776 s |
| Server CPU through export | 0.430 s | 0.390 s |
| Peak server RSS through export | 19,840 KiB | 20,450 KiB |
| Retained analysis after taking input snapshots offline | 4,929,421 B | 4,625,729 B |
| Warm paged pseudocode retrieval p95, 1 client | 8.17 ms | 6.08 ms |
| Warm paged pseudocode retrieval p95, 4 clients | 19.48 ms | 16.07 ms |
| Warm paged pseudocode retrieval p95, 8 clients | 51.32 ms | 42.02 ms |

The median stored time fell 8.2%. Four of six pairs improved and two regressed. Median peak RSS rose 3.1%. Warm trials used a fresh process per store, with both input snapshots offline, and checked every returned line. The latency rows report the median of the six per-trial p95 measurements. These are comparisons between Cuts Anything builds with different semantic coverage. All stored trials · All 19,968 timed reads

V42 opened 16 existing v41 results and finished its remaining 43. Both plans reproduced their respective uninterrupted captures. A fresh process reopened all 118 semantic artifacts and 59 shared graphs with the source snapshots offline. V42 also passed the existing first-answer and whole-image gates on the separate 97-function integer ELF, including all 3,936 checked behavior cases. Upgrade results · Integer ELF regression check

## Peer acceptance on the original fileset

| Engine and entry path | Observed outcome |
|---|---|
| Kuna 1.1000, CLI with explicit Libm selection | Found exactly the same 59 addresses as Cuts Anything, including all 55 entries independently parsed from the Mach-O function-start command. Rendered one `sqrt` routine. |
| Ghidra 12.2, stock headless import | Imported the original fileset and mapped the exact 14,744-byte Libm executable interval using the AppleSilicon language. The run deliberately stopped at import with auto-analysis disabled. |
| REA 6.9.0, Ghidra 12.1.4 provider | Returned the matching parent digest and arm64 Mach-O metadata. The segment request exceeded the 115-second run limit. |
| Borer 0.3.0, ordinary MCP load | Recognized the original Mach-O and exposed two parent sections outside Libm. Its function query returned zero rows. |

This acceptance check establishes matched function discovery with Kuna. Timed first answers, execution equivalence, and durable whole-artifact exports still require matched gates. The raw report contains peer versions, commands, hashes, discovery sets, and the unavailable results. Peer acceptance record

The selected-image follow-up adds a timed shared gate for one support function in the original fileset. [Selected Apple Libm preview](libm-selected-preview.md)
