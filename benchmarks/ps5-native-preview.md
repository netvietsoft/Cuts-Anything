# Selected native function preview on a sectionless PS5 ELF

`preview_native_function` accepts a caller-supplied preferred virtual address in a standalone ELF, PE, or thin Mach-O. It uses the same bounded lifter and byte checks as header entry preview, returns a transient input digest and observed file offsets, and records the supplied address separately from boundary confidence. The original header-entry tool still reports unsupported for this ELF's zero header entry. [Implementation](../src/native_preview.rs). Replay instructions are retained privately.

## Qualification on the original codec module

The local 231,664-byte PS5 Brotli ELF is pinned by SHA-256. An independent reader mapped `0x7110` to file offset `0xb110` and recovered an eight-byte function range from its GNU unwind record. The original instructions are a RIP-relative LEA into `rax` and RET. The expected returned value is `0x30000` at the preferred image addresses.

Each route had to supply the selected start, all eight original bytes, their original file offset, and the same returned value. The Rust gate checked the normalized observations against the independent ELF and instruction oracle. The request supplied the selected address, and the gate checked coverage of that whole eight-byte leaf. [Artifact provenance](corpus.md#firmware-and-filesystem-containers) · Oracle · Shared assertions · All 78 qualification outcomes

## First correct answer

The benchmark used a Ryzen 9 9950X3D on WSL2 ext4, logical CPU 12, warmed input and executable pages, and fresh processes. The 24 Cuts Anything, Borer, and Kuna triplets rotated all six route orders. A separate cohort alternated Cuts Anything and Ghidra for three pairs. Wall time starts before process launch and ends when the client decodes the last required evidence. CPU and maximum child RSS include process shutdown.

| Engine and cohort | Median first correct answer | Median CPU | Median peak child RSS | Median retained native bytes | Qualified |
|---|---:|---:|---:|---:|---:|
| Cuts Anything, triplets | **6.47 ms** | 6.37 ms | 22,450 KiB | 0 | 24/24 |
| Borer v0.3.0, triplets | 25.60 ms | 24.71 ms | 57,194 KiB | 0 | 24/24 |
| Kuna 1.1000, triplets | 344.19 ms | 327.34 ms | 84,650 KiB | 16,038,481 | 24/24 |
| Cuts Anything, Ghidra pairs | **6.18 ms** | 6.01 ms | 22,548 KiB | 0 | 3/3 |
| Ghidra 12.2, Ghidra pairs | 13.89 s | 12.65 s | 644,564 KiB | 9,087,508 | 3/3 |

Cuts Anything led all 24 triplets and all three Ghidra pairs. Borer used a fresh stdio MCP session and returned a symbolic address with an undeclared-global warning. Kuna used fresh decompile and byte-read CLI processes. Ghidra completed default headless analysis, located the routine in its discovered function set, and emitted the exact file offsets and pseudocode. Retained bytes count native store, project, and dedicated XDG output files.

The final Cuts Anything trial in the Ghidra cohort started after the runner resumed from a Python module-name collision. The interruption occurred before that engine process launched. The runner retained all 77 completed measurements and ran the remaining trial under the same configuration. Configuration · All timings · Unnormalized replies · Setup and interruption record

REA 6.9.0 with the Ghidra 12.1.4 provider returned `unsupported_target` during a separate acceptance check. It reported that program header 13 declares a range ending 48 bytes past EOF. This result supplies no qualifying function answer. The unchanged original file was used throughout. REA rejection · Acceptance command and resources · Separate Borer and Kuna preflight

## Same-path replacement and durable parity

The negative control changes a single byte in a disposable copy, preserving the independently verified start and size and changing the preferred return address to `0x30008`. The stdio replay returned the new digest, instruction bytes, and value. In a separate HTTP test, eight clients verified 512 original previews and 512 previews after atomically replacing the input at the same path. Every answer matched its phase's oracle. The original and replaced p95 values were 4.42 ms and 4.14 ms. The transient store had zero files after the test. Stdio control · All HTTP samples and witnesses

The durable sweep reproduced the previous build's 67 graph, pseudocode, IR, and SSA results byte for byte. All 3,974 graph instruction rows matched the original file. Both builds kept 21 complete and 46 partial results with 87 unexplored ranges covering 18,121 bytes. Four clients reopened all results after restart with the original and snapshot offline. Complete per-function states, pins, and unexplored ranges
