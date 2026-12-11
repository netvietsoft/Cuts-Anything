# Selected-image preview on Apple Libm

`preview_native_function` now accepts a local Mach-O fileset path with an ordinal or a previously selected image by `binary_id`. The response identifies the artifact used for selection and maps every observed source index to its backing digest and byte length. For a stored Mach-O view, the artifact digest identifies the descriptor and the backing digest identifies the original collection. The preview publishes no analysis artifact. Wide source addresses are encoded in hexadecimal to preserve their full precision in JSON clients. Replay instructions are retained privately.

## Cold first correct answer

The input is the same independently expanded arm64e kernelcache from the macOS 27.2.1 restore. The witness locates member `com.apple.kec.Libm` at ordinal 1. Two consecutive entries in the original `LC_FUNCTION_STARTS` table establish the 12-byte range starting at `0xfffffe0007f98000`. The leaf at parent offset `0xf94000` starts with a branch-target landing instruction, sets the return value to zero, and returns to the caller. The shared gate checks the exact selected address, original parent offsets, all 12 bytes, and the return value of zero on successful execution. [Firmware provenance](real-firmware.md#macos-virtualmac21-restore) · Independent witness

Twenty-four alternating pairs ran on a Ryzen 9 9950X3D under WSL2, using logical CPU 12 and local ext4. A fresh stdio MCP process handled each Cuts Anything request with the path and ordinal. Kuna 1.1000 used two fresh CLI processes with the same collection and explicit member selection. The answer timer covers process launch through the final decoded evidence. Input staging, OS cache warming, and scoring are outside the timer. CPU and peak RSS cover waited descendants through process exit.

| Qualified workload | Cuts Anything | Kuna 1.1000 |
|---|---:|---:|
| Median first correct answer | **60.77 ms** | 669.76 ms |
| Range | 59.40–71.35 ms | 644.37–728.67 ms |
| Median descendant CPU | 58.26 ms | 635.03 ms |
| Median peak child RSS | 22,400 KiB | 262,154 KiB |
| Median retained native bytes | 0 | 16,038,481 |
| Passed shared gate | 24/24 | 24/24 |

Cuts Anything led all 24 pairs. The first grading pass rejected Cuts Anything's captured replies because the adapter expected a redundant size field in the independent witness. After correcting it to derive width from the raw instruction bytes, all 48 original replies passed the gate. The correction left the recorded timings unchanged. Two new alternating pairs passed with the corrected replay. Configuration · All timings · Original replies · Corrected gate results · Initial grading · Correction · Fresh replay check

## Peer acceptance

Ghidra 12.2 mapped the same original collection. With auto-analysis disabled, the scratch replay disassembled the twelve bytes and defined the selected function before asking for pseudocode. Ghidra returned zero and reported the same twelve source offsets. Borer v0.3.0 recognized the parent and reported that the requested address was outside its mapped sections. REA 6.9.0 with Ghidra 12.1.4 identified the parent by digest. Its segment request returned no result within 95 seconds and its selected-address decompilation returned no result within 130 seconds. These are separate acceptance outcomes. Raw peer replies and commands · Kuna preflight

## Stored view concurrency and lineage

The stored fileset view returned the same pseudocode, byte observations, and backing witness as the transient request. A single HTTP run used four general workers and 64 requests per client at each concurrency level. All 1,856 replies matched the checked answer. The full store inventory and file hashes remained identical.

| Concurrent HTTP clients | Checked requests | p95 |
|---:|---:|---:|
| 1 | 64 | 0.58 ms |
| 4 | 256 | 1.73 ms |
| 8 | 512 | 4.03 ms |
| 16 | 1,024 | 8.04 ms |

On a fresh, initialized server, the first preview took 39.64 ms and reproduced the answer with the original import path offline. With its required backing snapshot also offline, the preview reported failed with no observed bytes. The member's first out-of-range address reported unsupported.

Separate linked fixtures verified the parent file offsets for a universal Mach-O slice. A split dyld fixture used executable code from source slots 1 and 3 with a missing slot and reversed digest order. Each reported index matched the original companion digest and bytes. Both selected views failed after restart with their required backing snapshots offline. HTTP receipts · Complete slice and dyld receipts

The full durable Libm sweep reproduced all 59 saved graph, pseudocode, IR, and SSA results and reopened them offline. Both builds kept five complete and 54 partial functions and 22 unexplored ranges covering 7,304 executable bytes. Durable parity and coverage
