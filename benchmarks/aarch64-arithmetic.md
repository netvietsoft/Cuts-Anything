# AArch64 integer decompilation on Apple Libm

V44 adds floating-point coverage on the same bytes and repeats the three-client slice-size crossover. [Vector FP and scalar extrema results](aarch64-vector-fp.md)

Native sweep v43 uses IR v30 and semantic profile 33. It models AArch64 add and subtract with carry, signed and unsigned high-half multiplication, leading-zero and leading-sign counts, selected Advanced SIMD integer lane operations, and W/X register-offset loads. Carry operations read incoming NZCV even when the instruction also defines outgoing NZCV. Lane inserts preserve the rest of the vector, and narrow vector results clear the upper bits. The lift describes successful execution. [Arm A64 instruction specification](https://developer.arm.com/documentation/ddi0602/latest/) · [Scalar lifter](../src/aarch64_multilimb.rs) · [Lane lifter](../src/aarch64_vector.rs) · [Load dispatch](../src/aarch64_ir.rs)

## Coverage and correctness

Two Cuts Anything builds analyzed the same original `com.apple.kec.Libm` fileset member from the independently expanded macOS 27.2.1 arm64e restore. The replay verified 55 embedded function starts, matched all 2,228 instruction observations against original file offsets, and found the same 59 candidates and graph artifact IDs. The two saves have identical IR effects for the 2,140 unchanged observations. [Firmware provenance](real-firmware.md#macos-virtualmac21-restore) · Input geometry · Per-instruction changes and original offsets

| Libm coverage | v42, IR 29 | v43, IR 30 |
|---|---:|---:|
| Exact instruction observations | 1,959 | 2,047 |
| Opaque instruction observations | 263 | 175 |
| Partial instruction observations | 6 | 6 |
| Complete functions | 5 | 5 |
| Partial functions | 54 | 54 |
| Unsupported functions | 0 | 0 |
| Failed functions | 0 | 0 |
| Unexplored executable bytes / ranges | 7,304 / 22 | 7,304 / 22 |

The 88 upgraded observations cover 47 distinct addresses. The additions include 24 high-half multiplies, 30 scalar D adds and subtracts, four ADCs, four CLZs, and three indexed loads. The remaining 175 opaque rows include 105 authenticated returns, 53 other pointer-authentication operations, 16 floating-point instructions, and one invalid row. All six partial rows are calls. Instruction counts, function states, and unexplored ranges by trial

An independent interpreter checked the saved IR and SSA bindings against LLVM 18.1.3 decoding and QEMU 8.2.2 execution. It checked all 88 upgraded Libm observations and three previously exact vector move observations. The replay passed 1,517 Libm cases, 10,948 synthetic instruction cases, and 156 cases across three whole functions for 192-bit addition, 192-bit subtraction, and 128-bit multiply-add. The load checks also compared the computed effective address against an independent decode-based reference. Whole-Libm semantic equivalence is still unverified. Oracle results · [Replay commands](replay/aarch64-arithmetic/README.md)

## Stored sweeps and warm MCP retrieval

Eight alternating pairs used Linux release builds on a Ryzen 9 9950X3D under Ubuntu 24.04.5 in WSL2, local ext4, logical CPUs `20,22,24,26`, and a warm OS page cache. Each write trial started a fresh server and store. Three independent HTTP MCP clients each requested slices of up to 16 candidates. The server had four general workers and three sweep workers. Warm measurements used separate server processes and offline input snapshots. Each warm latency reports the median of eight per-trial p95 measurements for that build. All 16 paired write trials · Warm trial results covering 26,624 timed reads

| Median | v42 | v43 |
|---|---:|---:|
| Launch through stored sweep | 0.510 s | 0.491 s |
| Sweep after discovery | 0.357 s | 0.371 s |
| Launch through saved evidence export | 0.783 s | 0.757 s |
| Server CPU through export | 0.385 s | 0.385 s |
| Peak server RSS through export | 21,118 KiB | 20,500 KiB |
| Retained analysis with input snapshots offline | 4,625,729 B | 4,129,885 B |
| Warm pseudocode p95, 1 client | 6.34 ms | 4.20 ms |
| Warm pseudocode p95, 4 clients | 15.09 ms | 11.02 ms |
| Warm pseudocode p95, 8 clients | 39.90 ms | 29.89 ms |

Median stored time fell 3.7%, with four wins and four losses across the eight pairs. Median sweep time after discovery rose 4.0%, with three wins and five losses. Retained analysis fell 10.7%. The timings compare Cuts Anything builds with different semantic coverage. The Libm replay times storage of all 59 discovered candidates and records the partial states. Peer timing at the same correctness and coverage thresholds remains unmeasured for this Libm workload. [Peer acceptance on the same input](aarch64-fp-rounding.md#peer-acceptance-on-the-original-fileset)

V43 resumed a v42 plan after 16 saved results, completed the remaining 43 candidates with v42 semantics, and reproduced the uninterrupted v42 result. A fresh process reopened all 118 semantic artifacts across both profiles and their 59 shared graphs with source snapshots offline. On the separate 97-function AArch64 integer ELF, v43 passed the existing first-answer and whole-image gates. All 3,936 checked cases, 252 verified instructions, and 1,008 executable bytes matched the previous behavior and evidence. Upgrade validation · ELF regression results · [Published ELF peer comparison](aarch64-whole-qualification.md)
