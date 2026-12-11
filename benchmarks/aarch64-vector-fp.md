# AArch64 vector floating-point decompilation on Apple Libm

Native sweep v44 uses IR v31 and semantic profile 34. It lifts vector FADD, FMUL, FMLA, FNEG, and FCVTNS with supported f32 and f64 arrangements. It also covers f64-to-f32 FCVTN and FCVTN2 and scalar f32 and f64 FMAX, FMIN, FMAXNM, and FMINNM. Saved effects retain operand slices, FPCR, cumulative FPSR where applicable, and the low-half input that FCVTN2 preserves. The model covers successful instruction execution. [Arm A64 instruction specification](https://developer.arm.com/documentation/ddi0602/latest/) · [Vector lifter](../src/aarch64_vector_fp.rs) · [Scalar lifter](../src/aarch64_fp_ir.rs)

## Coverage and independent execution

Both builds used the same `com.apple.kec.Libm` member of the expanded macOS 27.2.1 arm64e fileset. The replay verified all 55 embedded starts and all 2,228 instruction rows against original file positions. Both saves retained the same 59 candidates and graph pins. All 2,212 untouched instruction rows retained identical IR effects. Input geometry · Upgraded rows with file offsets and source bytes

| Libm coverage | v43, IR 30 | v44, IR 31 |
|---|---:|---:|
| Exact instruction rows | 2,047 | 2,063 |
| Opaque instruction rows | 175 | 159 |
| Partial instruction rows | 6 | 6 |
| Complete functions | 5 | 5 |
| Partial functions | 54 | 54 |
| Unsupported or failed functions | 0 | 0 |
| Unexplored executable bytes / ranges | 7,304 / 22 | 7,304 / 22 |

The 16 upgrades cover 15 source addresses and 14 distinct instruction words. LLVM 18.1.3 and QEMU 8.2.2 independently verified the selected source bytes, decoded operands, execution results, and 16 saved SSA effect bindings. The replay passed 336 Libm cases and 2,342 synthetic cases across 93 additional words. It checked both halves of the vector result, sticky FPSR, FPCR, and NZCV. QEMU ran with FPCR.AH and scalar merging disabled. Whole-Libm equivalence remains unverified. The 159 opaque rows comprise 158 pointer-authentication and authenticated control-flow operations and one invalid row. All six partial rows are calls. Behavior results · Every candidate, status, and unexplored range · [Replay instructions](replay/aarch64-vector-fp/README.md)

## Stored sweep and retrieval

Eight alternating pairs ran Linux release builds on the same Ryzen 9 9950X3D host under Ubuntu 24.04.5 and WSL2, on local ext4 and logical CPUs `20,22,24,26`. Every write trial started a fresh server and store, with a warm OS page cache, four general workers, and three sweep workers. Three independent HTTP MCP clients requested up to 16 candidates per slice. Warm trials restarted each server with the input snapshots offline and checked every returned pseudocode line. Each warm latency reports the median of eight per-trial p95 measurements for that build. All 16 write trials · Warm trial results covering 26,624 timed reads

| Median | v43 | v44 |
|---|---:|---:|
| Launch through stored sweep | 514.1 ms | 513.7 ms |
| Sweep after discovery | 367.7 ms | 364.2 ms |
| Launch through saved evidence export | 769.4 ms | 776.0 ms |
| Server CPU through export | 0.370 s | 0.375 s |
| Peak server RSS through export | 20,196 KiB | 20,346 KiB |
| Retained analysis with input snapshots offline | 4,129,885 B | 4,071,190 B |
| Warm pseudocode p95, 1 client | 3.75 ms | 4.00 ms |
| Warm pseudocode p95, 4 clients | 11.50 ms | 10.85 ms |
| Warm pseudocode p95, 8 clients | 29.44 ms | 28.06 ms |

Four pairs stored faster and four stored slower. Warm median p95 fell for four and eight clients and rose for one client. Median full export, server CPU, and peak RAM rose. These are Cuts Anything release comparisons at different semantic coverage. Peer timing at matched Libm coverage remains unmeasured. [Peer acceptance on this input](aarch64-fp-rounding.md#peer-acceptance-on-the-original-fileset)

## Same-build scheduling crossover

Separate eight-pair trials on each release tested the client slice limit on the same host and CPU set. A limit of 16 split the 59 candidates as 16, 16, and 27 across three clients. A limit of 20 split them as 19, 20, and 20. On each release, all timed inventories matched and separate offline restarts verified that the two limits produced identical graphs, IR, SSA, and pseudocode for all 59 results. V43 scheduling trials · V44 scheduling trials

| Median | 16 candidates | 20 candidates | Faster pairs |
|---|---:|---:|---:|
| V43 launch through stored sweep | 519.2 ms | 462.0 ms | 7 of 8 |
| V43 sweep after discovery | 389.0 ms | 332.6 ms | 7 of 8 |
| V44 launch through stored sweep | 525.7 ms | 471.9 ms | 7 of 8 |
| V44 sweep after discovery | 388.8 ms | 334.8 ms | 8 of 8 |

V44 resumed a v43 sweep after 16 results, reproduced all 43 remaining results under the v43 profile, and reopened all 118 saved semantic artifacts across both profiles with the inputs offline. The separate 97-function AArch64 ELF still passed the existing first-answer and whole-image qualification gates. All 3,936 behavior cases, 252 instruction rows, and 1,008 executable bytes checked out. Upgrade proof · ELF qualification
