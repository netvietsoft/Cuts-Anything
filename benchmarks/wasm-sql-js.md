# Durable WebAssembly decompilation on sql.js

The released sql.js 1.13.0 npm package contains the 659,806-byte `sql-wasm.wasm` analyzed here. The package archive matches the npm release integrity record and has SHA-256 `6d70e68446df85ac8f56e34dd10986cfe1182335cb0f071b71b3f007bc33394a`. The module has SHA-256 `0734155c83e493983d1f2ff5b09a4fab6e35a32e9449c7e4e545756439f62d73`. [sql.js release](https://github.com/sql-js/sql.js/releases/tag/v1.13.0). Replay instructions and the artifact recipe are retained privately.

## Coverage and evidence

Wasm v2 adds 76 scalar floating-point instructions. Saved literals preserve exact bits, and the intrinsics distinguish trapping conversions, saturation, and bit reinterpretation. V3 adds checked `memory.copy` and `memory.fill`. It preserves both memory indices for copies and records relative branch depths and the default separately for tables with 65 to 512 non-default targets. The existing label notation covers up to 64 non-default targets. Wider tables remain explicit partials. [Scalar renderer](../src/wasm_scalar.rs) · [Control and bulk memory renderer](../src/wasm_pseudocode.rs) · [Numeric semantics](https://webassembly.github.io/spec/core/exec/numerics.html) · [Instruction semantics](https://webassembly.github.io/spec/core/exec/instructions.html)

| sql.js coverage | v1 | v2 | v3 |
|---|---:|---:|---:|
| Complete local bodies | 1,563 | 1,660 | 1,883 |
| Partial local bodies | 320 | 223 | 0 |
| Unsupported imports with no local body | 38 | 38 | 38 |
| Failed or pending bodies | 0 | 0 | 0 |
| Unmodeled operators | 2,338 | 418 | 0 |

V2 modeled 1,920 new operator occurrences and reused 1,772 content IDs. V3 modeled the remaining 235 memory copies, 179 fills, and four wide branch tables. It reused the 1,660 complete v2 IDs. WABT 1.0.34 independently checked all 286,202 operator boundaries, including every ordered relative depth in the four wide tables. All 286,192 inline byte fields matched. The remaining ten instructions retain exact spans and the pinned module digest. Every body reopened with both input copies offline. Separate version-upgrade runs stopped an earlier profile after 32 bodies and completed its remaining 1,851 under the newer release with the original result IDs and page digests. V1 to v2 trial and resume records · V2 to v3 trial and resume records · All final statuses and pins

Independent fixture replays interpreted the saved pseudocode and compared it against Node 24.15.0. The scalar suite matched 2,070 cases across 88 functions, including exact and permitted NaN patterns, signed zero, traps, and 68 complete memory comparisons. The bulk and control suite matched 653 branch cases and 74 two-memory cases, including 32 traps that preserved both buffers. A valid 513-target control fixture remained partial. These execution results qualify the fixture operations. Whole-sql.js behavioral equivalence remains open. Scalar runtime report · Bulk and control runtime report · [Scalar replay](replay/wasm-scalar-fp/README.md) · [Bulk and control replay](replay/wasm-bulk-control/README.md)

## Concurrent storage and retrieval

Each comparison ran four alternating pairs on a Ryzen 9 9950X3D under WSL2 and local ext4. Four HTTP MCP clients on CPU 20 used up to 32 functions per slice and 128 lines per page. The server used CPUs 22, 24, and 26 with five shared workers and four sweep slots. Each trial used a fresh store. The first wall timer begins after import and covers preparation, storage, and reading result rows. The second also includes reading and checking all pseudocode pages. CPU and peak RSS cover the server process lifetime.

| Median | v1 baseline | v2 candidate | v2 baseline | v3 candidate |
|---|---:|---:|---:|---:|
| Durable sweep and result rows | 2.572 s | 2.538 s | 2.658 s | 2.668 s |
| Wall including all pinned pages | 3.840 s | 3.816 s | 3.874 s | 3.939 s |
| Server CPU | 2.32 s | 2.27 s | 2.25 s | 2.28 s |
| Peak server RSS | 19,444 KiB | 19,802 KiB | 19,364 KiB | 20,258 KiB |
| Retained logical file bytes | 44,639,167 | 44,629,790 | 44,629,790 | 44,615,907 |

V2 and v3 each won two of four stored-time pairs against its baseline. The timing ranges overlapped. The raw reports include every pair and the retained disk measurements. V1 to v2 measurements · V2 to v3 measurements

## Peer acceptance on the same module

Each invocation used this exact Wasm file on the same WSL host and CPU 12. These runs check loader and output acceptance. Whole-module execution and durable-evidence qualification remain open.

| Engine | Observed result |
|---|---|
| Borer 0.3.0, stdio MCP | Loaded the bytes as raw, identified the SHA-256, and returned an unsupported architecture for function discovery. |
| Kuna 1.1000, `functions` | Reported unrecognized object file magic. |
| Stock Ghidra 12.2, headless import | Reported no matching loader and failed import even though the process exited zero. |
| REA 6.9.0 with WABT 1.0.42 | Validated the module and returned section and interface metadata with textual WAT. |
| WABT 1.0.34, `wasm-decompile` | Returned 1,883 decompiled function declarations in a single 0.175-second run. |

The initial REA attempt used a Node runtime below that release's required version. The initial WABT decompile attempt selected the 1.0.42 release archive, which lacked that executable. Both failed attempts and the pinned-tool rerun are retained. The WABT elapsed time measures its standalone emitted listing. Cuts Anything's timed work also stores and retrieves function-level evidence. All peer replies, settings, and failures · REA output · WABT output · [WABT 1.0.42 release](https://github.com/WebAssembly/wabt/releases/tag/1.0.42)
