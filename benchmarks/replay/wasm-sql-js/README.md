# Durable sql.js WebAssembly sweeps

The replay uses the 659,806-byte `package/dist/sql-wasm.wasm` from the sql.js 1.13.0 npm package. Its SHA-256 is `0734155c83e493983d1f2ff5b09a4fab6e35a32e9449c7e4e545756439f62d73`. The release uses SQLite 3.49 and Emscripten 4. [sql.js 1.13.0 release](https://github.com/sql-js/sql.js/releases/tag/v1.13.0)

## v1 to v2 coverage

| Durable result | v1 baseline | v2 candidate |
| --- | ---: | ---: |
| Defined bodies with complete lowering | 1,563 | 1,660 |
| Defined bodies with partial lowering | 320 | 223 |
| Imports with no local body | 38 | 38 |
| Failed or pending bodies | 0 | 0 |
| Pinned function bodies | 1,883 | 1,883 |
| Operator source spans verified | 286,202 | 286,202 |
| Unmodeled operator instances | 2,338 | 418 |

The candidate modeled an additional 1,920 instructions across 31 scalar floating-point opcodes. Of 111 changed pins, 97 moved from partial to complete and 14 remained partial. The other 1,772 content IDs and paged line digests matched the baseline. All 1,883 pins used schema version 1. The remaining 418 unmodeled instructions comprise 235 `memory.copy`, 179 `memory.fill`, and four `br_table` instances with 79, 344, 115, and 185 non-default targets.

Every trial validated each of the 1,921 ordered sweep rows. For the 1,883 pinned bodies, the driver compared every operator's offset and size with WABT 1.0.34 disassembly, joining continuation rows on long instructions. The bytes from WABT matched the original module, and all 286,192 inline byte fields matched those byte sequences. The other ten instructions retained exact source spans. The first trial per build repeated those checks with a fresh server after moving both the import copy and the store snapshot out of lookup. This measures static provenance and persistence for sql.js.

In a fresh store, v1 wrote the first 32 bodies of a legacy plan and stopped. The candidate reopened that plan by its original ID, processed the 1,851 pending bodies, and reproduced all 1,921 v1 results and all 1,883 v1 pins and paged line digests.

## v1 to v2 measurements

Four alternating pairs used fresh ext4 stores on WSL2 Linux 6.18.58.1 and a Ryzen 9 9950X3D. Each server was pinned to logical CPUs 22, 24, and 26 with five shared workers and four sweep slots. Four loopback HTTP MCP clients on CPU 20 requested up to 32 functions per slice and up to 128 lines per page. Each trial imported the input once. The wall clock starts after import and ends either after the last sweep row or after the last page is fetched and verified. GNU `time` includes server startup and shutdown in CPU and peak RSS. Retained bytes sum the logical size of regular files in the store. The separate restart and legacy-resume checks are outside the timed windows.

| Metric | v1 median | v2 median |
| --- | ---: | ---: |
| Preparation, sweep and result rows wall time | 2.572 s | 2.538 s |
| Wall time including all pinned page reads and verification | 3.840 s | 3.816 s |
| Server user and system CPU | 2.32 s | 2.27 s |
| Peak server RSS | 19,444 KiB | 19,802 KiB |
| Retained logical file bytes | 44,639,167 | 44,629,790 |
| Allocated regular-file bytes | 48,611,328 | 48,603,136 |

| Round | Execution order | v1 sweep wall | v2 sweep wall | v1 wall with pages | v2 wall with pages |
| ---: | --- | ---: | ---: | ---: | ---: |
| 1 | v1, v2 | 2.569 s | 2.680 s | 3.851 s | 4.001 s |
| 2 | v2, v1 | 2.613 s | 2.466 s | 3.858 s | 3.793 s |
| 3 | v1, v2 | 2.540 s | 2.557 s | 3.811 s | 3.839 s |
| 4 | v2, v1 | 2.576 s | 2.519 s | 3.830 s | 3.770 s |

The timing ranges overlapped, and these runs measure the two cuts builds on the same workload.

## v2 to v3 coverage

V3 completed all 1,883 defined bodies, up from 1,660 in v2. All 223 previously partial bodies received new pins. The 1,660 previously complete bodies retained their content IDs and paged line digests. All 38 imports reported that they had no local body. There were zero partial, failed, or pending bodies.

The replay checked all 286,202 instruction spans and all 286,192 inline byte fields again. For the 418 newly modeled instructions, it checked exact pseudocode against WABT's disassembly and the pseudocode stack convention. That includes the memory indices and stack operand order for 235 `memory.copy` and 179 `memory.fill` instructions. It also includes every relative target and the default in the four wide branch tables.

| Function index | Operator index | Non-default targets | Default relative depth |
| ---: | ---: | ---: | ---: |
| 245 | 285 | 79 | 0 |
| 485 | 676 | 344 | 277 |
| 808 | 18 | 115 | 11 |
| 955 | 314 | 185 | 188 |

In a fresh store, v2 committed 32 bodies. The v3 binary resumed that plan by its original ID, processed the 1,851 pending bodies, and reproduced all v2 results, pins and paged line digests. The same store then completed a v3 plan. After restart with the original and snapshot offline, the replay compared all rows and pages from both plans.

## v2 to v3 measurements

Four alternating pairs followed the same measurement procedure. The wall-time ranges overlapped.

| Metric | v2 median | v3 median |
| --- | ---: | ---: |
| Preparation, sweep and result rows wall time | 2.658 s | 2.668 s |
| Wall time including all pinned page reads and verification | 3.874 s | 3.939 s |
| Server user and system CPU | 2.25 s | 2.28 s |
| Peak server RSS | 19,364 KiB | 20,258 KiB |
| Retained logical file bytes | 44,629,790 | 44,615,907 |
| Allocated regular-file bytes | 48,603,136 | 48,594,944 |

| Round | Execution order | v2 sweep wall | v3 sweep wall | v2 wall with pages | v3 wall with pages |
| ---: | --- | ---: | ---: | ---: | ---: |
| 1 | v2, v3 | 2.685 s | 2.695 s | 3.988 s | 3.939 s |
| 2 | v3, v2 | 2.663 s | 2.615 s | 3.873 s | 3.864 s |
| 3 | v2, v3 | 2.599 s | 2.812 s | 3.838 s | 4.095 s |
| 4 | v3, v2 | 2.652 s | 2.641 s | 3.874 s | 3.938 s |

## Reproduce

Use the npm artifact from the release, a WABT `wasm-objdump` binary, and the two Linux release builds. The v1 SHA-256 was `8208c057fbe993fb22a75a762f5edf84c90d5141b295d688f10685f419c99f35`. The v2 SHA-256 was `0d2e02ec13676cc8b9c3b0178f42cf4ede4d821b2f8307ae73ac12b0ddb7e9aa`.

```sh
mkdir -p /tmp/sql-js-1.13.0
curl -fsSL https://registry.npmjs.org/sql.js/-/sql.js-1.13.0.tgz |
  tar -xz -C /tmp/sql-js-1.13.0 package/dist/sql-wasm.wasm
taskset -c 20 python3 -B benchmarks/replay/wasm-sql-js/replay.py /tmp/sql-js-replay \
  --image /tmp/sql-js-1.13.0/package/dist/sql-wasm.wasm \
  --objdump /path/to/wasm-objdump \
  --baseline /path/to/baseline/cuts-mcp \
  --candidate /path/to/candidate/cuts-mcp \
  --profiles v1-v2 --rounds 4 --cpu 22,24,26
```

The output directory must be new. The run writes `report.json` with timing, coverage, diagnostics, changed function indices, and result digests. Each trial writes ordered `rows.json` and `pins.json` with full artifact metadata, unmodeled operator indices, and paged line digests. The measured run remains in `/tmp/cuts-sqljs-v1-v2-20261119`.

To compare v2 and v3, use `--profiles v2-v3`, the v2 build as the baseline, and the v3 build as the candidate. The v3 SHA-256 was `d270fa2f350f234be605427ebbd0ecf8727bffec6be721ef08231e19e04a6b40`. The report includes the complete target vectors for the four wide branch tables. The measured run remains in `/tmp/cuts-sqljs-v2-v3-20261119`.

## Peer acceptance

Use the same module with Borer 0.3.0, Kuna 1.1000, REA 6.9.0, and Ghidra 12.2. Set `NODE` to Node 24.22.1, `REA_JS` to the `rea-agents` `scripts/rea.mjs` entry point, `WABT_1042` to the WABT 1.0.42 `bin` directory, and `WASM_DECOMPILE_1034` to the separate WABT 1.0.34 executable. Set `GHIDRA` and `JDK` to the extract roots for Ghidra and JDK 25.

```sh
python3 -B benchmarks/replay/wasm-sql-js/peers.py "$MODULE" "$WORK/peers" \
  --borer "$BORER" --kuna "$KUNA" --rea "$REA_JS" --node "$NODE" \
  --wabt "$WABT_1042" --wabt-decompiler "$WASM_DECOMPILE_1034" \
  --ghidra "$GHIDRA" --java "$JDK" --cpu 12
```

The driver verifies the module digest and writes raw output and per-engine status to a new directory. The recorded evidence includes the successful rerun and the earlier tool startup failures. Peer report · REA output · WABT output
