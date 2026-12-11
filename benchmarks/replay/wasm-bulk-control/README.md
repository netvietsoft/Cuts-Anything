# WebAssembly bulk-memory and branch-table replay

Run from the repository root with a release build of `cuts`, Node 24.15.0, and WABT 1.0.34 available on the same system. The optional final argument supplies the v2 release to verify the existing 64-target branch table's artifact ID and pages. The replay prints the temporary directory containing the report, WAT source, disassembly, and paged artifact records.

```sh
taskset -c 12 /opt/node-v24.15.0-linux-x64/bin/node \
  benchmarks/replay/wasm-bulk-control/replay.mjs \
  /tmp/cuts-wasm-bulk-control-release/cuts \
  /tmp/cuts-wasm-pseudocode-oracle-20261119/wabt/usr/bin \
  /tmp/cuts-wasm-scalar-fp-release/cuts
```

WABT assembles, validates, and disassembles the generated module. The replay reassembles WABT's continuation rows to check the full source spans and bytes of all operators, including the four branch-table instructions whose encodings exceed the inline byte limit. It moves the module snapshot aside and reads each saved artifact through a fresh process per page, with up to three lines per page.

The model evaluates the saved pseudocode and compares its execution with Node's WebAssembly engine. Branch cases cover each selector in the 64-, 65-, and 512-target tables and unsigned out-of-range selectors. The default paths include both an outer block exit and a function return. WABT validates the 513-target function, and cuts reports it as partial with one opaque operator at the correct offset. Each memory case starts with independent contents in two 64 KiB memories. The replay compares both complete buffers after each call and verifies that traps leave both unchanged. Cases cover overlapping copies in both directions, cross-memory source and destination ordering, byte truncation on fill, zero-length operations at the limit, and out-of-bounds ranges. [WebAssembly instruction semantics](https://webassembly.github.io/spec/core/exec/instructions.html)

The recorded run pinned the replay to logical CPU 12 on an AMD Ryzen 9 9950X3D under WSL2 Linux 6.18.58.1 with ext4 temporary storage. All 78 saved lines matched the original source spans and bytes across nine complete functions and one partial function. The model matched Node on 653 branch cases and 74 memory cases, including 32 trapping memory cases. The 64-target pin and pages matched the v2 release.

| Evidence | SHA-256 |
| --- | --- |
| v3 release `cuts` | `206c201dc2841a906be02260900b5c142de1641fa72050c24b7f5450549db9de` |
| v2 release `cuts` | `e89ad40222c2902ac461eb4610705dd9729f5f5e3495eb3fb06a90c36657ddbd` |
| 1,782-byte module | `7a702fd04929ea9d51a35ad839b05c8802fcf3ae04bcb0a7bb15eb4a77a59a09` |
| Ordered artifact records | `b8f53a22107c5cd04e345d3d7cce0ea1274e0d4109a3218b88988c94d70c94b3` |
