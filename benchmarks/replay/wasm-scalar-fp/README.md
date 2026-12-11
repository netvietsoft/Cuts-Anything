# WebAssembly scalar floating-point replay

Run from the repository root with a release build of `cuts`, Node 24.15.0, and the WABT 1.0.34 binaries available on the same system. The replay creates a fresh temporary store and prints the directory containing the report, source fixture, disassembly, and paged artifact records.

```sh
taskset -c 12 /opt/node-v24.15.0-linux-x64/bin/node \
  benchmarks/replay/wasm-scalar-fp/replay.mjs \
  /tmp/cuts-wasm-scalar-fp-release/cuts \
  /tmp/cuts-wasm-pseudocode-oracle-20261119/wabt/usr/bin
```

`fixture.mjs` generates the WAT module and arguments. WABT assembles and validates the module, then provides the disassembled operator spans and byte sequences. The replay checks them against the original binary and the lines saved by cuts. It also verifies the rendered float literals against the immediate bytes and checks that the emitted intrinsic names match the disassembly. After building the artifacts, the replay moves the imported snapshot outside the store and starts a fresh cuts process for every page of up to three lines.

`model.mjs` interprets the saved pseudocode and compares it with Node's WebAssembly engine. The fixture accepts and returns float bit patterns through integer parameters and results. The replay checks exact bits for signed zeros, finite values, infinities, literals, reinterpretation, sign operations, and memory transfers. It checks the allowed canonical or arithmetic NaN class for arithmetic and width conversions. Cases exercise ties to even, subnormal numbers, signed and unsigned conversion thresholds, saturation, and conversion traps. Memory cases compare the full contents of both 64 KiB memories after every call, including trapping calls. They exercise nonzero offsets, unaligned access, the last valid address, and effective addresses that exceed the 32-bit address range. [WebAssembly numeric semantics](https://webassembly.github.io/spec/core/exec/numerics.html) · [WebAssembly instruction semantics](https://webassembly.github.io/spec/core/exec/instructions.html)

The recorded run pinned the replay to logical CPU 12 on an AMD Ryzen 9 9950X3D under WSL2 Linux 6.18.58.1 with ext4 temporary storage. All 88 defined function bodies lowered completely. All 422 saved lines matched WABT and the original module bytes across 76 scalar floating-point opcodes. The 2,070 runtime cases produced 1,695 exact value matches, 30 successful calls without a result, 70 canonical NaN matches, 96 arithmetic NaN matches, 147 conversion traps, and 32 memory traps. The run compared both memory buffers in 68 cases.

| Evidence | SHA-256 |
| --- | --- |
| Release `cuts` | `e89ad40222c2902ac461eb4610705dd9729f5f5e3495eb3fb06a90c36657ddbd` |
| 4,037-byte module | `bc29a737d560e32c705a63d4fe0f66b61996b8fd26a3001db3f87dcef33b7d50` |
| Ordered artifact records | `f242b05dfd68f0ac4ae845fe7c15cdefa8cb16020bbf919139bb05e90a5940d1` |
