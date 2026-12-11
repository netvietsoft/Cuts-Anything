# Reachable analysis optimization, development measurement

This measures one already-open image and one requested reachable graph. It does **not** measure artifact import, whole-binary discovery, decompilation, persistence, MCP transport, or Ghidra/REA.

Environment: WSL2 Linux 6.18.58.1, Ryzen 9 9950X3D, rustc 1.100.0, optimized release builds. Each process warmed five traversals, then measured five batches. The values below are medians of batch time per analysis. Graph JSON was byte-identical before and after the optimization.

| Fixture | Before | After | Peak RSS before → after |
| --- | ---: | ---: | ---: |
| PS5 `libSceVshBrotli.sprx.elf`, SHA-256 `039e3f62a14deb0f87b710a697215065a4d621d3552f69af7b6207e8d1c02c2c`, VA `0x10`, 69 instructions / 16 blocks, partial | 3.720 ms | 0.489 ms | 4,120 → 4,128 KiB |
| Synthetic sectionless ELF64, SHA-256 `af003750934394878c85f959f843d8a254f7049aa16f7d917de78fffaa0e80f4`, 8,000 branch diamonds, 24,001 instructions / 16,001 blocks | 36.430 ms | 16.742 ms | 28,556 → 21,892 KiB |

The change reused four bounded executable read windows and an instruction formatter, and retained exact-sized block vectors. It reduced repeated code reads for nearby branches. The measurements are development evidence for this hot path; a reproducible benchmark harness and full-tool matched comparisons remain required.
