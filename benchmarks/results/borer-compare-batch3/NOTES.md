# Batch 3 gate notes

- Build: zword-next at dfafe99 (batch 3 merged: structuring, callee names,
  disk, native replay, tables and lifters, agent reliability). The fixture
  replay's MCP client fix (b7490cb) was copied into the WSL tree before
  m5_replay and summarize were rerun; the binaries are those of dfafe99.
- Host: Ryzen 9 9950X3D, WSL2 Ubuntu 24.04, every run pinned to CPU 12.
- Tally: zword wins 151 rows, Borer 55, 68 tie or not comparable.
- Tests: Windows 910 passed / 0 failed / 11 ignored; Linux (WSL) 914 passed
  / 0 failed / 11 ignored; cargo fmt clean.

## Known regression not shown as a row

The fixture replay (m5 "fixture" row) is partial for zword: the reopen
step deletes the original binary and the store's own input snapshot, then
reads every stored graph, pseudocode, IR and SSA artifact. Since batch 3's
disk track, v47 graphs are re-derived from the input snapshot, so those
reads fail with "no verified input snapshot". Stored reads are no longer
self-contained. Batch 4 restores this guarantee.
