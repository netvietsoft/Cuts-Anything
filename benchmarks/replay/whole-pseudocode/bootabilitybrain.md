# Whole-binary pseudocode export on BootabilityBrain

The input is the original 6,032,784-byte macOS arm64e Mach-O, SHA-256 `df0ab0fad1c77f50a6f4ea431df7f384677498257340caece639e43216e46058`. Independent parsing and LLVM agree on 12,755 original `LC_FUNCTION_STARTS` deltas. The entry gate requires nonempty pseudocode at each of 12,703 verified code starts. The other 52 table records have positive original data evidence, comprising 42 relative jump tables, eight constants or masks and two vector literal pools.

| Tool | Wall through export | Wall range | CPU | Peak RSS | All text rows | Verified starts with text | Qualified |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Cuts Anything `3e3a06c` | 12.926 s | 12.830–13.065 s | 12.574 s | 58.8 MiB | 13,957 | 12,703 / 12,703 | 3 / 3 |
| Borer `0.3.0-dev` | 32.565 s | 32.368–32.606 s | 32.429 s | 186.6 MiB | 13,352 | 12,703 / 12,703 | 3 / 3 |
| Stock Ghidra `12.2 PUBLIC` | 313.269 s | Single run | 307.938 s | 1,018.1 MiB | 14,228 | 12,703 / 12,703 | 1 / 1 |
| RE Argo `b020f2a` | 2.153 s | 2.131–2.162 s | 2.078 s | 317.4 MiB | 8,730 | 8,416 / 12,703 | 0 / 3 |

The table shows medians for the repeated routes and the single Ghidra result. At the common delivery gate, Borer took 2.52 times Cuts Anything's wall time and the stock Ghidra run took 24.24 times as long. RE Argo had the lowest elapsed time and delivered 66.25% of the verified starts. All repeat archives were byte-identical for their respective tools.

## Matched conditions and output states

Ten fresh invocations ran in serial under a shared CPU lock, pinned to logical CPU 28 of an AMD Ryzen 9 9950X3D under WSL2 6.18.58.1. Tool processes used offline sandboxes, warmed input pages, fresh private ext4 state and the same original input. Analyzers received no function addresses. Wall covers each stock route through whole discovery, pseudocode export, publication and exit. Peer normalization and original-byte scoring follow timing.

- **Cuts Anything** ran `sweep-export --workers 1` and retained a 21,289,927-byte resumable store plus a 34,588,903-byte TSV. It reported 12,169 analyzer-complete and 534 partial results among the reference starts, and 542 partial overall.
- **Borer** ran stock `export --c --library` through a native sync wrapper. Its archive marks 1,630 reference bodies with unmodeled assembly. The 600 omissions from its archived inventory match thunk records outside the reference gate.
- **Ghidra** ran stock headless default analysis and asked its stock decompiler for C at each internal function. Analysis took 229 seconds. The run retained a 90,047,554-byte project plus a 24,736,083-byte TSV. All 14,228 requests emitted C. Warning comments appear in 4,067 reference texts.
- **RE Argo** ran stock no-cache `decompile-all` with synced output streams. A separate fresh inventory agreed with all 8,890 outcomes. Of 4,287 missing reference texts, 4,253 are absent from that inventory and 34 returned `no instructions`. The archived graph catalog from the identical build and start set contains the original first instruction at every one of the 4,253 absent starts within another reported body's range. Of the 8,416 delivered reference texts, 5,094 carry explicit unmodeled-instruction markers.

The entry gate measures delivery at verified addresses. Broader machine behavior remains open. The export scopes include loader thunks, inferred candidates and partial output, which differ by tool.

## Exact stock Ghidra address differences

| Original image | Ghidra-only reported starts | Original evidence |
| --- | ---: | --- |
| BootabilityBrain, fresh stock export | 323 | 124 ordinary instructions reachable within existing Cuts Anything owners, 13 original non-code labels, 186 synthetic external thunks outside original bytes |
| macOS `gofmt`, archived stock export checked against current Cuts Anything | 70 | 67 labels two bytes into an ARM64 `ldr` in 12-byte stubs with a declared six-byte stride, plus three aligned NOPs after `runtime.throw` |

The fresh BootabilityBrain set reproduces all 14,228 archived Ghidra addresses. Original bytes and 124 current owner graph pins revalidate every interior address. The 124 include 102 frame setups immediately after a metadata-backed `pacibsp` entry, 19 later frame setups, and three later `pacibsp` instructions. For example, `0x19b14` is an original frame setup immediately after the original entry at `0x19b10`. None of the 124 has original function-start, function symbol, compact-unwind, FDE or direct-call evidence as an independent entry.

On the Go binary, the three NOP addresses are `0x10004cc4c`, `0x10006bb7c` and `0x10006bcec`. Their preceding call words point to the original `runtime.throw` address, and the current owner graphs record those calls with no fallthrough. Original 12-byte stub bytes and all 67 current real stub entry pins agree. The exact address ledgers record zero confirmed separate function starts in the 393 Ghidra-only records across both images. [Prior Go timing](README.md) · [Original reference and body coverage](../whole-function-inventory/README.md)

**Cuts Anything's precision gap on BootabilityBrain.** All 52 Cuts Anything-only addresses relative to Ghidra are the independently verified inline data records. Cuts Anything emitted pseudocode for all 52 and marked 44 complete. Borer emitted text for 46, RE Argo for one, and stock Ghidra for zero. Scoring all 12,755 raw table records would mask those false positives. The evidence includes both the eligible-entry score and the raw-table sensitivity score, plus all 52 classifications.

## Actual code behavior and offline reads

Three closed leaf bodies were selected from the pinned input and disassembly before inspecting tool text. At their original AArch64 addresses in QEMU, each matched an independent calculation on 256 inputs. The replays checked X0 and 320 guarded bytes. A deliberate 32-to-64-bit store mutation failed all 256 memory comparisons.

- At `0x99738`, conditional selection uses a 32-bit operand and clears the high half of X0. Cuts Anything, Borer and Ghidra matched all observations. RE Argo emits an unmodeled instruction.
- At `0x83088`, the original writes four bytes at base plus `0xb0` and returns one. Cuts Anything and Borer matched all observations from the saved text with a shared C prelude. Ghidra's stock C requires the omitted `ENGINE` type declaration. The read-only saved project confirms a one-byte opaque pointee and byte-scaled p-code. Supplying that exact size in a stand-in declaration produced 256 matches. RE Argo's output uses undeclared registers.
- At `0x10feb0`, the original loads a 64-bit value and adds eight modulo 2^64. Cuts Anything, Borer and Ghidra matched all observations. RE Argo emits a void return and mismatched the observed result on all 256 inputs.

A fresh Cuts Anything MCP server reopened the private store with the input and captured snapshot outside its sandbox. It reproduced all 13,957 text rows byte for byte and checked the first instruction of every one of the 12,703 reference entries against the original bytes in its pinned graph. The three behavioral controls cover only their selected leaf bodies.

Formatting passed. The benchmark build passed 1,517 Linux release tests, with 20 ignored.

## Reproduce the score

Use [score_exports.py](score_exports.py) with the original input, the independently audited reference JSON, and one `--trial TOOL=PATH` for every run. The evidence bundle contains all ten timing manifests, archive digests and deduplicated normalized text, every raw-table exclusion, both exact Mach-O address ledgers and the original behavior controls. Tool binaries and original executables are local inputs.
