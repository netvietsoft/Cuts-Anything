# Verified whole-binary function inventory

The follow-up starts each analyzer on the full macOS `gofmt` input and times export of its pseudocode across the binary. [Whole-binary pseudocode results](../whole-pseudocode/README.md)

The November 22 run used three fresh invocations per analyzer on the same original GNU `tar` and macOS `gofmt` binaries. Each invocation exported its entire reported start list. The benchmark supplies no addresses and requests no pseudocode.

| Original input | Tool | Verified metadata anchors | Median wall | Median CPU | Median peak RSS |
| --- | --- | ---: | ---: | ---: | ---: |
| GNU `tar` | Cuts Anything | 606 / 606 | 51.3 ms | 31.6 ms | 25.5 MiB |
| GNU `tar` | Borer | 603 / 606 | 119.9 ms | 118.9 ms | 59.8 MiB |
| GNU `tar` | RE Argo | 421 / 606 | 110.9 ms | 109.2 ms | 60.4 MiB |
| GNU `tar` | Stock Ghidra | 395 / 606 | 30.84 s | 30.46 s | 729.6 MiB |
| macOS `gofmt` | Cuts Anything | 3,184 / 3,184 | 119.4 ms | 91.0 ms | 27.8 MiB |
| macOS `gofmt` | Borer | 3,184 / 3,184 | 286.0 ms | 278.8 ms | 76.0 MiB |
| macOS `gofmt` | RE Argo | 3,183 / 3,184 | 257.8 ms | 254.7 ms | 132.5 MiB |
| macOS `gofmt` | Stock Ghidra | 3,184 / 3,184 | 86.66 s | 86.10 s | 796.3 MiB |

The start sets were stable over all repeats. Cuts Anything was the sole tool to recover every `tar` anchor. On `gofmt` it was 2.40× as fast as Borer by median tool wall time at the same metadata-recall gate. All three qualifying routes emit different start lists. RE Argo omitted `runtime.traceWriter.writeProcStatus` at `0x10006bcf0`, backed by original Go function metadata and an ARM64 instruction. All four returned the 12 separately scored ELF dynamic function entries on `tar`.

Cuts Anything also returned all 12,703 verified BootabilityBrain and all 386 verified Notepad anchors, in 262.5 ms and 38.5 ms median wall respectively. Those inputs had fresh Cuts Anything timing only. On a proprietary game DLL (private), the reference gate distinguishes 2,653 primary unwind owners from 1,132 chained fragments. The follow-up replay includes fresh stock inventory timing and original body coverage from all four tools on that DLL. Its results are kept in a private record.

## Original binary evidence

- GNU `tar` uses the 606 distinct ordinary `.text` unwind and image entry addresses. GNU and LLVM corroborate the raw table and first instruction. Three PLT unwind records are outside this gate. A separate FDE can describe a fragment. Borer's three omitted FDE addresses each contain a direct call to `abort`.
- Go contributes 3,184 eligible source-function starts from its original function table. Three build and FIPS markers are excluded. The 67 linker stubs have a separate audit.
- BootabilityBrain contributed 12,755 original `LC_FUNCTION_STARTS` entries, 52 of which have independent jump-table or literal witnesses. The remaining 12,703 entries counted toward the gate.
- A complete start-list export measures successful delivery. Cuts Anything reported partial analysis on all four inputs because control flow or other analysis evidence remained unresolved. Every Cuts Anything inventory candidate was pending decompilation when exported.

The Mac address diff compared stock Ghidra's archived catalogs against exact Cuts Anything `42ae004` maps. The fresh Ghidra `gofmt` catalog matched its archive. All 393 Ghidra-only records were accounted for.

| Mach-O | Ghidra-only records | Original byte evidence |
| --- | ---: | --- |
| BootabilityBrain | 323 | 124 instructions in Cuts Anything-owned bodies, including 102 immediately after a `PACIBSP` entry. Another 13 are original data labels, and 186 synthetic external thunks are outside mapped original bytes. |
| `gofmt` | 70 | 67 import labels are halfway into the ARM64 `LDR` in their original 12-byte stubs. Another three are NOPs after no-return calls. |

The Mac audit found zero confirmed additional function starts. Three Go NOP records are at `0x10004cc4c`, `0x10006bb7c`, and `0x10006bcec`. The original-body audit still found 60 nonpadding bytes covered by Ghidra after no-return calls in six already-known Go functions.

## Timing boundaries

The run used an AMD Ryzen 9 9950X3D, WSL2 kernel 6.18.58.1, one logical CPU pinned to 28, and fresh private state. Input hash verification warmed the OS file cache. Peers rotated in three blocks, followed by the Cuts Anything block on the same CPU. Tool wall covers process lifetime through complete inventory export and shutdown. The evidence also records wrapper wall. CPU comes from the process tree accounting, and peak RSS uses the maximum of GNU time and sampled tree RSS.

Cuts Anything `42ae004` uses stdio MCP import, sweep preparation and full inventory paging. Borer 0.3.0-dev uses stdio MCP load and all advertised function pages. RE Argo `0.1.0 b020f2a` uses its CLI list command with cache disabled. Ghidra 12.2 PUBLIC uses stock headless import and default analyzers, then exports every main-program FunctionManager row and saves the project. Ghidra's PIE import shifts the ELF by `0x100000`, which the adapter subtracts before scoring. The compared routes retain different artifacts and run different levels of analysis.

The reference establishes recall of original metadata anchors. Precision, original instruction coverage, pseudocode behavior, and independent whole-binary decompilation time require separate gates.

## Replay

The verification archive contains the exact tool and artifact pins, peer adapter, tabulated trial metrics, raw start lists, reference addresses and Mac discrepancy rows. The peer adapter reuses the WSL sandbox and timer from the pinned `ghidra-compare` harness. Python 3.11 or later provides the replay driver. The ELF and PE reference scripts use GNU and LLVM tools.

```bash
python3 -B elf_reference.py /path/to/elf-x64-tar /new/tar-reference
python3 -B pe_reference.py /path/to/pe-x64-notepad.exe /new/notepad-reference
python3 -B score_inventory.py \
  --trials /evidence/peer-trials --trials /evidence/cuts-trials \
  --reference elf-x64-tar=/evidence/references/tar.json \
  --reference macho-arm64-gofmt=/evidence/references/gofmt.json \
  --reference macho-arm64-BootabilityBrain=/evidence/references/bootability.json \
  --reference pe-x64-notepad.exe=/evidence/references/notepad.json \
  --output /new/scored.json
```
