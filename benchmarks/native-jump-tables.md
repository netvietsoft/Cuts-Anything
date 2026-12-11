# Guarded x86-64 ELF jump tables

Both compiler fixtures contain a PIE function with eight case bodies and a default. GCC 13.3 emits the RIP-relative address load before the index copy. Clang 18.1 emits the copy first. The unsigned guard bounds the index before both sequences load one signed 32-bit offset from the table, add the table base and jump. CUTS recovered all eight destinations from each table and stored their four-byte encodings and original file positions. The initial direct-only graph stopped at the computed jump.

| Fixture | Entry | Indirect jump | Table virtual address and file offset | Recovered blocks | Reachable instructions |
| --- | --- | --- | --- | ---: | ---: |
| GCC `-O2 -fPIC -pie -fcf-protection=none -fno-reorder-blocks-and-partition` | `0x1240` | `0x1259` | `0x2004` | 11 | 61 |
| Clang `-O2 -fPIC -pie` | `0x1140` | `0x1159` | `0x2004` | 11 | 63 |

LLVM disassembly and raw ELF bytes independently established the instruction starts and ordered mapping from indices to destinations. REA/Ghidra 12.1.4 returned the same reachable instruction starts and dispatch edges when normalized to common block boundaries. Its decompilations passed all ten native input cases per fixture after recompiling them with explicit declarations and type aliases. This comparison measures behavior and coverage.

A fixture-specific interpreter evaluated CUTS's saved pseudocode using the original ELF bytes for the table. Both artifacts reported complete within their recovered graphs. The interpreter checked the unsigned guard, register width, signed table loads, calculated jump address, case arithmetic, and saved RAX return. For each compiler, all eight selectors at `fixture_x = 33` reached their independently established destination and returned the native result. Selectors 8 and `UINT_MAX` took the default path without a table read. Six paged reads per graph matched between CLI and MCP, including all table rows.

Changing a case to jump past the entry guard or placing a target outside executable mappings caused the analyzer to keep the unresolved indirect branch. A separate fixture mutation retained two case rows pointing to the same target and seven distinct graph successors. A v13 sweep started by the previous release resumed under its original ID and kept its partial direct-only graph. A v14 sweep on the same snapshot recovered the expanded graph. The new release reopened the old graph under its original artifact ID.

Coverage applies to read-only x86-64 ELF tables preceded by the matched entry guard. Other selector conversions, indirect branch shapes and runtime-modified tables remain open. File-backed table recovery is part of per-function analysis. The image discovery pass retains its own coverage gaps.

The GCC and Clang fixture SHA-256 digests were `dd4938bfd7a82cd25e49dd08b2794e9d24cc5acd9862b816da99fa266b64a2c6` and `f4ea7ce48c4fc32ce8d250ebebd3de5ee84ceedfc5f2ad2206e9293ec7d0c22a`. The verified WSL MCP release SHA-256 was `db48d6dc52e7f14df1cbbae1d58c0eef46eb9945ddd447ded7f13a164ec3dec9`. The sources, compiler commands, machine-code oracle and results are under the private record `/tmp/cuts-jump-table-20261119`. Its `verify_candidate.py`, `verify_saved.py`, and `check_profile.py` scripts checked graphs, saved pseudocode, fallback, and sweep compatibility against the retained v13 release.

## Guarded AArch64 ELF jump tables

Four Clang 18 and LLD 18 freestanding ELFs use a 32-bit selector guarded by `CMP` and `B.HI`. Two contain byte offsets scaled by four, with the table address formed by either `ADRP` plus `ADD` or linker-relaxed `NOP` plus `ADR`. A larger case body caused Clang to emit scaled halfword offsets. Disabling table compression produced unscaled signed-word offsets with `LDRSW`. The saved table address identifies the observed bytes, and a separate target base identifies how the computed jump interprets the offset.

| Fixture | Encoding | Rooted instructions before → after | Recovered targets |
| --- | --- | ---: | ---: |
| Unrelaxed byte table | Unsigned 8-bit offset × 4 | 11 → 76 | 8/8 |
| Relaxed byte table | Unsigned 8-bit offset × 4 | 11 → 76 | 8/8 |
| Halfword table | Unsigned 16-bit offset × 4 | 11 → 356 | 8/8 |
| Signed-word table | Signed 32-bit byte offset | 11 → 76 | 8/8 |

LLVM established instruction boundaries and raw ELF load mappings provided the table bytes and provenance. Ghidra 12.1.4 and ordered QEMU branch traces agreed with all 32 case destinations. The complete CUTS graphs matched the expected block edges after collapsing one 256-instruction split in the halfword fixture. Pinned CLI and MCP pages agreed on the ordered selector rows, bytes, file offsets, and destinations.

A fixture-specific interpreter evaluated the saved CUTS pseudocode and matched all 40 QEMU targets and return values. The vectors used `fixture_x = 33`, every selector from 0 through 8, and `UINT_MAX` for each image. The halfword case included 140 volatile load and store pairs. Additional QEMU and graph checks exercised `UXTW` indexing and negative signed-word offsets using modified copies of the fixture images. Separate malformed dispatches kept the indirect jump unresolved, including a case branch that reentered after the guard, a clobbered selector, a wrong shift, a signed guard and a table exceeding the 128-row cap.

A previously started v14 sweep resumed under its original ID. The current release regenerated the v14 graph's semantic artifact byte for byte from its old graph pin. A new v15 sweep produced the complete AArch64 switch graph and semantic artifact. The previously verified x86-64 GCC fixture kept its graph artifact ID and exact pinned pages.

The verified WSL release SHA-256 digests were `d1e6ec76d395abc1a1f0b0ccf50d18b21cfd93b3010727fefa8e25d122ddd79c` for CLI and `b833360396873045ef00074ed5159d3d4441345b01090a75a6ec7d96bb5b8149` for MCP. Fixture sources, LLVM, QEMU and Ghidra oracles, `verify_candidate.py`, `verify_saved.py`, and the compatibility script are in `/tmp/cuts-a64-switch-20261119` in WSL. These checks measure control-flow coverage and recorded behavior for the guarded linked little-endian ELF patterns.

## Guarded AArch64 Mach-O jump tables

Clang 18.1.3 and ld64.lld linked six arm64 dylibs with byte, halfword, or signed-word tables, each with linker optimization hints enabled or disabled. The default linker relaxed the table address load to `ADR` followed by `NOP`. Disabling the hints retained `ADRP` plus `ADD`. The default linked case bodies also exercised PC-relative integer literal loads. The tables occupied regular read-only `__TEXT,__const` bytes with zero dyld relocation and binding lengths.

| Fixture pair | Reachable instructions per graph | Recovered destinations across pair |
| --- | ---: | ---: |
| Byte offset | 68 | 16/16 |
| Halfword offset | 348 | 16/16 |
| Signed-word offset | 68 | 16/16 |

LLVM disassembly and the raw section bytes independently established the table and instruction provenance. All 48 targets matched Ghidra 12.1.4. A QEMU harness executed the exact Mach-O code and data segment bytes in an ELF with a common address bias that preserved relative addressing. The harness verified machine-code behavior under QEMU. For each of six functions, a separate interpreter evaluated the saved CUTS pseudocode at selectors 0 through 8 and `UINT_MAX`, with `fixture_x = 33`. All 60 dispatch outcomes and return values matched the machine-code run. All six graph and semantic artifacts reported complete within the recovered graphs, and their CLI and MCP pinned pages matched.

An HTTP MCP replay imported a ZIP-formatted IPSW fixture, materialized its universal Mach-O member, and selected the arm64 slice. The slice digest matched the original thin dylib, and the v16 sweep recovered the guarded function and its semantic artifact. A declaration of a nonempty rebase stream kept the dispatch unresolved. A pending v15 sweep resumed under its original ID with the earlier partial graph and semantic result. The validated loader scope covers standalone little-endian linked Mach-O. Embedded filesets and shared caches require a separate proof of table backing.

The verified WSL CLI and MCP SHA-256 digests were `e6577a414dd750c381f22cfbecfdec10f1103df949346d531474ef3184b45453` and `48981e21b375f3cdb1cff6f037e66e419be782a147b1bfe363582d51fc4f1a2b`. Source, build commands, Ghidra and QEMU traces, and reports are in the private record `/tmp/cuts-macho-switch-20261119`. Reproduction requires its `build-fixtures.sh`, `verify_candidate.py`, `verify_saved.py`, `verify_ghidra.py`, and `check_workflow.py` scripts.

## Guarded Windows PE32+ jump tables

Clang 18.1.3 and lld-link 18 produced three DLLs with read-only `.rdata` tables and an exported switch function. LLVM disassembly established the reachable instruction bytes. Ghidra 12.1.4 via REA returned the same eight case destinations for each DLL. The CUTS graph and semantic artifacts report complete for these functions, and their pinned CLI and MCP pages agree.

| Fixture | Encoding | Reachable instructions | Recovered targets |
| --- | --- | ---: | ---: |
| x86-64 | Signed 32-bit offset from table | 55 | 8/8 |
| ARM64 byte | Unsigned 8-bit offset × 4 | 68 | 8/8 |
| ARM64 word | Signed 32-bit offset from target base | 68 | 8/8 |

Saved pseudocode reproduced all 33 observed dispatch destinations and return values, for selectors 0 through 9 and `UINT_MAX` in each DLL. The x86-64 machine-code oracle ran on Windows. The ARM64 oracle ran the original linked code and data bytes in a QEMU ELF harness with sections mapped at the preferred PE addresses.

An HTTP MCP replay materialized the three DLLs from an IPSW-formatted ZIP and discovered their exported switch functions with gap scanning disabled. After restart it reopened the pinned graph and pseudocode pages without the source snapshots. All 24 inferred reference records remained readable after the graph packs were moved out of the store. A writable `.rdata` variant stayed unresolved. The earlier v16 sweep resumed on the same x86-64 snapshot with its original partial graph and identical direct-only reference index. A separate x86-64 DLL exported two code addresses, a data address, and a forwarder. Discovery seeded both code addresses, including a leaf function away from the section start.

The verified WSL CLI and MCP SHA-256 digests were `3babf7dea3c214f4b09a919413a10c56e868c606abdef1d7cb44522ffb0d2de6` and `b0a476674b1d86a75efedda68ae9ccca51666c08e4c61ec245eef24e26260667`. The fixture source and oracles are under the private record `/tmp/cuts-pe-switch-20261119`. Its Python 3 scripts `verify_candidate.py`, `verify_saved.py`, and `check_workflow.py` checked the candidate and saved output.
