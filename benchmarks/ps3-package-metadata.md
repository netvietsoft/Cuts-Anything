# PlayStation 3 PKG outer metadata

Two original developer-released PS3 packages exercise the `7f 50 4b 47` container. Each uses release type `0x0000` and PS3 platform `0x0001`. The independent reader verifies the source SHA-256, the big-endian header fields, and the bytes and offsets of every clear metadata packet. [ANSi View v0.5.0 release](https://github.com/bucanero/ansiview-ps3/releases/tag/v0.5.0) · [Movian Next v1.0.0 release](https://github.com/Cruslan/PS3-Movian-Next/releases/tag/v1.0.0)

| Original package | Exact file bytes | Clear packets | Declared files | Encrypted body offset and size |
| --- | ---: | ---: | ---: | --- |
| ANSi View | 4,356,032 | 5 | 28 | `0x140`, 4,355,616 bytes |
| Movian Next | 7,992,816 | 5 | 4 | `0x140`, 7,992,400 bytes |

The clear packet headers start at `0xc0`, `0xcc`, `0xd8`, `0xe4`, and `0xf4` in each file. The metadata extent is `[0xc0, 0x140)`. The verified packet directory ends at `0x100`. Cuts Anything preserves the declared coordinates and skips the opaque bytes between the directory and encrypted body. The observed file counts come from the original headers. [Pinned RPCS3 layout](https://github.com/RPCS3/rpcs3/blob/3bfac607760d39dcdbe77eb137ab6dbb723b3b36/rpcs3/Crypto/unpkg.h) · [Pinned PSL1GHT builder](https://github.com/ps3dev/PSL1GHT/blob/dd4e8c9be744e3273d665c393fa6d97a87402e2e/tools/ps3py/pkg.py)

Use `cuts inspect <pkg> --offset 0 --limit 2` or MCP `inspect_artifact`. The package view reports each returned packet's original header and value offsets, type, size, and bounded byte preview. A complete status covers the outer metadata directory. The payload status is `unsupported`. Native sweep and package member materialization also report `unsupported`. Other platforms using the shared magic get their own explicit unsupported status.

## Standalone package scope

| Stock route on the original ANSi View package | Result |
| --- | --- |
| Cuts Anything | PS3 header and five clear packet records |
| Borer 0.3.0-dev | Raw or unknown architecture with matching input hash and zero sections |
| Ghidra 12.2 PUBLIC | Stock loader reported no load specification |
| RE Argo `b020f2a7be35` | Unsupported binary format |

Only Cuts Anything emitted comparable clear packet rows in this probe. The probe covers outer metadata. The existing PPU ELF workload measures executable decompilation. [PS3 executable comparison](ps3-ppu-whole-export.md)

## CLI and MCP replay

Cuts Anything `d92c16805df2` matched every independently decoded header field and all ten packet offsets, sizes and values across the two originals. It returned identical results in both CLI and MCP on ten bounded pages. The guarded reader allowed reads only inside `[0x0, 0x60)` and `[0xc0, 0x100)`. A full page read 160 bytes at the package parser boundary. The same release built for native Windows and opened both original files on NTFS with identical packet evidence and support states.

CLI and MCP sweep preparation returned zero candidates and an unsupported discovery state on both original files. CLI export created no TSV. MCP and Windows CLI materialization checks returned unsupported. Tests on modified copies of ANSi View separately exercised a partial packet, an absent encrypted body, a handheld platform tag, a truncated fixed header, and a value length outside the declared metadata extent.

## Fresh CLI inspection latency

The `inspect` command now shares its argument declarations with the full CLI parser and constructs only its own parser on successful invocations. Fourteen argument checks verified the same status, standard output and standard error as the baseline, including help, invalid options and successful pages.

| Original input | Prior wall | Current wall | Prior peak RSS | Current peak RSS |
| --- | ---: | ---: | ---: | ---: |
| PS4 ezRemote Client CNT | 1.907 ms | 1.121 ms | 8,684 KiB | 6,672 KiB |
| iOS CloudBookmarksAccountsNotifier Mach-O | 1.925 ms | 1.184 ms | 11,192 KiB | 9,060 KiB |
| ANSi View PS3 PKG | — | 1.005 ms | — | 6,160 KiB |
| Movian Next PS3 PKG | — | 0.977 ms | — | 6,108 KiB |

The table records medians from 31 randomized pairs for each matched PS4 or iOS input and 31 current runs for each PS3 input. Fresh processes ran offline with warmed input pages on logical CPU 22 of the Ryzen 9 9950X3D under WSL2. A native `wait4` timer measured through process exit, and each invocation requested a four-row page. All PS4 and iOS responses matched the baseline byte for byte. The candidate finished first in all 31 pairs on each matched input. Median CPU time moved from 1.759 to 0.996 ms on PS4 and from 1.785 to 1.068 ms on iOS.

Formatting passed. The release suite passed 1,636 tests with 20 ignored, and the earlier eight-input regression matched 11,314 exported rows and their sealed plans byte for byte. The 13-entry `ps3-pkg-introspection-verified.zip` includes the original-byte ledger, peer probe, native Windows receipt, CLI and MCP checks, timing samples and replay scripts. Its SHA-256 is `ee10152de22d95a74f92dffa4312efa99e76017d34d45f73ad52c4d06f7007ee`.
