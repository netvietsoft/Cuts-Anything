# PlayStation executable and media coverage

Each row describes the strongest workflow verified on its named inputs. The executable column covers mapping, discovery, and decompilation. The container column covers inventory and exact-byte extraction. The media column covers identification and decoding of assets such as textures, models, audio, and video.

| Platform | Executable analysis | Container catalog and extraction | Media handling |
| --- | --- | --- | --- |
| PlayStation | MIPS-I PS-X EXE boot members from Tetrade v1.0 and Fromage 0.93e reached durable sweeps with 121 and 99 saved candidates. Both sweeps reported partial discovery. [Optical disc checks](optical-disc.md) | Primary ISO 9660 catalog on cooked and raw data tracks. Exact extraction verified for both Tetrade files and all six Fromage files. [Catalog and extraction checks](optical-disc.md#original-game-discs) | Cuts Anything decodes three selected Fromage XA channels and all seven embedded Tetrade VAG samples to stock-identical WAVs. All nine Tetrade TIM textures produce stock-identical decoded pixels. [XA](playstation-cell-and-xa.md#ps1-xa-audio-to-pcm-wav) · [VAG](playstation-vag-audio.md) · [TIM](playstation-tim-and-spu.md#original-tetrade-textures) |
| PlayStation 2 | Four published EABI64 ELF32 programs produced 1,441 durable results. The stripped ABI2 ELF in both HOEPS2 variants produced 5,133 saved results, including all 4,518 original frame starts. The v81 export has 264 complete and 4,869 partial HOEPS2 results and verifies 360 quadword transfers across both groups. [R5900 EABI64](playstation2-r5900.md) · [Current ABI2 replay](hoeps2-four-tool.md#r5900-quadword-accesses-in-v81) | Both HOEPS2 v1.0 ISO variants yield 720 verified primary catalog rows and resolve the original `BOOT2` line to the same boot ELF. Secondary catalogs remain partial. [Disc evidence](playstation2-disc-boot.md) | Texture, model, audio, and video decoding remains unverified. |
| PlayStation 3 | The public PPU sample and two SPU samples produce 161 durable partial functions. Cuts Anything recovers all 157 original executable symbol starts and all 126 PPU `.opd` code bindings. SPU v77 adds verified quadword effects. [Native analysis checks](playstation-cell-and-xa.md#ps3-executable-coverage) · [PPU peer comparison](ps3-ppu-whole-export.md) · [SPU semantics](playstation-tim-and-spu.md#ps3-spu-alu-and-fpu-executables) | ANSi View and Movian Next PKGs yielded ten verified clear metadata records. Encrypted members report unsupported. Two published application `PARAM.SFO` files and an SDK sample yielded 43 verified parameter rows. PS3 disc workflows remain unverified. [Original package evidence](ps3-package-metadata.md) · [SFO evidence](playstation-sfo.md) | Texture, model, audio, and video decoding remains unverified. |
| PlayStation 4 | The raw x86-64 Hello World ELF produces 4,937 durable results including all 44 named PLT imports and the resolver. Overall discovery remains partial. [Current replay and timing](playstation-media-and-plt.md#ps4-imports-and-durable-sweep) | Two original CNT packages yielded 28 matching visible records and four byte-exact public metadata entries. Cuts Anything reports PFS traversal as unsupported on these inputs. [CNT package checks](ps4-orbis-packages.md) | Both original icons and `param.sfo` files can be extracted. Independent checks verified PNG chunk CRCs and all 25 typed SFO rows, including their original child and parent coordinates. [Icon checks](ps4-orbis-packages.md) · [SFO evidence](playstation-sfo.md) |
| PlayStation 5 | The pinned sectionless x86-64 Brotli ELF produced 67 durable results. An earlier analyzer profile verified all 3,974 saved graph instruction rows against original bytes. [Native analysis check](ps5-native-preview.md) | Official firmware update and reinstall packages verified one and two SLB2 outer members, respectively. Inner payload interpretation reports unsupported. [Firmware checks](real-firmware.md#ps5-update-and-reinstall) | Code analysis on the Brotli ELF and firmware inventory cover separate inputs. Asset decoding remains unverified. |
| Original Xbox | Both original NevolutionX XBE children had 1,419 saved candidates and all 93 executable export addresses in the sweep. [Export evidence](xbox-export-discovery.md) | Independent readers agreed on all six original XDVDFS member digests. The verified members include two PNG files and a TrueType font. [Disc and member checks](xbox-images.md) | PNG and font extraction preserves the original file bytes. Codec and rendering behavior remains unverified. |

The console checks cover selected executable and asset workflows. Format-wide media coverage requires per-format evidence for cataloging, exact extraction, and decoded output. The saved candidate counts include inferred function boundaries, and the byte checks verify source provenance.

## Current release replay

The ordinary release `31bbf51bdfa6` replayed the same original PS3 PPU and SPU ELFs, PS4 Orbis ELF and sectionless PS5 ELF. All 5,165 rows passed integrity checks and reproduced the exact export in both CLI and MCP after the original and captured input were detached. The three PS3 inputs saved 138, 10 and 13 partial rows. PS4 saved 4,841 complete and 96 partial rows. PS5 saved 53 complete and 14 partial rows. The scope is an untimed replay of five pinned executable inputs. Its receipt SHA-256 is `0bb199f29b4dc007bdb22ea36a6c310939ada8cd9bcd1f494f773730d48b18f5`.

## PlayStation 3 baseline entry checks

Cuts Anything `0b4d5843b394` reported the raw entries and matched the independent ELF reader's load mappings for both public RPCS3 fixtures. The native statuses and candidate counts come from `sweep-prepare`. The PPU and SPU fixtures have distinct machine IDs and entry semantics. [Pinned RPCS3 fixtures](https://github.com/RPCS3/ps3autotests/commit/b5cff063354cbfaa8027621f39561e4a2a1543dc)

| Input | Exact file identity | Entry evidence | Native sweep |
| --- | --- | --- | --- |
| `basic.ppu.elf` | 89,100 bytes, SHA-256 `0151db76af99c9c90973f34c92ec38fb079307c0fb2c2a205b3ec3bf78396b4d` | Big-endian ELF64, PowerPC64 (`e_machine` 21). `e_entry` `0x20058` points to a descriptor at file offset `0x10058`. The original descriptor identifies code at `0x1022c` with TOC `0x28438`. | Unsupported, zero candidates |
| `spu_alu.spu.elf` | 122,932 bytes, SHA-256 `c8b13f9c0d525f53f34589b24cef267e93b6c37fc7676096a3690236c812da2f` | Big-endian ELF32, SPU (`e_machine` 23). `e_entry` `0xd0` directly maps to the entry instruction at file offset `0x150`. | Unsupported, zero candidates |

The private exact `944aace` PGO rerun added the pinned SPU floating-point fixture. Two independent ELF parsers verified 138 executable PPU starts, 126 original `.opd` descriptor bindings, and 8 and 11 symbol-backed code starts on the SPU ALU and floating-point fixtures. The normal CLI returned text at all 157 starts. It saved 138 PPU rows, 10 SPU ALU rows, and 13 SPU floating-point rows. All 161 rows are partial, with zero failed, unsupported, or pending rows. The CLI re-exported all three archives byte-for-byte and reopened sampled graph and pseudocode pins after withdrawing the originals and captured copies. Every saved row passed the integrity check. The audit and run receipts are in `cuts-private-v8-ps3-homebrew-evidence.zip` SHA-256 `2dc1ff0dc1fc8cd74aa9fc4fbbc129849f872900aebc2e102925241c3a7e4b6e`.

## PlayStation 4 raw ELF replay

OpenOrbis v0.5.4 supplies the public Hello World source. Clang and LLD 18.1.3 reproduced the same 1,749,472-byte linked x86-64 ELF in two builds. The exact binary SHA-256 is `775446ab0b4df42c510d4159e257a6c6866a8569361431e85365d1ee1a3c65e7`. Its entry at `0xb0d78` maps to file offset `0xb4d78`. The original five-byte entry instruction is a direct jump. The saved graph resolves that edge to `_start_ps4_c` at `0xb0d80`. [OpenOrbis v0.5.4](https://github.com/OpenOrbis/OpenOrbis-PS4-Toolchain/releases/tag/v0.5.4) · [Pinned sample](https://raw.githubusercontent.com/OpenOrbis/OpenOrbis-PS4-Toolchain/b458dfd9d2f5c40aa249b127c9b9b4488afdc686/samples/hello_world/hello_world/main.cpp)

| Check | Observed result |
| --- | --- |
| Normal CLI `sweep-export --workers 1` | 4,932 saved rows, 4,836 complete, 96 partial, zero failed, unsupported, or pending |
| Discovery | Partial, with 172,762 decoded instructions and 695,227 decoded bytes. The plan records 4,428 unexplored ranges covering 30,517 bytes. |
| Original graph instruction bytes | All 153,420 instruction rows matched independently mapped original bytes. |
| Offline MCP replay | With the source and store snapshot absent, a fresh network-isolated MCP process verified all 4,932 integrity rows, reopened all graph and pseudocode pins, and reproduced 82,048 pseudocode lines. All 61,049 pseudocode source spans matched the saved graphs. |
| Export identity | `functions.tsv` is 9,061,008 bytes, SHA-256 `5c10d0be1a73fca2cddd114846fd9a621b9c679af868e15d8945079bc5d520b2`. |

The replay used Cuts Anything `0b4d5843b394` under Linux on one logical CPU and one sweep worker. The saved evidence records unresolved successor and indirect-call targets and speculative instruction decoding. This run provides coverage and durability evidence. The PS5 report carries a separate matched first-answer speed comparison on its selected function. [PS5 comparison and conditions](ps5-native-preview.md)

The private `944aace` PGO rerun used the same pinned ELF and verified 4,871 distinct executable starts using the original `.symtab`, code bytes, and two independent parsers. It emitted text at all 4,871 starts, with 4,775 complete and 96 partial results. The full export contained 4,937 rows. After removing the opened input and its store capture, the CLI reproduced the complete TSV and reopened four pinned graph and pseudocode pages. The export SHA-256 is `0c4a8d62bd7d85a3c72d3efa477d7f2aff3e6e30800e7c16f38ab916eaf5a6a6`. The untimed audit and raw receipts are in `cuts-private-v8-ps4-homebrew-evidence.zip` SHA-256 `3c964d101a6d6dfb2ac66ccd2201f23e28ee78bddfd97ef3c422cae5c0d0278c`.

### Stock start inventory on the same PS4 ELF

This table records the baseline before the PS4 import fix. The current sweep restored all five missing PLT starts. [Current comparison and timings](playstation-media-and-plt.md#ps4-imports-and-durable-sweep)

The table counts distinct starts in the exact file-backed `.text` section. The reference set consists of 4,871 file-backed `STT_FUNC` addresses from the original ELF symbol table. The larger executable LOAD totals also include linkage stubs.

| Tool | Original entry jump verified | Starts in `.text` | Cataloged `.text` starts found | Starts in executable LOAD |
| --- | --- | ---: | ---: | ---: |
| Cuts Anything | Yes | 4,892 | 4,871 | 4,932 |
| Borer 0.3.0-dev | Yes | 4,892 | 4,871 | 4,936 |
| Ghidra 12.2 PUBLIC | Yes | 4,872 | 4,871 | 4,917 |
| RE Argo 0.1.0 `b020f2a` | No decoded entry instruction | 1 | 0 | 45 |

Cuts Anything and Borer reported the same `.text` start set. Ghidra's set is an exact subset. The 20 added starts have no `STT_FUNC` witness, so the exact symbol-backed recall is tied among those three tools. All three mapped the original five-byte jump and reached `_start_ps4_c`. Normalized Ghidra addresses remove its default image-base difference using original file offsets. RE Argo recognized the ELF and entry header but returned no instruction for the same original jump. Whole-sweep decompilation speed remains unranked.

The larger LOAD comparison identifies a Cuts Anything gap. Ghidra reported the resolver at `0xb1020` plus all 44 named `.plt` stubs. Cuts Anything reported 40 of those stubs and omitted the resolver. The four missing named starts are `__error@plt` at `0xb1060`, `mmap@plt` at `0xb1070`, `lseek@plt` at `0xb10f0` and `madvise@plt` at `0xb12a0`. Borer and RE Argo reported all 44 named stub starts. The original disassembly supplies an exact witness for each slot.

The original `.text` references are direct jumps at `0x2fec`, `0x2ff5`, `0x6128` and `0xfb60`, respectively. The ELF traversal can follow these jump targets without registering them as separate functions. The discovery profile lacks relocation-backed seeding for the individual PLT slots.

## Authored PS5-shaped sectionless ELF

The exact private `944aace` PGO CLI recovered one complete function from an authored x86-64 ELF with FreeBSD OS ABI 9, ABI version 2, type `0xfe18`, and one executable program header. Independent ELF readers verified the sectionless layout, all seven original instruction records, and the unsigned branch target. The original instructions and compiled emitted pseudocode matched the independent arithmetic oracle on all 496 inputs, including unsigned wrap and ties. The oracle detected a one-bit corruption. After removing the input and store capture from the isolated mount, fresh CLI processes reproduced the full TSV and the graph, pseudocode, IR, and SSA pins byte-for-byte. This exercise covers raw segment loading and the authored scalar function. The source, fixture, failed harness attempts, and successful replay receipts are in `cuts-private-v8-ps5-authored-evidence.zip` SHA-256 `63df78f9cd97bb530b1dcf0d3356c0f06343b99681b0d6ad3d2095478ea4be84`.

## Baseline absolute PS4 and PS5 runtime

Cuts Anything `9243ee0261bb` ran five trials per input, in randomized order with fresh stores and warmed input pages. A single worker on logical CPU 28 of an AMD Ryzen 9 9950X3D under WSL2 measured import through durable `sweep-export`. Every archived TSV matched the exact verified PS4 export or the current PS5 compatibility replay. Both inputs had partial discovery.

| Input | Saved results | Median wall | Wall range | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: |
| PS4 OpenOrbis Hello World raw ELF | 4,932 | 3.021 s | 2.948–3.149 s | 2.904 s | 33,212 KiB |
| PS5 `libSceVshBrotli.sprx.elf` | 67 | 152.0 ms | 149.3–203.2 ms | 123.5 ms | 24,804 KiB |

The PS5 run had 53 complete and 14 partial results under the current analyzer. The earlier preview report records its own analyzer profile and per-function states. These are Cuts Anything runtimes on distinct binaries. [Selected-function peer qualification](ps5-native-preview.md)

## Saved PS3 decompilations after an agent restart

Cuts Anything `ca1e3cf4d0fe` selects the stored graph's PPU or SPU semantic profile for a pinned request. In the preceding `1ac92aaebe63` build, the first request in a new MCP process rebuilt the result even when the matching durable artifact existed. The same profile lookup also serves a pinned R5900 request.

| Saved artifact and function | Pseudocode lines | Previous median (range) | Current median (range) | Speedup at the median |
| --- | ---: | ---: | ---: | ---: |
| `basic.ppu.elf` at `0x14d88` | 911 | 17.420 ms (16.503–23.185) | 2.419 ms (2.199–2.727) | 7.2× |
| `spu_alu.spu.elf` at `0x158` | 9,119 | 309.052 ms (276.287–364.027) | 27.606 ms (26.465–81.028) | 11.2× |

The test selected the largest partial saved body on each input. Twelve randomized measured pairs per input used fresh MCP processes, the same warmed persisted store, an offline Bubblewrap sandbox and logical CPU 22 on the Ryzen 9 9950X3D under WSL2. Time covers the first `decompile_function` request after initialization, which returns the artifact ID and summary. All responses matched the original graph and semantic artifact IDs and returned identical summary data apart from the cache flag. The current build reported a hit for every call. The baseline reported a miss for every call. A separate direct CLI-to-MCP replay confirmed an R5900 schema 42 pin is reused from the same store. [COP1 and replay evidence](hoeps2-four-tool.md#cop1-word-accesses-in-v80)
