# PlayStation textures and SPU local-store effects

Source revision `5479edf8b547` adds two verified workflows. The Linux release suite passed 1,600 tests, with 20 ignored. Both real-artifact replays used the exact compiled CLI and MCP server.

## Original Tetrade textures

The original Tetrade v1.0 boot member contains nine structurally validated TIM records. An independent ISO reader and stock dumpsxiso agreed on the complete original boot bytes. Cuts Anything found the two 4-bit and seven 8-bit indexed textures in five CLI pages and five MCP pages with a two-row limit. All nine candidate coordinates match the independent witnesses, and the scan returned no extra candidates. Original image and CLUT offsets came from structurally checked blocks. The flags include nonzero reserved bits on this release, which the metadata preserves. [Disc and boot fixture](optical-disc.md#original-game-discs)

Cuts Anything emitted the same 119,996 PNG bytes from CLI and MCP. Decoded PNG pixels matched stock PS1 TIM Tool v1.0.0's raster for all 182,400 pixels. Separate controls compared 65,536 direct 16-bit color words, 320 direct 24-bit pixels, and 256 indexed pixels across four palette placements. The PNG profile uses the documented alpha preview for STP and preserves the selected original palette offset. Actual blending depends on the game's draw state.

Two simultaneous stdio servers returned the same PNG and origin digests. After detaching the original disc and the disc and boot snapshots, a fresh server reopened nine saved origins, all 34 byte pages for the PNGs, and the boot member origin. An output cap and an invalid palette refused publication. A separate two-palette control returned an ambiguous selection until a palette index was supplied.

Five randomized cold rounds decoded the nine extracted standalone TIMs on a single logical CPU under WSL2 with warmed inputs. Every output passed the same pixel check. The observed median total was **78.95 ms** for Cuts Anything versus **48.27 ms** for stock PS1 TIM Tool. Cuts Anything hashed and synchronized its PNGs. Cuts Anything's nine PNGs used 119,996 bytes versus 61,734 bytes for the stock converter. The routes perform different publication work.

The replay archive `tim-texture-evidence.zip` has SHA-256 `8a69c21fec881369b6593de0f765cf617dfc4c181a61d655d007c5256f388218`. It contains original coordinates, canonical pixel digests, tool identity, paired timings, and restart checks.

## PS3 SPU ALU and FPU executables

Version 77 models eight SPU quadword load and store forms. The operation reads the preferred pre-instruction register slots and the active local-store limit register, clears the low four address bits, and transfers four big-endian words in lane order. An instruction records one aligned quadword effect. The evaluator checks lane bytes and committed state. Floating-point, channel, DMA interleaving, unresolved control flow, and ABI effects remain outside this qualification.

All 23 graph digests stayed identical across the two public RPCS3 fixtures. All previous v75 IR artifacts and new v77 IR artifacts reopened offline with the original and captured input detached. The oracle matched 7,007 unique original instructions with GNU SPU disassembly and checked 56,096 address and lane scenarios across the 7,012 saved occurrences. Original bytes were checked for all 27,745 saved instruction rows. [Pinned fixtures and baseline](playstation-cell-and-xa.md#ps3-executable-coverage)

| Exact metric | Previous build `4b9bee62` | Source `5479edf8` |
| --- | ---: | ---: |
| Exact saved SPU instruction rows | 13,660 | 20,672 |
| Partial rows | 273 | 273 |
| Opaque rows | 13,812 | 6,800 |
| ALU median fresh durable sweep and export | 344.29 ms | 466.23 ms |
| FPU median fresh durable sweep and export | 108.35 ms | 132.74 ms |
| ALU median peak RSS | 93,588 KiB | 114,648 KiB |
| FPU median peak RSS | 31,936 KiB | 36,704 KiB |

Five paired randomized trials used one pinned CPU, one worker, warmed input pages, fresh ext4 stores, and offline WSL2. All 23 functions remain partial. Saved pseudocode shows all 1,409 newly modeled stores and 96 loads. The pinned IR preserves all 5,603 loads, including loads whose output flows into unresolved operations. The expanded coverage increased elapsed time and peak memory in both measurements.

The replay archive `ps3-spu-local-store-evidence.zip` has SHA-256 `17a6f1bce6c178988e91a811ae15678b476ebe2d6a9c99e04e611682ec7d6d1b`. It contains both sets of saved artifact checks and all 20 fresh-sweep timing receipts.
