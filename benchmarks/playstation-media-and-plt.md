# PlayStation XA extraction and ELF coverage

The subsequent build adds native PS3 Cell sweeps and built-in XA PCM decoding. The checks below describe the earlier extraction and metadata build. [Current Cell and XA benchmark](playstation-cell-and-xa.md)

The release build uses source commit `f481827faaa4`. The Linux suite passed 1,580 tests, with 20 ignored. Eight earlier PS1, Xbox, PS5, iOS, macOS, and Windows inputs retained their sweep IDs, sealed manifests, and all 11,314 export rows byte for byte.

## PS1 CD-XA extraction

Fromage 0.93e `MUSIC.XA;1` is declared as 24,141,824 ISO bytes starting at LBA 125. The saved child is the concatenation of 11,788 sector bodies, each 2,336 bytes starting at byte 16 within an original 2,352-byte sector. The 27,536,768-byte child has SHA-256 `9d582b70a82f992c5cec0953e3c2654844365416cad708a6d567199429ec55fe`. It matches an independent raw-sector reader and stock dumpsxiso 2.30 byte for byte. The five other Fromage catalog rows remained identical. [Fromage release](https://chenthread.asie.pl/fromage/) · [dumpsxiso 2.30](https://github.com/Lameguy64/mkpsxiso/releases/tag/v2.30)

The volume has 8,184 audio sectors on XA file number 1 and three channels, plus 3,604 zero-filled Mode 0 sectors. Extraction verifies original sector addresses, duplicated XA subheaders, supported sector contents, a consistent file number, and no overlap with another primary catalog entry. MCP returned the same digest, preserved the parent record offset 52,038 and first-body offset 294,016, and reopened the origin and child byte pages after a restart with the original disc and its stored snapshot offline. A byte cap below the encoded child size refused extraction before publication.

An independent decoder working from the extracted layout matched stock vgmstream r2168 on the original sectors for 16,498,944 stereo PCM frames at 37,800 Hz. It verified 5,939,136, 5,114,592, and 5,445,216 frames on channels 0, 1, and 2, respectively. Each channel's final sector had one predictor-header mirror difference, consistent with the publisher's encoder finalization. Cuts Anything delivers the encoded child and preserves those bytes. PCM decoding, hardware resampling, leading filler, and mixed audio/video streams remain open. [Stock decoder](https://github.com/vgmstream/vgmstream/releases/tag/r2168) · [Publisher encoder convention](https://github.com/ChenThread/candyk-psx/blob/5d91befa855a25d1d158cc8a8c799935d4155d66/toolsrc/libpsxav/adpcm.c#L249-L275)

## PS3 entry and descriptor evidence

The Cell OS ELF64 executable profile preserves the raw header entry as `image.entry`. The paged `ps3_ppu_elf` result identifies its distinct eight-byte entry descriptor and, when available, original `.opd` rows. The independently parsed `basic.ppu.elf` established all 126 original descriptors, each with an exact file coordinate and a distinct code address. Entry `0x20058` maps to the descriptor at file offset `0x10058`. The descriptor identifies the code at `0x1022c` with its entry instruction at file offset `0x22c` and a TOC value of `0x28438`. Separate controls verified the sectionless load-backed entry, a code pointer into `.rodata`, the generic PowerPC OS ABI, and a malformed `.opd` size. Native PPU analysis remains unsupported. [Pinned fixture](https://github.com/RPCS3/ps3autotests/commit/b5cff063354cbfaa8027621f39561e4a2a1543dc)

The separate SPU fixture oracle checked 27,716 aligned words and 995 direct branch destinations on the original ALU and FPU executables against GNU Binutils 2.42 and the pinned RPCS3 decoder. Both entries begin with `ila $8,262096`. Native sweep remains unsupported. Stock Ghidra failed import on both, and stock Borer and RE Argo exposed entry bytes without a qualifying decode. The ALU and FPU originals have 8 and 11 independently verified sized function starts, respectively. The FPU `main` is 4,002 words. The ALU `main` reaches 23,275 words and exceeds the current function limit. [SPU instruction set](https://arcb.csc.ncsu.edu/~mueller/cluster/ps3/SDK3.0/docs/arch/SPU_ISA_v1.2_27Jan2007_pub.pdf)

## PS4 imports and durable sweep

The new Orbis ELF sweep verifies `.plt` instructions against original GOT operands, relocation rows, dynamic symbol and string bytes. On the pinned OpenOrbis Hello World ELF it adds exactly the five starts previously missed. All 4,932 prior TSV rows remain byte-identical.

| Restored start | Address | Original file offset |
| --- | ---: | ---: |
| PLT resolver | `0xb1020` | `0xb5020` |
| `__error@plt` | `0xb1060` | `0xb5060` |
| `mmap@plt` | `0xb1070` | `0xb5070` |
| `lseek@plt` | `0xb10f0` | `0xb50f0` |
| `madvise@plt` | `0xb12a0` | `0xb52a0` |

The historical candidate exports 4,937 results, with 4,841 marked complete by the analyzer and 96 partial. It finds all 4,871 original `.text` symbol starts, all 44 named stubs, and the resolver. The distinct new sweep coexists with the previous one. A fresh network-isolated MCP server reopened both after detaching the source and saved snapshot and verified all previously saved graph and decompilation pins. A preexisting function-name index refreshed and resolved the four restored names. Generic GNU tar and sectionless PS5 ELF sweeps remained identical. The PS4 run still reports partial discovery and 30,517 unexplored executable bytes. The baseline receipt remains private; this is [unranked for the public candidate](evidence-status.md).

Five paired one-worker runs on logical CPU 28 of the same Ryzen 9 9950X3D under WSL2 used fresh offline stores and warmed input pages. All TSV hashes matched the appropriate verified export. The timing spans import through durable export.

| Cuts Anything build | Saved results | Median wall | Wall range | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: |
| `9243ee0261bb` | 4,932 | 2.938 s | 2.921–2.991 s | 2.821 s | 33,936 KiB |
| `f481827faaa4` | 4,937 | 2.935 s | 2.932–3.052 s | 2.804 s | 33,332 KiB |

The trial ranges overlap. The added coverage reproduced at effectively the same median wall time on this input.

## Cold first answer on the same PS4 ELF

The requested address was `0x9bf0`, the 11-byte `libunwind::Registers_x86_64::getArch` function. Acceptance required return value 1, five decoded instructions, and original source evidence. Tool routes ran offline on logical CPU 25 using five fresh randomized runs and warmed input pages. Wall time starts immediately before process spawn and ends at the last qualifying receipt. Ghidra used a targeted stock headless import with auto-analysis disabled. Resource measures include the common observer. This benchmark measures a single known-address answer.

| Tool | Qualified | Median wall | Wall range | Median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| Cuts Anything `f481827faaa4` | 5/5 | 11.16 ms | 10.88–11.56 ms | 22,272 KiB |
| Cuts Anything `9243ee0261bb` | 5/5 | 10.32 ms | 9.99–10.51 ms | 24,664 KiB |
| Borer 0.3.0-dev | 5/5 | 274.78 ms | 258.12–293.63 ms | 82,724 KiB |
| Ghidra 12.2 PUBLIC | 5/5 | 5.662 s | 5.633–5.700 s | 541,204 KiB |
| RE Argo 0.1.0 `b020f2a` | 0/5 | Unranked | — | — |

The candidate answered 24.6 times as fast as Borer and 507.5 times as fast as Ghidra on this query. It was 8.1% slower than the Cuts Anything baseline in the same cohort. A whole-binary peer speed ranking requires matching durable outputs across tools.
