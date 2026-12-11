# PlayStation game discs through saved native pseudocode

The original benchmark below records the initial XA rejection. A follow-up verified exact extraction of Fromage `MUSIC.XA;1` and all three audio streams against a stock decoder. [Updated CD-XA evidence](playstation-media-and-plt.md#ps1-cd-xa-extraction)

Cuts Anything `91e5bf0` reads the primary ISO 9660 directory tree from 2,048-byte cooked images and raw 2,352-byte Mode 1 or Mode 2 data tracks. The CLI lists rows with `inspect` and selects a file with `materialize` using its observed index. MCP exposes the same rows through `inspect_artifact` and returns an imported child and saved origin from `materialize_member`. The origin preserves the original record and first data offsets, extent, sector stride, data offset within a sector, and exact child digest. The PS-X EXE loader maps the selected bytes and prepares a regular native sweep. [ECMA-119](https://ecma-international.org/publications-and-standards/standards/ecma-119/) · [ECMA-130](https://ecma-international.org/publications-and-standards/standards/ecma-130/)

## Original game discs

| Input | Disc bytes | Primary catalog | Supported files copied exactly | Boot entry | Saved native rows |
| --- | ---: | --- | ---: | --- | ---: |
| Tetrade v1.0 | 3,196,368 | Complete, 2 entries | 2 | `0x80017970` | 121 |
| Fromage 0.93e | 28,019,376 | Partial, 6 entries | 5 | `0x8002e29c` | 99 |

The independent byte reader and stock dumpsxiso 2.30 agreed on both primary catalogs and on the content of all seven supported files. Fromage also contains `MUSIC.XA;1`. Its XA metadata and first raw sector identify a Form 2 member, which Cuts Anything lists as unsupported alongside the five materializable files. Stock dumpsxiso has a separate XA extraction route. Tetrade's producer also published the exact standalone boot EXE. [Tetrade v1.0](https://github.com/Logan-Campbell/Tetrade/releases/tag/v1.0) · [Fromage 0.93e](https://chenthread.asie.pl/fromage/) · [dumpsxiso 2.30](https://github.com/Lameguy64/mkpsxiso/releases/tag/v2.30)

| Input | Raw image SHA-256 | Boot PS-X EXE SHA-256 |
| --- | --- | --- |
| Tetrade | `2f41feba2023cbdcd9c1c3d4cfc3d8d1a7f1a2de0afea2e7a050b84640d6eaf8` | `1b67678b7b4ab8a2f22b5a6d10090093e2a659189f29936de7d1792a68a2a8d4` |
| Fromage | `3d65a52d0f3ae4d0b4794291a4f78eb06e0e96011a0c9eb364423a0f4618a972` | `50a7c12a02aca7244b2c32f45463413dd0b0b8b73f5b66d86239f4c0636b5c1a` |

The original configuration member on each disc identifies the selected EXE. The independent parser maps the Tetrade boot instruction to disc byte offset 94,472 and the Fromage boot instruction to 200,612. LLVM identifies both boot instructions as MIPS load-upper-immediate operations. The reference also checks each boot header, directory record, extent, raw identifier, CD-XA attributes and extracted digest. A derived cooked Tetrade control produced identical files. That control zero-fills 16 Form 2 system-area sectors outside the catalog and keeps its own digest.

The original reader and test fixtures check physical and volume bounds, redundant little- and big-endian fields, directory cycles, and repeated or nested extents. Interleaved, multi-extent, and XA audio reads have explicit unsupported states. The primary tree reports partial coverage when alternate descriptors or unsupported rows are present. Catalog eligibility checks record geometry and the first raw Mode 2 sector. Materialization checks the header of every contributing sector. A later Form 2 mutation on each original test copy failed extraction without publishing a child. The parser scope covers logical data bytes and primary metadata. Sector error correction, audio playback, supplementary trees, CUE orchestration, and compressed disc formats remain open.

## Persistence and comparison

The sweep retained 70 analyzer-complete and 51 partial Tetrade rows, and 49 complete and 50 partial Fromage rows. Both declared overall discovery partial. Their loaded segments mix code with data, so inferred candidates exceed the independently verified boot entries. The plans record 603,068 unexplored bytes in Tetrade and 56,472 in Fromage. An unexplored byte count includes any untraversed portion of the mixed segment.

Sixteen embedded texture and audio files account for 590,656 of Tetrade's 603,068 unexplored bytes. Each file occurs in a unique, disjoint range and matches the pinned publisher source and original disc sectors byte for byte. The remaining 12,412 bytes are unclassified. An independent LLVM decode at `0x800101e8` shows a `div` by seven followed by `mfhi` to obtain the signed remainder. The publisher uses that remainder to choose a piece. Cuts Anything's pseudocode leaves the derived argument unresolved. The same unmodeled HI/LO diagnostic appears in 16 Tetrade and 14 Fromage rows. [Tetrade source](https://github.com/Logan-Campbell/Tetrade/blob/5155664152162a0dc04dc1f0d4f3c807c1e15388/src/main.c#L307)

Two independent MCP processes materialized the same boot member into one shared store and returned the same child and origin IDs. A fresh MCP server then reopened every pseudocode row and all 220 entry graph pins with an empty import root and both the original and saved source snapshots absent. The offline archive matched the online export byte for byte. The first instruction of every pinned graph matched its original child bytes. Separately extracting each child and exporting it on the prior release also reproduced the same archives.

The Windows GNU build on native NTFS repeated single-row catalog paging, boot extraction, and both full boot exports. Its eight directory records, two child digests and both text archives matched the Linux evidence. Fromage's XA materialization returned unsupported and produced no output on Windows.

| Original disc | Cuts Anything to child | Cuts Anything to durable export and exit | CPU | Peak RSS | Stock Ghidra 12.2 | Borer 0.3.0-dev | RE Argo b020f2a |
| --- | ---: | ---: | ---: | ---: | --- | --- | --- |
| Tetrade | 33.93 ms | 213.42 ms | 148.75 ms | 20.0 MiB | Raw import offered | Raw, unknown architecture | Unsupported |
| Fromage | 53.48 ms | 429.99 ms | 356.48 ms | 32.0 MiB | Raw import offered | Raw, unknown architecture | Unsupported |

Medians are from three fresh offline processes per route on logical CPU 28 of a Ryzen 9 9950X3D under WSL2. Cuts Anything uses one analysis worker and starts from the raw disc with warm input pages and a fresh private ext4 store. It imports the disc, reads pages of two catalog entries, materializes the verified boot member, imports no additional original source, and writes a resumable native sweep and TSV. The first timer ends at the MCP child reply. The whole-route timer includes the benchmark driver and normal exit. The two Cuts Anything wall ranges were 213.01–219.59 ms and 426.99–444.78 ms. The separate concurrent checks are excluded from those medians.

The stock peer probes ran on each original disc and each byte-verified boot child. A distinct Tetrade cooked ISO control tested the same peers. Ghidra offered the raw loader and reported no registered filesystem match. Borer reported raw with unknown architecture and no entry. RE Argo reported an unsupported format. These routes did not produce a comparable parsed catalog and boot export. The evidence records their recognition durations separately. The comparison covers the stock workflows on these inputs and the original boot entry delivery gate. Behavior across every inferred native candidate remains unverified.

Formatting and the Linux release suite passed. The suite reported 1,536 passing tests and 20 ignored tests.

## Replay

```text
cuts inspect TETRADE_PSX.bin --limit 2
cuts materialize TETRADE_PSX.bin 1 --output-dir extracted
cuts sweep-export extracted/1b67678b7b4ab8a2f22b5a6d10090093e2a659189f29936de7d1792a68a2a8d4 --store store --output functions.tsv --workers 1
```

The evidence archive includes acquisition receipts, the independent reader, the stock tool probe scripts and conditions, the CLI catalog checks, every timed cohort manifest, the bounded MCP driver, and the exact address-attributed TSV for each verified input.
