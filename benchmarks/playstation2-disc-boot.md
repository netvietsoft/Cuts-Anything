# PlayStation 2 disc boot workflow

The original HOEPS2 v1.0 developer release supplies two cooked ISO 9660 images of 44,107,776 bytes each. Each contains 360 records in its primary directory tree. The secondary volume descriptor remains outside the catalog, so both results report partial coverage. [Publisher release](https://github.com/2AGamesOfficial/HOEPS2/releases/tag/v1.0) · [ECMA-119](https://ecma-international.org/publications-and-standards/standards/ecma-119/)

| Release | ISO SHA-256 | SYSTEM.CNF size | SYSTEM.CNF SHA-256 |
| --- | --- | ---: | --- |
| NTSC | `40a03c23bce9dfe6c6c2e5575349c8bdc3c506aed91e9cbfe3b6c9d2563195f5` | 57 bytes | `d251c02cd41fd53120bf8c1d19e6ce8461ec417a7d2fceddfa7e0aa1333a7bea` |
| PAL | `7d2746195f68202d150e5bf351776c83e48832f0b2f7189b8970a9123e45f0ce` | 56 bytes | `c3875658bec04a70b54f6d811fce322decff65f49772fcc9a57d9bb2762c2a82` |

The independent reader matched all 720 primary records over 20 pages. Both root `SYSTEM.CNF;1` records have index 2, record offset 57,506 and data offset 2,760,704 (LBA 1,348). The catalog exposes the original line `BOOT2 = cdrom0:\HOEP_999.99;1` including its CRLF. The referenced member has index 0, record offset 57,412 and file data at byte 188,416 (LBA 92). Both copies of the 2,568,440-byte ELF match SHA-256 `42547914170e5440bf60f9dfb83eafd8885f0ff4f49d5c227ac28003b79088d4`.

The boot reader accepts a bounded root configuration of one logical block and resolves a unique `cdrom0` path in the primary tree. The result retains original byte coordinates and the existing materialization index. Unresolved, ambiguous, unsupported, failed, and malformed records have explicit states. Direct catalog and boot resolution read 143,417 bytes on NTSC and 143,416 bytes on PAL. The count includes the boot configuration and two bounded primary traversals. Snapshot import has a separate full-input verification cost.

## Emotion Engine executable

The original ELF header records entry `0x100000` and flags `0x20920021` at file offset 36. The loader recognizes the MIPS III R5900 machine and ABI2 declaration. This route uses the existing R5900 instruction effects and leaves the calling convention unresolved. It requires verified file-backed Emotion Engine text sections and excludes the adjacent executable-flagged Vector Unit section from CPU analysis. The original section and load maps give the `.text` range `0x100000–0x2b1240` and a separate `.vutext` range `0x2b1240–0x2b38c0`. The latter remains available as raw source bytes. [PS2Dev flag definitions](https://github.com/ps2dev/binutils-gdb/blob/ee-v2.45.1/include/elf/mips.h#L172-L304)

Cuts Anything `fc98fe3c4b35` and MCP resolved both boot declarations, matched all 720 primary catalog rows, and extracted the two configuration and ELF pairs byte for byte. The child origins and byte prefixes reopened with the parents and snapshots detached. The entry function returned 109 original instructions and 37 lines of partial pseudocode.

The v73 HOEPS2 sweep recorded 568 results, including 36 complete and 532 partial. After detaching the source and snapshot, MCP reopened all 568 pinned graphs. All 65,359 instruction occurrences at 47,299 distinct addresses matched independently mapped original bytes. Every decoded address was in `.text`. Independent ELF and GNU readelf analysis gave 4,518 distinct file-backed unwind starts. The v73 candidate found 306 of them. The four prior EABI64 builds retained all 1,441 rows and original pins byte for byte.

The disc and v73 native replay, including the full list of missing unwind starts and raw record coordinates, is in the 417,243-byte `ps2-disc-boot-evidence.zip`, SHA-256 `da3d1233b0b39f946c17935fc40c9693efe58a2ebbaf48afdacaffa5abfe3991`.

## Frame-backed discovery in v78

The stripped boot ELF has a 166,716-byte `.eh_frame` section and no `PT_GNU_EH_FRAME` search header. The v78 reader validates bounded version-one CIE records and their FDE backpointers, then checks the full declared interval against file-backed Emotion Engine text. Each seed retains the original CIE and FDE file offsets, the eight encoded location and range bytes, and the checked extent. The reader supports the observed `zR` and `zPLR` layout. Personality routines, LSDA behavior and unwind instructions remain outside that scope.

| Coverage on the same original ELF | v73 traversal | v78 frame discovery |
| --- | ---: | ---: |
| Independent frame starts recovered | 306 / 4,518 | 4,518 / 4,518 |
| Saved rows with nonempty pseudocode | 568 | 5,133 |
| Complete / partial results | 36 / 532 | 257 / 4,876 |
| Unexplored file-backed EE text bytes | 1,584,948 | 384,336 |

In Cuts Anything `c8ed3f7f1cba`, the CLI and MCP matched all 4,518 independent extents, CIE and FDE offsets, and original pointer and range bytes. The sweep recorded zero failed and zero unsupported results. After detaching the input, MCP reopened all 5,133 graph pins. It matched 672,604 recorded instruction occurrences at 324,752 distinct addresses with their original file bytes. Every decoded graph address was in `.text`. The v78 reader reopened all 568 earlier v73 rows and preserved all 1,441 EABI64 results. [HOEPS2 v1.0 release](https://github.com/2AGamesOfficial/HOEPS2/releases/tag/v1.0)

The full v78 receipts and replays are in `ps2-abi2-unwind-evidence.zip`, SHA-256 `64817fa634b3435b14b92ae6e0f69174a229d17f388b8e787616f4f9f5124c12`. The separate decoder harness compared the same records directly with GNU readelf and original bytes. Its archive `r5900-fde-decoder-evidence.zip` has SHA-256 `293b6a40ee324bf79a6319701933a7eea3d6deae31685ad63fd33d82bf103d8d`.

Cuts Anything `16a870047277` refreshed an attached v6 ABI2 function index from 568 to 5,133 rows and returned the original eight-byte declared range at `0x1002e8`. A fresh v10 index had the same content ID and reopened with its source detached. An independently detached old ABI2 index still reopened all 568 saved rows. The prior EABI64 v6 index retained its original content ID both attached and offline. The final build reproduced the preceding v78 sweep's packed inventory, sealed plan and complete export byte for byte. The 5,133-row TSV has SHA-256 `b3eae76e7e9056e119dfe18e1c66e17c7af01c02ac4f3307112c6fbcd87dcdd6`.
