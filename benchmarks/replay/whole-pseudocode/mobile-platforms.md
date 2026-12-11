# Whole-binary pseudocode export on iOS and PlayStation samples

| Input | Tool | Median export wall | Median outer wall | Median CPU | Peak RSS, median | All texts | Verified starts with text | Qualified runs |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| iOS arm64e | Borer | 47 ms | 114 ms | 36 ms | 43.4 MiB | 11 | 6 / 6 | 3 / 3 |
| iOS arm64e | Cuts Anything | 172 ms | 222 ms | 70 ms | 19.7 MiB | 36 | 6 / 6 | 3 / 3 |
| iOS arm64e | Ghidra | 13.424 s | 13.456 s | 10.672 s | 630.8 MiB | 39 | 6 / 6 | 3 / 3 |
| iOS arm64e | RE Argo | 36 ms | 64 ms | 26 ms | 14.9 MiB | 0 | 0 / 6 | 0 / 3 |
| PS5 ELF | Cuts Anything | 310 ms | 367 ms | 211 ms | 24.2 MiB | 67 | 58 / 58 | 3 / 3 |
| PS5 ELF | Borer | 553 ms | 617 ms | 554 ms | 50.6 MiB | 83 | 56 / 58 | 0 / 3 |
| PS5 ELF | Ghidra | 15.957 s | 16.025 s | 14.999 s | 662.6 MiB | 58 | 42 / 58 | 0 / 3 |
| PS5 ELF | RE Argo | 36 ms | 64 ms | 26 ms | 14.9 MiB | 0 | 0 / 58 | 0 / 3 |

Borer had the lowest export and outer wall times among tools delivering all six iOS reference entries. Cuts Anything took 3.66× as long on the export timer and 1.94× as long on the outer timer. Cuts Anything used less than half Borer's peak memory and retained more text. Cuts Anything was the only tool to deliver every PS5 reference entry. RE Argo exited successfully with zero listed functions and zero exported bodies on both inputs.

## Conditions and delivery gate

Three fresh processes per tool and input ran on logical CPU 28 of a Ryzen 9 9950X3D under WSL2 6.18.58.1. Runs used private ext4 output directories, an offline sandbox, a warmed input page cache, and no reference addresses supplied to analyzers. Cuts Anything ran release `2075dcd`, Borer ran `0.3.0-dev`, Ghidra ran stock `12.2 PUBLIC` with default analyzers, and RE Argo ran `b020f2a`. Per-run manifests retain tool hashes and timer boundaries.

Export wall includes tool startup, discovery, text export and publication. Cuts Anything prepared and ran a native sweep and reopened its durable results through MCP to export a normalized archive. Borer's stock C export and RE Argo's stock whole-input output were synced inside their timed routes. Peer normalization followed timing. Ghidra ran stock headless analysis and a postscript asking its stock decompiler for C at every internal function. Outer wall also includes route-specific wrapper overhead. Every tool reproduced its respective archive byte for byte across the three runs.

A run qualifies when its export route finishes and every reference entry has nonempty text attributed to the exact original start. Independent metadata and first-instruction bytes are checked against the pinned input. The gate measures delivery. Each tool exposes different analyzer states, and the saved text can contain unresolved instructions or diagnostics. Total text rows also include candidates beyond the reference tiers.

## iOS

The input is the 70,560-byte arm64e subtype 2 slice of `CloudBookmarksAccountsNotifier` from the iPhone18,1 iOS 27.2.1 build 24B156 restore. Its SHA-256 is `fac46f312147184a8f58e5bde6a4b742311b8095801e0319d250315b0d2be80f`. The six `LC_FUNCTION_STARTS` entries are `0xce8`, `0xd54`, `0xfe0`, `0x1024`, `0x1030`, and `0x1074`.

Cuts Anything marked `0xd54` partial and the other five analyzer-complete. Borer emitted explicit unmodeled assembly in its `0xfe0` and `0x1030` texts and omitted 25 discovered entries from its C archive under the stock library export route. Ghidra emitted text at all six starts and had two additional output starts outside original file-backed executable bytes.

Cuts Anything enumerated all 165 entries in the 13,172,760,793-byte original IPSW. An independent central directory parser and Python's ZIP reader agreed with Cuts Anything on order, names, sizes, offsets, flags, compression methods and CRCs. The selected executable was traced through the original ZIP member, both BuildManifest digest records, the APFS root-node seal hash, and the compressed AppCryptex inode. Both extracted arm64e slices were checked against their FAT records and 13 CodeDirectory page hashes per slice. The page hash check establishes content consistency. The 24-run timing cohort uses subtype 2 for iOS and the separate PS5 ELF.

## PlayStation 5

The input is the locally supplied 231,664-byte sectionless `libSceVshBrotli.sprx.elf`. Its SHA-256 is `039e3f62a14deb0f87b710a697215065a4d621d3552f69af7b6207e8d1c02c2c`. Its chain of provenance to an official Sony firmware package remains unverified. The 58 ordinary starts comprise 56 original unwind FDE starts and the `DT_INIT` and `DT_FINI` entries. GNU and LLVM decoding independently corroborate the first instructions. Eight dynamic-linker stubs form a separate tier, and original `int3` padding at zero is outside the reference tiers. Cuts Anything and Ghidra emitted all eight stubs. Borer's export emitted none.

Cuts Anything marked 44 ordinary entries analyzer-complete and 14 partial. Borer missed `0xd0`, an 83-byte unwind-backed body, and `0x7120`, a one-instruction return body. Both were absent in its separate inventory check. Two nearby historical Borer candidates point into instructions inside the first body. Among its 56 delivered anchors, 21 texts contain explicit unmodeled assembly. Stock Ghidra missed 16 ordinary entries and emitted warning comments in 11 of the 42 delivered anchor texts. Its loader reported an original note segment extending past EOF and continued without input changes.

The original Sony 26.07-14.23.00 update and reinstall PUPs were tested separately. Cuts Anything `42ae004` agreed with independent SLB2 v3 parsing for all three outer entries and reported the member contents as unsupported. Stock Ghidra offered a raw import, RE Argo reported an unsupported format, and Borer fell back to raw after its whole-file size cap was raised to 2 GiB. The PUP checks end at the outer member tables.

## Behavior and durable retrieval

At iOS `0x1024`, 256 QEMU trials of the original three instructions verified that the tail branch passes `X0 + 8` and zero in `X1` to the `_objc_storeStrong` import. Cuts Anything and Borer express the tail call and argument relation. Ghidra substitutes an injection and renders a null store. At PS5 `0x7110` the original x86-64 leaf returned a relocated pointer whose preferred address is `0x30000`. Cuts Anything, Borer and Ghidra agree on that target through addresses or a corresponding symbol. These controls cover two bodies.

In a second offline sandbox, a fresh Cuts Anything MCP process reopened a copied private store with an empty corpus mount and the saved input snapshot unavailable. It re-exported byte-identical archives for both inputs, with 36 and 67 texts respectively.

## Replay

Use the evidence bundle's normalized references and per-trial manifests and exports with [score_exports.py](score_exports.py). Pass the unchanged original input, its normalized reference, and each trial directory with `--trial TOOL=PATH`. The scorer rechecks the original file hash, metadata and executable bytes, CPU pin, and each text archive hash. [normalize_ps5_reference.py](normalize_ps5_reference.py) reconstructs the PS5 reference from the independent ELF audit. The bundle contains evidence and text exports. Firmware images and executable inputs are local.
