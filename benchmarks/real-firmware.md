# Real Apple and PS5 firmware

This run verifies byte evidence on two complete Sony packages, one complete Apple TV restore image, and selected ZIP64 members from a current macOS virtual restore image. The timing reports cover one Cuts Anything run on a Ryzen 9 9950X3D under WSL2 with local ext4. Peer timing and whole-firmware semantic qualification remain open. Pinned input digests, build IDs, release hashes, and replay instructions are retained privately.

## Apple TV HD restore

The Apple CDN provided the complete 966,517,548-byte tvOS 9.0 restore for `AppleTV5,3`, build `13T396`. The ZIP central directory contains 28 records, including seven directories. The independent ZIP reader checked every ordinal, path, flag, compression method, CRC, local header offset, and central directory offset. All 21 files materialized with the independently computed SHA-256. Both original restore plists identify the hardware and build. [Apple TV model guide](https://support.apple.com/en-us/101605) · [Apple CDN restore image](https://secure-appldnld.apple.com/tvos9.0/031-24288-20151028-1BE4479A-7DDC-11E5-BDEE-974E5942017F/AppleTV5,3_9.0_13T396_Restore.ipsw)

Eleven files use Image4 wrappers, including two with `.dmg` filenames. Every wrapper identifies a keybag. All 11 raw payload hashes and DER byte spans matched the independent reader, and plaintext expansion reported `unsupported`. A third disk-image member has the `encrcdsa` signature at byte zero and reports unsupported content. Nine plist or ancillary file members remain unsupported by the artifact interpreter. Their ZIP bytes and hashes are still covered.

Each successful MCP materialization returned an origin pin. ZIP records preserve the parent digest, child digest, member index and name, raw header offsets, and exact stored byte range. Image4 records preserve the raw or expanded child digest and corresponding payload range. A fresh process reopened all 32 records after moving the original input and every involved snapshot out of the store. In 832 timed requests, p95 was 0.51 ms with one client, 1.80 ms with four, and 4.39 ms with eight. Import took 1.158 s and paged inventory took 2.58 ms after import. The full run used 3.42 server CPU seconds, peaked at 13,004 KiB RSS, and retained 1,996,098,227 logical bytes before the offline check. Per-member results, timings, and origin pins

## macOS VirtualMac2,1 restore

Apple's restore catalog and the selected BuildManifest identify macOS 27.2.1 build `26B131`. The 25,595,954,706-byte archive has 1,602 ZIP64 directory records. Five HTTPS range reads covered 27,404,413 distinct archive bytes, including the ZIP64 directory and four selected members. Each selected compressed span, CRC and expanded digest was checked. The archive-wide digest in the acquisition record is CDN metadata. [Apple restore catalog](https://mesu.apple.com/assets/macos/com_apple_macOSIPSW/com_apple_macOSIPSW.xml) · [Apple CDN restore image](https://updates.cdn-apple.com/2026FallFCS/c202a724-db7e-4d56-917b-110aa0226507/UniversalMac_27.2.1_26B131_Restore.ipsw) · Exact range provenance

The `kernelcache.release.vma2` member exposed a previously unsupported Image4 `PAYP` property envelope. Cuts Anything now records the validated outer property span and treats the property values as opaque. The raw LZFSE byte range starts at offset 56 and spans 23,221,293 bytes. Expansion took 191.5 ms and produced an 81,674,240-byte arm64e Mach-O fileset identical to the output of Apple's reference decoder. An independent Mach-O load-command reader matched all 216 entry names, file offsets, and virtual addresses. The workflow peaked at 20,888 KiB server RSS and used 0.79 CPU seconds. [Apple LZFSE implementation](https://github.com/lzfse/lzfse) · Wrapper and fileset evidence

Three concurrent MCP clients saved all 59 candidates in the selected `com.apple.kec.Libm` image. All 59 results are partial, with 7,304 executable bytes unexplored in 22 ranges. Independent segment mapping checked 2,228 saved graph instruction rows against the expanded collection. A restart with the IM4P, expanded Mach-O, raw payload, and selected member snapshots offline reopened all graphs, pseudocode, IR, and SSA. Behavioral equivalence and the full macOS restore archive remain open. Libm result rows, coverage, and timings

A subsequent run on the same bytes exercised scalar floating-point lifting and produced five complete and 54 partial results. It checked saved effects against LLVM and QEMU and verified both old and new analysis pins after restart. [Scalar FP follow-up](aarch64-scalar-fp.md)

## PS5 update and reinstall

Sony's US support site lists system software 26.07-14.23.00. Both complete downloads matched their pinned SHA-256 values, including the digest in each official URL. Cuts Anything's Rust SLB2 v3 parser enumerates the outer table with byte coordinates and raw name fields. It checks the full table before returning a page and reports inner payload interpretation unsupported. The parser verified one member in the update and two in the reinstall against an independent byte reader. [Sony downloads](https://www.playstation.com/en-us/support/hardware/ps5/system-software/) · [Sony version notes](https://www.playstation.com/en-us/support/hardware/ps5/system-software-info/) · Pinned download URLs

| Package | Whole bytes hashed | Outer members | Import wall | First inventory after import | Server CPU | Peak server RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Update | 1,266,092,544 | 1 | 1.648 s | 0.90 ms | 1.42 s | 11,300 KiB |
| Reinstall | 1,423,698,944 | 2 | 1.757 s | 0.72 ms | 1.50 s | 11,320 KiB |

Each retained store contained one complete input snapshot. Member sizes, table coordinates, payload prefixes, and the unsupported payload state are in the reports. Package signature verification and a derivation chain to the local decrypted PS5 ELF corpus remain open. Update · Reinstall

## Adversarial derivatives

Four controlled mutations used bytes from the enrolled releases. A truncated Sony package reported failed, and an unknown SLB2 version reported unsupported. An unrecognized Image4 property marker produced partial metadata and rejected expansion while preserving the raw payload digest. A ZIP containing the real Apple TV build manifest with a deliberately damaged member body passed outer inventory and failed extraction without issuing an origin pin. Expected and observed outcomes
