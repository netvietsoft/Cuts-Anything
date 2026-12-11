# PlayStation PARAM.SFO metadata

The PSF reader recognizes version `0x101`. It checks the index, key and data coordinates against the file, returns little-endian integers and UTF-8 strings, and preserves raw bytes with their original offsets. Format `0x0004` is returned as bytes. Unrecognized types have an explicit support state. The layout and key checks cover the readable index, and value decoding covers the requested page. [Pinned RPCS3 loader](https://github.com/RPCS3/rpcs3/blob/3bfac607760d39dcdbe77eb137ab6dbb723b3b36/rpcs3/Loader/PSF.cpp#L190-L260) · [Pinned LibOrbisPkg reader](https://github.com/maxton/LibOrbisPkg/blob/643477263b2644e0803e0f58b8726ea4e3f3b7d4/LibOrbisPkg/SFO/ParamSfo.cs#L60-L103)

| Original file | Source scope | Bytes | Rows | Partial text rows |
| --- | --- | ---: | ---: | ---: |
| ezRemote Client 2.11 `param.sfo` | Original PS4 CNT member at `0x4470` | 1,104 | 13 | 0 |
| PS4 2048 v1.0 `param.sfo` | Original PS4 CNT member at `0x3fe0` | 1,076 | 12 | 0 |
| prepISO `PARAM.SFO` | Published PS3 application packaging file | 1,804 | 17 | 6 |
| Reload XMB `PARAM.SFO` | Published PS3 application packaging file | 1,148 | 14 | 1 |
| PS3DK golden PSF | Upstream SDK test sample | 1,040 | 12 | 0 |

The independent byte reader verified 42 UTF-8 and 26 integer values. Seven original PS3 string records lack a NUL within the declared value extent. Cuts Anything preserves their decoded text and raw evidence and reports the missing terminator on each partial row. Raw value previews are capped at 256 bytes. UTF-8 decoding reads up to 1,024 bytes per requested record. [Original PS4 package coordinates](ps4-orbis-packages.md#cli-and-mcp-replay) · [Published prepISO SFO](https://github.com/aldostools/webMAN-MOD/blob/6bd4425229544e60c5c8cfdcadb664dfb163d9f3/_Projects_/prepISO/pkgfiles/PARAM.SFO) · [Published Reload XMB SFO](https://github.com/aldostools/webMAN-MOD/blob/6bd4425229544e60c5c8cfdcadb664dfb163d9f3/_Projects_/reloadxmb/pkgfiles/PARAM.SFO) · [PS3DK golden sample](https://github.com/FirebirdTA01/PS3DK/blob/1e05b22565f51f0d6626430cc07bbb142b852676/tools/sfo/tests/fixtures/ps3dk-template.sfo)

The CLI uses `cuts inspect <PARAM.SFO> --offset 0 --limit 4`. MCP exposes the same data under `observed.playstation_sfo`. For a PS4 CNT, the existing member materialization returns the exact child and its digest-pinned origin. Inspect the child to obtain the SFO rows. Parent offsets remain in the origin, and row offsets refer to the child.

On the original standalone prepISO file, Borer's stock route reported raw or unknown input, stock Ghidra reported no loader specification, and RE Argo reported an unsupported format. This probe qualifies metadata delivery on one file and yields no matched timing rank.

## Product replay and original coordinates

Cuts Anything `b3956a0d2464` matched all 68 records and all their original coordinates across 29 CLI and MCP pages. The new build recognized both original PS4 members after materialization, and their saved origin IDs reopened with the parent packages detached. Both prior origin records from Cuts Anything `459b691df993` also reopened from a read-only store after the original packages and parent snapshots were removed. The new inspector returned all 25 rows from the retained child snapshots. On the standalone files the CLI and MCP agreed on an unsupported native sweep with zero candidates, and CLI export created no TSV.

The exact Windows GNU release on NTFS reproduced all 68 standalone rows and the same page boundaries. Native CLI extraction from the two original CNTs produced the same child digests and metadata pages. All seven original missing-terminator issues agreed across the two platforms.

The CLI exercised 6,152 truncated prefixes of the five original files. Each result returned an explicit failed or partial state, and all 77,044 emitted row witnesses matched the bytes still present in that prefix. Other cases checked the unknown version, overlapping index and key tables, impossible row count, value length exceeding capacity, and an unknown value type.

## Fresh inspection latency

| Input | Median wall | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: |
| ezRemote Client SFO | 1.145 ms | 1.026 ms | 6,688 KiB |
| prepISO SFO | 1.283 ms | 1.157 ms | 6,680 KiB |
| Reload XMB SFO | 1.107 ms | 0.988 ms | 6,712 KiB |
| PS3DK golden PSF | 1.098 ms | 0.978 ms | 6,728 KiB |
| 2048 Game SFO | 1.089 ms | 0.972 ms | 6,732 KiB |

Each row uses 31 fresh CLI processes requesting four entries, with warmed input pages, offline Bubblewrap and a native `wait4` timer on Ryzen 9 9950X3D logical CPU 22 under WSL2. The earlier Cuts Anything build classified the original PS4 SFOs as unknown. The table measures the new inspector's absolute latency.

On existing controls, the CPU 22 measurements moved median wall from 1.012 to 1.199 ms on the PS4 CNT and from 1.048 to 1.335 ms on the iOS Mach-O. Their JSON outputs matched byte for byte. The same procedure on CPU 26 measured 1.131 to 1.149 ms on PS4 and 1.256 to 1.249 ms on iOS. An independent 81-pair CPU 26 test also measured very small changes. The 61-pair CPU 22 diagnostic showed higher wall even on `--version` and on an inspection that failed at file open. Repeated counters showed nearly identical retired user instructions on the file-open error and on both controls. The observed wall changes depend on the measurement conditions.

Formatting passed and all 1,642 release tests passed, with 20 ignored. The earlier eight-file regression matched 11,314 exported rows and their sealed plans byte for byte. The 24-entry `playstation-sfo-verified.zip` contains the original-byte ledger, tool probes, CLI and MCP output checks, native Windows receipt, both core timing reports and replay scripts. Its SHA-256 is `6c875c715984054d4d9a4f20eea8659eb8e7f98229aeceb76c6f7fef0cab4fb5`.
