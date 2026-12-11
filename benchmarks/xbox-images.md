# Original Xbox disc and executable analysis

Cuts Anything `ec9034c0ebad` saved 1,332 function results from the original `default.xbe` in NevolutionX v0.2.1. The median fresh disc-to-archive wall time was 1.808 s. This benchmark uses one publisher release and two executable children from that release. [Pinned release](https://github.com/dracc/NevolutionX/releases/tag/v0.2.1)

## Input and byte checks

| Input | Length | SHA-256 | Entry |
| --- | ---: | --- | --- |
| `NevolutionX.iso` | 6,619,136 B | `97c9806ce3d406176fe287e93cc8fb48f6ac6533c82e7f1164d4336bfc442754` | Six files in the Xbox catalog |
| `/default.xbe` | 2,015,232 B | `322af8ff3d476203e72a25db1477f81061c233d140402b69360957f49f898170` | `0x1a7e40` |
| `/evoxdash.xbe` | 2,015,232 B | `63d8357d19d4ee0388e6e0c098563312e7e7eaf9d0c1675babfa0b07ace45519` | `0x1a7e30` |

The XboxDev extract-xiso build at `3f5b62c` and an independent byte reader agreed on all six file digests. The original also contains an ISO 9660 descriptor. Cuts Anything selects the Xbox catalog using both of its volume markers and uses the same layout to materialize the child. The default XBE starts at disc byte 542,720. Its encoded entry at child offset `0x128` maps to child byte 1,670,720 and disc byte 2,213,440. The entry instruction pushes the accumulator. The independent reader checked all five XBE sections, all 95 raw kernel ordinal slots, and the table terminator. [XboxDev extract-xiso](https://github.com/XboxDev/extract-xiso/tree/3f5b62cfe68f000b0e3c8a30104973f3a297948e) · [NXDK executable definitions](https://github.com/XboxDev/nxdk/blob/fafbe41b48fa00a31b79dd49ad1f86a30adcdd9e/tools/cxbe/Xbe.h)

## Timing and coverage

Three fresh runs used one logical CPU (28) and one sweep worker on an AMD Ryzen 9 9950X3D, Ubuntu on WSL2, kernel `6.18.58.1-microsoft-standard-WSL2`. Runs used offline sandboxes, fresh stores and warm input pages. CPU 28 and its SMT sibling were checked before each run. End-to-end timing starts with the replay client process and includes MCP startup, ISO import, catalog paging, child selection and inspection, discovery, durable sweep, and TSV export.

| Metric | Median | Range |
| --- | ---: | ---: |
| MCP startup through selected XBE | 39.09 ms | 38.81–44.51 ms |
| Sweep and TSV export after selection and inspection | 1.691 s | 1.671–1.752 s |
| End-to-end wall time | 1.808 s | 1.783–1.869 s |
| End-to-end CPU time | 1.731 s | 1.706–1.778 s |
| Peak RSS | 38,428 KiB | 38,428 KiB |

The 1,332 saved results comprise 147 complete and 1,185 partial, with zero failed, unsupported or pending. These states describe the analyzer profile. Discovery recorded 138,509 instructions and 459,041 decoded bytes in a 1,651,008-byte scan scope. It reported 1,209,055 unexplored bytes in 1,940 ranges. That remaining region can include both code and embedded data. An independent population of function boundaries and a full function-body semantic oracle remain open. For example, the instruction at `0x11414` calls through observed kernel slot `0x1f40e4` with ordinal 24. The inspection page reports that slot, while function graphs still leave the call target unresolved.

The primary TSV was 9,365,012 bytes and had SHA-256 `68e0708282d7b5985698be8ab509ee46daf88008c984153cee126cbc6590d984` on all three fresh runs. The retained store held 11,132,246 bytes including the input snapshots. Two clients selecting the same member received identical origin pins and reproduced the same export. From a source-free store, public MCP paging reproduced the entire TSV byte-for-byte and all 1,332 saved graph entries matched their first original instruction bytes. Offline replay took 1.570 s once. The distinct second XBE also swept 1,332 results and produced its own archive digest.

## Peer recognition on the same inputs

These are stock defaults. The gate requires native identification and the verified entry for the executable. Each peer had three fresh processes on each exact input. Recognition wall times measure probing and raw fallback where applicable.

| Tool | Published disc | Published XBE | Median recognition wall, disc / XBE | Qualified end-to-end speed |
| --- | --- | --- | ---: | ---: |
| Cuts Anything `ec9034c` | Six XDVDFS records | i386, verified mapped entry | Catalog-to-child timing above | 1.808 s |
| Ghidra 12.2 PUBLIC | Raw bytes, no mounted filesystem | Raw Binary | 3.450 s / 3.377 s | — |
| Borer 0.3.0-dev | Raw, unknown architecture | Raw, unknown architecture | 76.95 ms / 25.21 ms | — |
| RE Argo `0.1.0 b020f2a` | Unsupported format | Unsupported format | 6.84 ms / 4.73 ms | — |

The three peer configurations did not satisfy the loader gate, so the result establishes stock format coverage on this fixture. Comparative decompilation speed remains unmeasured here. Manual mappings and third-party plugins were outside the tested configurations.

## Regression checks and replay

Native Windows and Linux builds of `ec9034c` agreed on both children, the original entry bytes and equivalent bounded CLI and MCP previews. The prior Cuts Anything build `040fc72` and this candidate produced byte-identical sweep exports on six existing cases (8,476 rows across PS1, iOS arm64e, sectionless PS5 ELF, macOS arm64 and Windows PE). Both also extracted the same boot bytes from the original Mode 2 Tetrade image. The final release test run passed 1,557 tests with 20 ignored.

The evidence archive contains `replay.py`, the stock recognition harness and raw outputs, input and byte witnesses, timing receipts, the exact primary and offline exports, platform checks, and regression digest receipts. Supply the original release files locally for replay. The Linux candidate package includes the new workflow in its README and MCP tool descriptions. A fresh server launched from the extracted package discovered the disc workflow through initialization and tool metadata, selected the exact executable, decompiled the entry, and reread its pin and original byte. [Agent workflow](../docs/agent-workflow.md)

The follow-up checks saved references from direct transfers through kernel ordinal slots on both original executables. [Kernel import references](xbox-kernel-imports.md)
