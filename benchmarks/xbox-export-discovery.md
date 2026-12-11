# Xbox export-backed function discovery

The current sweep uses a validated NXDK `.edataxb` export directory to seed discovery after the original traversal. The candidate inventory records the ordinal, image-relative address and original file offsets of the target, address-table cell, name pointer and name ordinal. Exported entry metadata supplies the start and name; the end of the function remains inferred. [NXDK export lookup](https://github.com/XboxDev/nxdk/blob/fafbe41b48fa00a31b79dd49ad1f86a30adcdd9e/lib/winapi/libloaderapi.c)

Cuts Anything `0b4d5843b394` was checked against `49f05e1cfd14` on both original executable children of the NevolutionX v0.2.1 disc. Each table contains 94 address slots, of which 93 point to executable bytes and one is vacant. The parser withholds entries when table structure or file backing is invalid. Exact aliases and supported positional evidence are available through the paged XBE metadata. [Original disc and child hashes](xbox-images.md#input-and-byte-checks)

## Measured coverage

Both original inputs gave the same counts.

| Metric per XBE | Baseline v71 | Candidate v72 |
| --- | ---: | ---: |
| Executable export addresses in the sweep | 19 of 93 | 93 of 93 |
| Saved function candidates | 1,332 | 1,419 |
| Complete within the analyzer profile | 147 | 167 |
| Partial within the analyzer profile | 1,185 | 1,252 |
| Unsupported, failed or pending | 0 | 0 |
| Decoded bytes | 459,041 | 490,055 |
| Unexplored bytes in the 1,651,008-byte scan scope | 1,209,055 | 1,178,041 |

The sweep retained all 1,332 prior addresses, graph pins, pseudocode pins and body text. Of the 87 additions, 74 have independently verified export-table addresses. The other 13 came from decoding new reachable code and retain inferred boundaries. Among the 74 newly covered exports per child, 19 decompilations were complete under the analyzer profile and 55 were partial. The reference parser resolved the export names and witnessed the original bytes for every saved export, including `IMG_Linked_Version` at `0x8ddb0` and `IMG_LoadBMP_RW` at `0xd4300`.

Offline MCP paging matched 1,419 graph entry positions and their original instruction bytes per child. Each run replayed 134,145 pseudocode lines and verified 8,735 original export pseudocode source spans per child. These checks establish the cataloged entries and returned source evidence. Assessment of all function boundaries and full behavioral equivalence remain open.

## Compatibility and agent use

On both original executables, a v71 sweep saved 32 rows on the baseline and finished the remaining 1,300 on the new build. All old pins matched and reopened offline. Six existing non-XBE workloads retained identical sealed v70 plans and exports across 8,476 rows.

Native Windows and Linux produced byte-identical sweep exports for both XBE children. Two MCP clients sharing an older one-call index rebuilt the XBE name index and agreed on the index ID and graph pin for `IMG_Linked_Version`. A fresh MCP server launched from the extracted Linux candidate package selected the XBE from the original disc and decompiled that export by name using information in the tool metadata. An independent cross-check used the extracted MCP executable to look up all 93 exact export names on both children. Every address matched the original table. [MCP workflow](../docs/agent-workflow.md)

## Matched runtime

Five randomized baseline and candidate pairs per child measured raw disc import through verified selection, sweep and durable pseudocode TSV output. Runs used fresh offline sandboxes and stores, warm input pages, one worker and logical CPU 28 on an AMD Ryzen 9 9950X3D under WSL2. The runner checked the benchmark core and its sibling before each trial.

| Original child | Baseline wall median | Candidate wall median | Baseline and candidate wall ranges | CPU time medians | Peak RSS medians |
| --- | ---: | ---: | --- | --- | --- |
| `default.xbe` | 1.796 s | 1.927 s | 1.759–1.829 s and 1.882–1.980 s | 1.705 s and 1.831 s | 38,456 KiB and 39,708 KiB |
| `evoxdash.xbe` | 1.782 s | 1.897 s | 1.745–1.858 s and 1.878–1.976 s | 1.691 s and 1.795 s | 38,472 KiB and 39,736 KiB |

The workload saved 6.5% more candidates per image. End-to-end median wall time rose 7.3% and 6.4%, respectively. Native prepare medians were 23 ms and 26 ms on each image. Every trial preserved the exact output for its own profile. The final suite passed 1,565 tests with 20 ignored.

The original stock Ghidra, Borer and RE Argo format gates exclude their whole-image timing comparisons for these inputs. A fresh probe on the exact alternate XBE gave the same outcome. Ghidra offered Raw Binary, Borer reported an unknown architecture and RE Argo reported unsupported format. [Original stock probe](xbox-images.md#peer-recognition-on-the-same-inputs)
