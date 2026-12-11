# Loader metadata and nested firmware

## PE import and export fidelity

cuts, LLVM 18.1.3, and Ghidra 12.1.4 agreed on all 79 ordinary imports across 22 DLLs and all 17 named exports in the local Windows PE32+ `version.dll`. The common import comparison uses library names with case normalized, imported names, and IAT RVAs. The common export comparison uses names, ordinals, nonforwarded RVAs, and both forwarder targets. LLVM and original file bytes also check import hints, lookup entries, and forwarder-string offsets. The 55,192-byte input has SHA-256 `cea99f212af557a9613150c5509631403ed0f05f5d9a06ac42039bd59b40e39a`.

| Tool | Median wall | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: |
| cuts CLI | 0.04 s | 0.03 s | 17.78 MiB |
| Ghidra PE parser | 0.34 s | 0.29 s | 64.91 MiB |

Three alternating trials used fresh processes, ext4 input and stores, and affinity to CPU 18 on the AMD Ryzen 9 9950X3D WSL2 host. cuts imported the file into a new store, enumerated the two tables through the separate CLI commands, and emitted JSON. Ghidra used the direct Java PE parser with a fresh OpenJDK 21 JVM and emitted TSV. This measures cold table enumeration and includes tool startup and export. cuts retained the 55,192-byte source snapshot and a 29,652-byte JSON export with file provenance. Ghidra retained a 5,173-byte TSV. REA transport, Ghidra auto-analysis, and pseudocode are outside this measurement.

The cuts executable SHA-256 was `03852f1369880b973e20f3f2455cad6e90431cbaf30e76a5d54cfa4e6abc0648`. The exact probe, LLVM results, and Java driver are in the private record `/tmp/cuts-pe-metadata-independent`. The alternating timing and output data are in `/tmp/cuts-pe-loader-timing-ootc1_4z`. Replaying the comparison requires the private `timing.py` driver.

Separate LLVM comparisons covered 74 ordinary imports and 17 exports in the PE32 `SysWOW64/version.dll`, 1,274 ordinary imports and 1,698 exports in `System32/kernel32.dll`, and one ordinary import with no exports in the managed `mscorlib.dll`. The `kernel32.dll` result reported partial import coverage for delay-load data. Mutated benign fixtures checked alias names, ordinal-only records, raw offsets, and invalid range rejection. [Microsoft PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)

## Mach-O fileset byte provenance

Independent Clang-built dylibs were embedded in synthetic Mach-O filesets. The ARM64 collection has two entries and stores alpha's 56-byte `__LINKEDIT` after beta at file offset `0x14000`. Page reads follow the original collection offsets for both text segments and the distant link-edit segment.

| Entry | Header offset | Code offset | Original code bytes |
| --- | ---: | ---: | --- |
| ARM64 alpha | `0x4000` | `0x4288` | `00440011c0035fd6` |
| ARM64 beta | `0xc000` | `0xc288` | `000c000bc0035fd6` |
| x86-64 alpha | `0x4000` | `0x42e0` | `554889e58d47115dc3` |

The ARM64 interleaved fixture SHA-256 is `519fd31282ee68e0f2d1c178abd530f5b73c194bd90703cb1ead601a8972ca84`. The wrapper recipe and source files are in `/tmp/cuts-fileset-independent` and `/tmp/cuts-fileset-intel`. A separate fixture places the second header four bytes before EOF. It reports a partial selected image and returns no segment bytes. The fixtures cover absolute segment coordinates, sparse placement across entries, and exact bytes. Apple-produced fileset verification remains open. [Apple collection segment offsets](https://github.com/apple-oss-distributions/dyld/blob/main/kernel-collection-builder/KernelAdjustDylibSegments.cpp#L397-L400)

The HTTP MCP check wrapped the interleaved collection in IM4P inside a ZIP-formatted IPSW. Four independent clients paged two embedded images and the import and export tables of the pinned Windows DLL. The verification checked high VM addresses as exact hexadecimal strings, original byte ranges, the malformed image, and repeated reads after restart. The WSL replay used a private `nested.py` driver against the release builds.

## Embedded function analysis

The fileset selection CLI created a stable 80-byte descriptor for each member. Both members of the ARM64 paired and interleaved collections and the x86-64 paired collection yielded complete saved decompilations at the original high virtual addresses. The four ARM64 results matched both instruction bytes and VM addresses. The two x86-64 results matched five instructions each. Sibling addresses were outside each selected member. Malformed selections failed. The default CLI sweeps on the interleaved ARM64 collection found and completed one function per member from the child function-start table. The embedded headers remained outside the decoded instruction ranges.

LLVM decoded the embedded ARM64 routines as an addition of 17 and a multiply by 9. REA/Ghidra decompiled the corresponding standalone dylibs to those same expressions. REA recognized the original synthetic paired collection and returned execution failures for both requests. Ghidra headless logged an import failure at its 16 GiB memory-block limit for that fixture. This is a format-coverage observation for the synthetic input. Runtime fixups and cross-member analysis require additional verification.

Four concurrent HTTP clients selected and analyzed both members through the nested IPSW and IM4P. Repeated selections returned identical IDs. Separate sweeps persisted both results. Two uncached requests after restart resolved and loaded the original collection. Saved decompilation pages remained readable after the test parent snapshot was moved aside, while new analysis reported the missing parent.

The verified release CLI SHA-256 was `9de398b99e9e3ed95202fc8c2ea37ebdbab8178de508fe8320bd016ffc417acc`. The MCP build SHA-256 was `e948e21c4248bf35bfe0dc160b34c569c0de32e2686a6227638644933fa4a75f`. Independent CLI and HTTP integration checks used private WSL drivers. The recorded CLI evidence is in `/tmp/cuts-fileset-cli-sol-6jn401cs/evidence.json`.

## Managed control-flow metadata

The HTTP integration also imported a compiled .NET Framework DLL and paged 41 transfer records and four `finally` boundaries for MethodDef `0x06000001`. The checker recomputed switch targets from the original signed displacements and verified each valid target and exception boundary against the CIL file offset. The fixture retained an unresolved `endfinally` continuation. The source and DLL are in the Windows temp directory `cuts-control-flow-20261119`.

Four concurrent HTTP clients persisted the same method and obtained identical control-flow artifact IDs. Three-row archived pages reproduced all 41 live rows and the four exception boundaries. The CLI produced the same ID and rows. The archived pages remained readable after restart and after the test store's original DLL snapshot was moved aside.

## Split dyld executable backing

Two verified companions backed the executable bytes of a Clang-built ARM64 dylib in a synthetic split cache. The branch at `0x1800142e8` used bytes `461f0014` at text companion offset `0x42e8`. Its target at `0x18001c000` used bytes `40058052c0035fd6` at the executable companion offset `0x4000`. The function-start table also came from the executable companion.

Four MCP clients selected the image after materializing the caches from a ZIP. Both companion orders and the CLI produced the same 208-byte descriptor. Targeted analysis followed the cross-file branch, preserved both original VM addresses and all three instruction encodings, and rendered the constant 42. Concurrent slice calls completed both function-start candidates. Missing executable, mismatched UUID, and invalid mapping cases failed selection. After restart, the original cache backing supported a new function request. Pinned pseudocode remained readable after moving the fixture's executable snapshot aside.

LLVM verified the branch and helper bytes. Ghidra 12.1.4 and REA recovered the constant 42 on a thin Mach-O with equivalent instructions and VM addresses. This compares the observed instructions and inferred result. Apple-produced split caches and runtime slide fixups remain open. The cache builder, thin comparison file, and Ghidra output are in the private record `/tmp/cuts-dyld-split-exec-20261119`. The MCP and CLI replay requires a private WSL driver.

## Fragmented APFS data forks

The `holes/spread.bin` file in a macOS-generated APFS container spans 2,046 extents and 3,000 allocated blocks. Cuts Anything's CLI and MCP extracted its 12,288,000 bytes with SHA-256 `0e41ada2c6ca6cc04c0f41a15eafd983df4d2e70013a299a2b33d0d993321624`. Qnxprobe and The Sleuth Kit 4.12.1 independently extracted the same bytes. All 16 MCP metadata pages matched qnxprobe's ordered logical offsets, physical blocks, and lengths. Sleuth Kit independently confirmed the expanded block sequence. The APFS input SHA-256 was `a625b44e50766f55b5b68be0e7c9d125a9a3d2f90854b9b0b8c9f2bc94ac7b84`, and the selected checkpoint transaction was 85. The original single-extent and unsupported sparse cases were replayed on the same image. [Fixture creation script](https://github.com/abrignoni/qnxprobe/blob/60779db5eb86979e94b206a2866936a8b37f30de/tools/make_apfs_fixture.sh) · [Apple File System Reference](https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf)

An edited copy replaced only the fragmented fork's data bytes with a GCC-built x86-64 ELF and padding to the declared stream length. Four independent HTTP clients checked extraction from the original image and from an IPSW-formatted ZIP containing the edited image in a zlib-compressed UDIF. All three requests for the nested ELF returned the same content ID `fe8d3dadc7378215ec1a7aa5e629650d9dd3531c1e5ecd7ca70b9f7ed4aa769d`, and the saved bytes matched Sleuth Kit. An MCP extraction limit one byte below EOF published no child. After restart, pinned graph and pseudocode pages were identical with both the edited APFS and ELF snapshots moved aside.

| ELF symbol | Reviewed instruction addresses and widths matching LLVM and Ghidra 12.1.4 | Cuts Anything graph status | Instructions outside symbol range |
| --- | ---: | --- | ---: |
| `main` | 2/2 | Complete | 9 |
| `_start` | 13/13 | Partial | 3 |
| `fixture_sum` | 9/9 | Complete | 0 |

Cuts Anything followed the direct tail jump from `main` to `fixture_sum` and matched its encoded target. The `fixture_sum` semantic artifact modeled seven of nine instructions exactly and reported partial coverage. A separate three-extent APFS fixture placed the source blocks in physical order 19, 15, 17. The CLI and MCP matched its logical sequence, trimmed nonzero allocation padding at EOF, and rejected a logical gap, logical overlap, and physical alias before publishing a child. Its two-instruction scalar ELF produced a complete saved decompilation and reopened with the same provenance on a fresh MCP server.

The native Windows CLI returned the same content digest and final page of six extents at offset 2,040. The verified WSL CLI and MCP release SHA-256 digests were `7ff6d77b1b443390e425d5c2833973d40498e270592d68eb45f3bc5c5340acdd` and `1828dc78c7b9c992b80e2b39b7b74f0fa41e2f3d5ba536fff6591d441e12d032`. Private WSL replay files in `/tmp/cuts-apfs-extents-oracle` include the original and edited-image checks and LLVM/Ghidra comparison. The synthetic case used private `create.py` and `replay.py` scripts in `/tmp/cuts-apfs-fragmented-scalar` with the CLI and MCP release builds.

## Universal Mach-O slice views

Clang and LLD 18.1.3 built separate macOS x86-64 and arm64 dylibs with 160 named functions per architecture. LLVM lipo placed both slices in FAT32 and FAT64 containers. A ZIP contained an IPA with both universal binaries. The verifier checked the LLVM header fields, both sets of `LC_FUNCTION_STARTS`, and exact equality of each slice and the original thin file. Both architectures used overlapping virtual addresses, so each view had to resolve its own code at those addresses. [LLVM lipo reference](https://www.llvm.org/docs/CommandGuide/llvm-lipo.html) · [Apple universal header definitions](https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/fat.h)

Eight MCP clients split sweep work across two independent servers sharing one store. Every view found and completely rendered all 160 named functions. Discovery also retained one speculative header candidate per view, partial for the two arm64 views. All 644 records remained visible after restart. The graph blocks, pseudocode and IR and SSA bytes matched the extracted thin-slice workflow for all candidates. For the named functions, recorded starts and original bytes matched LLVM and the reported parent segment coordinates. The verifier also rebuilt every slice from raw MCP byte pages and checked all 5,120 saved pseudocode outputs against the fixture formula. Original machine code passed a separate 10,240-vector check per architecture using native x86-64 and QEMU arm64 execution.

The reopened server returned all 644 saved results with the ZIP, IPA and universal snapshots moved aside. The native Windows CLI selected the same arm64 FAT64 view, returned the same bytes at parent file offset 66,112, and reopened the saved decompilation after moving the input. Focused tests reject overlapping slices, invalid table ranges, misalignment, mismatched CPU subtype, and segment and section reads beyond the selected slice.

### Selecting a view versus extracting a thin file

The 134,830,608-byte FAT32 fixture adds one 64 MiB file-backed, nonexecutable section per slice. LLVM independently confirmed that the padded slices contain the original fixture's instruction bytes. For each slice, three alternating pairs ran in fresh ext4 stores with one stdio MCP worker on logical CPUs 18, 20, 22, and 24. The driver ran on CPU 26 on the same Ryzen 9 9950X3D WSL2 host. Parent import and verification were outside the timed window. Each trial selected or extracted one slice, prepared a sweep, and built and read one pinned decompilation. Every normalized answer matched across both workflows for its architecture.

| Slice | Selection only, copy → view | Through first pinned read, copy → view | Server CPU | Peak server RSS | Added logical store bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| x86-64 | 117.06 → 6.73 ms | 138.14 → 27.63 ms | 0.12 → 0.01 s | 16,344 → 16,184 KiB | 67,169,563 → 29,995 |
| arm64 | 119.63 → 6.44 ms | 140.95 → 27.84 ms | 0.11 → 0.01 s | 15,840 → 15,768 KiB | 67,698,756 → 26,244 |

Values are medians. CPU and reset peak RSS cover the measured interval through first read. Each 80-byte view occupied one filesystem block and replaced a 67,139,648-byte or 67,672,592-byte standalone slice file. Both workflows retained six new files including the analysis artifacts. The anchored first read uses a known function address.

The universal input SHA-256 was `7ec2eafca09cfbf309ad8009420c6ff8972b100bfda9fa9a9b04f2281c1eb5fc`. The baseline and candidate MCP SHA-256 digests were `461473462dfd6e43f3cdbf51b10410cb27d73787e63b43a8517faa0134217162` and `791c698f347544bd5ff375ccc23771e72fb46a741d1180e63ba2269f5d1ebc08`. Replay uses `replay.py` and `verify.py` under `/tmp/cuts-fat-view-20261119`. The timing report is `/tmp/cuts-fat-view-replay-ecd6f7_v/times.json` and the correctness report is `/tmp/cuts-fat-view-20261119/fat-verify-77izj7g0/report.json`.

### Named x86-64 functions against REA/Ghidra

Cuts Anything and REA 6.5.0 with Ghidra 12.1.4 both analyzed the same original thin x86-64 dylib. Both exported all 160 named functions with the 960 instruction starts recorded by LLVM. Ghidra also gave the same 2,966 total function-body bytes. Its emitted C compiled with an unsigned-long typedef and agreed with Cuts Anything's saved pseudocode on 10,240 return values across the same inputs. Both matched the source formula, including 64-bit wraparound cases.

Each tool ran three fresh trials in separate groups on WSL2 ext4, logical CPUs 18 and 20, and the same Ryzen 9 9950X3D host. Cuts Anything used one stdio MCP worker to import the thin image, create graph and semantic artifacts, and export pinned pseudocode for all 160 addresses. REA used standard Mach-O import and Ghidra auto-analysis, and exported all 160 function dossiers. The cold time ends after serialization of all results. CPU and peak RSS include one warm pass and shutdown. The warm figures pool requests from all trials.

| Tool | Median first export | Median CPU | Median peak RSS | Warm repeat |
| --- | ---: | ---: | ---: | ---: |
| Cuts Anything | 2.047 s | 0.81 s | 20,308 KiB | 1.052 ms |
| REA/Ghidra | 8.538 s | 15.58 s | 675,252 KiB | 1.414 ms |

Median Cuts Anything pinned-only latency was 0.357 ms. Cuts Anything retained 1,605,438 logical store bytes and 186,444 exported JSON bytes. REA used 21,658,191 logical temporary project and runtime bytes at the cold export and retained 1,845,605 exported JSON bytes. Both tools returned deterministic output across trials. These measurements cover the 160 named functions of the thin x86-64 fixture under the stated workflows.

The x86-64 dylib SHA-256 was `09328b605f8ddacb056395a0621d45a3b20f3c19b8a0004b7b9ce03c5ccc9bd4`. The candidate MCP SHA-256 was `791c698f347544bd5ff375ccc23771e72fb46a741d1180e63ba2269f5d1ebc08`. The fixture sources and drivers are under `/tmp/cuts-fat-view-20261119` in WSL. The Cuts Anything report is `small-compare-x1z8c2vx/report.json` and the REA report is `/tmp/cuts-fat-ghidra/three-trials.json`.

### Named ARM64 functions against REA/Ghidra

Both engines found exactly the 160 named entries in the same thin ARM64 dylib. Both matched all 640 LLVM instruction starts and the 2,560 bytes covered by the functions. The pinned Cuts Anything graph bytes matched the original file, and a separate REA read matched the entire 5,104-byte `__text` section, including padding. Cuts Anything retained partial discovery status for 159 alignment gaps totaling 2,544 bytes.

The verifier evaluated actual saved Cuts Anything pseudocode and Ghidra's emitted C over 64 identical inputs per function. The C compiled with an unsigned-long typedef and the exported function bodies unchanged. All 10,240 results matched each other, the fixture formulas, and QEMU runs of the original instruction bytes.

Three alternating fresh trials per tool shared WSL2 CPUs 12, 14, and 16. Cuts Anything used one stdio worker. REA 6.5.0 used Ghidra 12.1.4 with default Mach-O analysis and Java 21. The first export ends when all 160 function results have been serialized. CPU and peak RSS include the warm pass and shutdown. Warm request latencies pool all runs.

| Tool | Median setup | Median first export | Median CPU | Median peak RSS | Warm repeat |
| --- | ---: | ---: | ---: | ---: | ---: |
| Cuts Anything | 0.014 s | 2.004 s | 0.90 s | 20,280 KiB | 1.029 ms |
| REA/Ghidra | 6.297 s | 6.648 s | 14.00 s | 632,000 KiB | 1.694 ms |

Ghidra completed the export calls in about 0.35 s after program analysis. Cuts Anything created and read pinned graphs and semantic artifacts during its export calls. Its pinned pseudocode-only median was 0.349 ms. Both engines produced deterministic output within their workflows. This gate covers the selected scalar operations and all named functions of this fixture.

The input and Cuts Anything MCP SHA-256 values were `8d6b23e82826f3a06df439d78f5f642bf33d33c578d5a7f7ff0f5995b49d8074` and `d1c152ad98249707a6283d7cf079062927e3796e41cb4406a04f91f37121a1b6`. The WSL timings, byte and inventory evidence, and execution checks are under `/tmp/cuts-arm64-macho-comparison-omj0j9b9`.

## Section-aware Mach-O discovery

Six LLVM-linked dylibs exercise x86-64 and arm64 discovery with both function starts and symbols, with symbols alone, and with both removed. Each contains three functions across three marked sections. A direct branch crosses a verified `LC_DATA_IN_CODE` entry. Inline and constant data contain instruction encodings that resemble prologues. LLVM independently recorded all three function starts, all code section offsets, and the inline data spans. [Apple Mach-O load commands](https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/loader.h)

The v20 sweep recovered exactly the three expected entries for all six images with gap scanning disabled and with an 8,192-byte budget. The v19 release's 8,192-byte replay added four false starts per image, including the segment header. With scanning disabled, v19 returned only the header candidate on the symbols-only and stripped variants. The v20 stripped results retained speculative confidence. Both FAT64 views from the earlier fixture recovered exactly the 160 expected named functions per architecture. Eight MCP clients used two servers to complete those sweeps. A fresh server reopened all 356 decompilation pages from the six dylibs and both universal views after the source snapshots were moved. The native Windows CLI also reopened three arm64 symbols-only results.

A v19 replay resumed after one of four candidates had been saved and reproduced every row, graph, pseudocode, IR, and SSA artifact from the uninterrupted v19 reference. The three ordinary functions reused the same graph IDs in v20. For a direct query of the old header graph, IR v10 recorded the byte `cf` at address zero as an opaque interrupt return and rendered partial pseudocode. The pinned v19 output reopened with its original status.

### Work skipped and coverage recovered

Three alternating pairs used fresh WSL2 ext4 stores, one server worker on logical CPUs 18 and 20, and a driver on CPU 30 of the Ryzen 9 9950X3D host. Parent import finished before timing. Wall and CPU cover `prepare_sweep`, and peak RSS includes server setup through preparation. The constant-heavy dylib contains 4 MiB of data inside the executable segment. Both releases covered all three LLVM-confirmed entries. Gap scan work dropped from 4,198,368 bytes to zero and candidates fell from seven to three. The `gofmt` executables were cross-compiled from `cmd/gofmt` using the installed Go 1.27.4 compiler. Gap scanning was disabled for both `gofmt` releases. Go's symbol utility and LLVM supplied the 46 code symbols under `main` per architecture. LLVM retained the Mach-O underscore in those names.

| Input | Checked entries matched, v19 → v20 | Total candidates, v19 → v20 | Median wall | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: |
| Constant-heavy x86-64 dylib | 3/3 → 3/3 | 7 → 3 | 13.29 → 10.50 ms | 0.01 → 0.01 s | 14,200 → 14,440 KiB |
| x86-64 `gofmt` | 0/46 → 46/46 | 798 → 3,274 | 29.18 → 67.50 ms | 0.02 → 0.06 s | 16,340 → 21,268 KiB |
| arm64 `gofmt` | 0/46 → 46/46 | 795 → 3,233 | 27.45 → 58.56 ms | 0.02 → 0.05 s | 15,524 → 20,824 KiB |

The `gofmt` timings include the added symbol discovery and traversal. The score for these inputs covers the reviewed `main` entries and their names. Remaining executable gaps are in the reports. Candidate and range digests were identical across each release's three trials. CPU timing uses the 10 ms Linux accounting clock.

Input SHA-256 digests were `4b2f361c8e947bd3fb87a9282af10b8d783470989ab1d68a90cb0ec9b42b4943`, `402531d68286d8286e640462509be31aa0e421346d23c0021ba2df791aa459f2`, and `c12f60a5053c83f508a0de9380f65fee05b114c6c1e23a7f63a39a14b557b10b` in table order. The v19 and v20 release digests were `791c698f347544bd5ff375ccc23771e72fb46a741d1180e63ba2269f5d1ebc08` and `9614355ca74b1026aefbf03a889e9b9caac7b0947249e4bdb26bf051affe6b29`. The WSL drivers and fixture sources are under `/tmp/cuts-macho-code-20261119`. Reports are in `macho-discovery-gate-m7n7dzdx` and `macho-discovery-compare-2kk72_f7` there. The legacy replay is `/tmp/cuts-macho-v19-v20-z1yrquju/report.json`.

## Stripped Go runtime function discovery

The Go 1.27.4 toolchain compiled `cmd/gofmt` with `-trimpath -ldflags='-s -w'`, `CGO_ENABLED=0`, and x86-64 and arm64 targets on Darwin and Linux. The independent oracle uses Go's `debug/gosym` over the original table bytes and checks the executable section coordinates with LLVM. Cuts Anything v21 matched every code entry, name, next-PC boundary, and original function-table row offset. Both Mach-O binaries contained a verified text build-ID record. Discovery excluded those data records. Gap scanning was disabled on both Cuts Anything builds. [Go function table reader](https://go.dev/src/debug/gosym/pclntab.go)

| Input | Code entries at the right address, v20 → v21 | Exact entry and name, v20 → v21 |
| --- | ---: | ---: |
| Darwin x86-64 `gofmt` | 798 → 3,230 | 0 → 3,230 |
| Darwin arm64 `gofmt` | 795 → 3,186 | 0 → 3,186 |
| Linux x86-64 `gofmt` | 829 → 3,228 | 0 → 3,228 |
| Linux arm64 `gofmt` | 825 → 3,181 | 0 → 3,181 |

The new build found all 46 reviewed `main.*` functions on each input. Stripped Linux x86-64 `gofmt` binaries built with Go 1.18.10, 1.19.13, and 1.20.14 also matched all 2,630, 2,605, and 2,631 official code rows, respectively. An external-link cgo ELF with an empty header text base recovered all 1,543 rows from a verified runtime module record. The same entries reopened when the module record was unavailable and the independently verified `runtime.text` symbol remained. Removing both anchors left an explicit warning and no Go candidates from the unverified base. The `.text` section began at `0x402300` and Go's text began at `0x402400` in that fixture.

On Linux x86-64 `gofmt`, three alternating first-export trials per Cuts Anything build used one stdio MCP worker, logical CPUs 18 and 20, and fresh ext4 stores under WSL2 on a Ryzen 9 9950X3D. Median time from startup through serialization of the entire inventory was 57.0 → 85.6 ms. Median server CPU through shutdown was 0.04 → 0.06 s, with peak RSS 16,940 → 23,004 KiB. The additional inventory included 2,399 code entries and recovered all 3,228 names. A separate three-pair GNU `ls` check produced identical 296-candidate inventories with gap scanning disabled. Its median prepare time was 12.12 → 11.95 ms.

One fresh REA 6.5.0 / Ghidra 12.1.4 run used default ELF auto-analysis on the same stripped Linux x86-64 executable. It returned 2,277 of the 3,228 official addresses and 26 of the 46 `main.*` addresses. The 26 `main.*` addresses retained default `FUN_` names. This run took 40.86 s through serialized inventory, used 69.51 CPU seconds through shutdown, and peaked at 1,159,512 KiB RSS. The comparison scores observed entries and names under each tool's workflow. Ghidra's timing includes default program analysis. [Previous matched Mach-O decompilation comparison](#named-x86-64-functions-against-reaghidra)

### Parallel sweep and offline reads

Eight HTTP MCP clients across two servers sharing an ext4 store completed the whole Linux x86-64 `gofmt` sweep in 10.61 s. It saved 271 complete and 2,957 partial results, with zero failed, unsupported, pending, or busy responses. The measured interval used 9.39 aggregate server CPU seconds and peaked at 32,660 and 29,032 KiB for the individual servers. The sweep reused the default 100,000-instruction discovery budget and tracked 931,010 unexplored bytes. Discovery and individual decompilation coverage are recorded separately.

The checker compared the original file bytes with all source rows returned by the first pinned page for each of the 3,228 saved artifacts. After moving the original and the snapshot, a fresh server reproduced all 3,228 pages and the entire candidate inventory. Both selected FAT64 views nested in a ZIP also matched the oracle's name, extent, and parent-offset records for 3,230 and 3,186 Go functions. Pinned `main.fileWeight` pages and both inventories reopened after moving the parent snapshot.

The updated server resumed a bounded v20 sweep after three of twelve results had committed. It reproduced the uninterrupted v20 inventory, pins, and pages. A distinct v21 plan on the same input reopened its twelve results alongside the twelve v20 results after the source and snapshot moved. The native Windows CLI found `main.main` at `0x100121370` in Darwin arm64 `gofmt`, saved its partial decompilation, and reopened it offline. The version replay is `/tmp/cuts-go-runtime-20261119/go-compatible-p_zz1jmk/report.json`.

The baseline v20 MCP SHA-256 was `9614355ca74b1026aefbf03a889e9b9caac7b0947249e4bdb26bf051affe6b29` and the v21 SHA-256 was `dfa137231e14ffefb6712aaf7f513d6e7e0e4bdccf619225ab29bb492b21689c`. The Linux x86-64 input digest was `518f96ddcc5d9457808450135942fbe61b72aadfea5b0bb99ade8739f9e0e243`. See `gosym-atlas.json`, `inventory.py`, and `sweep.py` in `/tmp/cuts-go-runtime-20261119`. The relevant reports are `go-inventory-asbljqv3/report.json` and `go-sweep-4d4amvgg/report.json` there, plus `/tmp/cuts-go-acq-exebwgd0/report.json` for the anchor checks and `/tmp/cuts-go-ghidra-mmh29s_2/verified.json` for REA/Ghidra.


## PE delay-load imports

The CLI `pe-delay-imports` and MCP `read_pe_delay_imports` page PE32 and PE32+ delay descriptors by import row. They report the descriptor and lookup offsets, name or ordinal, original IAT value, and optional bound and unload slots. The native Windows CLI returned 18 records each for the installed System32 and SysWOW64 `kernel32.dll`. Two LLD-linked fixtures each added one named import and one ordinal-77 import. LLVM 18 and Ghidra 12.1.4 agreed on all 40 imports, including the name or ordinal, hint, IAT/INT RVAs, and thunk values. Independent reads of the PE bytes also checked descriptor, name, and thunk file offsets and optional bound and unload slot contents.

Four HTTP MCP clients paged those inputs at limits 1, 2, 7, and 32, with the linked DLLs nested in a ZIP inside a ZIP-formatted IPSW. On restart, all rows matched with the original files and both archive snapshots moved out of the store. The captured DLLs supplied the original byte ranges. Synthetic tests cover legacy VA-based PE32 descriptors, an unmapped or truncated table, and partial status when a malformed descriptor follows valid records. [Microsoft PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)

Three alternating pairs per input used CPUs 18 and 20 on the same Ryzen 9 9950X3D WSL2 host, with both tools reading the same captured PE on ext4. The OS page cache was warm. Cuts Anything ran the CLI through JSON export. Ghidra ran its standalone `PortableExecutable` parser through TSV export in a fresh JVM. Wall covers process startup through exit. CPU includes the timing wrapper and waited-on descendants. Peak RSS uses GNU time. The Ghidra export contains the bound and unload table base RVAs. Cuts Anything also exports the per-import slot contents. No REA session or Ghidra auto-analysis was used for this comparison.

| Fixture | Imports | Median wall Cuts Anything / Ghidra | Median CPU Cuts Anything / Ghidra | Median peak RSS Cuts Anything / Ghidra |
| --- | ---: | ---: | ---: | ---: |
| Linked PE32+ | 2 | 3.16 / 199 ms | 2.25 / 233 ms | 6,092 / 66,564 KiB |
| Linked PE32 | 2 | 2.75 / 199 ms | 1.15 / 238 ms | 6,268 / 66,676 KiB |
| System32 `kernel32.dll` | 18 | 3.72 / 351 ms | 1.40 / 522 ms | 6,124 / 122,208 KiB |
| SysWOW64 `kernel32.dll` | 18 | 3.48 / 359 ms | 2.15 / 517 ms | 6,268 / 122,712 KiB |

The Windows inputs were `e132eba4166256e2f414b91fe7d5386590bc5ea8626aee5af9c9738383cf2ae1` and `7f04765684de5ecb702afb5c4cfbfde12a4e61a125389ee23166aa66430e62f0`. The release CLI SHA-256 was `656341a58cabae32e1470765ebe9d931d13bb0c347805a80b495e7d419c6b803`. The LLVM-backed `atlas.json`, `cuts_delay_gate.py`, `compare_delay.py`, and `DumpDelay.java` are under `/tmp/cuts-delay-import-20261119` in WSL. The paired report and exact subprocess commands are in its `delay-performance-appzcm1c` directory.


## Go runtime discovery in Windows PE32+

Cuts Anything verified a unique link between moduledata, the Go PC table and executable text in source-built stripped Windows images. Go build information in the first 64 KiB of mapped `.data` gates the probe. The scanner bounds module data to 4 MiB and the individual Go table to 16 MiB. It reads the exact table extent declared by the verified runtime slices. The saved offsets point into the original PE artifact. The recorded build-ID span is excluded after matching its source bytes. Older Go headers with a nonzero text base must agree with moduledata. [Go PE linker](https://go.dev/src/cmd/link/internal/ld/pe.go) · [Go PC table writer](https://go.dev/src/cmd/link/internal/ld/pcln.go) · [Go function table reader](https://go.dev/src/debug/gosym/pclntab.go)

Go 1.27.4 fixtures matched `debug/gosym` and the original PE bytes on all 10,336 non-build-ID function starts, names, spans and table-entry offsets. Earlier released Go toolchains supplied four additional stripped fixtures. The Windows Go 1.18.10 and Go 1.19.13 amd64 binaries matched 1,004 and 1,042 Go entries. Go 1.20.14 amd64 and arm64 matched 1,063 and 1,048. A missing module pointer and a duplicated matching module both surfaced diagnostics, with ordinary PE exception evidence still present. The local `where.exe` retained the same 103 ordinary PE candidates and warnings.

| Go 1.27.4 stripped fixture | Verified non-build-ID entries |
| --- | ---: |
| ABI fixture amd64 | 1,903 |
| ABI fixture arm64 | 1,861 |
| `gofmt.exe` amd64 | 3,311 |
| `gofmt.exe` arm64 | 3,261 |

The two ABI binary fixtures also ran through MCP as PE children in nested ZIPs inside an IPSW. The checker verified all 18 reference call rows against raw bytes and retained caller, callee and argument-liveness offsets where available. Removing the direct target's argument-liveness reference changed its caller to an unresolved ABI, with the table still available for discovery. Twelve captured functions reopened with complete graph, IR, SSA and pseudocode pagination after restart without the source or captured snapshots. A v24 PE sweep resumed with identical rows and pins. v24 and v25 pins reopened together. Fresh ELF and Mach-O ABI probes kept their previous graph and decompilation IDs. The native Windows CLI prepared the 1,903-candidate amd64 fixture and reopened a v25 Go ABI pin without its input.

### Whole-image MCP sweeps

A single run per profile and architecture used the same input, fresh ext4 stores, discovery with gap scanning disabled, and the same 12 HTTP clients across two servers on WSL2. Servers used `--jobs 7 --sweep-jobs 6` on CPUs 2/4/6/8 and 10/12/14/16 on a Ryzen 9 9950X3D. The rows represent different coverage. CPU sums both servers during the sweep. RSS is the higher server peak at sweep completion.

| Fixture and profile | Candidates | Complete / partial | Wall | CPU | Peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: |
| amd64 v24 | 2,947 | 43 / 2,904 | 5.829 s | 9.65 s | 38,460 KiB |
| amd64 v25 | 3,311 | 300 / 3,011 | 6.886 s | 11.02 s | 39,044 KiB |
| arm64 v24 | 768 | 14 / 754 | 1.539 s | 2.58 s | 28,364 KiB |
| arm64 v25 | 3,261 | 260 / 3,001 | 8.618 s | 11.37 s | 40,360 KiB |

All four sweeps reported zero pending, failed, and unsupported candidates and zero busy replies. All saved first pages reopened without the input. The full v25 audit compared all 607,079 instruction occurrences against original PE bytes and verified the metadata on 23,504 inferred calls. Another 24,539 call occurrences kept an unresolved Go ABI. The v25 amd64 and arm64 stores retained 462,745,185 and 525,531,747 logical bytes after moving the inputs.

### Targeted comparison with REA/Ghidra

Three fresh runs per tool pinned CPUs 18 and 20 on the same WSL2 host. Cuts Anything performed targeted stdio MCP analysis and persisted and exported four functions from the stripped amd64 ABI fixture. REA/Ghidra 12.1.4 ran its default PE analysis and exported dossiers at the same addresses. Both matched all 146 instruction starts and 634 code bytes across the selected functions. Ghidra resolved the computed target on this fixture. Cuts Anything retained the call as indirect with unresolved ABI. Cuts Anything distinguished the positively evidenced Go ABIInternal call and the unresolved call to the ABI0 routine. The comparison checks export performance and machine-code coverage.

| Tool | Median through first export | Median CPU through shutdown | Median peak RSS | Median warm repeat |
| --- | ---: | ---: | ---: | ---: |
| Cuts Anything MCP | 0.068 s | 0.05 s | 19,236 KiB | 1.181 ms |
| REA/Ghidra | 42.147 s | 73.89 s | 1,123,132 KiB | 12.675 ms |

The fixture SHA-256 was `c54623dfbfecf572d9bd485b3169c787eb53e2571ce5601ae76025e7a273e7a5` and the release MCP SHA-256 was `a719230fa5d234df6be873169f2d99469d906ef6d0cce94765dea7d4e65cb7c1`. The WSL reports, `verify.py`, `compat.py`, `sweep.py`, `audit.py`, raw atlases, and `rea-comparison.json` are under `/tmp/cuts-go-pe-20261119`. The four legacy fixture reports are under `/tmp/cuts-gope-legacy-check.S21jEu`.

## PE32+ import transfers

Three source-built PE fixtures exercised seven transfer sites. The x86-64 EXE has a direct IAT call, a register call immediately following its RIP-relative slot load, and an IAT tail jump. The ARM64 EXE has adjacent ADRP, LDR, and BLR or BR sequences. The x86-64 delay DLL calls a named and an ordinal import through distinct slots. The oracle checked the encoded instructions, slot coordinates, and raw import offsets against LLVM and the original files. The fixture DLL's initial slot values pointed to its own delay helpers. Saved transfers retain the indirect flow and identify the slots. [Microsoft PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)

Six HTTP client workers processed fixture members inside a ZIP nested in an IPSW. After restart with the archive and input snapshots offline, the three graphs, IR documents, and pseudocode pages matched their live reads. Reference indexes built from the saved graphs exposed the exact import rows as `import_call` and `import_jump`. A damaged lookup RVA yielded an attribution diagnostic and zero import annotations. An interrupted v25 Windows Go sweep resumed with the same 12 result rows and pins as its uninterrupted run. Both v25 and v26 pins reopened after the source and snapshot were moved.

### Windows system DLL sweep

Twelve HTTP clients used two local servers and a fresh ext4 store per run, with `--jobs 7 --sweep-jobs 6` and affinity to CPUs 2/4/6/8 and 10/12/14/16 on a Ryzen 9 9950X3D under WSL2. The initial comparison swept `System32\kernel32.dll` once per profile with gap scanning disabled. Both had identical candidate evidence and statuses, 158 complete and 2,448 partial, with zero pending, failed, unsupported, or busy replies. All 2,606 first pseudocode pages reopened on each build after restart without the input snapshot. CPU sums the two servers during the sweep and RSS is the higher server peak at completion.

| Profile | Wall | CPU | Peak RSS |
| --- | ---: | ---: | ---: |
| v25 | 4.881 s | 7.58 s | 35,384 KiB |
| v26 | 4.963 s | 7.50 s | 36,396 KiB |
| v26 with warm read and sweep changes | 5.244 s | 7.39 s | 35,880 KiB |

The combined build repeated the same sweep after the warm-path changes. Its result rows matched the first v26 run byte for byte, and all 2,606 first pages again reopened. Its MCP SHA-256 was `d1c152ad98249707a6283d7cf079062927e3796e41cb4406a04f91f37121a1b6`.

The v26 oracle checked all 5,116 annotated graph occurrences against source bytes and independently parsed PE import metadata. These represent 4,737 distinct physical use sites and 1,289 slots. There were 4,182 ordinary call, 889 ordinary jump, 38 delay call, and seven delay jump occurrences. The reference index built offline, and all import rows matched across every page for the 1,289 referenced slots. A reference index previously written by v25 reopened without changes. The DLL digest is `e132eba4166256e2f414b91fe7d5386590bc5ea8626aee5af9c9738383cf2ae1`. The v25 and v26 MCP digests are `a719230fa5d234df6be873169f2d99469d906ef6d0cce94765dea7d4e65cb7c1` and `f1cae16588a43d1b488fd57660f42ccf0ffc45e6983a1b773d0f40823b7c605a`. The WSL drivers `sweep.py`, `audit.py`, `compat.py`, and `verify.py` and reports are in `/tmp/cuts-pe-import-calls-20261119`.

### Targeted REA/Ghidra comparison

Three fresh runs per tool and fixture shared the same WSL2 CPU affinity to 18 and 20. Cuts Anything imported the input, analyzed the selected function, saved its graph and pseudocode, and exported a pinned dossier. REA/Ghidra 12.1.4 performed default program analysis and exported its dossier at the same entry. Both matched the 14 delay instruction starts and 36 bytes and the four ordinary instruction starts and 22 bytes. Both identified all five import uses, including the slot load preceding the register call. Ghidra also recorded symbolic external edges. The timings measure these workflows, with distinct analysis scopes and output contents.

| Fixture | Tool | Median first export | Median CPU | Median peak RSS | Median warm repeat |
| --- | --- | ---: | ---: | ---: | ---: |
| Delay DLL | Cuts Anything MCP | 27.45 ms | 0.03 s | 18,820 KiB | 1.77 ms |
| Delay DLL | REA/Ghidra | 9.735 s | 15.58 s | 803,452 KiB | 9.87 ms |
| Ordinary EXE | Cuts Anything MCP | 41.79 ms | 0.04 s | 18,708 KiB | 1.83 ms |
| Ordinary EXE | REA/Ghidra | 8.631 s | 14.08 s | 758,704 KiB | 7.99 ms |

The WSL reports are `/tmp/cuts-pe-iat-targeted-0obovmq4/summary.json` and `/tmp/cuts-pe-iat-ghidra-e6wcqtu6/verified.json`, and the linked fixture source is under `/tmp/cuts-iat-linker-25ada2xa`.

## i386 Go function discovery

Go 1.27.4 built stripped Linux/386 and Windows/386 copies of `cmd/gofmt` with CGO disabled. The named ELF twin and the separately tested objcopy-stripped PE twin had identical `.text` to their named builds. The Windows row below uses the original Go linker output. Go's `debug/gosym` established the starts, next PCs, and names. Go `nm` on the named twins corroborated every table start and name. The verifier also checked the row PC, descriptor PC, stored file offset, and declared extent directly against the original bytes.

| Stripped image | Go table starts | v30 matched starts | v31 matched starts, names, offsets, and extents | v31 additional candidates |
| --- | ---: | ---: | ---: | ---: |
| Linux ELF32 | 3,259 | 945 | 3,259 | 46 |
| Windows PE32 | 3,358 | 884 | 3,358 | 47 |

On a Ryzen 9 9950X3D with WSL2 ext4 and affinity to CPUs 20/22/24/26, three HTTP MCP clients drained each inventory with four server jobs, three sweep jobs, and slices of up to 32 rows. Discovery allowed 8,192 candidates and 250,000 instruction decodes, with gap scanning disabled. Both runs reached the instruction cap. The candidate counts include inferred starts beyond the verified Go table.

| Stripped image | Prepare request | Sweep | Server CPU | Peak server RSS | Complete | Partial |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Linux ELF32 | 82 ms | 21.53 s | 9.35 s | 32,676 KiB | 41 | 3,264 |
| Windows PE32 | 117 ms | 22.61 s | 10.23 s | 33,320 KiB | 48 | 3,357 |

Both inventories ended with zero failed, unsupported, or pending candidates. Each row published a graph and a pseudocode pin. After restart with the source and captured input offline, four clients reopened the first graph and pseudocode pages for all 6,710 pairs. The 93,663 source spans checked from those pages matched the pinned instruction addresses, bytes, and sizes. The remaining limits include incomplete instruction semantics and unresolved calls and control flow.

The native Windows v31 CLI recovered all 3,358 Go entries and matched every byte-backed table row in the original PE32. The full candidate pages for the AMD64 and ARM64 PE32+ Go fixtures matched the previous Windows build, with 3,311 and 3,261 candidates respectively. Starting from three of ten completed rows for a small i386 ELF fixture, v31 resumed the original v30 inventory and reproduced every result and all 20 pack digests. A fresh v31 plan on the same fixture reused those pins. A mismatched Go pointer size produced an explicit diagnostic and fell back to structural discovery.

The v30 and v31 MCP SHA-256 digests were `83ed197cd7d3eb757659fad3d791a7c8b598b4b8b2e68725b1f3b87e41494561` and `37145c19dc8e29defba492b11a32506ba226bc79b65d5f464456a5e776a1bc79`. The fixture scripts, reports, and raw evidence are in `/tmp/cuts-go32-oracle` in WSL. Compatibility results are in `/tmp/cuts-go32-compat-kxhglb2v/report.json`. The v30 and v31 runs process different inventories. The sweep resource figures describe the v31 workflow.

### Cold function inventory against REA/Ghidra

One fresh process per tool and image used the same inputs, host, ext4 filesystem, and CPU set. Cuts Anything imported each image, prepared the bounded discovery inventory, and paged every entry over MCP. REA 6.5.0 started Ghidra 12.1.4 with default auto-analysis and exported its procedure inventory. The table scores internal entry points against Go's table. Wall, CPU, and peak RSS come from GNU time for each process through shutdown.

| Stripped image | Tool | Internal rows | Go starts matched | Exact Go names | Wall | CPU | Peak RSS |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Linux ELF32 | Cuts Anything MCP | 3,305 | 3,259 | 3,259 | 0.17 s | 0.08 s | 21,992 KiB |
| Linux ELF32 | REA/Ghidra | 2,420 | 2,373 | 0 | 41.90 s | 77.27 s | 1,024,716 KiB |
| Windows PE32 | Cuts Anything MCP | 3,405 | 3,358 | 3,358 | 0.21 s | 0.09 s | 22,404 KiB |
| Windows PE32 | REA/Ghidra | 2,437 | 2,391 | 0 | 48.16 s | 86.59 s | 1,203,224 KiB |

The comparison measures the cold function inventory workflows. Ghidra's default analysis produces additional program observations. Decompilation quality and matched whole-image throughput remain separate measurements. Protocol outputs and scores are in `/tmp/cuts-go32-ghidra-rxqmsb1v`.
