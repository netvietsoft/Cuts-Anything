# Saved pseudocode export latency

Source revision `280f93e01623` streams verified text chunks directly into the same TSV format. Each function's manifest is opened once. The export verifies the graph pin and each chunk and uses the same bounded chunk decoder as paged reads. It writes the text without building MCP response pages. SPU quadword effects share immutable addresses and register lanes between IR and the decompiler. Both changes retain the serialized artifact format.

## Re-export from a saved sweep

Each fixture used a store produced by `5479edf8b547`, mounted read-only for both tools. Seven randomized pairs per fixture used a fresh output file each time. Timings include launch through exit. The separate export phase includes validated text reads and durable output publication.

| Input | Exported rows | Previous wall | Current wall | Previous export phase | Current export phase | Previous peak RSS | Current peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| macOS arm64 `gofmt` | 3,254 | 382.84 ms | **307.57 ms** | 366 ms | 289 ms | 20,300 KiB | 20,420 KiB |
| Windows x64 private game DLL | 4,899 | 480.39 ms | **395.82 ms** | 445 ms | 371 ms | 20,952 KiB | 20,920 KiB |
| PS5 sectionless Brotli ELF | 67 | 37.61 ms | 33.81 ms | 16 ms | 14 ms | 17,348 KiB | 17,460 KiB |
| PS3 SPU ALU | 10 | 30.83 ms | 30.11 ms | 16 ms | 13 ms | 18,140 KiB | 18,032 KiB |
| PS3 SPU FPU | 13 | 21.37 ms | 20.67 ms | 7 ms | 6 ms | 16,552 KiB | 16,560 KiB |

The current build saved 19.7% elapsed time on gofmt and 17.6% on the private game DLL, winning all seven pairs for both. Median process-tree CPU moved from 352.67 to 286.19 ms and from 437.51 to 368.50 ms. The three shorter workloads showed overlapping ranges with inconsistent paired gains.

All 70 trials preserved the digests and every export row's address, status, graph pin, and decompilation pin. The manifests and stores were identical. The rows include inferred starts as well as reference starts.

## Fresh sweeps

Fresh trials included import, discovery, lifting, store publication, and the TSV export. They used a distinct store for each process.

| Input | Previous wall | Current wall | Previous peak RSS | Current peak RSS |
| --- | ---: | ---: | ---: | ---: |
| macOS arm64 `gofmt` | 4.680 s | 4.594 s | 36,740 KiB | 36,584 KiB |
| Windows x64 private game DLL | 5.670 s | 5.715 s | 41,216 KiB | 41,364 KiB |
| PS5 sectionless Brotli ELF | 199.28 ms | 187.98 ms | 25,568 KiB | 25,760 KiB |
| PS3 SPU ALU | 394.64 ms | 407.60 ms | 114,688 KiB | 106,200 KiB |
| PS3 SPU FPU | 99.60 ms | 95.90 ms | 36,852 KiB | 35,228 KiB |

All 70 fresh trials matched the previous export digests, row pins, and sealed manifests. The gofmt export phase fell from 330 to 275 ms and the private game DLL from 444 to 359 ms. Their whole-sweep differences were smaller. The ALU median export phase dropped from 17 to 12 ms, with 7.4% lower peak RSS. Fresh ALU elapsed time did not improve. The PS5 median was 5.7% lower, faster in each pair, with overlapping absolute ranges. FPU ranges also overlap.

Two large-fixture pairs overlapped a separate native Windows parity run. Both pairs were rerun in the original route order, with the original receipts and timing bounds retained.

All timings used a Ryzen 9 9950X3D under WSL2, logical CPU 30, one worker, warmed input pages, and a fresh isolated process per trial. An independent compatibility check kept all 11,314 export rows, the eight sweep IDs, and the eight sealed manifests byte-identical across PS1, Xbox, PS5, iOS, macOS, and Windows. [SPU scope and original cost of the added semantics](playstation-tim-and-spu.md#ps3-spu-alu-and-fpu-executables)

The exact `280f93e01623` Linux release suite passed 1,600 tests, with 20 ignored.
