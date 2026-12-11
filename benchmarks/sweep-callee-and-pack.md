# Callee input and batch-column work in native sweeps

The prepared whole-binary CLI route can keep one SHA-256-verified snapshot capture per run. When a worker already has that capture, its callee body reader opens an independent image over the same immutable bytes. The normal name and call-site checks still run, and each sweep pool owns its own reader and cache. The direct CLI path uses the existing 8 MiB capture bound. The sampled MCP background route still opens through its file-backed resolver.

## Isolated callee reader

Five randomized pairs per case compared `459b691df993` with only the scoped callee reader change. The warmed inputs, fresh stores and one worker were pinned to logical CPU 22 on an AMD Ryzen 9 9950X3D under WSL2. Both routes had the same perf observer. Release compiles and tests used separate logical CPUs during part of the cohort. Each elapsed range overlaps.

| Input | Median CLI wall | Median positional reads | Median peak RSS |
| --- | ---: | ---: | ---: |
| macOS `gofmt` | 5.240 → 5.050 s | 27,801 → 27,799 | 40,968 → 40,668 KiB |
| Windows private game DLL | 6.670 → 5.590 s | 11,552 → 3,663 | 42,668 → 42,488 KiB |
| PS5 sectionless Brotli ELF | 160 → 170 ms | 1,415 → 1,349 | 25,540 → 25,140 KiB |

There were three faster pairs each for gofmt and the private game DLL and one for PS5. Their median within-pair changes were −2.70%, −3.12% and +6.67%. All 30 outputs, graph pins, decompilation pins and sealed manifests matched. The disappearance of the exact private game DLL worker read count is the stable result. The timing receipt has SHA-256 `784a3530167693e1f98c1773f4102cb575d38222213de1c3e304f6f172be4e1c`. [Previous snapshot work](buffered-sweep.md)

## Origin interning and pack construction

The origin interner combines two bounded origin lists on the stack and checks the canonical table by borrowed member slice. The exact and truncated lists each retain their existing identity and serialization. The isolated change reduced median retired user instructions by 0.03–0.30% and peak RSS by 0.86–2.35% over five native fixtures. The 96 fresh sweep runs matched 50,598 export rows and sealed manifests. Both versions reopened 23 PS3 SPU pins with the source and capture offline. Wall times varied, including a 21-pair PS3 SPU ALU confirmation that tied at 320 ms median CLI wall. The isolated report and replay archive have SHA-256 `7d89d351d70474843132f3cd0326a85dc97f540d9730d2a9299fd1b58a459bbf`.

The pack writer now passes complete contiguous column slices into the existing compressor and keeps only the partial segment between entries. The logical entry parts, segment order, deflate level, authenticators, publication barriers and reader remain the same. The full layouts, pins and retained output are qualified below.

## Combined CLI runs

Three randomized pairs on logical CPU 28 compared `459b691df993` with `fc98fe3c4b35` on four exact native inputs. One worker ran from import through CLI exit in fresh ext4 stores. The inputs were warmed and both commands used the same perf observer. Release verification and isolated agent checks shared the host on separate CPUs during this cohort.

| Input | Median CLI wall | Wall ranges | Faster pairs | Median retired user instructions | Median peak RSS |
| --- | ---: | --- | ---: | ---: | ---: |
| macOS `gofmt` | 5.140 → 5.040 s | 4.070–6.420 → 4.860–5.340 s | 2/3 | 0.17% fewer | 40,872 → 40,692 KiB |
| macOS `BootabilityBrain` | 14.660 → 13.770 s | 14.640–14.820 → 13.370–14.750 s | 2/3 | 0.07% fewer | 73,332 → 73,472 KiB |
| Windows private game DLL | 6.070 → 6.070 s | 5.100–8.970 → 5.900–7.860 s | 2/3 | 0.24% fewer | 42,800 → 42,224 KiB |
| PS5 sectionless Brotli ELF | 190 → 220 ms | 150–230 → 150–250 ms | 0/3, with 1 tie | 0.20% fewer | 25,536 → 25,472 KiB |

The 24 runs reproduced all 132,750 export rows, pins and sealed plans. All 2,070 paired pack files kept their names and exact bytes. On BootabilityBrain every run delivered pseudocode at all 12,703 independently verified starts and withheld all 52 independently classified data addresses. Its median positional reads fell from 47,413 to 16,520. All timing ranges overlap, and the PS5 median regressed in this cohort. The BootabilityBrain coverage gate is retained privately.

The isolated callee change matched 16,251 rows per build across nine four-worker replays. Two concurrent clients shared the private game DLL store, completed all 4,899 results, and each exported the exact same rows and pins. The combined build passed 1,616 release tests with 20 ignored. The 101-entry combined archive SHA-256 is `4bd7953008e0da84fc657dc58fc036b71a718292deece8c63921bbcd63ecd430`. The 219-entry isolated callee archive SHA-256 is `0eee4a551e3e6133091b1fdef4c4dea642a4f94ff878150b2d434dc4e28e2bdc`.

The ABI2 frame build `c8ed3f7f1cba` reproduced 25,219 rows, graph and decompilation pins, and sealed manifests across nine earlier native inputs. Its compatibility archive SHA-256 is `9783430ab77a187a86c299f75facddbbf7c7901649b889da32688580dcd48d04`. The following function-index change at `16a870047277` reproduced 11,314 earlier rows and their exact pins and sealed manifests in eight separate runs. The final build passed 1,619 release tests with 20 ignored. [ABI2 evidence](playstation2-disc-boot.md)
