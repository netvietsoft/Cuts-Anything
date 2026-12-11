# Shared input bytes for fresh native sweeps

The prepared `sweep-export` CLI route can share one verified snapshot capture across workers for direct native files up to 8 MiB. The loader and mapped-code reader use the same immutable backing bytes. Cuts Anything checks the capture against the sweep's input SHA-256 before a worker can use it. Larger inputs and descriptor-backed layouts use the file reader. The initial discovery phase still uses the file reader. Some reference lookups may also access files. This measurement covers the CLI route.

The same build reduces temporary allocations in the decompiler's simplifier. An isolated simplifier-only comparison used seven randomized single-worker pairs per artifact on logical CPU 24, with warmed source pages and fresh stores. All 1,260 output rows, pins, and manifests matched. Every pair used fewer retired user instructions, with median reductions from 0.99% to 1.23%. Median elapsed times were mixed.

| Artifact | Baseline → isolated candidate median wall | Baseline → isolated candidate median peak RSS |
| --- | ---: | ---: |
| PS3 SPU ALU | 350 → 330 ms | 105,764 → 104,852 KiB |
| PS3 SPU FPU | 70 → 80 ms | 35,316 → 34,364 KiB |
| PS5 sectionless Brotli ELF | 150 → 170 ms | 25,608 → 25,024 KiB |

The isolated replay also opened all 23 saved SPU IR and SSA documents byte for byte with the source files and snapshots offline and recovered the 23 explicit absent HIR states.

## Fresh CLI sweep and export measurements

Five randomized pairs per input used warmed input pages and fresh stores on logical CPU 22 of an AMD Ryzen 9 9950X3D under WSL2. Both builds ran one worker with the same `perf stat` observer. GNU time measured from CLI launch through import, discovery, retained publication, TSV export and exit. Workspace tests shared the host on CPUs 0–19 during part of the validation. The table compares `38c8c8d88e1c` with `459b691df993`.

| Input | Rows per run | Median wall | Wall ranges | Faster pairs | Median `pread64` calls | Median peak RSS |
| --- | ---: | ---: | --- | ---: | ---: | ---: |
| macOS arm64 `gofmt` | 3,254 | 4.690 → 4.660 s | 4.570–4.740 → 4.590–4.710 s | 3/5 | 139,127 → 27,801 | 37,692 → 41,532 KiB |
| Windows x64 private game DLL | 4,899 | 5.700 → 5.600 s | 4.870–5.860 → 4.740–5.650 s | 4/5 | 108,037 → 11,552 | 41,772 → 43,152 KiB |
| PS5 sectionless Brotli ELF | 67 | 150 → 140 ms | 140–180 → 140–150 ms | 2/5, with 3 ties | 2,008 → 1,415 | 26,240 → 25,876 KiB |

Median retired user instructions fell 0.32%, 0.49%, and 0.70%, respectively. Median sync counts matched at 720, 1,084, and 27. Elapsed ranges overlapped across all three workloads. The PS5 clock reported in 10 ms increments and the median time including observer startup rose from 422 to 462 ms. The tested build reduces positional reads and increases peak RSS on the Mac and Windows fixtures. The paired measurements establish the resource tradeoff on these inputs. [Prior matched run](fresh-sweep-work.md) · [Competitor leaderboard](competition-leaderboard.md)

All 30 timed runs matched the exact TSV bytes, graph and decompilation pins, and sealed manifests, covering 82,200 exported rows. A separate four-worker replay on nine inputs preserved all 16,251 rows per build, including 4,937 on PS4 OpenOrbis Hello World. The one-worker eight-input replay matched 11,314 prior rows, sweep IDs and sealed manifests. The two PS3 SPU executables retained all 23 export rows and their manifests in the combined build. The release suite passed 1,611 tests with 20 ignored.

The paired machine receipt has SHA-256 `cd679c0755d1ac8ade2036a280af43cce33571091ee971d409da420d6ff63555`. The four-worker receipt is `0de3e924aeb01d8bbc6da55c3786087ba6f3b3df9b6c19bce6d6dba39a155521`. The eight-input compatibility receipt is `9e487e671dba548fdfb0ca91fa8134acdaec9f74b95c640f261cd4949efd8a24`. The 232-member `buffered-sweep-evidence.zip` has SHA-256 `22f338ab314e306ccd3dc43d66869cadd895a0785db18e638994eeeb9aa23dec` and includes the counters, manifests, parity reports and replay commands.
