# Overlapping graph and semantic pack writes

The follow-up compares the retained per-candidate helper with a reusable helper per slice. [Slice worker results](native-slice-sync.md)

A fresh native sweep candidate can sync its private graph pack while the sweep worker builds IR, SSA, pseudocode, and the semantic pack. A scoped helper performs the graph sync. Both file syncs finish before the existing publication acquires its per-function lock and exposes either pack. The Unix directory sync still precedes result-batch acknowledgement. There are no additional on-disk formats or profiles. [Graph staging](../src/store.rs) · [Native sweep integration](../src/sweep.rs) · [Linux file and directory sync](https://man7.org/linux/man-pages/man2/fsync.2.html)

The control was the v44 release and the candidate differed only in the native sweep write path. The runs used a Ryzen 9 9950X3D under WSL2, Linux 6.18.58.1, and local ext4 with a warm OS page cache. Each cold trial used a fresh server and store. Replay commands are retained privately.

## AArch64 ELF qualification

The 97-function ELF crossover used logical CPU 12 and one server and sweep worker. The four build and transport configurations rotated. There were 24 first-answer and eight whole-image trials per configuration. An unpinned filesystem metadata search ran during part of the timed phase. Configuration · All ELF trials · Pair deltas

| Median | v44 HTTP | Overlap HTTP | v44 stdio | Overlap stdio |
|---|---:|---:|---:|---:|
| First correct answer | 35.65 ms | 33.45 ms | 33.13 ms | 31.63 ms |
| Complete stored sweep | 867.11 ms | 726.29 ms | 869.13 ms | 724.05 ms |
| Full evidence export | 1,027.18 ms | 869.53 ms | 957.28 ms | 819.00 ms |
| Whole server CPU | 0.235 s | 0.220 s | 0.220 s | 0.210 s |
| Whole server peak RSS | 17,798 KiB | 18,174 KiB | 18,236 KiB | 18,596 KiB |
| Retained native store | 539,402 B | 539,402 B | 539,402 B | 539,402 B |

The candidate won all eight stored pairs on each transport. It lost two HTTP and four stdio first-answer pairs. The largest first-answer losses were 19.38 ms on HTTP and 31.49 ms on stdio. Median peak RSS rose on both transports. The same independent first-answer oracle checked all 128 answers. All 32 whole exports and every paired store had identical content. All four configurations reopened 97 artifacts with the original bytes offline and passed 3,936 execution cases with all 1,008 executable bytes accounted for. This is a throughput improvement over Cuts Anything v44. The five-engine qualification remains the peer comparison for this fixture. Qualification records · [Peer comparison](aarch64-whole-qualification.md)

In a fresh 24-pair crossover on CPU 12, Borer v0.3.0 led the qualifying first-answer test at 13.31 ms median. The new Cuts Anything build took 31.78 ms through storing and rereading its first result. Borer won 23 of 24 pairs. Median peak child RSS was 49,398 KiB for Borer and 16,756 KiB for Cuts Anything. The shared discovery, result, and byte gate passed all 48 captures. Peer configuration · All peer trials · Qualification record · Raw first-answer evidence

## Apple Libm

Eight alternating pairs used the same fileset member, CPUs `20,22,24,26`, four general workers, and three sweep workers. Three independent HTTP MCP clients requested up to 20 candidates each per slice in both builds. All 59 results, 2,228 source instruction rows, and 22 unexplored ranges matched. The full graph, pseudocode, IR, and SSA exports had the same digest, including after the inputs were taken offline. The saved states include five complete functions, 54 partial functions, and 7,304 unexplored bytes. All Libm trials · Input and timing summary

| Median | v44 | Overlap |
|---|---:|---:|
| Launch through stored sweep | 460.6 ms | 376.7 ms |
| Sweep after discovery | 333.6 ms | 232.8 ms |
| Launch through full evidence export | 707.2 ms | 626.4 ms |
| Server CPU through export | 0.360 s | 0.350 s |
| Peak server RSS through export | 20,146 KiB | 20,542 KiB |
| Retained store with inputs offline | 4,071,189 B | 4,071,189 B |
| Warm pseudocode p95, 1 client | 3.91 ms | 3.88 ms |
| Warm pseudocode p95, 4 clients | 10.59 ms | 10.53 ms |
| Warm pseudocode p95, 8 clients | 27.67 ms | 28.61 ms |

All eight pairs stored sooner and exported sooner. Warm eight-client median p95 rose by 0.94 ms. The warm runs restarted both servers with inputs offline and checked every returned pseudocode line. Warm results covering 26,624 timed reads · [Libm semantic coverage and its limits](aarch64-vector-fp.md)

## BusyBox and sectionless PS5 ELF

Three alternating pairs on symbol-restored Debian ARMHF BusyBox used CPUs `20,22,24,26`, four general workers, and three HTTP sweep clients with 32 candidates per slice. The timer starts after import and ends when all slices and result inventory pages return. Every pair improved. Median server CPU and peak RSS rose. All BusyBox trials

| BusyBox median | v44 | Overlap |
|---|---:|---:|
| Discovery, durable sweep, and inventory | 21.10 s | 16.05 s |
| Server CPU | 11.80 s | 12.39 s |
| Server peak RSS | 39,568 KiB | 40,996 KiB |
| Retained store including snapshot | 727,299,460 B | 727,299,460 B |

All 4,221 BusyBox candidate rows matched, with 227 complete and 3,994 partial. The 4,998 unexplored ranges account for 628,722 bytes. A new server verified first graph and pseudocode pages for every candidate with the original input and snapshot offline. Those pages contained 52,587 verified original instruction rows per trial. Candidate rows

One untimed parity run per build on the original sectionless PS5 Brotli ELF returned 21 complete and 46 partial functions, with 18,121 bytes in 87 unexplored ranges. All 3,974 checked instruction rows matched the original input. All 67 saved graphs, pseudocode exports, IR, and SSA documents matched across the builds and reopened offline. PS5 parity and all candidate states

## Process interruption

The recovery replay delayed both pack syncs with strace and confirmed they were pending in distinct threads, with both pack paths still private. It sent SIGKILL to the owned server. The acknowledged batch remained byte-identical. Four clients across two new servers completed the 96 pending candidates, and both rebuilt pack hashes matched the staged files. A fresh server verified all 97 pinned graphs, pseudocode exports, IR and SSA documents with both input copies offline. System power-loss recovery remains untested. Recovery trace summary
