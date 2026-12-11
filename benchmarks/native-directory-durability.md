# Checked directory sync for native sweep publication

On Unix, native sweep preparation checks the plan directory, its store ancestry, and the configured store root's immediate parent before returning. A live sweep runner checks the plan path before its first write request. When a new batch pins artifacts, the publisher checks the function address directories, checks the shared functions directory once before linking the batch, and checks its higher store ancestors on the first successful barrier for that runner. A cached pack gets its address-directory check before it can be pinned in a new result. [Plan, batch, and cache handling](../src/sweep.rs) · [Directory sync helpers](../src/store.rs) · [Linux file and directory sync](https://man7.org/linux/man-pages/man2/fsync.2.html)

The result batch file syncs before its link appears. The publisher checks the results directory afterward. A zero-work retry checks that directory before acknowledging visible rows, and a slice checks it again when a later scan observes new rows from a concurrent writer. Read-only progress reports the visible results. Legacy writable sweeps use the existing per-candidate records and checked barriers. [Result publication](../src/sweep_results.rs) · [Native sweep code](../src/sweep.rs)

The store parent is the boundary of the checked hierarchy. This check assumes the configured hierarchy above that parent is already durable. Input snapshots and native image-view metadata have separate persistence paths. [Store root check](../src/store.rs)

## Failure injection on ext4

The replay targeted five directory syncs in owned scratch MCP servers. Each injected error reached the caller, and a clean retry recovered the existing names and content.

| Injected checkpoint | Verified outcome |
|---|---|
| Plan ancestry during prepare | Retry acknowledged the already linked manifest and matched its inode and digest. |
| Shared functions directory before batch link | The candidate stayed pending. The linked graph and semantic packs were available for retry. |
| Cached function address directory on retry | The retry returned the sync error. A clean retry reused both packs and published the result. |
| Results directory after linking the final batch | All rows were visible, and the publisher returned the sync error. |
| Results directory on a zero-work retry | The fresh server surfaced the second error. A later clean request acknowledged zero processed, with the same four batches and 97 unique rows. |

Two independent corrupted-orphan tests produced explicit graph or semantic SHA-256 failure diagnostics. The intact recovery reopened all 97 graphs, pseudocode exports, IR, and SSA with both inputs offline. All 194 pack files matched the uninterrupted reference, and all 1,008 original executable bytes checked out. These injected failures exercised a live filesystem. Actual system power-loss recovery remains unverified. The fault report, raw sync traces, and replay instructions are retained privately.

## Qualified first answer against Borer

Twenty-four triplets rotated all six possible route orders on one Ryzen 9 9950X3D, logical CPU 12, under WSL2 and local ext4. All runs used fresh stdio MCP processes with warm OS caches. The shared gate checked the independently discovered ELF entry, its symbol and self-loop, and the four original bytes. The durable route also stored and reread its answer. Peer configuration · All peer trials · Shared gates · First-answer evidence

| Median | Cuts Anything preview | Borer v0.3.0 | Cuts Anything durable |
|---|---:|---:|---:|
| First correct answer | 6.46 ms | 13.10 ms | 37.03 ms |
| Descendant CPU | 6.31 ms | 12.89 ms | 13.82 ms |
| Peak child RSS | 15,224 KiB | 49,428 KiB | 16,768 KiB |
| Retained native store | 0 B | 0 B | 23,911 B |
| Qualified trials | 24/24 | 24/24 | 24/24 |

Cuts Anything preview led all 24 triplets. Borer led the durable route in all 24. This compares the first-answer gate on one ELF. Pair deltas · [Five-engine whole-image qualification](aarch64-whole-qualification.md)

## Native ELF crossover

The baseline was the per-candidate sync overlap release. The candidate adds checked directory syncs. Both builds used CPU 12 with one server and sweep worker. Four build and transport configurations rotated across 24 first-answer pairs and eight whole-analysis pairs per transport. The first-answer timer ends after the durable result and its original bytes have been read. Whole storage ends after the last acknowledged slice. ELF configuration · All 128 ELF timings · Paired phase statistics

| Median | Prior HTTP | Checked HTTP | Prior stdio | Checked stdio |
|---|---:|---:|---:|---:|
| First correct durable answer | 34.73 ms | 39.17 ms | 32.61 ms | 36.30 ms |
| Complete stored sweep | 750.48 ms | 755.13 ms | 808.62 ms | 775.77 ms |
| Full evidence export | 898.68 ms | 907.18 ms | 895.45 ms | 860.15 ms |
| Whole server CPU | 0.240 s | 0.240 s | 0.220 s | 0.220 s |
| Whole server peak RSS | 17,650 KiB | 18,012 KiB | 18,264 KiB | 18,582 KiB |
| Retained native store | 539,402 B | 539,402 B | 539,402 B | 539,402 B |

The checked build lost 19 of 24 HTTP first-answer pairs and 22 of 24 stdio first-answer pairs. It won four of eight HTTP stored pairs and six of eight stdio stored pairs. The two builds produced identical stores for all 64 paired runs. All 128 first answers and 32 whole exports matched. The four offline whole proofs passed 3,936 behavior cases apiece and preserved all 1,008 executable bytes. The raw record retains one negative GNU time process duration alongside the independent monotonic timings. Shared Rust gates and store proofs

## Apple Libm

Eight alternating pairs used CPUs `20,22,24,26`, four general workers, and three independent HTTP sweep clients requesting up to 20 candidates per slice. Both builds preserved all 59 candidate results, comprising five complete and 54 partial. All 2,228 instruction rows, including partial and opaque rows, matched the original file offsets. The same 22 unexplored ranges account for 7,304 bytes. The complete saved export and offline reopen matched by digest. All Libm trials · Timing summary and original geometry

| Median | Prior | Checked |
|---|---:|---:|
| Launch through stored sweep | 389.43 ms | 391.59 ms |
| Sweep after discovery | 259.09 ms | 256.42 ms |
| Launch through full evidence export | 658.93 ms | 660.09 ms |
| Server CPU through export | 0.365 s | 0.380 s |
| Peak server RSS through export | 20,118 KiB | 20,498 KiB |
| Retained store with inputs offline | 4,071,189 B | 4,071,189 B |
| Warm pseudocode p95, 1 client | 3.81 ms | 3.97 ms |
| Warm pseudocode p95, 4 clients | 10.95 ms | 11.35 ms |
| Warm pseudocode p95, 8 clients | 29.66 ms | 29.25 ms |

The checked build stored sooner in five of eight pairs, with a higher median across all runs. The warm replay checked every returned pseudocode line with its input snapshots offline. Warm results covering 26,624 timed reads

## ARMHF BusyBox and the PS5 codec ELF

Three alternating BusyBox pairs used the same host, CPUs `20,22,24,26`, and three HTTP clients with a slice limit of 32. Median discovery, storage, and inventory time was 17.67 s for the prior build and 16.80 s for the checked build, with two of three wins for checked sync. The third pair took 44.57 and 37.97 seconds respectively. This spread limits what the paired times establish about the cost of the barriers. Server CPU medians were 12.98 and 12.67 s. Peak RSS rose from 39,368 to 41,180 KiB. Every BusyBox trial and range

All 4,221 BusyBox rows matched, with 227 complete, 3,994 partial, and 4,998 unexplored ranges. Each fresh server verified first graph and pseudocode pages for all candidates with the source and snapshot offline. Those checks included 52,587 original instruction rows per trial. Retained analysis including the input snapshot occupied 727,299,460 bytes on each run. Candidate rows matching both builds

The untimed PS5 Brotli ELF parity checks matched 3,974 original instruction rows and all 67 saved graphs, pseudocode, IR and SSA documents after both input copies went offline. Each build reported 21 complete, 46 partial, and 18,121 unexplored bytes across 87 ranges. PS5 parity and per-candidate results
