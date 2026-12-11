# Reusing graph sync workers across a native sweep slice

The retained native sweep starts a scoped helper for each fresh candidate to overlap the graph file sync with semantic staging. This experiment reused one helper and two bounded queues for a multi-candidate slice. A one-candidate slice followed the retained path. Fresh pack pairs waited for both file syncs before publication. The engine keeps the per-candidate helper because the reusable worker increased median stored wall time on all three workloads. [Experiment patch and replay](replay/native-slice-sync/README.md). This local comparison does not qualify a public peer rank; see [evidence status](evidence-status.md).

All trials ran on a Ryzen 9 9950X3D under WSL2, Linux 6.18.58.1, and local ext4. Each cold trial used a fresh MCP server and store with warm OS page caches. The ELF used CPU 12 and one general and sweep worker. Libm and BusyBox used CPUs `20,22,24,26`, four general workers, and three independent HTTP sweep clients. Both builds used the same inputs and IR v31. ELF configuration · Libm geometry and summary

| Median through stored analysis | Per candidate | Per slice | Per-slice losses |
|---|---:|---:|---:|
| Qualified AArch64 ELF, HTTP | 730.15 ms | 751.33 ms | 8 of 12 |
| Qualified AArch64 ELF, stdio | 726.96 ms | 741.64 ms | 7 of 12 |
| Apple Libm, HTTP | 368.23 ms | 391.71 ms | 5 of 8 |
| ARMHF BusyBox, HTTP, including discovery and inventory | 16.645 s | 16.779 s | 3 of 4 |

Each build used claim limits of 20 on Libm and 32 on BusyBox. Both ELF transports used an initial one-candidate slice followed by three slices of 32. Stdio whole-sweep losses clustered in rounds 1–7. One GNU time wall reading was negative. The raw record retains it, and the independently measured monotonic workflow timings remain available for that trial. The replay now also records monotonic time through process exit. All 144 ELF runs · ELF losses and resource distributions · Libm trials · BusyBox trials

## First answer, retrieval, and resources

The one-candidate first-answer path was the same in both builds. In 24 pairs per transport, HTTP median first-answer time moved from 34.11 to 33.25 ms with eight losses. Stdio moved from 31.38 to 31.91 ms with 14 losses. All 144 first answers across the first-answer and whole-analysis runs passed the local gate. The historical Borer comparison is withheld pending a matched, redistributable receipt and cannot establish a public lead.

| Median server resource use | Per-candidate CPU | Per-slice CPU | Per-candidate peak RSS | Per-slice peak RSS |
|---|---:|---:|---:|---:|
| AArch64 ELF, HTTP, whole export | 0.235 s | 0.240 s | 18,424 KiB | 18,166 KiB |
| AArch64 ELF, stdio, whole export | 0.230 s | 0.220 s | 18,944 KiB | 18,904 KiB |
| Apple Libm, whole export | 0.370 s | 0.360 s | 20,714 KiB | 20,684 KiB |
| BusyBox, through result inventory | 12.655 s | 12.430 s | 40,810 KiB | 39,262 KiB |

On Libm, median warm p95 moved from 3.92 to 3.73 ms with one client, 11.43 to 11.10 ms with four, and 29.76 to 29.25 ms with eight. Warm reads use the same retrieval code in both builds. The client checked every returned pseudocode line after taking the inputs offline. All warm trials covering 26,624 timed reads

## Coverage and interruption

All 48 ELF whole exports matched. All 72 paired ELF stores matched byte for byte, including the pairs where the input snapshots had already been moved offline from both stores. All four configurations reopened the complete 97-function ELF and passed 3,936 execution cases, with all 1,008 executable bytes accounted for. Retained native disk was 539,402 bytes before taking the snapshot offline. Shared Rust gates and store tree comparisons

All 59 Libm results, including 54 partial results and 22 unexplored ranges, matched across builds and after restart. All 4,221 BusyBox rows and their offline first graph and pseudocode pages matched. BusyBox retained 3,994 partial results and 4,998 unexplored ranges. Each BusyBox trial checked 52,587 original instruction rows from those pages. Libm retained 4,071,189 bytes with input snapshots offline. BusyBox retained 727,299,460 bytes including the input snapshot. Libm trial states · BusyBox result rows

A traced 32-candidate run identified one graph sync thread and a distinct semantic staging thread. In a separate run, the verifier confirmed all 32 claims were held then killed the server with both first-row syncs pending. The existing batch stayed byte-identical. Two replacement servers with four clients resumed the 96 pending candidates and reopened all 97 graphs, pseudocode artifacts, IR and SSA documents with the inputs offline. The rebuilt packs matched the staged pack hashes. Thread trace summary · Recovery proof

## Unix metadata durability

The subsequent native publisher adds checked directory barriers and tests five sync failures. Its public qualification still requires the exact package and interruption receipts described in [evidence status](evidence-status.md).

The source audit found that native packs sync the two files and the function address directory before reporting a newly published pair. The write path lacks a checked barrier for newly created ancestor directory entries, and the sweep manifest uses a best-effort directory sync. A retry can observe a linked result batch after its directory sync failed. The interruption results establish process recovery. System power-loss recovery remains unverified. [Pack publication](../src/store.rs) · [Sweep publication and retry](../src/sweep.rs) · [Batch link and directory sync](../src/sweep_results.rs)
