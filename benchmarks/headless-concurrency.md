# Concurrent headless HTTP MCP

On a 193-function x86-64 ELF, the final cuts release completed the four-client sweep in a median 6.85 s, compared with 7.91 s for the baseline. The one-client medians were 7.84 s and 7.83 s. Every run persisted the same artifact IDs and pseudocode, and a fresh server verified every result over HTTP.

| Server | Sweep clients | Sweep wall | Server wall | Server CPU | Peak RSS | Verify after restart |
|---|---:|---:|---:|---:|---:|---:|
| Baseline | 1 | 7.84 s | 7.91 s | 1.20 s | 12.46 MiB | 0.260 s |
| Final release | 1 | 7.83 s | 7.90 s | 1.13 s | 13.18 MiB | 0.252 s |
| Baseline | 4 | 7.91 s | 7.98 s | 1.21 s | 12.43 MiB | 0.239 s |
| Final release | 4 | 6.85 s | 6.91 s | 1.13 s | 13.46 MiB | 0.284 s |

Values are medians of three trials per condition. Sweep wall measures the interval from releasing the client barrier until every sweep client reports no pending work. Server wall, CPU and peak RSS come from GNU time for the server process, including startup, import, initial probe setup, the sweep and shutdown. The Python load generator runs outside those server resource totals. The replay time starts after HTTP initialization on the restarted server and includes page retrieval and local verification. Each store retained 17,990,563 logical bytes.

The final four-client trials completed in 6.70–7.04 s versus 7.74–8.14 s on the baseline. The final release received 15, 73, 57 slice calls across the three rounds, compared with 16, 16, 16 on the baseline. The common harness retries immediately while work remains pending. A pending count includes candidates claimed by another slice. The numeric data below retains the per-trial counts and timing samples.

## Concurrent interactive requests

A separate client warmed a graph and a pinned pseudocode artifact for the entry function before each sweep. It then called cached `analyze_function` and `read_decompilation` serially about every 20 ms while the sweep clients ran. The round-trip samples include local HTTP and JSON processing. Each percentile pools the three trials for that condition.

| Server | Sweep clients | Loaded pairs | Cached analyze p50 / p95 | Pinned read p50 / p95 |
|---|---:|---:|---:|---:|
| Baseline | 1 | 1,058 | 0.874 / 1.105 ms | 0.583 / 0.760 ms |
| Final release | 1 | 1,057 | 0.850 / 1.031 ms | 0.571 / 0.748 ms |
| Baseline | 4 | 1,068 | 0.877 / 1.079 ms | 0.585 / 0.758 ms |
| Final release | 4 | 923 | 0.834 / 1.079 ms | 0.580 / 0.753 ms |

With four sweep clients, median idle cached analysis took 0.429 ms on the baseline and 0.421 ms on the final release. Median idle pinned reads took 0.398 ms and 0.388 ms. Maximum loaded pinned-read latency was 26.53 ms on the baseline and 26.89 ms on the final release. These measurements cover one warmed function and one separate interactive client.

## Coverage and duplicate requests

The fixture uses a linked assembly ELF with one entry loop and 192 deterministic leaf functions. The leaves contain 64 integer additions each. LLVM 18 symbol and disassembly output provide the reference entries and instruction starts. Across 12 fresh stores, all 193 functions per trial completed with zero extra entries and zero unexplored executable bytes. A fresh server retrieved each pinned pseudocode result without import or analysis calls. Every trial matched all 12,673 expected instruction starts and passed a simple return or loop marker check. A normalized coverage digest over the artifact IDs, pseudocode digests, ranges and comparable progress matched across all trials. The sweep IDs are recorded separately because the builds use different sweep profiles. These checks cover discovery, boundaries, status and repeatability for the fixture.

In a separate smoke, six independent clients each issued the same cold `analyze_function` request for an ELF function with 1,500 additions. Afterward the same clients concurrently requested decompilation for that graph. On each build, all six responses in each burst returned the same artifact ID and initially reported `cached: false`, consistent with a shared in-flight result. A later request reported `cached: true`. After the server restarted, the harness read the pinned graph and pseudocode. The duplicate bursts establish API behavior in this fixture. The per-request durations are recorded in the smoke output.

## Replay

The test used an AMD Ryzen 9 9950X3D, WSL2 Linux 6.18.58.1, ext4 workspaces, Clang/LLVM 18.1.3 and a prebuilt Rust release server. Servers ran with `--jobs 4` pinned to logical CPUs 2, 4, 6 and 8 on distinct physical cores. Each round used fresh stores. Condition order reversed on even rounds. Every client opens and initializes its own persistent loopback connection. The server did not issue MCP session IDs in these runs. Each sweep request used a slice budget of 16. The baseline and final release executable hashes are in the timing data. The replay used the same request strategy on both builds, so the harness did not use the final release's `processed_this_call` field to back off.

The historical load generator's SHA-256 is `c34cb00f763af16217bff8960ef7824c95aaadea750b323ccd867f853ccf0baa`. The retained private data supports checking the reported timing and coverage figures. An exact rerun requires access to that separately archived generator and the recorded builds.

The trial-level timing and coverage records are held privately and are not included in the public source snapshot. The figures above are historical fixture results until a redistributable raw receipt and exact rerun are available.
