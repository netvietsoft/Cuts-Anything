# zword versus Borer: baseline at e2c7ac3

Baseline numbers for the [zword-versus-Borer gate](../../replay/borer-compare/README.md). zword `0.1.0` was built from commit `e2c7ac3` with `cargo build --release --locked --offline` (rustc 1.100.0) in an ext4 clone inside WSL. Borer is `0.3.0-dev`, the v0.3.0 Linux x86-64 release binary. Both hashes are in `manifest.json`.

The per-binary table, the ranked list of zword losses and wins, and the notes are in [`summary.md`](summary.md). The same data is in `summary.json`.

## Conditions

- AMD Ryzen 9 9950X3D, 32 logical CPUs, WSL2 Linux 6.18.58.1, Ubuntu 24.04, stores and caches on local ext4.
- Every timed process pinned to logical CPU 12 with `taskset`; inputs read once before timing.
- zword discovery ran with the largest limits the build accepts: 20,000 candidates, 250,000 instruction decodes, 64 MiB gap scan. One zword worker, 32 candidates per `sweep-run` process.
- Other work ran on the Windows side of the host for the whole session (Rust builds and tests). `host-load.csv` holds the Windows CPU load sampled about every 15 seconds; it averaged 39 to 99 percent per ten-minute window. That load is invisible to the WSL load average stored in each result.
- Because of that, metric 1 was run twice on one CPU (`raw/m1-sweep` under the heaviest load, `raw/m1-sweep-repeat` about 45 minutes later). The summary uses each tool's fastest complete run and lists both. Between the two runs zword's wall time changed by up to 4.9 times and Borer's by up to 2.3 times, so treat metric 1 wall times as accurate to a factor of about two at best. Metrics 2 and 3 alternate the tools within each round and report medians.
- `raw/m1-sweep-8w` is a single run with eight CPUs for both tools and eight concurrent zword `sweep-run` loops.

## Files

| Path | Content |
| --- | --- |
| `manifest.json` | corpus origin, size and SHA-256; tool hashes; host and settings |
| `targets.json` | per binary: both tools' function counts and overlap, the 200-address sample (seed 20261119), the fixed function, named function and string |
| `summary.json`, `summary.md` | folded results, winner per row, ranked losses, unmeasured items |
| `raw/m1-sweep*/` | whole-binary sweep runs per binary and tool |
| `raw/inventory/` | function entries of both tools per binary |
| `raw/m2-first/`, `raw/m3-warm/` | every trial of the first-answer and warm-read metrics |
| `raw/m4-quality/` | per-function quality measures and, in `*.texts.json.gz`, the full output of both tools for every sampled function (open-source inputs only; the proprietary inputs' texts are in the private archive, see `../RIGHTS-AUDIT.md`) |
| `raw/m5-replay/` | behaviour replay of the 97-function AArch64 fixture |
| `raw/m6-agent/` | the six agent tasks with commands, latencies and answers |
| `samples/<binary>/` | five matched side-by-side functions per binary (open-source inputs only; see `../RIGHTS-AUDIT.md`) |
| `gate.log`, `gate-extra.log`, `host-load.csv` | run logs and host CPU load |

## What was not measured

- Behaviour on the real corpus binaries. No independent oracle exists for them. Metric 5 covers the repository's 97-function AArch64 fixture only: zword passed 3,936 of 3,936 vectors and Borer 3,444 of 3,936, with 12 Borer routines rendered without their return value.
- Borer's byte and instruction evidence for that fixture. `validate_competitors.py` needs Kuna and REA captures next to Borer's and was not run.
- Find-by-string on the AArch64 Go ELF. No plain string was found among the sampled functions, so neither tool was exercised on that task there.
- Aggregate memory of concurrent zword processes in the eight-worker sweep. Only the largest single process is recorded.
- A quiet host. See the conditions above.
