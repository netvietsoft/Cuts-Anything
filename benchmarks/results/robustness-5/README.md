# Robustness sweep 5: `int8` `10682c5` over the robustness-4 corpus

The same 825 inputs as `../robustness-4` (786 real, hostile and object inputs plus 39 IPSW-derived ones), swept with the batch 9 integration build. The Rust source of `10682c5` is that of `3fda580`: every batch 9 engine change is in, and the Windows handler reader by kind is switched off (profile v92 not applied).

## Conditions

| | |
|---|---|
| Date | 2026-11-25, 01:59:52 to 02:16:36 (+07), 16 min 44 s |
| Build | `git archive 10682c5`, `ZWORD_BUILD_COMMIT=10682c5 cargo build --release --locked --offline`, WSL2 Ubuntu 24.04, plain release profile |
| Run | `benchmarks/robustness/run_sweep.py --cpus 20-27 --wall-s 1200 --rss-gib 4 --mcp-subset 60`, one job per CPU; corpus `~/zword-bench/work/rob4/corpus` (the robustness-4 manifest, unchanged) |
| Host | AMD Ryzen 9 9950X3D; 1-minute load 2.8 at the start, 3.1 at the end; two other tracks were building on CPUs 0-19 |
| Files | `results.jsonl.gz` (one record per input), `comparison-robustness-4.md` (`compare_runs.py` against `../robustness-4/results.json`) |

## Result

| Outcome | robustness-4 (`bbf46c8`) | this run |
|---|---:|---:|
| complete | 1 | 1 |
| partial | 616 | 619 |
| partial_budget | 5 | 2 |
| unsupported | 166 | 167 |
| failed_explicit | 37 | 36 |
| crash, panic, OOM, timeout, unbounded or bad output, silent failure, runner error | 0 | **0** |

Four inputs changed outcome, none for the worse: three large binaries that used to stop at the time budget now finish as partial (Firefox and Mullvad PE files of 180 and 233 MB, a 164 MB Rust ELF), and the IPSW itself is reported as an unsupported container with instructions instead of an explicit failure.

## Cost against robustness-4

| | robustness-4 | this run |
|---|---:|---:|
| CPU seconds, all inputs | 8,390 | 5,845 (-30%) |
| Wall seconds summed over inputs | 13,087 | 7,534 |
| Median CPU ratio over the 232 inputs that took more than 1 s | | 0.59 |
| Largest peak RSS | 519 MiB | 575 MiB (the same 314 MB PE) |
| Inputs whose peak RSS rose more than 10% | | 591 of 825 |
| Inputs whose peak RSS fell more than 10% | | 7 |
| Median peak RSS ratio | | 1.13 |

**The memory rows are a loss.** Most inputs are small, and for them the process floor rose by about 2 MiB (an unsupported wasm file: 13 MiB): the executable grew from 24.1 to 28.7 MB between `a95527c` and `e2ba425` and more of it is resident (`../memory-batch9/NOTES.md`, step 4, item 1). The two largest PE inputs also rose, 519 to 575 MiB and 432 to 469 MiB: inputs over 8 MiB do not use the paged sweep input of batch 9. Neither is fixed.

## Not covered

- The MCP route's per-file outcome is not summarised here (the runner stores it inside each record's `steps`).
- The run was not repeated; timings are from a host with other work on other CPUs.
- The sweep has to be rerun on the final candidate, after profile v92 is decided.
