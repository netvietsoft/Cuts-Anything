# Real-library agent peer gate

This gate compares stock MCP servers through the same Windows Codex CLI configuration. The public inputs are installed Ubuntu 24.04 x86-64 libraries. Each timed turn receives the file path and preferred export address, starts a fresh server and ext4 state, and uses the same structured-answer schema across peers. The runner gives the agent the verified export address and never supplies the expected values, instruction offsets, or bytes.

| Task | Ubuntu package | Export | Qualification |
| --- | --- | --- | --- |
| zlib | zlib1g 1:1.3.dfsg-3.1ubuntu2.3 | compressBound | Three shifts, a fixed bias, four return values, and two original instruction citations |
| lz4 | liblz4-1 1.9.4-1build1.1 | LZ4_compressBound | Largest accepted input, fixed bias, six boundary or arithmetic returns, and three original instruction citations |

The local scorer pins both binary SHA-256 digests. GNU objdump independently locates the named export and decodes the cited instructions. An ELF program-header reader verifies each instruction span in the original executable mapping. The gate also executes the two pinned, integer-only library exports on the scored inputs and extra probes around their arithmetic boundaries. Model output qualifies only when behavior and both address and bytes of every citation match that oracle, each citation appears in a successful MCP reply, and the model uses only the subject server.

## Replay

Run from Windows with Python 3.10 or newer, Ubuntu-24.04 WSL and GNU objdump. Supply absolute Linux paths to the two MCP executables. Omit the live flag for offline witness and native tool preflights.

```powershell
python -B benchmarks/replay/real-agent-peer/bench.py --task zlib --cuts-mcp $CutsWsl --borer $BorerWsl --output $NewReceiptDirectory
```

For a live trial add `--live --model gpt-6.2-sol --effort low --pairs 2`. Add the lz4 task by repeating the task flag. With both tasks selected, each pair runs one turn per engine per task. The runner alternates arm order, uses independent client processes and fresh server state, and preserves the prompt, schema, tool catalogs, native preflight receipts, all raw turn events, final responses, and unqualified trials. The existing Codex CLI settings apply to both arms. Public source bytes are exposed only through the configured analysis tools.

The primary clock runs from local client launch to the completed-turn event. The secondary clock runs through process exit. Live MCP event timings include client and transport overhead. Native preflight timings are client-observed RPC intervals from a separate offline run. Token receipts preserve provider input, cached input, uncached input and output separately. OS page caches and provider caches remain active. Pair speed rankings require both peers to qualify every trial in the cohort.

## December 1, 2026 pilot and candidate plan

The baseline zlib pilot ran two order-balanced pairs with `gpt-6.2-sol`, low reasoning effort, and Codex CLI 0.171.0-alpha.13. Every answer qualified.

| Pair | Cuts Anything turn through completion | Borer turn through completion | Order |
| --- | ---: | ---: | --- |
| 1 | 55.443 s | 29.249 s | Cuts Anything, Borer |
| 2 | 35.678 s | 45.887 s | Borer, Cuts Anything |
| Median | 45.560 s | 37.568 s | |

Baseline Cuts Anything needed two serial MCP calls to cover the instruction witnesses. In both Borer trials, the decompilation and disassembly calls overlapped after binary loading. Median times through process exit were 46.766 s and 38.886 s. Median total input, cached input, uncached input, and output tokens were 144,389.5, 112,000, 32,389.5, and 397.5 for Cuts Anything and 150,206, 123,840, 26,366, and 393 for Borer. Two pairs are a pilot. The raw result receipt SHA-256 is `576d036771b276369b5baae4ddee575585a2211067b27fdaa59f479b5b9cc1f1`.

The candidate's offline zlib preflight supplied both witnesses in one 2,114-byte reply. The baseline used two calls and 3,646 bytes. Stock Borer used three calls and 4,329 bytes. The candidate's compact tool catalog retained 21 tools and fell from 51,500 to 42,720 response bytes. Stock Borer exposed 34 tools in 23,047 bytes. Native catalog and reply sizes are transport measurements.

The separate candidate cohort was fixed at four order-balanced pairs per task, 16 total provider turns, the same model and reasoning effort, and 120 seconds per trial for both arms. Its optimized Cuts Anything executable SHA-256 is `0de3df525b5dfb1f2aefb1957c2b2ab6f599d6a134018d1812b949600a2b1360`. Stock Borer SHA-256 is `7c160f4d5dc067855576567774b328539315986dd8aab5950176d8974c20cf6a`. The candidate speed claim requires all eight answers for that task to qualify, a lower median launch-to-completion time, and at least three paired wins. The pilot and candidate results are separate cohorts.

## Qualified candidate crossover

Every one of the 16 answers qualified against the executed behavior and original-byte oracle. Cuts Anything won all four matched pairs for each task and met the preregistered speed gate on both.

| Task | Cuts Anything median through turn | Borer median through turn | Cuts Anything median through exit | Borer median through exit | Paired wins |
| --- | ---: | ---: | ---: | ---: | ---: |
| zlib | 24.725 s | 32.723 s | 25.806 s | 33.806 s | 4/4 |
| lz4 | 21.936 s | 45.473 s | 22.969 s | 46.506 s | 4/4 |

| Task and pair | Cuts Anything turn | Borer turn |
| --- | ---: | ---: |
| zlib 1 | 34.831 s | 54.583 s |
| zlib 2 | 23.871 s | 36.570 s |
| zlib 3 | 17.835 s | 19.716 s |
| zlib 4 | 25.579 s | 28.876 s |
| lz4 1 | 26.546 s | 45.603 s |
| lz4 2 | 20.075 s | 45.343 s |
| lz4 3 | 17.452 s | 49.540 s |
| lz4 4 | 23.796 s | 43.014 s |

All eight Cuts Anything turns chose one decompile call with the bounded instruction listing. Borer's median was four calls on both tasks. Overlapping client-observed calls count as one MCP group here. Borer used groups 3, 2, 3 and 2 on zlib, and 3, 5, 3 and 3 on lz4. Each Cuts Anything turn had one group. Median summed MCP call durations were 34.589 ms for Cuts Anything and 108.079 ms for Borer on zlib, and 27.735 ms and 61.701 ms on lz4. These are client event intervals and can overlap.

| Task and engine | Median total input | Median cached input | Median uncached input | Median output |
| --- | ---: | ---: | ---: | ---: |
| zlib Cuts Anything | 81,149 | 67,840 | 13,309 | 284 |
| zlib Borer | 154,267.5 | 133,376 | 23,835.5 | 455 |
| lz4 Cuts Anything | 81,647 | 60,224 | 21,426.5 | 274 |
| lz4 Borer | 183,762.5 | 149,120 | 31,715 | 450.5 |

Each token column is a separate median. The conclusion applies to these two known-export, cold-server agent tasks with the recorded client and model. The historical real private game DLL agent comparison remains a separate benchmark.

The completed candidate receipt directory is `../real-agent-peer-candidate-live` from the local integration worktree. The SHA-256 of `results.json` is `f340128da8b79c4d530e06b76f0e251015d3c5a6fab429a6dc002c5dbbb0abe5`, and the SHA-256 of `config.json` is `1161d066429d7961f5e7086845cb27609df0aae1f72d7119c27e2a0fda180003`. The original input and executable SHA-256 digests were unchanged after the run. Raw-event inspection confirmed that every explicit file path was the pinned public input assigned to the task.
