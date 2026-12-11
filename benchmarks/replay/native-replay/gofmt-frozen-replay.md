# macOS gofmt frozen behavior replay

The archived batch 4 replay had Borer ahead by two functions in both samples. The same sampled addresses and vectors were rerun with both Cuts Anything builds and Borer under the candidate-era replay harness. Cuts Anything `42ae004` passed more functions in both samples.

| Seed | Sampled | Original completed on at least one vector | Cuts Anything `9eb9aa2` | Cuts Anything `42ae004` | Borer `0.3.0-dev` |
| --- | ---: | ---: | ---: | ---: | ---: |
| 20261119 | 100 | 79 | 48 | 71 | 50 |
| 20261120 | 100 | 81 | 53 | 70 | 55 |

The original outcomes, replayable vectors, and Borer results were identical between the two build runs for each seed. There were 41 new passing rows and one lost pass across the two samples. The results cover the sampled functions and tested vectors under the harness's deterministic call and memory model.

The archived harness's Cuts Anything adapter recognized only anonymous `sub_<hex>` definitions and rejected every named definition in an attempted run with the newer engine. As a control, the newer harness reproduced the older build's 48 and 53 passes and Borer's 50 and 55. The two Cuts Anything versions were measured with one common harness, on separate logical processors for the replay. No decompiler latency is inferred from replay time.

## Remaining discrepancies

Four of the five candidate rows that Borer passed stopped when the replay adapter could not infer a simulated secondary Go return value from the text's call arguments. This includes `strconv.Unquote` at `0x1000987a0` and `go/token.(*FileSet).PositionFor` at `0x1000bd870`. The single previously passing row lost at `0x1000cfe40` stops when the new text explicitly names the second result of `runtime.gorecover`. The call recorder supplies only the first result directly. This failure establishes a missing simulation for that outcome.

The remaining Borer-only pass is `internal/runtime/sys.DITEnabled.abi0` at `0x1000025f0`. Cuts Anything reports the original `MRS X0, DIT` as opaque. The independent QEMU witness ran the exact four original instruction words with DIT zero and one. It observed the corresponding byte at entry `SP+8` in both states, with the stack pointer and surrounding bytes preserved. This is an unresolved instruction-model gap. Borer's rendering treats the instruction as inline assembly commentary in this sample. [Arm DIT register](https://developer.arm.com/documentation/ddi0601/2022-12/AArch64-Registers/DIT--Data-Independent-Timing)

The v65 follow-up recovered this instruction and verified both states with the emitted helper. [DIT follow-up](../aarch64-dit/README.md)

A targeted four-tool check on the same binary found two exact no-effect controls. `runtime.traceLockInit` at `0x100069240` and `runtime.mapinitnoop` at `0x10007b740` each consist of one `RET`. They agreed in Cuts Anything, Borer, RE Argo, and archived stock Ghidra. The checked nontrivial examples still lacked a shared behavior pass. For example, RE Argo omitted the receiver in `go/parser.decNestLev` and `runtime.(*wbBuf).reset`.

## Replay pins and conditions

- Original Mach-O SHA-256 `c12f60a5053c83f508a0de9380f65fee05b114c6c1e23a7f63a39a14b557b10b`.
- Cuts Anything baseline MCP SHA-256 `b1e83b44a658bf4b02ec0252f181c5f52f2a9e393c4a35c3e59aadf1bb261bcf`.
- Cuts Anything candidate MCP SHA-256 `4cff82d100e542cdc29b1a19492c712602318b485749772238869252efb492d9`.
- Borer MCP SHA-256 `7c160f4d5dc067855576567774b328539315986dd8aab5950176d8974c20cf6a`.
- Run `replay.py --sample 100` from `32974da` once per build and seed with fresh work and store paths. Populate each output's `manifest.json` and `raw/inventory/macho-arm64-gofmt.json.gz` from batch 4 to freeze the eligible set. Set `BENCH_ONLY=macho-arm64-gofmt`. Provide a `raw/m1-sweep/macho-arm64-gofmt.cuts.json` pointing at the new store. The builds ran on CPUs 24 and 30 on the same Ryzen 9 9950X3D host under WSL2. QEMU AArch64 ran the original and compiled C-like output under the same vector harness.
- Run `python3 compare_frozen_samples.py BASELINE_JSON CANDIDATE_JSON` on each seed. It checks ordered addresses, original result controls, and the fixed peer before writing the row-level delta.
