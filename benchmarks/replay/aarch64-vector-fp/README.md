# Replay AArch64 vector floating-point and scalar extrema

Use Python 3.11 or newer, LLVM 18, and AArch64 QEMU user mode on Linux or WSL2. Set `APPLE_FILESET` to the expanded Mach-O with the published digest. Set `V43_MCP` and `V44_MCP` to the two release servers and `V44_CLI` to the v44 CLI. Run from the repository root using a local ext4 output directory. Adapt the CPU affinity to the host.

```sh
export PYTHONDONTWRITEBYTECODE=1
WORK="$(mktemp -d /tmp/cuts-libm-vector-fp.XXXXXX)"
FP=benchmarks/replay/aarch64-fp
python3 "$FP/libm_pair.py" "$WORK/pair" --image "$APPLE_FILESET" \
  --baseline "$V43_MCP" --current "$V44_MCP" --rounds 8 --cpu 20,22,24,26
python3 benchmarks/replay/aarch64-arithmetic/coverage_delta.py \
  "$WORK/pair" "$WORK/coverage-delta.json" --baseline-ir 30 --upgraded-rows 16
taskset -c 12 python3 benchmarks/replay/aarch64-vector-fp/verify.py \
  "$WORK/pair/current-artifacts.json" "$WORK/behavior" --engine "$V44_CLI" \
  --image "$APPLE_FILESET" --coverage-delta "$WORK/coverage-delta.json"
python3 "$FP/resume_libm.py" "$WORK/resume" --pair "$WORK/pair" --image "$APPLE_FILESET" \
  --baseline "$V43_MCP" --current "$V44_MCP" --cpu 20,22,24,26
python3 "$FP/warm_libm.py" "$WORK/warm" --pair "$WORK/pair" \
  --baseline "$V43_MCP" --current "$V44_MCP" --cpu 20,22,24,26
python3 "$FP/sweep_scheduling.py" "$WORK/scheduling" --image "$APPLE_FILESET" \
  --engine "$V44_MCP" --rounds 8 --cpu 20,22,24,26
```

The verifier reconstructs operands from each saved effect, checks its SSA inputs and outputs, and reassembles the matched instruction words with LLVM. A rational arithmetic model compares the destination register, sticky FPSR, FPCR, and NZCV against QEMU. It exercises signed zeros, NaNs, denormal modes, distinct rounding modes, and overlapping operands. QEMU runs with FPCR.AH and scalar merging disabled. The historical result page is withheld; see [evidence status](../../evidence-status.md).
