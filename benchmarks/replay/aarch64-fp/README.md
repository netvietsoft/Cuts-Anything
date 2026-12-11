# Replay the Apple Libm scalar FP comparison

Use Linux or WSL2 with Python 3.11 or newer, GNU time, taskset, and an ext4 work directory. The macOS member acquisition and reference expansion steps are retained in a private real-firmware replay record. Set `LIBM_COLLECTION` to the expanded reference Mach-O. Its digest is pinned in the driver and in the input report.

Set `CUTS_V40_MCP` to the baseline release executable. Set `CUTS_V41_MCP` and `CUTS_V41_CLI` to the v41 release executables. The pair report records the measured MCP hashes. Both builds are required for comparison. Build the v41 CLI and server with `cargo build --locked --release --bin cuts --bin cuts-mcp`.

```sh
export PYTHONDONTWRITEBYTECODE=1
REPLAY="$PWD/benchmarks/replay/aarch64-fp"
WORK="$(mktemp -d /tmp/cuts-aarch64-fp.XXXXXX)"
CPUS=20,22,24,26

python3 "$REPLAY/libm_pair.py" "$WORK/pair" \
  --image "$LIBM_COLLECTION" --baseline "$CUTS_V40_MCP" \
  --current "$CUTS_V41_MCP" --cpu "$CPUS"

python3 "$REPLAY/warm_libm.py" "$WORK/warm" --pair "$WORK/pair" \
  --baseline "$CUTS_V40_MCP" --current "$CUTS_V41_MCP" --cpu "$CPUS"

python3 "$REPLAY/resume_libm.py" "$WORK/resume" --pair "$WORK/pair" \
  --image "$LIBM_COLLECTION" --baseline "$CUTS_V40_MCP" \
  --current "$CUTS_V41_MCP" --cpu "$CPUS"
```

Choose four logical CPUs available on the host. The pair driver alternates build order, checks each captured source byte range against the parent, and reopens every result after moving the original imported copy and both snapshots out of the active input paths. The warm replay uses those saved stores. All original files and offline snapshots remain in the work directory or at their original location.

Use QEMU user mode and LLVM 18 for the behavior replay. The script builds its own synthetic signaling-compare fixture and compares machine code recovered from saved IR with bytes from the pinned capture. Use `--clang`, `--lld`, and `--objdump` to supply the LLVM tools by absolute path if needed.

```sh
python3 "$REPLAY/verify.py" "$WORK/pair/current-artifacts.json" "$WORK/behavior" \
  --engine "$CUTS_V41_CLI" --qemu qemu-aarch64 > "$WORK/behavior.txt"
```

The benchmark reports retain per-candidate pins and instruction checks. The full Mach-O and exported analysis stay in the local work area. The historical measurements are withheld; see [evidence status](../../evidence-status.md) before using them in a public comparison.

To replay the same-build scheduling comparison on v41, use the same CPU set and a fresh ext4 output path. The driver verifies the full offline artifacts separately from the timed pairs.

```sh
python3 "$REPLAY/sweep_scheduling.py" "$WORK/scheduling" \
  --image "$LIBM_COLLECTION" --engine "$CUTS_V41_MCP" --cpu "$CPUS"
```
