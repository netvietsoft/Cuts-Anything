# Replay AArch64 floating-point rounding and fixed-point conversions

Use Linux or WSL2 with local ext4, Python 3.11 or newer, GNU time, taskset, LLVM 18, and AArch64 QEMU user mode. Follow the earlier [Libm replay](../aarch64-fp/README.md) to locate the verified Apple Mach-O. Set `LIBM_COLLECTION` to that file and select four available logical CPUs.

Set `CUTS_V41_MCP` to the pinned earlier release. Set `CUTS_V42_MCP` and `CUTS_V42_CLI` to the two current release executables. The measured MCP hashes are in the paired report.

```sh
export PYTHONDONTWRITEBYTECODE=1
WORK="$(mktemp -d /tmp/cuts-aarch64-rounding.XXXXXX)"
PAIR="$PWD/benchmarks/replay/aarch64-fp"
ORACLE="$PWD/benchmarks/replay/aarch64-fp-rounding/verify.py"
CPUS=20,22,24,26

python3 "$PAIR/libm_pair.py" "$WORK/pair" --rounds 6 \
  --image "$LIBM_COLLECTION" --baseline "$CUTS_V41_MCP" \
  --current "$CUTS_V42_MCP" --cpu "$CPUS"

python3 "$PAIR/resume_libm.py" "$WORK/resume" --pair "$WORK/pair" \
  --image "$LIBM_COLLECTION" --baseline "$CUTS_V41_MCP" \
  --current "$CUTS_V42_MCP" --cpu "$CPUS"

python3 "$PAIR/warm_libm.py" "$WORK/warm" --pair "$WORK/pair" \
  --baseline "$CUTS_V41_MCP" --current "$CUTS_V42_MCP" --cpu "$CPUS"

python3 "$ORACLE" "$WORK/pair/current-artifacts.json" "$WORK/behavior" \
  --engine "$CUTS_V42_CLI" --qemu qemu-aarch64
```

The verifier writes its instruction and behavior summary to `$WORK/behavior/summary.json`. The firmware bytes, complete output captures, generated assembly, and replay executables stay in the work area. [Measured results](../../aarch64-fp-rounding.md)

The peer import checks used the same expanded parent. Set `KUNA_BIN` and `GHIDRA_INSTALL_DIR` to the releases in the report and use Ghidra's supported JDK. The report also preserves the REA and Borer MCP call sequences. Peer acceptance and tool identities

```sh
"$KUNA_BIN" functions "$LIBM_COLLECTION" --jobs 1 --json \
  --option kernelcache com.apple.kec.Libm > "$WORK/kuna-libm.json"

mkdir "$WORK/ghidra"
"$GHIDRA_INSTALL_DIR/support/analyzeHeadless" "$WORK/ghidra" libm \
  -import "$LIBM_COLLECTION" -noanalysis -scriptPath "$(dirname "$ORACLE")" \
  -postScript LibmImportInfo.java
```
