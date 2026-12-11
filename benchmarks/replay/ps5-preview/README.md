# Replay the selected PS5 function benchmark

Use Linux or WSL2, Python 3.11 or newer, local ext4, and the two Rust MCP releases recorded in the [benchmark report](../../ps5-native-preview.md). The original local PS5 ELF is required and remains outside the repository. The script checks its SHA-256 and independently verifies its function geometry before launching tools.

Set `PS5_BROTLI_ELF`, `CUTS_MCP`, `PREVIOUS_CUTS_MCP`, `CUTS_BENCH`, `BORER_BIN`, `KUNA_BIN`, `GHIDRA_HEADLESS`, and `GHIDRA_JAVA_HOME` to the respective input or executable paths. Use the release identity in the configuration and the JDK release recorded for Ghidra. Choose available logical CPUs.

```sh
export PYTHONDONTWRITEBYTECODE=1
REPLAY="$PWD/benchmarks/replay/ps5-preview"
WORK="$(mktemp -d /tmp/cuts-ps5-function-preview.XXXXXX)"

unshare -n python3 "$REPLAY/compare.py" "$WORK/peer-trials" \
  --input "$PS5_BROTLI_ELF" --cuts "$CUTS_MCP" --bench "$CUTS_BENCH" \
  --borer "$BORER_BIN" --kuna "$KUNA_BIN" --cpu 12 --rounds 24 \
  --ghidra "$GHIDRA_HEADLESS" --java-home "$GHIDRA_JAVA_HOME" --ghidra-rounds 3

python3 "$REPLAY/http_replay.py" "$WORK/http" \
  --input "$PS5_BROTLI_ELF" --engine "$CUTS_MCP" --cpu 20,22,24,26

python3 "$REPLAY/durable_parity.py" "$WORK/durable" \
  --input "$PS5_BROTLI_ELF" --baseline "$PREVIOUS_CUTS_MCP" \
  --current "$CUTS_MCP" --cpu 20,22,24,26
```

Use `--resume` with the original options to reuse completed trials after an interruption. The standalone Ghidra reporter expects ordinary auto-analysis. The HTTP and stdio controls use their own local files to test a changed input. The REA receipt records the separate acceptance command and timing.
