#!/bin/bash
# Runs the angr smoke test (3 binaries) and then the support check on the other 5.
# CPU 30 only. Output: benchmarks/results/mainstream-compare-1/angr/.
set -u
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P) || exit 1
REPO=$(cd -- "$SCRIPT_DIR/../../../.." && pwd -P) || exit 1
OUT=$REPO/benchmarks/results/mainstream-compare-1/angr
mkdir -p "$OUT"
export PEER_CPU=30 PEER_REPEAT=3 CALL_TIMEOUT_S=${CALL_TIMEOUT_S:-5400} SMOKE_SWEEP_BUDGET_S=${SMOKE_SWEEP_BUDGET_S:-300}
S=$SCRIPT_DIR/angr_smoke.py
if [ "${1:-smoke}" = smoke ]; then
  python3 "$S" "$OUT" pe-x64-notepad.exe elf-x64-tar macho-arm64-BootabilityBrain
else
  python3 "$S" --support "$OUT" "${@:2}"
fi
