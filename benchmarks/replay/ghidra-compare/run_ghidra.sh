#!/usr/bin/env bash
# Runs the cuts / Borer / Ghidra comparison. See README.md.
# Usage: run_ghidra.sh [step ...]   (default: every step in order, then summarize)
# Environment (defaults in compare.py): GC_OUT, GC_WORK, GC_CPU (28), BATCH4, CUTS_BIN,
# CUTS_MCP_BIN, BORER_BIN, GHIDRA_ROOT, GC_ONLY, GC_ROUNDS (3), GC_TUNED_REPS (1).
set -u
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PYTHONDONTWRITEBYTECODE=1
export GC_OUT="${GC_OUT:-$HOME/cuts-bench/results/ghidra-compare-1}"
export GC_WORK="${GC_WORK:-$HOME/cuts-bench/work/ghidra-compare-1}"
mkdir -p "$GC_OUT" "$GC_WORK"
steps=("$@")
[ ${#steps[@]} -eq 0 ] && steps=(setup ghidra_m1 ghidra_texts quality replay ghidra_first ghidra_warm ghidra_agent \
                                 peers_m1 peers_first peers_warm peers_agent ghidra_tuned ghidra_fast summarize)
status=0
for step in "${steps[@]}"; do
  echo "=== $step $(date -u +%FT%TZ) load=$(cut -d' ' -f1 /proc/loadavg)"
  if [ "$step" = summarize ]; then
    python3 "$here/summarize.py" || { echo "!!! summarize exited with $?"; status=1; }
  else
    python3 "$here/compare.py" "$step" || { echo "!!! $step exited with $?"; status=1; [ "$step" = setup ] && exit 1; }
  fi
done
exit $status
