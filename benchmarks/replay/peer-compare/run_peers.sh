#!/usr/bin/env bash
# Runs the whole peer comparison: cuts, Borer and every built peer through the same
# offline bubblewrap wrapper, on every corpus binary, then writes summary.md.
# Run inside WSL as root from anywhere. Environment (defaults in brackets):
#   PEERS_OUT [/root/cuts-bench/results/peers-1]   PEERS_WORK [/root/cuts-bench/work/peers-1]
#   PEER_CPU [11]  PEER_REPEAT [3]  UNIT_TIMEOUT_S [1800]  SWEEP_BUDGET_S [540]
#   TEXT_SAMPLE [20]  TEXT_BUDGET_S [600]  QEMU_AARCH64 [~/cuts-bench/tools/qemu-aarch64]
#   CUTS_SRC (required: the cuts build under test)  BORER_DIR [/root/cuts-bench/peers/borer-v0.3.0]
# Usage: run_peers.sh [--tools a,b] [--binaries x,y] [--force]
set -u
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
: "${CUTS_SRC:?set CUTS_SRC to the cuts source tree whose target/release holds the build under test}"
export PYTHONDONTWRITEBYTECODE=1
export PEERS_OUT="${PEERS_OUT:-/root/cuts-bench/results/peers-1}"
export PEERS_WORK="${PEERS_WORK:-/root/cuts-bench/work/peers-1}"
export PEER_CPU="${PEER_CPU:-11}"
if [ -z "${QEMU_AARCH64:-}" ] && [ -x "$HOME/cuts-bench/tools/qemu-aarch64" ]; then
  export QEMU_AARCH64="$HOME/cuts-bench/tools/qemu-aarch64"
fi
mkdir -p "$PEERS_OUT" "$PEERS_WORK"
[ -f "$PEERS_OUT/samples.json" ] || python3 "$here/peers.py" prepare || exit 1
python3 "$here/peers.py" run "$@"
python3 "$here/summarize.py"
