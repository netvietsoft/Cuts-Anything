#!/bin/bash
# Mainstream comparison: cuts, Borer, radare2, rizin, GhidraMCP, angr, RetDec.
# Run inside WSL as root:  bash benchmarks/replay/mainstream-compare/run.sh [runner args]
#   bash run.sh                                  # prepare + run every tool/binary + summarize
#   bash run.sh --tools cuts,radare2 --binaries elf-x64-tar
#   bash run.sh summarize                        # tables only
# The benchmark sources are copied to ext4 first (every unit is a fresh Python process).
set -euo pipefail
SRC_REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
RUN_ROOT="${MS_RUN_ROOT:-/root/cuts-bench/mainstream-run}"
export MS_OUT="${MS_OUT:-/root/cuts-bench/results/mainstream-1}"
export MS_WORK="${MS_WORK:-/root/cuts-bench/work/mainstream-1}"
export PEER_CPU="${PEER_CPU:-30}"
# The cuts build under test has no default: name it with CUTS_SRC (source tree with
# target/release) or CUTS_BIN_DIR. Without one every cuts unit fails with that reason.
if [ -z "${CUTS_SRC:-}" ] && [ -z "${CUTS_BIN_DIR:-}" ]; then
  echo "run.sh: cuts build not named (set CUTS_SRC or CUTS_BIN_DIR); every cuts unit will fail" >&2
fi
export GATE_RESULTS="${GATE_RESULTS:-/root/cuts-bench/results/borer-compare-batch6}"
export QEMU_AARCH64="${QEMU_AARCH64:-/root/cuts-bench/tools/qemu-aarch64}"
mkdir -p "$RUN_ROOT/src/benchmarks/replay" "$MS_OUT" "$MS_WORK"
# competitor-cache: native-replay's sample.py imports borer-compare/borer_cache.py, which
# imports it (inactive unless COMPETITOR_CACHE is set).
for d in borer-compare competitor-cache native-replay peer-compare mainstream-compare; do
  rsync -a --delete --exclude __pycache__ "$SRC_REPO/benchmarks/replay/$d/" "$RUN_ROOT/src/benchmarks/replay/$d/"
done
rsync -a --delete "$SRC_REPO/include/" "$RUN_ROOT/src/include/"
R="$RUN_ROOT/src/benchmarks/replay/mainstream-compare"
if [ "${1:-}" = "summarize" ]; then
  exec python3 -I "$R/summarize.py"
fi
[ -f "$MS_OUT/targets.json" ] || python3 -I "$R/runner.py" prepare
python3 -I "$R/runner.py" run "$@"
python3 -I "$R/summarize.py"
