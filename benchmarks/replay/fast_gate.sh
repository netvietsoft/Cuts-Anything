#!/usr/bin/env bash
# cuts-only fast gate: every correctness row of the Borer gate and the Ghidra comparison,
# cuts run in parallel on FAST_CPUS (default 3-10), competitors from the competitor-output
# cache (benchmarks/replay/competitor-cache). See benchmarks/replay/fast-gate/README.md.
# Required: CUTS_BIN, CUTS_MCP_BIN, CUTS_SRC, BORER_BIN, FAST_OUT.
# Usage: fast_gate.sh            run, then compare with the baselines
#        fast_gate.sh compare D  compare an existing fast gate result directory again
set -u
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ "${1:-run}" = run ]; then
  : "${CUTS_BIN:?set CUTS_BIN}" "${CUTS_MCP_BIN:?set CUTS_MCP_BIN}" "${CUTS_SRC:?set CUTS_SRC}" \
    "${BORER_BIN:?set BORER_BIN}" "${FAST_OUT:?set FAST_OUT}"
fi
export PYTHONDONTWRITEBYTECODE=1 BORER_NO_UPDATE_CHECK=1
export BENCH_CORPUS="${BENCH_CORPUS:-$HOME/cuts-bench/corpus}"
export COMPETITOR_CACHE="${COMPETITOR_CACHE:-$HOME/cuts-bench/competitor-cache}"
if [ -z "${QEMU_AARCH64:-}" ] && [ -x "$HOME/cuts-bench/tools/qemu-aarch64" ]; then
  export QEMU_AARCH64="$HOME/cuts-bench/tools/qemu-aarch64"
fi
# The driver is pinned to the job CPUs too (fast_gate.py also sets its own affinity).
exec taskset -c "${FAST_CPUS:-3-10}" python3 "$here/fast-gate/fast_gate.py" "$@"
