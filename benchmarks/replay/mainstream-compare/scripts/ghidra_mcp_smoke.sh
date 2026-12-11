#!/bin/bash
# Smoke test of the GhidraMCP adapter on CPU 30 (run as root in WSL):
#   bash -l ghidra_mcp_smoke.sh OUT_NAME REPEAT BINARY...
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
RES="$HERE/../../../results/mainstream-compare-1"
mkdir -p "$RES"
name=$1 rep=$2; shift 2
export PEER_CPU=30 PEER_REPEAT=$rep
python3 -I "$HERE/ghidra_mcp_smoke.py" "$RES/$name.json" "$@" 2>&1 | tee "$RES/$name.log"
