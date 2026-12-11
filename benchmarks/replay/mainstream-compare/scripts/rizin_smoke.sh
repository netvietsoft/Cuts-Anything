#!/bin/bash
# Smoke run of adapters/rizin.py on CPU 31 (single runs). Usage: rizin_smoke.sh [binary ...]
set -u
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P) || exit 1
export PEER_CPU=31 PEER_REPEAT=1 SWEEP_BUDGET_S=${SWEEP_BUDGET_S:-900} FN_TIMEOUT_S=60
ps -eo psr,pcpu,comm --sort=-pcpu | awk '$1==31 && $2>5' | head -5
python3 -I "$SCRIPT_DIR/rizin_smoke.py" "$@"
