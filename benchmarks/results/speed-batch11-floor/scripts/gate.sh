#!/bin/bash
# usage: gate.sh <label> <source tree> <bin dir>: fast gate (FAST_GHIDRA=0) of that build with that tree's harness, CPUs 0-7
set -u
L=$1; src=$2; bin=$3
cd "$src"
ZWORD_BIN=$bin/zword ZWORD_MCP_BIN=$bin/zword-mcp \
ZWORD_SRC=$src BORER_BIN=~/zword-bench/peers/borer-v0.3.0/borer \
FAST_OUT=~/zword-bench/b11-floor-fast-$L FAST_WORK=~/zword-bench/b11-floor-fastwork-$L \
FAST_CPUS=0-7 FAST_GHIDRA=0 bash benchmarks/replay/fast_gate.sh > /mnt/c/zb11-floor/res/gate-$L.log 2>&1
echo "exit $?" >> /mnt/c/zb11-floor/res/gate-$L.log
rm -rf ~/zword-bench/b11-floor-fastwork-$L
cp ~/zword-bench/b11-floor-fast-$L/fast-gate-summary.md /mnt/c/zb11-floor/res/gate-$L-summary.md
cp ~/zword-bench/b11-floor-fast-$L/fast-gate-summary.json /mnt/c/zb11-floor/res/gate-$L-summary.json
tail -5 /mnt/c/zb11-floor/res/gate-$L.log
