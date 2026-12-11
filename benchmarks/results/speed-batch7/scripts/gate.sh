#!/bin/bash
# usage: gate.sh <label> : fast gate of ~/zword-bench/b7-speed-<label> on CPUs 3-6
L=$1; D=~/zword-bench/b7-speed-$L
cd $D
echo "start $(date -Is) load $(cut -d' ' -f1-3 /proc/loadavg)"
ZWORD_BIN=$D/target/release/zword ZWORD_MCP_BIN=$D/target/release/zword-mcp ZWORD_SRC=$D \
BORER_BIN=~/zword-bench/peers/borer-v0.3.0/borer FAST_OUT=~/zword-bench/results/b7-speed-fast-$L \
FAST_WORK=~/zword-bench/work/b7-speed-fast-$L FAST_CPUS=3-6 bash benchmarks/replay/fast_gate.sh > ~/zword-bench/b7-speed-gate-$L.log 2>&1
echo "exit $? end $(date -Is) load $(cut -d' ' -f1-3 /proc/loadavg)"
head -60 ~/zword-bench/results/b7-speed-fast-$L/fast-gate-summary.md
