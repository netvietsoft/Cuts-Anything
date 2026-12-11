#!/bin/bash
# Checks an int8 commit in WSL: build, fast gate (no Ghidra), full Linux tests.
# usage: int8-check.sh <commit> <cpus e.g. 10-29> <gate cpus e.g. 10-17> <step...>   steps: build gate tests
set -u
c=$1; CPUS=$2; GCPUS=$3; shift 3
SP=${SCRATCH:-/tmp}
D=~/zword-bench/int8-$c
OUT=$SP/int8-$c; mkdir -p $OUT
source ~/.cargo/env
export ZWORD_BUILD_COMMIT=$c
for step in "$@"; do
  echo "=== $step start $(date +%T) load $(cut -d' ' -f1-3 /proc/loadavg)"
  case $step in
  build)
    if [ ! -f $D/Cargo.toml ]; then mkdir -p $D && tar -x -C $D -f $SP/src-$c.tar; fi
    cd $D
    taskset -c $CPUS cargo build --release --locked --offline -j 20 > $OUT/build.log 2>&1
    echo "build exit $?"; tail -2 $OUT/build.log
    target/release/zword --version; sha256sum target/release/zword target/release/zword-mcp | cut -c1-80
    ;;
  gate)
    cd $D
    ZWORD_BIN=$D/target/release/zword ZWORD_MCP_BIN=$D/target/release/zword-mcp ZWORD_SRC=$D \
    BORER_BIN=~/zword-bench/peers/borer-v0.3.0/borer FAST_OUT=~/zword-bench/results/int8-fast-$c \
    FAST_WORK=~/zword-bench/work/int8-fast-$c FAST_CPUS=$GCPUS FAST_GHIDRA=0 bash benchmarks/replay/fast_gate.sh > $OUT/gate.log 2>&1
    echo "gate exit $?"; tail -6 $OUT/gate.log | cut -c1-220
    cp ~/zword-bench/results/int8-fast-$c/fast-gate-summary.* $OUT/ 2>/dev/null
    sha256sum target/release/zword | cut -c1-80
    ;;
  tests)
    cd $D
    taskset -c $CPUS cargo test --release --locked --offline -j 20 --no-fail-fast > $OUT/tests.log 2>&1
    echo "tests exit $?"
    grep -E "^test result|^test .* FAILED" $OUT/tests.log | awk '/test result/{p+=$4;f+=$6;i+=$8} !/test result/{print} END{print "passed",p,"failed",f,"ignored",i}'
    ;;
  esac
  echo "=== $step end $(date +%T) load $(cut -d' ' -f1-3 /proc/loadavg)"
done
df -h / | tail -1
