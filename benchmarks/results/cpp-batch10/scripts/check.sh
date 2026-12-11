#!/bin/bash
# cpp track checks in WSL: build, fast gate (no Ghidra), full Linux tests, cleanup.
# usage: check.sh <name> <step...>   (name: directory suffix; source tar at /mnt/c/zb10-cpp/src-<name>.tar)
set -u
[ -f /mnt/c/zb10-cpp/STOP-$1 ] && { echo "stopped by flag"; exit 0; }
n=$1; shift
D=~/zword-bench/b10-cpp-$n
OUT=/mnt/c/zb10-cpp/out-$n; mkdir -p $OUT
source ~/.cargo/env
for step in "$@"; do
  echo "=== $step start $(date +%T) load $(cut -d' ' -f1-3 /proc/loadavg)"
  case $step in
  extract)
    mkdir -p $D && tar -x -C $D -f /mnt/c/zb10-cpp/src-$n.tar
    ;;
  build)
    cd $D
    ZWORD_BUILD_COMMIT=$(cat /mnt/c/zb10-cpp/commit-$n) taskset -c 6,7 cargo build --release --locked --offline -j 2 > $OUT/build.log 2>&1
    echo "build exit $?"; tail -2 $OUT/build.log
    target/release/zword --version
    ;;
  gate)
    cd $D
    ZWORD_BIN=$D/target/release/zword ZWORD_MCP_BIN=$D/target/release/zword-mcp ZWORD_SRC=$D \
    BORER_BIN=~/zword-bench/peers/borer-v0.3.0/borer FAST_OUT=~/zword-bench/b10-cpp-results-$n \
    FAST_WORK=~/zword-bench/b10-cpp-work-$n FAST_CPUS=6,7 FAST_GHIDRA=0 bash benchmarks/replay/fast_gate.sh > $OUT/gate.log 2>&1
    echo "gate exit $?"; tail -6 $OUT/gate.log | cut -c1-220
    cp ~/zword-bench/b10-cpp-results-$n/fast-gate-summary.* $OUT/ 2>/dev/null
    ;;
  tests)
    cd $D
    ZWORD_BUILD_COMMIT=$(cat /mnt/c/zb10-cpp/commit-$n) taskset -c 6,7 cargo test --release --locked --offline -j 2 --no-fail-fast > $OUT/tests.log 2>&1
    echo "tests exit $?"
    grep -E "^test result|^test .* FAILED" $OUT/tests.log | awk '/test result/{p+=$4;f+=$6;i+=$8} !/test result/{print} END{print "passed",p,"failed",f,"ignored",i}'
    ;;
  clean)
    cd $D && rm -rf target/*/build target/*/incremental target/*/deps target/*/.fingerprint
    rm -rf ~/zword-bench/b10-cpp-work-$n
    ;;
  esac
  echo "=== $step end $(date +%T) load $(cut -d' ' -f1-3 /proc/loadavg)"
done
df -h / | tail -1
