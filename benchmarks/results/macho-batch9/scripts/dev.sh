#!/bin/bash
# usage: dev.sh <commit> <step...>   steps: build tests gate
# Builds /mnt/c/zb9-macho/src-dev-<commit>.tar in ~/zword-bench/b9-macho-dev, runs the Linux suite and the fast gate.
set -u
c=$1; shift
D=~/zword-bench/b9-macho-dev
L=~/zword-bench/b9-macho-logs
source ~/.cargo/env
mkdir -p $D $L
for step in "$@"; do
  echo "=== $step start $(date +%T) load $(cut -d' ' -f1-3 /proc/loadavg)"
  case $step in
  build)
    cd $D && find . -mindepth 1 -maxdepth 1 ! -name target -exec rm -rf {} + && tar -x -f /mnt/c/zb9-macho/src-dev-$c.tar || exit 1
    ZWORD_BUILD_COMMIT=$c taskset -c 20-29 cargo build --release --locked --offline -j 10 > $L/dev-build-$c.log 2>&1
    echo "build exit $?"; tail -1 $L/dev-build-$c.log; target/release/zword --version
    sha256sum target/release/zword target/release/zword-mcp | cut -c1-90
    ;;
  tests)
    cd $D
    taskset -c 20-29 cargo test --release --locked --offline -j 10 --no-fail-fast > $L/dev-tests-$c.log 2>&1
    echo "tests exit $?"
    grep -E "^test result|^test .* FAILED" $L/dev-tests-$c.log | awk '/test result/{p+=$4;f+=$6;i+=$8} !/test result/{print} END{print "passed",p,"failed",f,"ignored",i}'
    ;;
  gate)
    cd $D
    rm -rf ~/zword-bench/results/b9-macho-fast-$c
    ZWORD_BIN=$D/target/release/zword ZWORD_MCP_BIN=$D/target/release/zword-mcp ZWORD_SRC=$D \
    BORER_BIN=~/zword-bench/peers/borer-v0.3.0/borer FAST_OUT=~/zword-bench/results/b9-macho-fast-$c \
    FAST_WORK=~/zword-bench/work/b9-macho-fast-$c FAST_CPUS=20-29 FAST_GHIDRA=0 ${FAST_ENV:-} bash benchmarks/replay/fast_gate.sh > $L/dev-gate-$c.log 2>&1
    echo "gate exit $?"; tail -5 $L/dev-gate-$c.log | cut -c1-240
    mkdir -p /mnt/c/zb9-macho/gate-$c && cp ~/zword-bench/results/b9-macho-fast-$c/fast-gate-summary.* /mnt/c/zb9-macho/gate-$c/ 2>/dev/null
    ;;
  esac
  echo "=== $step end $(date +%T) load $(cut -d' ' -f1-3 /proc/loadavg)"
done
