#!/bin/bash
# usage: pgo_run.sh <label> <profile>: runs scripts/pgo-build.sh in ~/zword-bench/b7-speed-<label>, pinned to CPUs 3-6
set -e
cd ~/zword-bench/b7-speed-$1
source ~/.cargo/env
export RUSTUP_TOOLCHAIN=1.100.0 ZWORD_BUILD_COMMIT=$1-pgo PGO_PROFILE=$2 PGO_JOBS=4 PGO_WORK=$HOME/zword-bench/b7-speed-$1/target/pgo-$2
time taskset -c 3-6 bash scripts/pgo-build.sh 2>&1 | grep -v "^ *Compiling" | tail -40
