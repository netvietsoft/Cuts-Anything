#!/bin/bash
# usage: ship.sh <commit>: release build, then the shipped build (dist + PGO + mimalloc) installed into
# ~/zword-bench/builds/<commit>-dist-pgo-mimalloc, all pinned to CPUs 3-6
set -e
c=$1
bash /mnt/c/zb7s/build.sh $c
cd ~/zword-bench/b7-speed-$c
source ~/.cargo/env
export RUSTUP_TOOLCHAIN=1.100.0 ZWORD_BUILD_COMMIT=$c PGO_PROFILE=dist PGO_JOBS=4 PGO_FEATURES=mimalloc \
  PGO_WORK=$HOME/zword-bench/b7-speed-$c/target/pgo-dist PGO_INSTALL_DIR=$HOME/zword-bench/builds/$c-dist-pgo-mimalloc
time taskset -c 3-6 bash scripts/pgo-build.sh 2>&1 | grep -v "^ *Compiling" | tail -25
cat $PGO_INSTALL_DIR/build-info.json
