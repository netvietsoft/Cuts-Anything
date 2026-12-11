#!/bin/bash
# usage: build_prof.sh <dir label>: frame-pointer build with line tables of ~/zword-bench/b7-speed-<label> into target-prof
set -e
D=~/zword-bench/b7-speed-$1
cd $D
source ~/.cargo/env
CARGO_TARGET_DIR=$D/target-prof CARGO_PROFILE_RELEASE_DEBUG=line-tables-only RUSTFLAGS="-C force-frame-pointers=yes" \
  ZWORD_BUILD_COMMIT=$1-prof taskset -c 3-6 cargo build --release --locked --offline -j 4 --bin zword 2>&1 | tail -1
