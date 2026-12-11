#!/bin/bash
# usage: build.sh <commit>; expects /mnt/c/zb7s/src-<commit>.tar (git archive made on Windows)
set -e
c=$1
D=~/zword-bench/b7-speed-$c
if [ ! -d $D/src ]; then
  mkdir -p $D
  tar -x -C $D -f /mnt/c/zb7s/src-$c.tar
fi
cd $D
source ~/.cargo/env
ZWORD_BUILD_COMMIT=$c taskset -c 3-6 cargo build --release --locked --offline -j 4 2>&1 | tail -3
sha256sum target/release/zword
