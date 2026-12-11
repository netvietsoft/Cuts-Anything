#!/usr/bin/env bash
# pgo.sh <commit>: scripts/pgo-build.sh of that tree on CPUs 0-7 (-j 8), defaults otherwise (dist, PGO_CHECK=1,
# PGO_PACK_RELOCS=1), installed into ~/zword-bench/b11-floor-pgo-<commit>; log in /mnt/c/zb11-floor/res/pgo-<commit>.log
set -u
c=$1; src=~/zword-bench/b11-floor-$c
source ~/.cargo/env
cd $src
t0=$(date +%s)
ZWORD_BUILD_COMMIT=$c PGO_JOBS=8 PGO_WORK=$src/target-pgo PGO_INSTALL_DIR=~/zword-bench/b11-floor-pgo-$c \
  taskset -c 0-7 bash scripts/pgo-build.sh > /mnt/c/zb11-floor/res/pgo-$c.log 2>&1
echo "rc=$? wall_s=$(( $(date +%s) - t0 ))" >> /mnt/c/zb11-floor/res/pgo-$c.log
I=~/zword-bench/b11-floor-pgo-$c
cat $I/build-info.json >> /mnt/c/zb11-floor/res/pgo-$c.log
readelf -S -W $I/zword | grep -E "rel" >> /mnt/c/zb11-floor/res/pgo-$c.log
rm -rf $src/target-pgo $src/target/x86_64-unknown-linux-gnu/dist/build $src/target/x86_64-unknown-linux-gnu/dist/deps $src/target/x86_64-unknown-linux-gnu/dist/incremental
tail -25 /mnt/c/zb11-floor/res/pgo-$c.log
