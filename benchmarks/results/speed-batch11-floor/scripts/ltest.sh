#!/usr/bin/env bash
# ltest.sh <commit>: full Linux suite of /mnt/c/zb11-floor/src-<commit>.tar on CPUs 0-7, release, into
# /mnt/c/zb11-floor/res/ltest-<commit>.log; then the Cargo intermediates are deleted.
set -u
c=$1; src=~/zword-bench/b11-floor-$c
source ~/.cargo/env
if [ ! -d $src ]; then mkdir -p $src && tar -xf /mnt/c/zb11-floor/src-$c.tar -C $src; fi
cd $src
t0=$(date +%s)
ZWORD_BUILD_COMMIT=$c CARGO_TARGET_DIR=$src/target-test taskset -c 0-7 cargo test --release --locked --offline --no-fail-fast -j 8 > /mnt/c/zb11-floor/res/ltest-$c.log 2>&1
echo "rc=$? wall_s=$(( $(date +%s) - t0 ))" >> /mnt/c/zb11-floor/res/ltest-$c.log
grep -E "^test result:" /mnt/c/zb11-floor/res/ltest-$c.log | awk '{p+=$4; f+=$6; i+=$8} END {print "passed", p, "failed", f, "ignored", i}' | tee -a /mnt/c/zb11-floor/res/ltest-$c.log
grep -E "^(failures:|    [a-z_:]+$)|FAILED|panicked" /mnt/c/zb11-floor/res/ltest-$c.log | head -30
rm -rf $src/target-test
