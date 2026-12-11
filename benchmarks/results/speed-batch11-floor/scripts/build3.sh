#!/usr/bin/env bash
# build3.sh <commit> <profiles...>: extract /mnt/c/zb11-floor/src-<commit>.tar into
# ~/zword-bench/b11-floor-<commit> and build each profile in turn on CPUs 0-7, -j 8,
# timing each build (clean target dir per profile; the dependency graph is built each time).
set -u
c=$1; shift
src=~/zword-bench/b11-floor-$c
source ~/.cargo/env
if [ ! -d $src ]; then mkdir -p $src && tar -xf /mnt/c/zb11-floor/src-$c.tar -C $src; fi
cd $src
for p in "$@"; do
  t0=$(date +%s.%N)
  ZWORD_BUILD_COMMIT=$c taskset -c 0-7 cargo build --profile $p --locked --offline -j 8 --bin zword --bin zword-mcp > build-$p.log 2>&1
  rc=$?
  t1=$(date +%s.%N)
  echo "$c $p rc=$rc wall_s=$(echo "$t1 - $t0" | bc) $(date +%H:%M:%S)" | tee -a /mnt/c/zb11-floor/buildtimes.txt
  ls -l target/$p/zword target/$p/zword-mcp
  rm -rf target/$p/build target/$p/incremental target/$p/deps target/$p/.fingerprint
done
