#!/usr/bin/env bash
# bgate.sh <commit> [dbg]: build the dist profile of /mnt/c/zb11-floor/src-<commit>.tar on CPUs 0-7, -j 8, into
# ~/zword-bench/b11-floor-<commit>/target/dist (or, with dbg, the same code generation with line tables and
# symbols into target-dbg/dist), then delete the Cargo intermediates. Prints the build time.
set -u
c=$1; dbg=${2:-}
src=~/zword-bench/b11-floor-$c
source ~/.cargo/env
if [ ! -d $src ]; then mkdir -p $src && tar -xf /mnt/c/zb11-floor/src-$c.tar -C $src; fi
cd $src
td=target; [ -n "$dbg" ] && td=target-dbg
t0=$(date +%s)
if [ -n "$dbg" ]; then export CARGO_PROFILE_DIST_DEBUG=line-tables-only CARGO_PROFILE_DIST_STRIP=none; fi
ZWORD_BUILD_COMMIT=$c CARGO_TARGET_DIR=$src/$td taskset -c 0-7 cargo build --profile dist --locked --offline -j 8 --bin zword --bin zword-mcp > build-dist$dbg.log 2>&1
rc=$?
echo "$c dist$dbg rc=$rc wall_s=$(( $(date +%s) - t0 )) $(date +%H:%M:%S)" | tee -a /mnt/c/zb11-floor/buildtimes.txt
[ $rc = 0 ] || tail -30 build-dist$dbg.log
rm -rf $td/dist/build $td/dist/incremental $td/dist/deps $td/dist/.fingerprint
ls -l $td/dist/zword
