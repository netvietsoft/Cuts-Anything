#!/usr/bin/env bash
# bexp.sh <label> <base commit tar> <patch>: extract the tar into ~/zword-bench/b11-floor-exp-<label>, apply the patch,
# build the dist profile on CPUs 0-7 (-j 8), delete intermediates.
set -u
L=$1; T=$2; P=$3
src=~/zword-bench/b11-floor-exp-$L
rm -rf $src; mkdir -p $src; tar -xf $T -C $src
cd $src; if [ "$P" != /dev/null ]; then git apply --whitespace=nowarn $P || { echo "patch failed"; exit 1; }; fi
source ~/.cargo/env
t0=$(date +%s)
ZWORD_BUILD_COMMIT=0000$L taskset -c 0-7 cargo build --profile dist --locked --offline -j 8 --bin zword --bin zword-mcp > build.log 2>&1
rc=$?
echo "exp-$L dist rc=$rc wall_s=$(( $(date +%s) - t0 ))" | tee -a /mnt/c/zb11-floor/buildtimes.txt
[ $rc = 0 ] || grep -A8 "^error" build.log | head -40
rm -rf target/dist/build target/dist/incremental target/dist/deps target/dist/.fingerprint
