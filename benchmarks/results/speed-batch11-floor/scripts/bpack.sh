#!/usr/bin/env bash
# bpack.sh <commit>: the dist profile with -z pack-relative-relocs (as scripts/pgo-build.sh links Linux GNU
# targets) into ~/zword-bench/b11-floor-<commit>/target-pack/dist.
set -u
c=$1; src=~/zword-bench/b11-floor-$c
source ~/.cargo/env
cd $src
t0=$(date +%s)
RUSTFLAGS="-Clink-arg=-Wl,-z,pack-relative-relocs" ZWORD_BUILD_COMMIT=$c CARGO_TARGET_DIR=$src/target-pack taskset -c 0-7 \
  cargo build --profile dist --locked --offline -j 8 --bin zword --bin zword-mcp > build-pack.log 2>&1
rc=$?
echo "$c dist-pack rc=$rc wall_s=$(( $(date +%s) - t0 )) $(date +%H:%M:%S)" | tee -a /mnt/c/zb11-floor/buildtimes.txt
[ $rc = 0 ] || tail -30 build-pack.log
rm -rf target-pack/dist/build target-pack/dist/incremental target-pack/dist/deps target-pack/dist/.fingerprint
ls -l target-pack/dist/zword; readelf -S -W target-pack/dist/zword | grep -E "rel"
