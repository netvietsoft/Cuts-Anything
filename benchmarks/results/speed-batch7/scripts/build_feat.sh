#!/bin/bash
# usage: build_feat.sh <label> <features>: copy of ~/zword-bench/b7-speed-<label> with mimalloc features set, built into target-<name>
set -e
L=$1; F=$2; name=$(echo "$F" | tr ', ' '__')
D=~/zword-bench/b7-speed-$L-$name
rm -rf $D; mkdir -p $D; tar -x -C $D -f /mnt/c/zb7s/src-$L.tar
cd $D
sed -i "s/^mimalloc = \"=0.1.52\"/mimalloc = { version = \"=0.1.52\", features = [$F] }/" Cargo.toml
grep -n "^mimalloc" Cargo.toml
source ~/.cargo/env
ZWORD_BUILD_COMMIT=$L taskset -c 3-6 cargo build --release --locked --offline -j 4 --bin zword 2>&1 | tail -1
