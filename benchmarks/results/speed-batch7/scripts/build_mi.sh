#!/bin/bash
# usage: build_mi.sh <commit>: release build with --features mimalloc into target-mi
set -e
cd ~/zword-bench/b7-speed-$1
source ~/.cargo/env
CARGO_TARGET_DIR=$PWD/target-mi ZWORD_BUILD_COMMIT=$1 taskset -c 3-6 cargo build --release --locked --offline -j 4 --features mimalloc --bin zword --bin zword-mcp 2>&1 | tail -1
sha256sum target-mi/release/zword
