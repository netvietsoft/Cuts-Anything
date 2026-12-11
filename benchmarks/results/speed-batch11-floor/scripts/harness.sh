#!/bin/bash
# harness.sh: (re)extract the harness tree (this branch's benchmarks/ and scripts) into ~/zword-bench/b11-floor-harness
H=~/zword-bench/b11-floor-harness
rm -rf $H; mkdir -p $H; tar -xf /mnt/c/zb11-floor/harness.tar -C $H
ls ~/zword-bench/work/rob4/corpus/files/0516-wasm.wasm ~/zword-bench/work/rob4/corpus/files/0344-sort 2>&1
ls /usr/lib/linux-tools/
