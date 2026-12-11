#!/bin/bash
# usage: causes.sh <label> <build-dir>   partial-cause harness of the build on the three swept stores of that label
label=$1; D=$2
source ~/.cargo/env
mkdir -p /mnt/c/zb9-macho/causes
cd $D
for b in macho-arm64-BootabilityBrain elf-a64-gofmt macho-arm64-gofmt; do
  R=~/zword-bench/b9-macho/runs/$label/$b
  bid=$(python3 -c "import json;print(json.load(open('$R/summary.json'))['binary_id'])")
  sid=$(python3 -c "import json;print(json.load(open('$R/summary.json'))['sweep_id'])")
  rm -rf $R/causes-store; cp -r $R/store $R/causes-store
  ZWORD_CAUSES_STORE=$R/causes-store ZWORD_CAUSES_BINARY=$bid ZWORD_CAUSES_SWEEP=$sid ZWORD_CAUSES_OUT=/mnt/c/zb9-macho/causes/causes-$label-$b.txt \
    taskset -c 24-26 cargo test --release --locked --offline -j 3 --lib partial_causes_of_a_stored_sweep -- --ignored > ~/zword-bench/b9-macho-logs/causes-$label-$b.log 2>&1
  echo "$label $b exit $? $(head -1 /mnt/c/zb9-macho/causes/causes-$label-$b.txt | cut -c1-120)"
  rm -rf $R/causes-store
done
