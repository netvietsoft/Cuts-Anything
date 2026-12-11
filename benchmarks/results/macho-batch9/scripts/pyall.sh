#!/bin/bash
# Harness unit tests of the benchmark drivers, from the Windows worktree.
W=${ZWORD_ROOT:-$PWD}/benchmarks/replay
export PYTHONDONTWRITEBYTECODE=1
for d in native-replay:test_native_replay native-replay:test_replay_cache fast-gate:test_fast_gate borer-compare:test_borer_cache borer-compare:test_m4_quality borer-compare:test_summarize competitor-cache:test_competitor_cache; do
  dir=${d%%:*}; mod=${d##*:}
  [ -f $W/$dir/$mod.py ] || { echo "$dir/$mod: no such test"; continue; }
  out=$(cd $W/$dir && taskset -c 22-25 python3 -m unittest $mod 2>&1 | tail -3 | tr '\n' ' ')
  echo "$dir/$mod: $out"
done
