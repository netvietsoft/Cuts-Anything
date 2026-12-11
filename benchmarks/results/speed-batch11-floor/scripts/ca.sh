#!/bin/bash
# ca.sh <zword with symbols> <label>: caller-args CoCreateInstance --arg 1 (32 sites) on a prepared shell32 store,
# warm CLI (second run) under GNU time, then under the heapprof shim; symbolized owners into res/ca-<label>.txt
Z=$1; L=$2
SO=~/zword-bench/b11-floor-work/heapprof.so
W=~/zword-bench/b11-floor-work/ca-$L; rm -rf $W; mkdir -p $W
F=/root/zword-bench/corpus/pe-x64-shell32.dll
export LC_ALL=C
id=$($Z import $F --store $W/st | python3 -c 'import json,sys;print(json.load(sys.stdin)["binary_id"])')
$Z prepare $id --wait --budget-ms 600000 --store $W/st > /dev/null
C="caller-args $id CoCreateInstance --arg 1 --limit 32 --offset 8 --budget-ms 600000 --store $W/st"
taskset -c 7 $Z $C > /dev/null
for r in 1 2 3; do /usr/bin/time -f "%e %M" -o $W/t taskset -c 7 $Z $C > $W/out.json; echo "$L warm caller-args $(cat $W/t) $(head -c 100 $W/out.json)"; done
taskset -c 7 $Z callers $id CoCreateInstance --budget-ms 600000 --store $W/st > /dev/null
for r in 1 2; do /usr/bin/time -f "%e %M" -o $W/t taskset -c 7 $Z callers $id CoCreateInstance --budget-ms 600000 --store $W/st > /dev/null; echo "$L warm callers $(cat $W/t)"; done
env LD_PRELOAD=$SO HEAPPROF_OUT=$W/heap.dump HEAPPROF_INTERVAL=4096 taskset -c 7 $Z $C > /dev/null
python3 /mnt/c/zb11-floor/scripts/heapsym.py $W/heap.dump $Z 30 > /mnt/c/zb11-floor/res/ca-$L.txt 2>&1
rm -rf $W
