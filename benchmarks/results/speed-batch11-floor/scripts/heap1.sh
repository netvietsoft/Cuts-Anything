#!/bin/bash
# usage: heap1.sh <zword> <corpus path> <cpu> <out dump> [step: run|prepare]
# One-worker sweep with the heapprof.so shim (bigfn-batch9/scripts/heapprof.c) on the chosen step (default: sweep-run).
Z=$1; F=$2; C=$3; O=$4; STEP=${5:-run}
SO=~/zword-bench/b11-floor-work/heapprof.so
[ -f $SO ] || gcc -O2 -fPIC -shared -o $SO /mnt/c/zb11-floor/scripts/heapprof.c -ldl -lpthread
WK=~/zword-bench/b11-floor-work/heap-$C-$$; S=$WK/store; rm -rf $WK; mkdir -p $WK
export LC_ALL=C
P="env LD_PRELOAD=$SO HEAPPROF_OUT=$O HEAPPROF_INTERVAL=${HEAPPROF_INTERVAL:-4096}"
taskset -c $C $Z import $F --store $S > $WK/i.out
id=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["binary_id"])' $WK/i.out)
if [ "$STEP" = prepare ]; then
  taskset -c $C /usr/bin/time -q -f "%e %U %S %M" -o $WK/t $P $Z sweep-prepare $id --store $S > $WK/p.out
  echo "$F heapprof prepare: $(cat $WK/t)"
else
  taskset -c $C $Z sweep-prepare $id --store $S > $WK/p.out
  sw=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["sweep_id"])' $WK/p.out)
  taskset -c $C /usr/bin/time -q -f "%e %U %S %M" -o $WK/t $P $Z sweep-run $id $sw --store $S --all --workers 1 --time-budget 900 > /dev/null 2> $WK/run.err
  echo "$F heapprof run: $(cat $WK/t)"
fi
rm -rf $WK
