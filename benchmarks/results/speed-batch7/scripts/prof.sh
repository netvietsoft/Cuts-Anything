#!/bin/bash
# usage: prof.sh <zword> <binary name> <cpu> <out.data>: perf record of the sweep-run step only (import/prepare first, unrecorded)
Z=$1; N=$2; C=$3; O=$4
PERF=/usr/lib/linux-tools/6.8.0-151-generic/perf
WK=~/zword-bench/b7s/prof-$C; S=$WK/store; rm -rf $WK; mkdir -p $WK
export LC_ALL=C
taskset -c $C $Z import ~/zword-bench/corpus/$N --store $S > $WK/import.out
id=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["binary_id"])' $WK/import.out)
taskset -c $C $Z sweep-prepare $id --store $S > $WK/prepare.out
sw=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["sweep_id"])' $WK/prepare.out)
taskset -c $C $PERF record -F 999 -g -o $O $Z sweep-run $id $sw --store $S --all --workers 1 --time-budget 900 > $WK/run.out 2> $WK/run.err
tail -c 300 $WK/run.out
