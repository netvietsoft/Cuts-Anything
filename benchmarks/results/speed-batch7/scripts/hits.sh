#!/bin/bash
Z=$1; N=$2; C=$3
WK=~/zword-bench/b7s/hits-$C; S=$WK/store; rm -rf $WK; mkdir -p $WK
$Z import ~/zword-bench/corpus/$N --store $S > $WK/i.out
id=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["binary_id"])' $WK/i.out)
$Z sweep-prepare $id --store $S > $WK/p.out
sw=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["sweep_id"])' $WK/p.out)
ZWORD_IO_STATS=$WK/io.jsonl taskset -c $C $Z sweep-run $id $sw --store $S --all --workers 1 > /dev/null
echo $N; tail -1 $WK/io.jsonl
