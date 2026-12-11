#!/bin/bash
# usage: rss_try.sh <zword> <binary> <cpu> [ENV=VAL...]: one sweep-run with the env, prints CPU, wall and peak RSS
Z=$1; N=$2; C=$3; shift 3
WK=~/zword-bench/b7s/rss-$C; S=$WK/store; rm -rf $WK; mkdir -p $WK
$Z import ~/zword-bench/corpus/$N --store $S > $WK/i.out
id=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["binary_id"])' $WK/i.out)
$Z sweep-prepare $id --store $S > $WK/p.out
sw=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["sweep_id"])' $WK/p.out)
env "$@" taskset -c $C /usr/bin/time -f "%e %U %S %M" -o $WK/t $Z sweep-run $id $sw --store $S --all --workers 1 > /dev/null 2>&1
read e u s m < $WK/t
echo "$N [$*] wall $e cpu $(python3 -c "print(round($u+$s,2))") rss_mib $(python3 -c "print(round($m/1024,1))")"
