#!/bin/bash
# usage: sweep1.sh <zword> <binary name> <work dir> <cpu> <outprefix>
# one-worker whole-binary sweep (the gate's metric 1 commands), perf stat per step, GNU time peak RSS,
# then all result rows dumped (they pin the content digests of every stored artifact) and the store size.
Z=$1; N=$2; WK=$3; C=$4; O=$5
BIN=~/zword-bench/corpus/$N
PERF=/usr/lib/linux-tools/6.8.0-151-generic/perf
S=$WK/store; rm -rf $WK; mkdir -p $WK
export LC_ALL=C
st() { # step name, argv...
  local n=$1; shift
  local t0=$(cut -d' ' -f1 /proc/uptime)
  /usr/bin/time -f "%e %U %S %M" -o $WK/$n.rss taskset -c $C $PERF stat -x, -e instructions:u,task-clock -o $WK/$n.perf "$@" > $WK/$n.out 2> $WK/$n.err
  # Wall from /proc/uptime (CLOCK_BOOTTIME): GNU time's %e follows the wall clock, which WSL steps.
  python3 -c "print(round($(cut -d' ' -f1 /proc/uptime) - $t0, 2))" > $WK/$n.wall
}
st import $Z import $BIN --store $S
id=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["binary_id"])' $WK/import.out)
st prepare $Z sweep-prepare $id --store $S
sw=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["sweep_id"])' $WK/prepare.out)
st run $Z sweep-run $id $sw --store $S --all --workers 1 --time-budget 900
python3 /mnt/c/zb7s/collect.py $WK $N $O $id $sw "$Z" $S
