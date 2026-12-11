#!/bin/bash
# usage: sweep1.sh <zword> <binary name> <work dir> <cpus> <outprefix> <workers: 1|default> [ENV=VAL...]
# The fast gate speed guard's commands (speed_guard.py): import, sweep-prepare, sweep-run --all on a fresh
# ext4 store, LC_ALL=C, each under GNU time over taskset over perf stat -e instructions:u. Then every
# result row is dumped (sweep-page) and the store measured.
Z=$1; N=$2; WK=$3; C=$4; O=$5; W=$6; shift 6
BIN=~/zword-bench/corpus/$N
PERF=/usr/lib/linux-tools/6.8.0-151-generic/perf
S=$WK/store; rm -rf $WK; mkdir -p $WK
export LC_ALL=C
for kv in "$@"; do export "$kv"; done
st() {
  local n=$1; shift
  local t0=$(cut -d' ' -f1 /proc/uptime)
  /usr/bin/time -q -f "%e %U %S %M" -o $WK/$n.rss taskset -c $C $PERF stat -x, -e instructions:u,task-clock,page-faults -o $WK/$n.perf -- "$@" > $WK/$n.out 2> $WK/$n.err
  echo $? > $WK/$n.exit
  python3 -c "print(round($(cut -d' ' -f1 /proc/uptime) - $t0, 2))" > $WK/$n.wall
}
st import $Z import $BIN --store $S
id=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["binary_id"])' $WK/import.out)
st prepare $Z sweep-prepare $id --store $S
sw=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["sweep_id"])' $WK/prepare.out)
if [ "$W" = "1" ]; then
  st run $Z sweep-run $id $sw --store $S --all --workers 1 --time-budget 900
else
  st run $Z sweep-run $id $sw --store $S --all
fi
python3 /mnt/c/zb11-floor/scripts/collect.py $WK $N $O $id $sw "$Z" $S
rm -rf $WK
