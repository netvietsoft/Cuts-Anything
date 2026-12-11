#!/bin/bash
# usage: peer.sh <zword> <binary> <cpu> [reps]: the peer harness's zword analyse() commands
# (import, sweep-prepare, sweep-run --all --workers 1, sweep-progress, prepare --wait), each under
# taskset + GNU time (no bwrap); prints user+sys CPU of the four measured steps, summed, per rep.
Z=$1; N=$2; C=$3; R=${4:-3}
for r in $(seq 1 $R); do
WK=~/zword-bench/b7s/peer-$C; S=$WK/store; rm -rf $WK; mkdir -p $WK
t() { local n=$1; shift; taskset -c $C /usr/bin/time -f "%e %U %S %M" -o $WK/$n.t "$@" > $WK/$n.out 2> $WK/$n.err; }
t imp $Z import ~/zword-bench/corpus/$N --store $S
id=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["binary_id"])' $WK/imp.out)
t prep $Z sweep-prepare $id --store $S
sw=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["sweep_id"])' $WK/prep.out)
t run $Z sweep-run $id $sw --store $S --all --workers 1 --time-budget 900
taskset -c $C $Z sweep-progress $id $sw --store $S > /dev/null
t idx $Z prepare $id --store $S --wait
python3 - $WK $N <<'P'
import sys
wk, n = sys.argv[1:]
tot = 0; parts = []
for s in ("imp", "prep", "run", "idx"):
    e, u, sy, m = open(f"{wk}/{s}.t").read().split()[-4:]
    c = float(u) + float(sy); tot += c; parts.append(f"{s} {c:.2f}")
print(n, f"cpu {tot:.2f} s", " ".join(parts))
P
done
