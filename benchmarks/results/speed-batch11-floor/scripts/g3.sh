# g3.sh <label> <zword dir>: three guard runs, then a baseline from them (written to /mnt/c/zb11-floor/res/baseline-<label>.json)
L=$1; Z=$2
for r in 1 2 3; do bash /mnt/c/zb11-floor/g.sh $L $Z $r; done
cd ~/zword-bench/b11-floor-harness/benchmarks/replay/fast-gate
G=~/zword-bench/b11-floor-guard/$L
python3 speed_guard.py baseline $G/rep1 $G/rep2 $G/rep3 --out /mnt/c/zb11-floor/res/baseline-$L.json --commit $L --note "${NOTE:-}"
