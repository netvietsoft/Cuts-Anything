# cmp.sh <guard label> <rep> [baseline]: speed_guard.py compare of one guard run against a baseline
B=${3:-${ZWORD_ROOT:-$PWD}/benchmarks/replay/fast-gate/speed-baseline.json}
cd ~/zword-bench/b11-floor-harness/benchmarks/replay/fast-gate
FAST_SPEED_BASELINE=$B python3 speed_guard.py compare ~/zword-bench/b11-floor-guard/$1/rep$2
