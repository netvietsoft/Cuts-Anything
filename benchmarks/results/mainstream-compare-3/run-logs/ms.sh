#!/bin/bash
# Mainstream comparison of the int8 dist build.
# usage: ms.sh sync <harness commit>            copy the harness to the run root once
#        ms.sh prepare
#        ms.sh run <cpu> <driver cpus> <binaries> [runner args]
#        ms.sh py <driver cpus> <script> [args]   (runner.py judge/quality/replay, summarize.py, ...)
set -u
mode=$1; shift
c=${ZC:-3a7c67b8}
D=~/zword-bench/b12-rebase-$c
RUN_ROOT=~/zword-bench/b12-rebase-msrun
R=$RUN_ROOT/src/benchmarks/replay/mainstream-compare
export MS_OUT=~/zword-bench/b12-rebase-results/mainstream-compare-3
export MS_WORK=~/zword-bench/b12-rebase-work/ms
export ZWORD_BIN_DIR=$D/target/dist
export GATE_RESULTS=~/zword-bench/b12-rebase-results/borer-compare-batch11
export QEMU_AARCH64=~/zword-bench/tools/qemu-aarch64
export COMPETITOR_CACHE=~/zword-bench/competitor-cache-units
export PEER_REPEAT=3 SWEEP_BUDGET_S=900 FUNC_TIMEOUT_S=60 TEXT_BUDGET_S=1200 CALL_TIMEOUT_S=900 LONG_RUN_S=300 RETDEC_ANALYSE_BUDGET_S=3600
export PYTHONDONTWRITEBYTECODE=1
mkdir -p $MS_OUT $MS_WORK
case $mode in
sync)
  hc=$1; H=~/zword-bench/b12-rebase-harness-$hc
  if [ ! -d $H ]; then mkdir -p $H && tar -x -C $H -f /mnt/c/zb12-rebase/harness-$hc.tar; fi
  mkdir -p $RUN_ROOT/src/benchmarks/replay
  for d in borer-compare competitor-cache native-replay peer-compare mainstream-compare; do
    rsync -a --delete --exclude __pycache__ "$H/benchmarks/replay/$d/" "$RUN_ROOT/src/benchmarks/replay/$d/"
  done
  rsync -a --delete "$H/include/" "$RUN_ROOT/src/include/"
  echo synced $hc
  ;;
prepare)
  taskset -c 30,31 python3 -I $R/runner.py prepare
  ;;
run)
  cpu=$1; dc=$2; bins=$3; shift 3
  export PEER_CPU=$cpu
  echo "ms run start $(date -Is) load $(cut -d' ' -f1-3 /proc/loadavg) cpu $cpu bins $bins"
  taskset -c $dc python3 -I $R/runner.py run --binaries $bins "$@"
  echo "ms run exit $? $(date -Is) load $(cut -d' ' -f1-3 /proc/loadavg)"
  ;;
py)
  dc=$1; s=$2; shift 2
  taskset -c $dc python3 -I $R/$s "$@"
  ;;
esac
