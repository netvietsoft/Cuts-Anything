#!/bin/bash
# Timed rows on 3a7c67b8, one job at a time. usage: timed.sh <part...>   parts: gate ghidra ms
# Before every step: load average and the busiest processes (to tell this track's own jobs from others').
set -u
L=/mnt/c/zb12-rebase/logs/timed-load.log
note() { echo "=== $1 $(date -Is) load $(cut -d' ' -f1-3 /proc/loadavg)" | tee -a $L; ps -eo psr,pcpu,etime,comm --sort=-pcpu | head -6 >> $L; }
for part in "$@"; do
case $part in
gate)
  for s in m1_sweep; do note "gate $s r1"; bash /mnt/c/zb12-rebase/gate.sh 566237c2 18 16 $s; done
  note "gate m1_sweep r2"; SWEEP_RUN_LABEL=r2 bash /mnt/c/zb12-rebase/gate.sh 566237c2 18 16 m1_sweep
  note "gate m1_sweep r3"; SWEEP_RUN_LABEL=r3 bash /mnt/c/zb12-rebase/gate.sh 566237c2 18 16 m1_sweep
  for s in m2_first m3_warm m6_agent summarize; do note "gate $s"; bash /mnt/c/zb12-rebase/gate.sh 566237c2 18 16 $s; done
  ;;
ghidra)
  for s in peers_m1 peers_first peers_warm peers_agent ghidra_first ghidra_warm ghidra_agent ghidra_fast; do
    note "ghidra $s"; bash /mnt/c/zb12-rebase/ghidra.sh 566237c2 18 16 - $s
  done
  # Speed-tuned analysis: ghidra-compare-2's fastest configuration on these six; on python3.12 and
  # shell32 the fast configuration was faster (1,171 against 5,760 s and 949 against 1,084 s of CPU).
  note "ghidra ghidra_tuned"
  bash /mnt/c/zb12-rebase/ghidra.sh 566237c2 18 16 pe-x64-notepad.exe,elf-x64-tar,macho-arm64-gofmt,elf-a64-gofmt,pe-x64-ntdll.dll,macho-arm64-BootabilityBrain ghidra_tuned
  note "ghidra summarize"; bash /mnt/c/zb12-rebase/ghidra.sh 566237c2 18 16 - summarize
  ;;
ms)
  # zword's mainstream units again on the 3a7c67b8 build, one binary at a time on CPU 16, then
  # Borer's ask units (the parallel correctness run let two binaries' Borer and zword task
  # processes share a cold-state directory). MS_BINS names the binaries.
  for b in ${MS_BINS//,/ }; do
    note "ms zword $b"; bash /mnt/c/zb12-rebase/ms.sh run 16 18 $b --tools zword --force --no-post
  done
  for b in ${MS_BINS//,/ }; do
    note "ms borer ask $b"; bash /mnt/c/zb12-rebase/ms.sh run 16 18 $b --tools borer --phases ask --force --no-post
  done
  ;;
fr)
  # The mainstream fairness review rows, every tool (none taken from a cache), CPU 16.
  export FR_OUT=~/zword-bench/b12-rebase-results/mainstream-compare-3/fairness-review FR_WORK=~/zword-bench/b12-rebase-work/fr
  export PEERS_WORK=~/zword-bench/b12-rebase-work/ms PEERS_OUT=~/zword-bench/b12-rebase-results/mainstream-compare-3 PEER_CPU=16
  for w in zword-phases zword-text affinity competitors borer-callers live; do
    note "fr $w"; bash /mnt/c/zb12-rebase/ms.sh py 18 scripts/fairness_review.py $w
  done
  note "retime_live"
  cd ~/zword-bench/b12-rebase-msrun/src/benchmarks/replay/peer-compare
  MS_OUT=$PEERS_OUT MS_WORK=$PEERS_WORK ZWORD_BIN_DIR=~/zword-bench/b12-rebase-3a7c67b8/target/dist \
    taskset -c 18 python3 -I retime_live.py run --harness mainstream --tools zword,borer,radare2,rizin,ghidra-mcp,angr \
    --binaries pe-x64-notepad.exe,elf-x64-tar,macho-arm64-gofmt,elf-a64-gofmt,pe-x64-ntdll.dll,elf-x64-python3.12,macho-arm64-BootabilityBrain,pe-x64-shell32.dll \
    --out $PEERS_OUT
  cd - >/dev/null
  ;;
esac
done
note "timed done"
