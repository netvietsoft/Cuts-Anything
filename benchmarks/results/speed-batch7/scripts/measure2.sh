#!/bin/bash
# usage: measure2.sh <labelA> <zwordA> <labelB> <zwordB>: every corpus binary swept with A then B back to back
# on the same CPU (one of 3-6), four binaries at a time; records as measure.sh does.
LA=$1; ZA=$2; LB=$3; ZB=$4
for L in $LA $LB; do mkdir -p /mnt/c/zb7s/res/$L; done
echo "start $(date -Is) load $(cut -d' ' -f1-3 /proc/loadavg)" | tee /mnt/c/zb7s/res/$LA/conditions.txt > /mnt/c/zb7s/res/$LB/conditions.txt
sha256sum $ZA >> /mnt/c/zb7s/res/$LA/conditions.txt; sha256sum $ZB >> /mnt/c/zb7s/res/$LB/conditions.txt
one() { local n=$1 c=$2
  bash /mnt/c/zb7s/sweep1.sh $ZA $n ~/zword-bench/b7s/work-$c $c /mnt/c/zb7s/res/$LA/$n > /mnt/c/zb7s/res/$LA/$n.log 2>&1
  bash /mnt/c/zb7s/sweep1.sh $ZB $n ~/zword-bench/b7s/work-$c $c /mnt/c/zb7s/res/$LB/$n > /mnt/c/zb7s/res/$LB/$n.log 2>&1; }
wave() { local cpu=3; for n in "$@"; do one $n $cpu & cpu=$((cpu+1)); done; wait; }
wave pe-x64-shell32.dll elf-x64-python3.12 macho-arm64-BootabilityBrain pe-x64-ntdll.dll
wave elf-a64-gofmt macho-arm64-gofmt elf-x64-tar pe-x64-notepad.exe
for L in $LA $LB; do echo "end $(date -Is) load $(cut -d' ' -f1-3 /proc/loadavg)" >> /mnt/c/zb7s/res/$L/conditions.txt; done
