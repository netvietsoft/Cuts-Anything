#!/bin/bash
# usage: measure.sh <label> <zword>; all 8 corpus binaries, 4 at a time on CPUs 3-6
L=$1; Z=$2
R=/mnt/c/zb7s/res/$L; mkdir -p $R
echo "start $(date -Is) load $(cut -d' ' -f1-3 /proc/loadavg)" > $R/conditions.txt
sha256sum $Z >> $R/conditions.txt
run_wave() { local cpu=3; for n in "$@"; do bash /mnt/c/zb7s/sweep1.sh $Z $n ~/zword-bench/b7s/work-$cpu $cpu $R/$n > $R/$n.log 2>&1 & cpu=$((cpu+1)); done; wait; }
run_wave pe-x64-shell32.dll elf-x64-python3.12 macho-arm64-BootabilityBrain pe-x64-ntdll.dll
run_wave elf-a64-gofmt macho-arm64-gofmt elf-x64-tar pe-x64-notepad.exe
echo "end $(date -Is) load $(cut -d' ' -f1-3 /proc/loadavg)" >> $R/conditions.txt
cat $R/*.log
