#!/bin/bash
# usage: ident.sh <label> <zword> [names...]: one-worker sweep of each corpus binary (one per CPU 0-7, at once)
# with every result row read back and hashed (collect.py), into /mnt/c/zb11-floor/res/ident-<label>-<binary>.json
L=$1; Z=$2; shift 2
NAMES=${@:-pe-x64-shell32.dll elf-x64-python3.12 macho-arm64-BootabilityBrain pe-x64-ntdll.dll elf-a64-gofmt macho-arm64-gofmt elf-x64-tar pe-x64-notepad.exe}
mkdir -p /mnt/c/zb11-floor/res
cpu=0
for n in $NAMES; do
  bash /mnt/c/zb11-floor/sweep1.sh $Z $n ~/zword-bench/b11-floor-work/ident-$cpu $cpu /mnt/c/zb11-floor/res/ident-$L-$n 1 &
  cpu=$((cpu+1))
done
wait
