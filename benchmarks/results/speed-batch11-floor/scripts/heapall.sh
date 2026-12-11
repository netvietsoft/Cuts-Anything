#!/bin/bash
# usage: heapall.sh <label> <zword with line tables> : heap profiles of the one-worker sweep-run of notepad, ntdll,
# shell32 and the small ELF (sort), at once on CPUs 4-7, then the owners (compose2.sh's rules) of each.
L=$1; Z=$2
R=/mnt/c/zb11-floor/res/heap; mkdir -p $R
bash /mnt/c/zb11-floor/heap1.sh $Z ~/zword-bench/corpus/pe-x64-notepad.exe 4 $R/$L-notepad.dump &
bash /mnt/c/zb11-floor/heap1.sh $Z ~/zword-bench/corpus/pe-x64-ntdll.dll 5 $R/$L-ntdll.dump &
bash /mnt/c/zb11-floor/heap1.sh $Z ~/zword-bench/corpus/pe-x64-shell32.dll 6 $R/$L-shell32.dump &
bash /mnt/c/zb11-floor/heap1.sh $Z ~/zword-bench/work/rob4/corpus/files/0344-sort 7 $R/$L-sort.dump &
wait
source <(sed -n '/^export/,/^export DEPTH/p' /mnt/c/zb11-floor/scripts/compose2.sh)
for n in notepad ntdll shell32 sort; do
  python3 /mnt/c/zb11-floor/scripts/heapsym.py $R/$L-$n.dump $Z 40 > $R/$L-$n.owners.txt 2>&1
done
