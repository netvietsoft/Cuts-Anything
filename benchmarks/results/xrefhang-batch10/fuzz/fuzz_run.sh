#!/bin/bash
# fuzz_run.sh <build dir> <tag> <mutants per binary> <seed> [binaries...]
# Writes mutated copies of the gate corpus under ~/zword-bench/b10-xrefhang-fuzz/<tag>/in,
# runs fuzz_one.sh on each (4 in parallel, CPUs 6-9) and the originals, and
# writes results.tsv.
B=$1; TAG=$2; N=$3; SEED=$4; shift 4
BINS=${@:-elf-x64-tar pe-x64-notepad.exe elf-a64-gofmt pe-x64-ntdll.dll macho-arm64-gofmt macho-arm64-BootabilityBrain elf-x64-python3.12 pe-x64-shell32.dll}
W=~/zword-bench/b10-xrefhang-fuzz/$TAG
rm -rf $W; mkdir -p $W/in $W/out
for b in $BINS; do
  cp /root/zword-bench/corpus/$b $W/in/$b.orig
  python3 -I /mnt/c/zb10-xrefhang/mutate.py /root/zword-bench/corpus/$b $W/in $N $SEED
done
ls $W/in | grep -v mutations.tsv | sed "s|^|$W/in/|" > $W/list
export LIMIT=${LIMIT:-60}
cat $W/list | taskset -c 6-9 xargs -P 4 -I{} bash /mnt/c/zb10-xrefhang/fuzz_one.sh $B/target/release/zword {} $W/out > $W/results.tsv
echo "done $(wc -l < $W/results.tsv) rows in $W/results.tsv"
