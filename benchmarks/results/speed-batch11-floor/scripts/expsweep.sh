#!/bin/bash
# expsweep.sh <zword> <label>: one-worker sweep of the PE corpus binaries, SPARC sqlite3, MIPS gofmt and the AArch64
# counterparts, one per CPU 0-7 at once; stderr (experiment prints) and GNU time peak RSS of the run step kept in
# /mnt/c/zb11-floor/res/exp-<label>-<name>.{err,t}
Z=$1; L=$2
mkdir -p /mnt/c/zb11-floor/res
one() { # file cpu
  local f=$1 c=$2 n=$(basename $1)
  local W=~/zword-bench/b11-floor-work/exp-$L-$c; rm -rf $W; mkdir -p $W
  local b=$(taskset -c $c $Z import --store $W/st $f | python3 -c 'import json,sys;print(json.load(sys.stdin)["binary_id"])')
  local s=$(taskset -c $c $Z sweep-prepare --store $W/st $b | python3 -c 'import json,sys;print(json.load(sys.stdin)["sweep_id"])')
  /usr/bin/time -f "%U %e %M" -o /mnt/c/zb11-floor/res/exp-$L-$n.t taskset -c $c $Z sweep-run --store $W/st --workers 1 $b $s --all > $W/run.json 2> /mnt/c/zb11-floor/res/exp-$L-$n.err
  python3 /mnt/c/zb11-floor/scripts/collect_rows.py $Z $W/st $b $s > /mnt/c/zb11-floor/res/exp-$L-$n.rows
  rm -rf $W
}
C=/root/zword-bench/corpus
S=/root/zword-bench/b10-sparcetc-inputs
one $C/pe-x64-notepad.exe 0 & one $C/pe-x64-shell32.dll 1 & one $C/pe-x64-ntdll.dll 2 &
one $S/sparc-linked/sqlite3-sparcv9-O2 3 & one $S/sparc-linked/sqlite3-sparc-O2 4 & one $S/sqlite3-aarch64-O2 5 &
one /mnt/c/zb10-procs/go/gofmt-mips64 6 & one $C/elf-a64-gofmt 7 &
wait
for f in /mnt/c/zb11-floor/res/exp-$L-*.t; do n=${f%.t}; echo "$(basename $n) $(cat $f) rows $(head -c 80 $n.rows)"; done
