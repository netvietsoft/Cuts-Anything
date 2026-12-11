#!/bin/bash
# usage: floor.sh <zword> <label> [cpu] [reps]
# The process floor of three small runs, under GNU time and the floordump shim (memory-batch9/scripts/floordump.c):
#   --version; inspect of a 92-byte unsupported file (wasm); import + sweep-prepare + sweep-run --all --workers 1
#   of a 105 KiB ELF (coreutils sort, robustness corpus id 344).
# The executable is read whole into the page cache first (the state right after a build).
# Output: one brief line per step and rep (floorsum.py) into /mnt/c/zb11-floor/res/floor-<label>.txt
Z=$1; L=$2; C=${3:-7}; R=${4:-5}
S=/mnt/c/zb11-floor/scripts
D=~/zword-bench/b11-floor-work/floor-$L; rm -rf $D; mkdir -p $D /mnt/c/zb11-floor/res
SO=~/zword-bench/b11-floor-work/floordump.so
[ -f $SO ] || gcc -O2 -fPIC -shared -o $SO $S/floordump.c
WASM=~/zword-bench/work/rob4/corpus/files/0516-wasm.wasm
ELF=~/zword-bench/work/rob4/corpus/files/0344-sort
OUT=/mnt/c/zb11-floor/res/floor-$L.txt; : > $OUT
export LC_ALL=C
cat $Z > /dev/null
step() { # rep, name, args...
  local r=$1 n=$2; shift 2
  /usr/bin/time -q -f "%M" -o $D/$n.kib env FLOORDUMP_OUT=$D/$n.dump LD_PRELOAD=$SO taskset -c $C $Z "$@" > $D/$n.out 2> $D/$n.err
  echo "$r $n $(cat $D/$n.kib) | $(python3 $S/floorsum.py $D/$n.dump $Z "" brief)" >> $OUT
}
jid() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' $1 $2; }
for r in $(seq 1 $R); do
  W=$D/s$r; rm -rf $W
  step $r version --version
  step $r inspect-wasm inspect $WASM --limit 100
  step $r import-elf import $ELF --store $W
  id=$(jid $D/import-elf.out binary_id)
  step $r prepare-elf sweep-prepare $id --store $W
  sw=$(jid $D/prepare-elf.out sweep_id)
  step $r run-elf sweep-run $id $sw --all --workers 1 --store $W
  rm -rf $W
done
python3 $S/floormed.py $OUT
