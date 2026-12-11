#!/bin/bash
# vo.sh <zword> <label> [record]: cold `value-origin` on shell32 (fresh store, CLI, CPU 7) under perf stat;
# with record, a perf record -g profile summarised by perf report into /mnt/c/zb11-floor/res/vo-<label>.report
Z=$1; L=$2
PERF=/usr/lib/linux-tools/6.8.0-151-generic/perf
W=~/zword-bench/b11-floor-work/vo-$L; rm -rf $W; mkdir -p $W
cp /root/zword-bench/corpus/pe-x64-shell32.dll $W/shell32.dll
for r in 1 2 3; do
  rm -rf $W/st
  /usr/bin/time -f "%e %U %S %M" -o $W/t taskset -c 7 $PERF stat -x, -e instructions:u,task-clock -o $W/p -- $Z value-origin $W/shell32.dll 0x180051cbe --what arg:1 --budget-ms 600000 --store $W/st > $W/out.json
  echo "$L run $r wall/user/sys/rss $(cat $W/t) $(grep -E 'instructions' $W/p | cut -d, -f1) status $(python3 -c 'import json,sys;print(json.load(open(sys.argv[1])).get("status"))' $W/out.json)"
done
if [ -n "${3:-}" ]; then
  rm -rf $W/st
  taskset -c 7 $PERF record -F 4000 -g -o $W/perf.data -- $Z value-origin $W/shell32.dll 0x180051cbe --what arg:1 --budget-ms 600000 --store $W/st > /dev/null 2>&1
  $PERF report -i $W/perf.data --no-children --sort symbol --stdio 2>/dev/null | grep -v "^#" | grep "%" | head -60 > /mnt/c/zb11-floor/res/vo-$L.report
  $PERF report -i $W/perf.data --children --sort symbol --stdio -g none 2>/dev/null | grep -v "^#" | grep "%" | head -80 > /mnt/c/zb11-floor/res/vo-$L.children
fi
rm -rf $W
