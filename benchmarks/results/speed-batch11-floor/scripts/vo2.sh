#!/bin/bash
# vo2.sh <zword>: cold value-origin on shell32 under perf record --call-graph dwarf; callers of read/pread/memmove
Z=$1
PERF=/usr/lib/linux-tools/6.8.0-151-generic/perf
W=~/zword-bench/b11-floor-work/vo2; rm -rf $W; mkdir -p $W
cp /root/zword-bench/corpus/pe-x64-shell32.dll $W/shell32.dll
taskset -c 7 $PERF record -F 2000 --call-graph dwarf,16384 -o $W/perf.data -- $Z value-origin $W/shell32.dll 0x180051cbe --what arg:1 --budget-ms 600000 --store $W/st > /dev/null 2>&1
$PERF report -i $W/perf.data --children --sort symbol --stdio -g none --percent-limit 2 2>/dev/null | grep -v "^#" | grep "%" | grep -v "\[k\]" | head -70 | cut -c1-200 > /mnt/c/zb11-floor/res/vo2.children
$PERF report -i $W/perf.data --no-children --sort symbol --stdio -g caller,0.5,callee --percent-limit 4 -S __memmove_avx512_unaligned_erms 2>/dev/null | grep -v "^#" | head -80 | cut -c1-200 > /mnt/c/zb11-floor/res/vo2.memmove
rm -rf $W
