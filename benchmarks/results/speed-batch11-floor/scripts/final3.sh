#!/bin/bash
# final3.sh: after merging int8 fb0e8f47 (c4418da8): one guard run per rep against the committed baseline, the two
# fast gates in one session (plain int8 fb0e8f47 release; this branch's dist), and their comparison.
B=/root/zword-bench
bash /mnt/c/zb11-floor/g3.sh dc441 $B/b11-floor-c4418da8/target/dist 2>&1 | grep -E "end|wrote"
for r in 1 2 3; do bash /mnt/c/zb11-floor/cmp.sh dc441 $r | grep '^| [epm]'; done
bash /mnt/c/zb11-floor/gate.sh int8-fb0e8f47 $B/b11-floor-fb0e8f47 $B/b11-floor-fb0e8f47/target/release
bash /mnt/c/zb11-floor/gate.sh floor-c4418da8 $B/b11-floor-c4418da8 $B/b11-floor-c4418da8/target/dist
cd /mnt/c/zb11-floor/res && python3 ../scripts/gcmp.py gate-int8-fb0e8f47-summary.json gate-floor-c4418da8-summary.json > gate-cmp-final3.txt 2>&1; tail -30 gate-cmp-final3.txt
