#!/bin/bash
# final2.sh: on 67ac0b63 (int8 cb27ec82 merged plus round 2): three guard runs and their baseline, the floor,
# the two fast gates in one session (plain int8 cb27ec82 release, its harness; this branch's dist, its harness),
# then the speedgoal data-flow group on the final build.
B=/root/zword-bench
bash /mnt/c/zb11-floor/g3.sh d67ac $B/b11-floor-67ac0b63/target/dist 2>&1 | grep -E "end|pe-x64|wrote"
for r in 1 2 3; do bash /mnt/c/zb11-floor/cmp.sh d67ac $r | grep '^| [epm]'; done
bash /mnt/c/zb11-floor/floor.sh $B/b11-floor-67ac0b63/target/dist/zword d67ac 7 5 | tail -6
bash /mnt/c/zb11-floor/gate.sh int8-cb27ec82 $B/b11-floor-cb27ec82 $B/b11-floor-cb27ec82/target/release
bash /mnt/c/zb11-floor/gate.sh floor-67ac0b63 $B/b11-floor-67ac0b63 $B/b11-floor-67ac0b63/target/dist
cd /mnt/c/zb11-floor/res && python3 ../scripts/gcmp.py gate-int8-cb27ec82-summary.json gate-floor-67ac0b63-summary.json > gate-cmp-final2.txt 2>&1; tail -30 gate-cmp-final2.txt
python3 /mnt/c/zb11-floor/scripts/speedgoal.py --zdir $B/b11-floor-67ac0b63/target/dist --cpu 7 --runs 5 --only dataflow --out /mnt/c/zb11-floor/res/speedgoal-dataflow-67ac0b63 > /mnt/c/zb11-floor/res/sg-df.log 2>&1
grep "Data flow" /mnt/c/zb11-floor/res/speedgoal-dataflow-67ac0b63.md | cut -c1-300
