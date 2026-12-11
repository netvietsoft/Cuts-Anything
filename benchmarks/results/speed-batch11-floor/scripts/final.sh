#!/bin/bash
# final.sh: on the final merge 3e0bc53b: three guard runs and their baseline, the floor of the final dist build,
# the two fast gates (plain int8 5db97b0a release with its own harness; this branch's dist build with its harness)
B=/root/zword-bench
NOTE= bash /mnt/c/zb11-floor/g3.sh d3e0b $B/b11-floor-3e0bc53b/target/dist 2>&1 | grep -E "start|end|pe-x64|wrote"
bash /mnt/c/zb11-floor/floor.sh $B/b11-floor-3e0bc53b/target/dist/zword d3e0b 7 5 | tail -6
bash /mnt/c/zb11-floor/gate.sh int8-5db97b0a $B/b11-floor-5db97b0a $B/b11-floor-5db97b0a/target/release
bash /mnt/c/zb11-floor/gate.sh floor-3e0bc53b $B/b11-floor-3e0bc53b $B/b11-floor-3e0bc53b/target/dist
cd /mnt/c/zb11-floor/res && python3 ../scripts/gcmp.py gate-int8-5db97b0a-summary.json gate-floor-3e0bc53b-summary.json > gate-cmp-final.txt 2>&1; tail -30 gate-cmp-final.txt
