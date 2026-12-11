#!/bin/bash
B=~/zword-bench
echo "start $(date -Is) load $(cut -d' ' -f1-3 /proc/loadavg)"
bash /mnt/c/zb7s/peerrun.sh e34d85c-release $B/b7-speed-e34d85c/target/release $B/b7-speed-f0a41ef
bash /mnt/c/zb7s/peerrun.sh f0a41ef-release $B/b7-speed-f0a41ef/target/release $B/b7-speed-f0a41ef
bash /mnt/c/zb7s/peerrun.sh f0a41ef-dist-pgo-mimalloc $B/builds/f0a41ef-dist-pgo-mimalloc $B/b7-speed-f0a41ef
echo "end $(date -Is) load $(cut -d' ' -f1-3 /proc/loadavg)"
