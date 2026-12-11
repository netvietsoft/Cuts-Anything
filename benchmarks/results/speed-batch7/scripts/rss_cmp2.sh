#!/bin/bash
B=~/zword-bench; V2=$B/b7-speed-810afde-v2/target/release/zword; V3=$B/b7-speed-810afde/target/release/zword
for n in elf-x64-tar elf-x64-python3.12; do
  bash /mnt/c/zb7s/rss_try.sh $V2 $n 3 MIMALLOC_PURGE_DELAY=0 &
  bash /mnt/c/zb7s/rss_try.sh $V2 $n 4 MIMALLOC_ARENA_EAGER_COMMIT=0 MIMALLOC_PURGE_DELAY=0 &
  bash /mnt/c/zb7s/rss_try.sh $V3 $n 5 MIMALLOC_ARENA_EAGER_COMMIT=0 MIMALLOC_PURGE_DELAY=0 &
  bash /mnt/c/zb7s/rss_try.sh $V2 $n 6 MIMALLOC_ARENA_EAGER_COMMIT=0 &
  wait
done
