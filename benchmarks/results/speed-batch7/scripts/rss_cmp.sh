#!/bin/bash
# RSS/CPU of allocator variants on tar and python3.12, four builds at once on CPUs 3-6
B=~/zword-bench
mv "$B/b7-speed-810afde-\"no_thp\"" $B/b7-speed-810afde-nothp 2>/dev/null
mv "$B/b7-speed-810afde-\"v2\"" $B/b7-speed-810afde-v2 2>/dev/null
for n in elf-x64-tar elf-x64-python3.12 pe-x64-shell32.dll; do
  bash /mnt/c/zb7s/rss_try.sh $B/b7-speed-3d3c83b/target/release/zword $n 3 ALLOC=system &
  bash /mnt/c/zb7s/rss_try.sh $B/b7-speed-810afde/target/release/zword $n 4 ALLOC=v3 &
  bash /mnt/c/zb7s/rss_try.sh $B/b7-speed-810afde-nothp/target/release/zword $n 5 ALLOC=v3-no_thp &
  [ -x $B/b7-speed-810afde-v2/target/release/zword ] && bash /mnt/c/zb7s/rss_try.sh $B/b7-speed-810afde-v2/target/release/zword $n 6 ALLOC=v2 &
  wait
done
