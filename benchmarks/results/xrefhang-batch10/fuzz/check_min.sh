#!/bin/bash
for b in int8 fix1; do for f in macho-huge-const.dylib elf-huge-init-array; do
  rm -rf /root/zword-bench/b10-xrefhang-st; s=$(date +%s%N)
  timeout -s KILL 20 /root/zword-bench/b10-xrefhang-$b/target/release/zword prepare --wait --no-strings --store /root/zword-bench/b10-xrefhang-st /mnt/c/zb10-xrefhang/$f > /dev/null 2>&1
  echo "$b $f exit $? $(( ($(date +%s%N)-s)/1000000 )) ms"
done; done
rm -rf /root/zword-bench/b10-xrefhang-st
