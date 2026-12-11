# g3cmp.sh <label> <zword dir>: three guard runs, then each compared with the committed baseline
bash /mnt/c/zb11-floor/g3.sh $1 $2 > /mnt/c/zb11-floor/res/g3-$1.log 2>&1
for r in 1 2 3; do bash /mnt/c/zb11-floor/cmp.sh $1 $r | grep '^| [ep]'; done
