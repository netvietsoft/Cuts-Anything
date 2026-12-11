B=/root/zword-bench
S=/mnt/c/zb11-floor/scripts/speedgoal.py
python3 $S --zdir $B/b11-floor-3e0bc53b/target/dist --cpu 7 --runs 5 --out /mnt/c/zb11-floor/res/speedgoal-dist-3e0bc53b > /mnt/c/zb11-floor/res/speedgoal-dist.log 2>&1 &
python3 $S --zdir $B/b11-floor-5db97b0a/target/release --cpu 5 --runs 3 --work $B/b11-floor-work/speedgoal-rel --out /mnt/c/zb11-floor/res/speedgoal-release-5db97b0a > /mnt/c/zb11-floor/res/speedgoal-rel.log 2>&1 &
wait
echo done
