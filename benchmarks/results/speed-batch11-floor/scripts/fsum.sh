# fsum.sh <label> <zword>: full floorsum of the last rep of each floor step
cd ~/zword-bench/b11-floor-work/floor-$1
for s in version inspect-wasm import-elf prepare-elf run-elf; do python3 /mnt/c/zb11-floor/scripts/floorsum.py $s.dump $2 $s; done
