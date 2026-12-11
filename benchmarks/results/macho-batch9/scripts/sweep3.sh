#!/bin/bash
# usage: sweep3.sh <label> <zword-bin> [cpu-base]
label=$1; z=$2; base=${3:-27}
C=/root/zword-bench/corpus
python3 /mnt/c/zb9-macho/scripts/sweep.py $label $z $C/macho-arm64-BootabilityBrain $base &
python3 /mnt/c/zb9-macho/scripts/sweep.py $label $z $C/elf-a64-gofmt $((base+1)) &
python3 /mnt/c/zb9-macho/scripts/sweep.py $label $z $C/macho-arm64-gofmt $((base+2)) &
wait
