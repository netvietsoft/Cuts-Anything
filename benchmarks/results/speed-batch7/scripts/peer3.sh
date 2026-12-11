#!/bin/bash
# usage: peer3.sh <binary> <reps> <label=zword>...: the peer analyse() commands for each build at the same
# time, one build per CPU of 3,4,6, CPUs rotated every rep. Prints one line per build and rep.
N=$1; R=$2; shift 2
cpus=(3 4 6)
for r in $(seq 1 $R); do
  i=0
  for spec in "$@"; do
    l=${spec%%=*}; z=${spec#*=}
    c=${cpus[$(( (i + r) % 3 ))]}
    ( bash /mnt/c/zb7s/peer.sh $z $N $c 1 | sed "s/^/$l rep$r cpu$c /" ) &
    i=$((i+1))
  done
  wait
done
