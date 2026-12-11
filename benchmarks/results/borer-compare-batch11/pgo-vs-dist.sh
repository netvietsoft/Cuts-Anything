#!/bin/bash
# Whole-binary one-worker sweep (import, sweep-prepare, sweep-run --all --workers 1) of the dist and the
# dist+PGO build of 3a7c67b8, three alternating repetitions, pinned to one CPU. Prints CPU s and peak RSS.
set -u
CPU=${1:-28}
DIST=~/zword-bench/b12-rebase-3a7c67b8/target/dist/zword
PGO=~/zword-bench/b12-rebase-pgo-install-3a7c67b8/zword
W=~/zword-bench/b12-rebase-work/pgocmp; mkdir -p $W
OUT=/mnt/c/zb12-rebase/logs/pgocmp.tsv
echo -e "rep\tbuild\tbinary\tcpu_s\twall_s\tmax_rss_kib\tload" > $OUT
for rep in 1 2 3; do
  for build in dist pgo; do
    Z=$DIST; [ $build = pgo ] && Z=$PGO
    for n in pe-x64-notepad.exe elf-x64-tar macho-arm64-gofmt elf-a64-gofmt pe-x64-ntdll.dll elf-x64-python3.12 macho-arm64-BootabilityBrain pe-x64-shell32.dll; do
      S=$W/s-$build-$rep-$n
      mkdir -p $S
      tot=0; wall=0; rss=0
      id=$(taskset -c $CPU $Z import --store $S/store ~/zword-bench/corpus/$n 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("binary_id") or d.get("id"))')
      for step in prepare run; do
        if [ $step = prepare ]; then args="sweep-prepare --store $S/store $id"; else
          sid=$(cat $S/sid); args="sweep-run --store $S/store $id $sid --all --workers 1"; fi
        /usr/bin/time -f "%U %S %e %M" -o $S/t.$step taskset -c $CPU $Z $args > $S/out.$step 2>/dev/null
        [ $step = prepare ] && python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("sweep_id") or d.get("id"))' $S/out.prepare > $S/sid
      done
      read u1 s1 e1 m1 < $S/t.prepare; read u2 s2 e2 m2 < $S/t.run
      python3 -c "import sys; print(f'$rep\t$build\t$n\t{$u1+$s1+$u2+$s2:.3f}\t{$e1+$e2:.3f}\t{max($m1,$m2)}\t$(cut -d' ' -f1 /proc/loadavg)')" >> $OUT
    done
  done
done
cat $OUT
