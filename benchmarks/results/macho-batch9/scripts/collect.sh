#!/bin/bash
# Copy the small evidence files of this track into the worktree's results directory.
OUT=${ZWORD_ROOT:-$PWD}/benchmarks/results/macho-batch9
R=~/zword-bench/b9-macho/runs
mkdir -p $OUT/scripts $OUT/causes $OUT/evidence $OUT/controls
cd /mnt/c/zb9-macho/scripts
cp machoinfo.py lsda.py inline52.py residual.py partial_evidence.py sweep.py diag.py cmp.py m4same.py m4diff.py alltexts.py allcmp.py \
   bisect_check.py dsc.py dsc_inline.py scan.sh sweep3.sh xref.sh causes.sh text.py dev.sh winbuild.sh wintest.sh m5fail.py $OUT/scripts/
cp /mnt/c/zb9-macho/causes/causes-*.txt $OUT/causes/
cp /mnt/c/zb9-macho/cmp-a95527c-e2ba425.txt $OUT/causes/turned-partial-by-cause.txt
cp /mnt/c/zb9-macho/inline-data-e2ba425-macho-arm64-BootabilityBrain.json $OUT/evidence/inline-data-52.json
for b in macho-arm64-BootabilityBrain elf-a64-gofmt macho-arm64-gofmt; do
  python3 - $R/cmp-a95527c-e2ba425-$b.json $OUT/evidence/status-changes-$b.json <<'P'
import json, sys
d = json.load(open(sys.argv[1]))
json.dump({"gone": d["gone"], "new": d["new"], "turned_partial": sorted(d["turned_partial"], key=lambda a: int(a, 16)),
           "turned_complete": sorted(d["turned_complete"], key=lambda a: int(a, 16)), "turned_partial_groups": d["turned_partial_groups"]},
          open(sys.argv[2], "w"), indent=0)
P
  for l in a95527c e2ba425; do cp $R/$l/$b/summary.json $OUT/evidence/sweep-$l-$b.json; done
  cp $R/allcmp-a95527c-e2ba425-$b.json $OUT/evidence/call-naming-$b.json 2>/dev/null
done
for l in a95527c e2ba425; do for i in libdispatch.dylib libobjc.A.dylib; do cp /mnt/c/zb9-macho/dsc/$l/$i/summary.json $OUT/controls/$l-$i.json; done; done
du -sh $OUT; ls $OUT $OUT/evidence | head -40
