#!/bin/bash
# usage: xref.sh <label> <zword-bin> <addr>...   xref-build on a copy of the swept store, then xref-to per address
label=$1; z=$2; shift 2
R=~/zword-bench/b9-macho/runs/$label/macho-arm64-BootabilityBrain
S=$R/xref-store
if [ ! -d $S ]; then cp -r $R/store $S; fi
bid=$(python3 -c "import json;print(json.load(open('$R/summary.json'))['binary_id'])")
sid=$(python3 -c "import json;print(json.load(open('$R/summary.json'))['sweep_id'])")
taskset -c 28 $z xref-build $bid $sid --store $S > $R/xref-build.json 2> $R/xref-build.err
echo "xref-build exit $?"
iid=$(python3 -c "import json;d=json.load(open('$R/xref-build.json'));print(d.get('index_id') or d['index']['index_id'])")
python3 -c "import json;d=json.load(open('$R/xref-build.json'));print(json.dumps(d)[:900])"
for a in "$@"; do
  echo "== xref-to $a ($label)"
  taskset -c 28 $z xref-to $bid $iid $a --store $S > $R/xref-to-$a.json 2> $R/xref-to-$a.err
  echo "exit $?"; head -c 300 $R/xref-to-$a.err
  python3 - $R/xref-to-$a.json <<'P'
import json,sys
d=json.load(open(sys.argv[1]))
print("keys", list(d.keys()))
for k,v in d.items():
    if k!="index":
        print(" ", k, json.dumps(v)[:1500])
P
done
