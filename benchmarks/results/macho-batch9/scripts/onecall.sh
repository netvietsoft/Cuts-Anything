#!/bin/bash
# One-call callers and xrefs for the new gate target at both commits, cold (fresh store) and warm (second process).
B=/root/zword-bench/corpus/macho-arm64-BootabilityBrain
for l in a95527c e2ba425; do
  if [ $l = a95527c ]; then z=/root/zword-bench/b9-macho-a95527c/target/release/zword; else z=/root/zword-bench/base-e2ba425/target/release/zword; fi
  S=~/zword-bench/b9-macho/runs/$l/onecall-store; rm -rf $S
  for a in 0x1d383c 0x29b910; do
    for mode in cold warm; do
      taskset -c 26 $z callers $B $a --limit 256 --store $S > /tmp/b9-onecall.json 2>/dev/null
      python3 - $l $a $mode <<'P'
import json, sys
d = json.load(open("/tmp/b9-onecall.json"))
print(sys.argv[1], sys.argv[2], sys.argv[3], "status", d.get("status"), "partial", d.get("partial"), "callers", [(c.get("name") or c.get("address"), c.get("call_sites")) for c in d.get("callers", [])])
P
    done
  done
  rm -rf $S
done
rm -f /tmp/b9-onecall.json
