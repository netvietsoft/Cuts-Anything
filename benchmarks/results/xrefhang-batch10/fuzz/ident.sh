#!/bin/bash
# ident.sh : reference index id and counts of int8 vs fix builds on the gate corpus
for f in /root/zword-bench/corpus/*; do
  for b in int8 fix1; do
    st=/root/zword-bench/b10-xrefhang-ident-$b
    rm -rf $st
    /root/zword-bench/b10-xrefhang-$b/target/release/zword prepare --wait --store $st $f > $st.json 2>/dev/null
    python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); r=d["reference_index"]; print(sys.argv[2], sys.argv[3], d["function_index"]["index_id"][:16], r["index_id"][:16], r["references"], r["status"], d["string_index_id"][:16])' $st.json $(basename $f) $b
    # Byte-compare the published reference index files.
    find $st -name 'quick-references-v3.zwi' -exec sha256sum {} \; | awk '{print "   zwi " $1}'
    rm -rf $st $st.json
  done
done
