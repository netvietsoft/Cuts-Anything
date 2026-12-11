#!/bin/bash
# usage: scan.sh <commit>...   build each commit in the one reused bisect dir (bins only),
# keep its executables under ~/zword-bench/b9-macho-bisect/bin/<commit>/ and sweep the three binaries.
set -u
D=~/zword-bench/b9-macho-bisect
mkdir -p $D/bin ~/zword-bench/b9-macho-logs
source ~/.cargo/env
for c in "$@"; do
  if [ ! -x $D/bin/$c/zword ]; then
    mkdir -p $D/tree; cd $D/tree
    find . -mindepth 1 -maxdepth 1 ! -name target -exec rm -rf {} +
    tar -x -f /mnt/c/zb9-macho/tars/src-$c.tar || { echo "no tar for $c"; continue; }
    start=$(date +%s)
    ZWORD_BUILD_COMMIT=$c taskset -c 20-29 cargo build --release --locked --offline -j 10 --bin zword --bin zword-mcp > ~/zword-bench/b9-macho-logs/scan-$c.log 2>&1
    rc=$?
    echo "build $c exit $rc in $(( $(date +%s) - start ))s"
    [ $rc = 0 ] || { tail -5 ~/zword-bench/b9-macho-logs/scan-$c.log; continue; }
    mkdir -p $D/bin/$c; cp target/release/zword target/release/zword-mcp $D/bin/$c/
  fi
  bash /mnt/c/zb9-macho/scripts/sweep3.sh $c $D/bin/$c/zword 27 | python3 -c "
import sys, json
for line in sys.stdin:
    try: d = json.loads(line)
    except ValueError: print(line.strip()[:200]); continue
    p = d['progress']; print('  ', d['label'], d['binary'], 'cand', p['candidate_count'], 'complete', p['complete'], 'partial', p['partial'], 'inline', d['plan'].get('inferred_macho_data_count'), 'rss', d['sweep_peak_rss_kib'])
"
done
