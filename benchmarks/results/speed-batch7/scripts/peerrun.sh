#!/bin/bash
# usage: peerrun.sh <label> <zword bin dir> <harness tree>: the peer harness's zword `analyse` unit (supports +
# analyse: import, sweep-prepare, sweep-run --all --workers 1, sweep-progress, prepare --wait, in bwrap with
# GNU time, PEER_REPEAT=3, medians) on tar and python3.12, on CPU 5
L=$1; BIN=$2; H=$3
export PYTHONDONTWRITEBYTECODE=1 PEER_CPU=5 PEER_REPEAT=3
export PEERS_OUT=~/zword-bench/results/b7-speed-peers PEERS_WORK=~/zword-bench/work/b7-speed-peers-$L ZWORD_BIN_DIR=$BIN
mkdir -p $PEERS_OUT $PEERS_WORK
cd $H/benchmarks/replay/peer-compare
[ -f $PEERS_OUT/samples.json ] || taskset -c 3-6 python3 peers.py prepare > $PEERS_OUT/prepare.log 2>&1 || { tail $PEERS_OUT/prepare.log; exit 1; }
for b in elf-x64-tar elf-x64-python3.12; do
  taskset -c 3-6 python3 peers.py unit zword $b analyse > $PEERS_WORK/$b.log 2>&1
  cp $PEERS_OUT/raw/$b/zword.analyse.json $PEERS_OUT/$L.$b.analyse.json
  python3 -c '
import json,sys
d=json.load(open(sys.argv[1])); a=d["steps"]["analyse"]; r=a.get("result") or {}
print(sys.argv[2], sys.argv[3], a.get("status"), "cpu", r.get("cpu"), "wall", r.get("wall"), "rss", r.get("rss"), "functions", r.get("functions"), "decompiled", r.get("decompiled"), "samples_cpu", [s.get("cpu") for s in r.get("samples",[])], "build", d.get("build"))
' $PEERS_OUT/$L.$b.analyse.json $L $b
done
