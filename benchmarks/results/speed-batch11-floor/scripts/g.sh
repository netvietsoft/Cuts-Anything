#!/bin/bash
# usage: g.sh <label> <zword bin dir> <rep> [harness tree]
# The fast gate's speed job (speed_guard.py run) for the eight corpus binaries, run alone, one job per
# CPU of 0-7, into ~/zword-bench/b11-floor-guard/<label>/rep<rep>/jobs/<binary>/speed/speed.json.
# (Adapted from benchmarks/results/bigfn-batch9/scripts/g.sh.)
L=$1; Z=$2; r=$3
H=${4:-$HOME/zword-bench/b11-floor-harness}
G=~/zword-bench/b11-floor-guard/$L; mkdir -p $G ~/zword-bench/b11-floor-work
SRC=$H python3 - <<'P'
import json, os
from pathlib import Path
W = os.environ["SRC"]
corpus = json.load(open(W + "/benchmarks/replay/borer-compare/corpus.json"))["corpus"]
home = Path.home() / "zword-bench/corpus"
rows = [{"name": r["name"], "path": str(home / r["name"]), "size": (home / r["name"]).stat().st_size, "sha256": r["sha256"]} for r in corpus]
Path(os.path.expanduser("~/zword-bench/b11-floor-work/manifest.json")).write_text(json.dumps({"corpus": rows}, indent=1))
P
echo "$L rep $r start $(date -Is) load $(cut -d' ' -f1-3 /proc/loadavg) $(sha256sum $Z/zword | cut -c1-16)"
cpu=0
for n in pe-x64-shell32.dll elf-x64-python3.12 macho-arm64-BootabilityBrain pe-x64-ntdll.dll elf-a64-gofmt macho-arm64-gofmt elf-x64-tar pe-x64-notepad.exe; do
  o=$G/rep$r/jobs/$n/speed; mkdir -p $o; cp ~/zword-bench/b11-floor-work/manifest.json $o/
  ZWORD_BIN=$Z/zword ZWORD_MCP_BIN=$Z/zword-mcp BORER_BIN=/bin/true BENCH_OUT=$o BENCH_WORK=~/zword-bench/b11-floor-work/guard-$L-$cpu \
  BENCH_CPU=$cpu BENCH_SWEEP_CPUS=$cpu BENCH_ONLY=$n PYTHONDONTWRITEBYTECODE=1 \
  taskset -c $cpu python3 $H/benchmarks/replay/fast-gate/speed_guard.py run > $G/rep$r-$n.log 2>&1 &
  cpu=$((cpu+1))
done
wait
echo "$L rep $r end $(date -Is) load $(cut -d' ' -f1-3 /proc/loadavg)"
python3 - $G/rep$r <<'P'
import json, sys, glob
for p in sorted(glob.glob(sys.argv[1] + "/jobs/*/speed/speed.json")):
    r = json.load(open(p))
    print(f'{r["binary"]:30} {r.get("status")} instr {r.get("instructions")} rss {r.get("peak_rss_kib")} {r.get("counts")}')
P
rm -rf ~/zword-bench/b11-floor-work/guard-$L-?
