#!/bin/bash
# usage: guard2.sh <label> <rep>: speed_guard.py run for the 8 corpus binaries, one job per CPU of 3-6, two waves
L=$1; r=$2; D=~/zword-bench/b7-speed-$L; Z=$D/target/release
G=~/zword-bench/b7s/guard-$L; mkdir -p $G
python3 - <<'P'
import json, os
from pathlib import Path
W = os.path.expanduser("~/zword-bench/b7-speed-3d3c83b")
corpus = json.load(open(W + "/benchmarks/replay/borer-compare/corpus.json"))["corpus"]
home = Path.home() / "zword-bench/corpus"
rows = [{"name": r["name"], "path": str(home / r["name"]), "size": (home / r["name"]).stat().st_size, "sha256": r["sha256"]} for r in corpus]
Path(os.path.expanduser("~/zword-bench/b7s/manifest.json")).write_text(json.dumps({"corpus": rows}, indent=1))
P
wave() { local cpu=3; for n in "$@"; do o=$G/rep$r/jobs/$n/speed; mkdir -p $o; cp ~/zword-bench/b7s/manifest.json $o/
  ZWORD_BIN=$Z/zword ZWORD_MCP_BIN=$Z/zword-mcp BORER_BIN=/bin/true BENCH_OUT=$o BENCH_WORK=$G/work-$cpu \
  BENCH_CPU=$cpu BENCH_SWEEP_CPUS=$cpu BENCH_ONLY=$n PYTHONDONTWRITEBYTECODE=1 \
  taskset -c $cpu python3 $D/benchmarks/replay/fast-gate/speed_guard.py run > $G/rep$r-$n.log 2>&1 & cpu=$((cpu+1)); done; wait; }
echo "rep $r start $(date -Is) load $(cut -d' ' -f1-3 /proc/loadavg)"
wave pe-x64-shell32.dll elf-x64-python3.12 macho-arm64-BootabilityBrain pe-x64-ntdll.dll
wave elf-a64-gofmt macho-arm64-gofmt elf-x64-tar pe-x64-notepad.exe
echo "rep $r end $(date -Is) load $(cut -d' ' -f1-3 /proc/loadavg)"
