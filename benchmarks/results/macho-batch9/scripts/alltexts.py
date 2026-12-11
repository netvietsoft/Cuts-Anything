#!/usr/bin/env python3
"""Dump the stored sweep pseudocode of every function of a sweep.py run and score every text
with the gate's call parser (m4_quality.analyze_zword).
usage: alltexts.py <label> <zword-bin> <binary-name> <src-with-benchmarks>
Writes runs/<label>/<name>/alltexts.json.gz (address -> lines) and allcalls.json (address -> row)."""
import gzip, json, os, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
label, zword, name, src = sys.argv[1:5]
R = os.path.expanduser(f"~/zword-bench/b9-macho/runs/{label}/{name}")
s = json.load(open(R + "/summary.json")); rows = json.load(open(R + "/rows.json"))
def text(a):
    row = rows[a]
    if not row.get("dec"):
        return a, None
    lines, offset = [], 0
    while offset is not None:
        out = subprocess.run([zword, "read-decompilation", s["binary_id"], a, row["dec"], "--store", s["store"], "--offset", str(offset), "--limit", "128"], capture_output=True, text=True)
        if out.returncode != 0:
            return a, None
        page = json.loads(out.stdout)
        lines += [l["text"] for l in page["lines"]]; offset = page.get("next_offset")
    return a, lines
with ThreadPoolExecutor(6) as ex:
    texts = dict(ex.map(text, list(rows)))
json.dump(texts, gzip.open(R + "/alltexts.json.gz", "wt"))
os.environ.setdefault("ZWORD_BIN", zword); os.environ.setdefault("ZWORD_MCP_BIN", zword); os.environ.setdefault("BORER_BIN", zword); os.environ.setdefault("BENCH_OUT", R + "/m4-out")
sys.path.insert(0, src + "/benchmarks/replay/borer-compare")
import m4_quality as q
known = frozenset(q.binary_symbols("/root/zword-bench/corpus/" + name)["names"])
out = {}
for a, lines in texts.items():
    if lines is None:
        out[a] = {"has_output": False}; continue
    r = q.analyze_zword(lines, {"status": rows[a]["status"], "instruction_count": 0}, a, known)
    out[a] = {k: r.get(k) for k in ("has_output", "calls", "named_calls", "calls_with_args", "structured", "fallback", "gotos", "control")}
json.dump(out, open(R + "/allcalls.json", "w"))
n = [r for r in out.values() if r.get("calls")]
print(label, name, "functions", len(out), "with output", sum(1 for r in out.values() if r.get("has_output")), "with calls", len(n),
      "with a named call", sum(1 for r in n if r["named_calls"]), "with call args", sum(1 for r in n if r["calls_with_args"]),
      "structured", sum(1 for r in out.values() if r.get("structured")),
      "total calls", sum(r["calls"] for r in n), "named", sum(r["named_calls"] for r in n), "with args", sum(r["calls_with_args"] for r in n))
