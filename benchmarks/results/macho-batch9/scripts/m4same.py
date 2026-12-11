#!/usr/bin/env python3
"""Metric 4 of one zword build on a FIXED list of addresses (so two builds are compared on
the same functions), scored with the gate's own parser (m4_quality.analyze_zword, aggregate).
usage: m4same.py <label> <zword-src-with-benchmarks> <zword-mcp-bin> <binary-name> <addresses.json> <tag>
Uses a copy of the swept store of sweep.py. Writes runs/<label>/<name>/m4-<tag>.json
"""
import json, os, sys, shutil, gzip
label, src, mcpbin, name, addr_file, tag = sys.argv[1:7]
os.environ.setdefault("ZWORD_BIN", mcpbin.replace("zword-mcp", "zword"))
os.environ["ZWORD_MCP_BIN"] = mcpbin
os.environ.setdefault("BORER_BIN", os.path.expanduser("~/zword-bench/peers/borer-v0.3.0/borer"))
R = os.path.expanduser(f"~/zword-bench/b9-macho/runs/{label}/{name}")
os.environ["BENCH_OUT"] = R + "/m4-out"
os.environ["BENCH_WORK"] = R + "/m4-work"
os.environ.setdefault("BENCH_CPU", "26")
sys.path.insert(0, src + "/benchmarks/replay/borer-compare")
from common import Config
from tools import Zword
from mcpclient import McpError
import m4_quality as q
cfg = Config()
summary = json.load(open(R + "/summary.json"))
store = R + "/m4-store-" + tag
os.environ["BENCH_WORK"] = R + "/m4-work-" + tag
shutil.rmtree(store, ignore_errors=True)
shutil.copytree(R + "/store", store)
addresses = json.load(open(addr_file))
symbols = q.binary_symbols(str(cfg.corpus / name))
known = frozenset(symbols["names"])
z = Zword(cfg, store, stderr_path=R + "/m4-zword.err")
rows, texts = [], {}
for a in addresses:
    try:
        lines, meta = z.decompile(summary["binary_id"], a)
    except McpError as e:
        lines, meta = [], {"error": str(e)[:300]}
    r = q.analyze_zword(lines, meta, a, known); r["address"] = a
    rows.append(r); texts[a] = {"zword": lines, "zword_meta": meta}
z.close()
agg = q.aggregate(rows, len(addresses))
json.dump({"aggregate": agg, "per_function": rows}, open(f"{R}/m4-{tag}.json", "w"), indent=1)
json.dump(texts, gzip.open(f"{R}/m4-{tag}.texts.json.gz", "wt"))
keys = ("sampled", "share_with_output", "share_structured", "functions_with_calls", "share_named_call_targets_among_functions_with_calls",
        "share_call_arguments_among_functions_with_calls", "share_named_call_targets_of_sample", "statuses")
print(label, name, tag, json.dumps({k: agg.get(k) for k in keys}))
