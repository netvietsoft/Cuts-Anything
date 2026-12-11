#!/usr/bin/env python3
"""Per-function differences of two m4same.py outputs on the same address list.
usage: m4diff.py <labelA> <labelB> <binary> <tag> [--text addr]"""
import json, os, sys, gzip
A, B, name, tag = sys.argv[1:5]
R = os.path.expanduser("~/zword-bench/b9-macho/runs")
def load(l):
    return {r["address"]: r for r in json.load(open(f"{R}/{l}/{name}/m4-{tag}.json"))["per_function"]}
a, b = load(A), load(B)
if len(sys.argv) > 5 and sys.argv[5] == "--text":
    for l in (A, B):
        t = json.load(gzip.open(f"{R}/{l}/{name}/m4-{tag}.texts.json.gz"))
        for ad in sys.argv[6:]:
            print(f"==== {l} {ad} meta={ {k: v for k, v in t[ad]['zword_meta'].items() if 'artifact' not in k} }")
            print("\n".join(t[ad]["zword"][:int(os.environ.get('LINES', '60'))]))
    sys.exit(0)
keys = ("status", "calls", "named_calls", "calls_with_args", "structured", "control", "gotos", "fallback", "has_output")
n = 0
for ad in a:
    d = {k: (a[ad].get(k), b[ad].get(k)) for k in keys if a[ad].get(k) != b[ad].get(k)}
    if d:
        n += 1
        print(ad, d)
print("changed functions:", n, "of", len(a))
print("unnamed-with-calls at", B, [ad for ad, r in b.items() if r.get("calls") and not r.get("named_calls")])
print("unnamed-with-calls at", A, [ad for ad, r in a.items() if r.get("calls") and not r.get("named_calls")])
print("calls-without-args at", B, [ad for ad, r in b.items() if r.get("calls") and not r.get("calls_with_args")])
