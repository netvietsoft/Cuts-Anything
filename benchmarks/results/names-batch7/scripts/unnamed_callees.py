"""Callee spellings in the sampled functions whose calls zword leaves all
unnamed, by how many such functions call each.

usage: python3 unnamed_callees.py <gate results dir> <binary>"""
import collections
import gzip
import json
import sys

from diff_calls_lib import callees

results, name = sys.argv[1:3]
texts = json.load(gzip.open(f"{results}/raw/m4-quality/{name}.texts.json.gz"))
try:
    known = frozenset(json.load(gzip.open(f"{results}/raw/m4-quality/{name}.symbols.json.gz"))["names"])
except FileNotFoundError:
    known = frozenset()
count = collections.Counter()
funcs = collections.defaultdict(list)
n = 0
for addr, t in texts.items():
    z = callees(t.get("zword") or [], known, True)
    if z and not any(k == "named" for k, _, _ in z):
        n += 1
        for c in sorted({c for k, c, l in z}, key=str):
            count[c] += 1
            funcs[c].append(addr)
print(name, "functions with only unnamed calls:", n)
for c, k in count.most_common(60):
    print(f"{k:3} {c} {' '.join(funcs[c][:4])}")
