#!/usr/bin/env python3
"""Compare two sweep.py runs of one binary: discovery set, status transitions and the stored
diagnostics of the functions that turned partial.
usage: cmp.py <label-before> <label-after> <binary-name> [--list]
"""
import json, os, sys, collections, re
A, B, name = sys.argv[1:4]
R = os.path.expanduser("~/zword-bench/b9-macho/runs")
def load(label):
    d = f"{R}/{label}/{name}"
    rows = json.load(open(d + "/rows.json")); summ = json.load(open(d + "/summary.json"))
    diag = json.load(open(d + "/diag.json")) if os.path.exists(d + "/diag.json") else {}
    return rows, summ, diag
ra, sa, da = load(A); rb, sb, db = load(B)
key = lambda x: int(x, 16)
print(f"== {name}: {A} -> {B}")
for k in ("candidate_count", "complete", "partial", "unsupported", "failed"):
    print(f"   {k}: {sa['progress'].get(k)} -> {sb['progress'].get(k)}")
pa = sa['progress']['complete'] / sa['progress']['candidate_count']; pb = sb['progress']['complete'] / sb['progress']['candidate_count']
print(f"   complete share: {pa*100:.2f}% -> {pb*100:.2f}%   peak RSS KiB {sa['sweep_peak_rss_kib']} -> {sb['sweep_peak_rss_kib']}")
gone = sorted(set(ra) - set(rb), key=key); new = sorted(set(rb) - set(ra), key=key)
print(f"   gone {len(gone)} new {len(new)}")
trans = collections.defaultdict(list)
for a in set(ra) & set(rb):
    if ra[a]["status"] != rb[a]["status"]:
        trans[(ra[a]["status"], rb[a]["status"])].append(a)
for k, v in trans.items():
    print(f"   {k[0]} -> {k[1]}: {len(v)}")
def norm(r):
    r = re.sub(r"0x[0-9a-f]+", "0xADDR", r or "")
    r = re.sub(r"^\d+ ", "N ", r)
    return r
def cause(entry):
    reasons = sorted({norm(r) for r, _ in entry.get("reasons", [])})
    warns = sorted({norm(w) for w in (entry.get("graph_warnings") or [])}) if entry.get("graph_status") != "complete" else []
    return (tuple(reasons), tuple(warns))
turned = sorted(trans.get(("complete", "partial"), []), key=key)
groups = collections.defaultdict(list)
for a in turned:
    groups[cause(db.get(a, {}))].append(a)
print(f"   -- functions that turned partial, by stored diagnostics and graph warnings at {B}")
for (reasons, warns), v in sorted(groups.items(), key=lambda kv: -len(kv[1])):
    print(f"   {len(v):5}  reasons={list(reasons)} graph_warnings={list(warns)}  e.g. {' '.join(v[:5])}")
fixed = sorted(trans.get(("partial", "complete"), []), key=key)
groups2 = collections.defaultdict(list)
for a in fixed:
    groups2[cause(da.get(a, {}))].append(a)
print(f"   -- functions that turned complete, by their diagnostics at {A}")
for (reasons, warns), v in sorted(groups2.items(), key=lambda kv: -len(kv[1])):
    print(f"   {len(v):5}  reasons={list(reasons)} graph_warnings={list(warns)}  e.g. {' '.join(v[:5])}")
json.dump({"gone": gone, "new": new, "turned_partial": {a: db.get(a) for a in turned}, "turned_complete": {a: da.get(a) for a in fixed},
           "turned_partial_groups": [{"reasons": list(k[0]), "graph_warnings": list(k[1]), "functions": v} for k, v in sorted(groups.items(), key=lambda kv: -len(kv[1]))]},
          open(f"{R}/cmp-{A}-{B}-{name}.json", "w"), indent=1)
