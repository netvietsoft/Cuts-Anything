#!/usr/bin/env python3
"""Whole-binary comparison of call naming between two alltexts.py runs.
usage: allcmp.py <labelA> <labelB> <binary-name>"""
import json, os, sys, collections
A, B, name = sys.argv[1:4]
R = os.path.expanduser("~/zword-bench/b9-macho/runs")
a = json.load(open(f"{R}/{A}/{name}/allcalls.json")); b = json.load(open(f"{R}/{B}/{name}/allcalls.json"))
common = sorted(set(a) & set(b), key=lambda x: int(x, 16))
def agg(d, keys):
    n = [d[k] for k in keys if d[k].get("calls")]
    return {"functions": len(keys), "with_calls": len(n), "named_share": round(sum(1 for r in n if r["named_calls"]) / max(1, len(n)), 5),
            "args_share": round(sum(1 for r in n if r["calls_with_args"]) / max(1, len(n)), 5),
            "structured_share": round(sum(1 for k in keys if d[k].get("structured")) / max(1, len(keys)), 5),
            "calls": sum(r["calls"] for r in n), "named_calls": sum(r["named_calls"] for r in n), "calls_with_args": sum(r["calls_with_args"] for r in n)}
print(name, "common functions", len(common), "only", A, len(set(a) - set(b)), "only", B, len(set(b) - set(a)))
print("  ", A, "all:", agg(a, list(a))); print("  ", B, "all:", agg(b, list(b)))
print("  ", A, "common:", agg(a, common)); print("  ", B, "common:", agg(b, common))
lost_name, gained_name, lost_args, fewer_named, more_named, lost_struct, gained_struct = [], [], [], [], [], [], []
for k in common:
    x, y = a[k], b[k]
    if not x.get("has_output") or not y.get("has_output"): continue
    if x["named_calls"] and not y["named_calls"] and y["calls"]: lost_name.append(k)
    if not x["named_calls"] and x["calls"] and y["named_calls"]: gained_name.append(k)
    if x["calls_with_args"] and y["calls"] and not y["calls_with_args"]: lost_args.append(k)
    if y["named_calls"] < x["named_calls"]: fewer_named.append((k, x["calls"], x["named_calls"], y["calls"], y["named_calls"]))
    if y["named_calls"] > x["named_calls"]: more_named.append((k, x["calls"], x["named_calls"], y["calls"], y["named_calls"]))
    if x["structured"] and not y["structured"]: lost_struct.append(k)
    if y["structured"] and not x["structured"]: gained_struct.append(k)
print("   functions that lost every named call:", len(lost_name), lost_name[:20])
print("   functions that gained a named call:", len(gained_name), gained_name[:10])
print("   functions that lost every call argument:", len(lost_args), lost_args[:20])
print("   functions with fewer named calls:", len(fewer_named), fewer_named[:25])
print("   functions with more named calls:", len(more_named), more_named[:8])
print("   lost structured:", len(lost_struct), lost_struct[:20], "gained structured:", len(gained_struct), gained_struct[:10])
json.dump({"lost_name": lost_name, "gained_name": gained_name, "lost_args": lost_args, "fewer_named": fewer_named, "more_named": more_named,
           "lost_structured": lost_struct, "gained_structured": gained_struct}, open(f"{R}/allcmp-{A}-{B}-{name}.json", "w"))
