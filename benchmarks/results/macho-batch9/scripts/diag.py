#!/usr/bin/env python3
"""Dump stored diagnostics and graph status of every partial row of a sweep made by sweep.py.
usage: diag.py <label> <zword-bin> <binary-name> [addr...]   (no addr: every partial row)
Writes runs/<label>/<name>/diag.json: address -> {reasons: [...], graph_status, graph_warnings}
"""
import json, os, subprocess, sys, re
label, zword, name = sys.argv[1:4]
only = sys.argv[4:]
out = os.path.expanduser(f"~/zword-bench/b9-macho/runs/{label}/{name}")
summary = json.load(open(out + "/summary.json"))
rows = json.load(open(out + "/rows.json"))
store, binary_id = summary["store"], summary["binary_id"]
def run(*args):
    p = subprocess.run([zword, *args], capture_output=True, text=True)
    return p.returncode, p.stdout, p.stderr
if only and only[0] == "--help":
    print(run("read-decompilation-diagnostics", "--help")[1]); print(run("read", "--help")[1]); sys.exit(0)
res = {}
todo = only or [a for a, v in rows.items() if v["status"] == "partial"]
for a in todo:
    v = rows[a]
    entry = {"status": v["status"], "reasons": [], "graph_status": None, "graph_warnings": []}
    if v.get("dec"):
        offset = 0
        while True:
            rc, so, se = run("read-decompilation-diagnostics", binary_id, a, v["dec"], "--store", store, "--offset", str(offset), "--limit", "64")
            if rc != 0:
                entry["diag_error"] = se[:300]; break
            page = json.loads(so)
            items = page.get("diagnostics") or page.get("entries") or page.get("unknowns") or []
            if "keys" not in res:
                res["keys"] = list(page.keys())
            for it in items:
                entry["reasons"].append([it.get("reason"), it.get("address")])
            nxt = page.get("next_offset")
            if nxt is None or not items:
                break
            offset = nxt
    if v.get("graph"):
        rc, so, se = run("read", binary_id, a, "--artifact-id", v["graph"], "--store", store, "--limit", "1")
        if rc == 0:
            g = json.loads(so)
            gg = g.get("graph") or g
            entry["graph_status"] = gg.get("status")
            entry["graph_warnings"] = gg.get("warnings")
            if "graph_keys" not in res:
                res["graph_keys"] = list(g.keys())
        else:
            entry["graph_error"] = se[:300]
    res[a] = entry
if only:
    print(json.dumps(res, indent=1))
else:
    json.dump(res, open(out + "/diag.json", "w"))
    print(name, label, "partial rows", len(todo), "keys", res.get("keys"), res.get("graph_keys"))
