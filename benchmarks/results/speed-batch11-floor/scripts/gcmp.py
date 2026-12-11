import json, sys
# usage: gcmp.py <baseline fast-gate-summary.json> <new fast-gate-summary.json> ; row-by-row comparison of the Borer gate section, the facts and the speed guard
a, b = (json.load(open(p)) for p in sys.argv[1:3])
print("verdict", a["verdict"], "->", b["verdict"])
print("tally baseline run:", a["gate"]["tally_now"], " now:", b["gate"]["tally_now"])
ra = {r["key"] if isinstance(r["key"], str) else json.dumps(r["key"]): r for r in a["gate"]["rows"]}
rb = {r["key"] if isinstance(r["key"], str) else json.dumps(r["key"]): r for r in b["gate"]["rows"]}
print("rows", len(ra), "->", len(rb), "missing now", sorted(set(ra) - set(rb))[:5], "new now", sorted(set(rb) - set(ra))[:5])
changed = 0
st = {}
for k in ra:
    if k not in rb:
        continue
    x, y = ra[k], rb[k]
    st[(x["status"], y["status"])] = st.get((x["status"], y["status"]), 0) + 1
    if x["status"] != y["status"] or x["winner_now"] != y["winner_now"] or x["values_now"] != y["values_now"]:
        changed += 1
        print("CHANGED", k, "| status", x["status"], "->", y["status"], "| winner", x["winner_now"], "->", y["winner_now"],
              "| values", json.dumps(x["values_now"])[:160], "->", json.dumps(y["values_now"])[:160])
print("rows changed:", changed)
print("status pairs (baseline run -> now):", {f"{k[0]} -> {k[1]}": v for k, v in sorted(st.items())})
fa, fb = a["gate"]["facts"], b["gate"]["facts"]
for k in fa:
    va, vb = fa[k], fb.get(k)
    na = len(va) if isinstance(va, (list, dict)) else va
    nb = len(vb) if isinstance(vb, (list, dict)) else vb
    if na != nb or (isinstance(va, list) and va != vb):
        print("FACTS", k, na, "->", nb)
        if isinstance(va, list) and isinstance(vb, list):
            sa = {json.dumps(v, sort_keys=True) for v in va}; sb = {json.dumps(v, sort_keys=True) for v in vb}
            for v in sorted(sa - sb)[:8]: print("   only in baseline run:", v[:260])
            for v in sorted(sb - sa)[:8]: print("   only now:", v[:260])
    else:
        print("facts", k, na, "(same)")
print("reasons now:")
for r in b["reasons"]:
    print("  ", r[:300])
print("| binary | status | instructions | vs 3d3c83b | peak RSS KiB | vs 3d3c83b | in the e2ba425 run |")
print("|---|---|---:|---:|---:|---:|---|")
sa = {r["binary"]: r for r in a["speed"]["rows"]}
for r in b["speed"]["rows"]:
    o = sa.get(r["binary"], {})
    print(f"| {r['binary']} | {r['status']} | {r.get('instructions', 0):,} | {r.get('delta_pct', 0):+.2f}% | {r.get('peak_rss_kib', 0):,} | {r.get('rss_delta_pct', 0):+.1f}% "
          f"| {o.get('delta_pct', 0):+.2f}% instr, {o.get('peak_rss_kib', 0):,} KiB ({o.get('rss_delta_pct', 0):+.1f}%) |")
