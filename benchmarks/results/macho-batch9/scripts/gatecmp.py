#!/usr/bin/env python3
"""Row-by-row comparison of two fast-gate-summary.json files (baseline, now).
usage: gatecmp.py <baseline.json> <now.json>"""
import json, sys
b = json.load(open(sys.argv[1])); n = json.load(open(sys.argv[2]))
print("top-level keys:", list(n.keys()))
for k in ("verdict", "reasons"):
    print(k, "| baseline:", json.dumps(b.get(k))[:400], "| now:", json.dumps(n.get(k))[:400])
def rows(d, sec):
    out = {}
    for r in (d.get(sec) or {}).get("rows", []):
        out[tuple(r["key"])] = r
    return out
def better(key, vb, vn):
    return None
for sec in ("gate", "ghidra"):
    rb, rn = rows(b, sec), rows(n, sec)
    changed = []
    for key in sorted(set(rb) | set(rn)):
        x, y = rb.get(key), rn.get(key)
        if x is None or y is None:
            changed.append((key, "only in " + ("now" if x is None else "baseline"))); continue
        if x.get("timing") or y.get("timing"):
            continue
        if x.get("values_now") != y.get("values_now") or x.get("winner_now") != y.get("winner_now"):
            changed.append((key, {"baseline": x.get("values_now"), "now": y.get("values_now"), "winner": [x.get("winner_now"), y.get("winner_now")]}))
    print(f"== section {sec}: rows {len(rb)} -> {len(rn)}; changed non-timing rows: {len(changed)}")
    for key, d in changed:
        print("  ", " / ".join(key), json.dumps(d)[:420])
    tb, tn = (b.get(sec) or {}).get("tally"), (n.get(sec) or {}).get("tally")
    print("   tally baseline:", json.dumps(tb)[:300]); print("   tally now:     ", json.dumps(tn)[:300])
    fb = (b.get(sec) or {}).get("facts", {}); fn = (n.get(sec) or {}).get("facts", {})
    for name in ("zword_regressed",):
        sb = {f["fact"]: f for f in fb.get(name, [])}; sn = {f["fact"]: f for f in fn.get(name, [])}
        print(f"   facts {name}: baseline {len(sb)} now {len(sn)}; no longer listed: {sorted(set(sb) - set(sn))[:8]}; newly listed: {sorted(set(sn) - set(sb))[:8]}")
for sec in n:
    if "speed" in sec.lower():
        sb, sn = b.get(sec), n.get(sec)
        rb_ = {r.get("binary"): r for r in (sb or {}).get("rows", [])} if isinstance(sb, dict) else {}
        rn_ = {r.get("binary"): r for r in (sn or {}).get("rows", [])} if isinstance(sn, dict) else {}
        print("== speed guard:", list(sn.keys())[:12] if isinstance(sn, dict) else type(sn))
        for name in sorted(rn_):
            x, y = rb_.get(name, {}), rn_[name]
            ib, in_ = x.get("instructions"), y.get("instructions"); mb, mn = x.get("peak_rss_kib"), y.get("peak_rss_kib")
            print(f"   {name}: instructions {ib} -> {in_} ({(in_ - ib) / ib * 100:+.2f}%)  peak RSS KiB {mb} -> {mn} ({(mn - mb) / mb * 100:+.2f}%)" if ib and in_ and mb and mn else f"   {name}: {ib} {in_} {mb} {mn}")
