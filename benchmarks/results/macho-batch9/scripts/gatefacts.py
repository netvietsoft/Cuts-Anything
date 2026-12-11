import json, sys
b = json.load(open(sys.argv[1])); n = json.load(open(sys.argv[2]))
fb = b["gate"]["facts"]; fn = n["gate"]["facts"]
size = lambda v: len(v) if isinstance(v, (list, dict)) else v
print("fact lists:", {k: (size(fb.get(k, [])), size(fn.get(k, []))) for k in sorted(set(fb) | set(fn))})
def fmap(d, k): return {f["fact"]: (f.get("baseline"), f.get("now")) for f in d.get(k, []) if isinstance(f, dict)}
for k in sorted(set(fb) | set(fn)):
    if not isinstance(fn.get(k, fb.get(k)), list): continue
    x, y = fmap(fb, k), fmap(fn, k)
    diff = {f: (x.get(f), y.get(f)) for f in set(x) | set(y) if x.get(f) != y.get(f)}
    print(k, "differences between the two runs:", len(diff))
    for f, v in sorted(diff.items())[:16]:
        print("   ", f, "| baseline run:", str(v[0])[:80], "| this run:", str(v[1])[:80])
print("conditions:", json.dumps(n["conditions"])[:700])
print("reasons now:", [r[:200] for r in n["reasons"]][:8])
sb = {r.get("binary"): r for r in b["speed"]["rows"]}; sn = {r.get("binary"): r for r in n["speed"]["rows"]}
for name in sorted(sn):
    x, y = sb.get(name, {}), sn[name]
    ib, i2, mb, m2 = x.get("instructions"), y.get("instructions"), x.get("peak_rss_kib"), y.get("peak_rss_kib")
    print(f"   speed {name}: instructions {ib} -> {i2} ({(i2 - ib) / ib * 100:+.3f}%), peak RSS KiB {mb} -> {m2} ({(m2 - mb) / mb * 100:+.2f}%), status {y.get('status')}")
