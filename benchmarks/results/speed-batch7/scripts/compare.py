import json, sys, os, hashlib
# usage: compare.py <res dir before> <res dir after>
a, b = sys.argv[1:3]
names = sorted(n[:-5] for n in os.listdir(a) if n.endswith(".json") and not n.endswith(".rows.json"))
print(f"| binary | instr before (G) | after (G) | delta | run task-clock before (s) | after (s) | peak RSS before (MiB) | after (MiB) | delta | store before (MB) | after (MB) | counts | rows |")
print("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |")
for n in names:
    x = json.load(open(f"{a}/{n}.json")); y = json.load(open(f"{b}/{n}.json"))
    ra = open(f"{a}/{n}.rows.json", "rb").read(); rb = open(f"{b}/{n}.rows.json", "rb").read()
    same_rows = "identical" if ra == rb else "DIFFER"
    same_counts = "same" if x["counts"] == y["counts"] else f"DIFFER {x['counts']} {y['counts']}"
    print(f"| {n} | {x['instructions']/1e9:.3f} | {y['instructions']/1e9:.3f} | {100*(y['instructions']/x['instructions']-1):+.2f}% "
          f"| {x['run']['task_clock_ms']/1e3:.2f} | {y['run']['task_clock_ms']/1e3:.2f} "
          f"| {x['peak_rss_kib']/1024:.1f} | {y['peak_rss_kib']/1024:.1f} | {100*(y['peak_rss_kib']/x['peak_rss_kib']-1):+.1f}% "
          f"| {x['store_bytes']/1e6:.2f} | {y['store_bytes']/1e6:.2f} | {same_counts} | {same_rows} |")
