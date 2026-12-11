import json, sys, os
# usage: compare2.py <res dir before> <res dir after>: instructions, CPU (user+sys), wall, peak RSS, rows
a, b = sys.argv[1:3]
names = sorted(n[:-5] for n in os.listdir(a) if n.endswith(".json") and not n.endswith(".rows.json"))
print("| binary | instr before (G) | after (G) | delta | CPU before (s) | after (s) | delta | wall before (s) | after (s) | peak RSS before (MiB) | after (MiB) | delta | store (MB) | counts | rows |")
print("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- | --- |")
for n in names:
    x = json.load(open(f"{a}/{n}.json")); y = json.load(open(f"{b}/{n}.json"))
    rows = "identical" if open(f"{a}/{n}.rows.json", "rb").read() == open(f"{b}/{n}.rows.json", "rb").read() else "DIFFER"
    counts = "same" if x["counts"] == y["counts"] else "DIFFER"
    store = f"{x['store_bytes']/1e6:.2f}" + (" =" if x["store_bytes"] == y["store_bytes"] else f" / {y['store_bytes']/1e6:.2f}")
    pct = lambda p, q: f"{100*(q/p-1):+.1f}%"
    print(f"| {n} | {x['instructions']/1e9:.3f} | {y['instructions']/1e9:.3f} | {pct(x['instructions'], y['instructions'])} "
          f"| {x['cpu_s']:.2f} | {y['cpu_s']:.2f} | {pct(x['cpu_s'], y['cpu_s'])} | {x['wall_s']:.2f} | {y['wall_s']:.2f} "
          f"| {x['peak_rss_kib']/1024:.1f} | {y['peak_rss_kib']/1024:.1f} | {pct(x['peak_rss_kib'], y['peak_rss_kib'])} | {store} | {counts} | {rows} |")
