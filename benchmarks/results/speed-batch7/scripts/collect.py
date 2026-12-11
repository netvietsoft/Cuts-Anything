import json, sys, subprocess, os
wk, n, o, bid, sw, z, s = sys.argv[1:]
def perf(step):
    ins = tc = None
    for line in open(f"{wk}/{step}.perf"):
        p = line.split(",")
        if len(p) > 2 and p[2].strip() == "instructions:u": ins = int(p[0])
        if len(p) > 2 and p[2].strip() == "task-clock": tc = float(p[0])
    e, u, sy, m = open(f"{wk}/{step}.rss").read().split()[-4:]
    return ins, tc, int(m), float(open(f"{wk}/{step}.wall").read()), float(u) + float(sy)
rec = {"binary": n}
for step in ("import", "prepare", "run"):
    rec[step] = dict(zip(("instructions", "task_clock_ms", "peak_rss_kib", "wall_s", "cpu_s"), perf(step)))
rec["wall_s"] = round(sum(rec[s_]["wall_s"] for s_ in ("import", "prepare", "run")), 2)
rec["cpu_s"] = round(sum(rec[s_]["cpu_s"] for s_ in ("import", "prepare", "run")), 2)
rec["instructions"] = sum(rec[s_]["instructions"] for s_ in ("import", "prepare", "run"))
rec["peak_rss_kib"] = max(rec[s_]["peak_rss_kib"] for s_ in ("import", "prepare", "run"))
prog = json.loads(subprocess.check_output([z, "sweep-progress", bid, sw, "--store", s]))
rec["counts"] = {k: prog.get(k) for k in ("candidate_count", "complete", "partial", "unsupported", "failed", "pending")}
rows = []; off = 0
while True:
    page = json.loads(subprocess.check_output([z, "sweep-page", bid, sw, "--store", s, "--offset", str(off), "--limit", "128"]))
    rows += page["entries"]
    if page.get("next_offset") is None: break
    off = page["next_offset"]
with open(o + ".rows.json", "w") as f: json.dump(rows, f, sort_keys=True, indent=0)
rec["rows"] = len(rows)
rec["store_bytes"] = int(subprocess.check_output(["du", "-sb", s]).split()[0])
rec["store_files"] = sum(len(fs) for _, _, fs in os.walk(s))
json.dump(rec, open(o + ".json", "w"), indent=1)
print(n, rec["instructions"], rec["peak_rss_kib"], rec["run"]["task_clock_ms"], rec["counts"], rec["store_bytes"])
