import json, sys, subprocess, os, hashlib
wk, n, o, bid, sw, z, s = sys.argv[1:]
faults = {}
users = {}
def perf(step):
    ins = tc = None
    for line in open(f"{wk}/{step}.perf"):
        p = line.split(",")
        if len(p) > 2 and p[2].strip() == "instructions:u": ins = int(p[0])
        if len(p) > 2 and p[2].strip() == "task-clock": tc = float(p[0])
        if len(p) > 2 and p[2].strip() == "page-faults": faults[step] = int(p[0])
    e, u, sy, m = open(f"{wk}/{step}.rss").read().split()[-4:]
    users[step] = (float(u), float(sy))
    return ins, tc, int(m), float(open(f"{wk}/{step}.wall").read()), float(u) + float(sy), int(open(f"{wk}/{step}.exit").read())
rec = {"binary": n, "zword": z}
for step in ("import", "prepare", "run"):
    rec[step] = dict(zip(("instructions", "task_clock_ms", "peak_rss_kib", "wall_s", "cpu_s", "exit"), perf(step)))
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
blob = json.dumps(rows, sort_keys=True, indent=0).encode()
rec["rows"] = len(rows)
rec["page_faults"] = faults.get("run")
rec["run_user_s"], rec["run_sys_s"] = users.get("run", (None, None))
rec["rows_sha256"] = hashlib.sha256(blob).hexdigest()
if os.environ.get("KEEP_ROWS"):
    open(o + ".rows.json", "wb").write(blob)
rec["store_bytes"] = int(subprocess.check_output(["du", "-sb", s]).split()[0])
rec["store_files"] = sum(len(fs) for _, _, fs in os.walk(s))
try:
    tail = open(f"{wk}/run.err").read().strip().splitlines()[-3:]
    rec["run_stderr_tail"] = [t[:600] for t in tail]
except Exception:
    pass
json.dump(rec, open(o + ".json", "w"), indent=1)
print(n, rec["instructions"], rec["peak_rss_kib"], rec["wall_s"], rec["cpu_s"], "user", rec["run_user_s"], "sys", rec["run_sys_s"], "faults", rec["page_faults"], rec["counts"], rec["rows_sha256"][:12])
