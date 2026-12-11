#!/usr/bin/env python3
"""Sweep one binary with one zword build on one CPU and dump per-function rows.
usage: sweep.py <label> <zword-bin> <binary-path> <cpu> [--diag]
Writes ~/zword-bench/b9-macho/runs/<label>/<binary-name>/{store,rows.json,summary.json}
"""
import json, os, shutil, subprocess, sys, time
label, zword, path, cpu = sys.argv[1:5]
extra = sys.argv[5:]
name = os.path.basename(path)
out = os.path.expanduser(f"~/zword-bench/b9-macho/runs/{label}/{name}")
store = out + "/store"
shutil.rmtree(out, ignore_errors=True)
os.makedirs(out)
env = dict(os.environ)
def run(*args, check=True):
    p = subprocess.run(["taskset", "-c", cpu, zword, *args], capture_output=True, text=True, env=env)
    if check and p.returncode != 0:
        sys.stderr.write(f"FAILED {args}: {p.stderr[:2000]}\n"); sys.exit(1)
    return p.stdout
t0 = time.time()
binary_id = json.loads(run("import", path, "--store", store))["binary_id"]
plan = json.loads(run("sweep-prepare", binary_id, "--store", store))
sweep_id = plan["sweep_id"]
t1 = time.time()
p = subprocess.run(["/usr/bin/time", "-v", "taskset", "-c", cpu, zword, "sweep-run", binary_id, sweep_id, "--store", store, "--all", "--workers", "1"],
                   capture_output=True, text=True)
rss = None
for line in p.stderr.splitlines():
    if "Maximum resident set size" in line:
        rss = int(line.split()[-1])
t2 = time.time()
progress = json.loads(run("sweep-progress", binary_id, sweep_id, "--store", store))
rows = {}
offset = 0
while True:
    page = json.loads(run("sweep-page", binary_id, sweep_id, "--store", store, "--offset", str(offset), "--limit", "128"))
    for item in page["entries"]:
        cand, res = item["candidate"], item.get("result") or {}
        a = cand["address"]; a = hex(a) if isinstance(a, int) else a
        rows[a] = {"status": res.get("status"), "graph": res.get("graph_artifact_id"), "dec": res.get("decompilation_artifact_id"),
                   "evidence": [e.get("kind") for e in cand.get("evidence", [])],
                   "names": [e.get("name") for e in cand.get("evidence", []) if e.get("name")][:2] or ([cand.get("name")] if cand.get("name") else [])}
    if page.get("next_offset") is None:
        break
    offset = page["next_offset"]
summary = {"label": label, "binary": name, "binary_id": binary_id, "sweep_id": sweep_id, "store": store,
           "prepare_s": round(t1 - t0, 2), "sweep_s": round(t2 - t1, 2), "sweep_peak_rss_kib": rss,
           "plan": {k: plan.get(k) for k in ("candidate_count", "inferred_macho_data_count", "discovery_status", "unexplored_bytes", "decoded_instructions", "discovery_warnings")},
           "progress": {k: progress.get(k) for k in ("status", "candidate_count", "complete", "partial", "unsupported", "failed", "pending", "complete_zero_assumptions", "complete_under_assumptions")}}
json.dump(rows, open(out + "/rows.json", "w"))
json.dump(summary, open(out + "/summary.json", "w"), indent=1)
print(json.dumps(summary))
