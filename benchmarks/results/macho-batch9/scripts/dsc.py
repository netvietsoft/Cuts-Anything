#!/usr/bin/env python3
"""Control binaries from the dyld shared cache, natively on Windows.
For one zword.exe build: select an image (the first select imports the cache into the store),
sweep it with one worker, dump rows and texts, and score call naming with the gate's parser.
usage: python dsc.py <label> <zword.exe> <store-dir> <image-name>...
Writes C:\\zb9-macho\\dsc\\<label>\\<image>\\{summary.json,rows.json,alltexts.json.gz,allcalls.json}
"""
import gzip, json, os, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor
label, zword, store = sys.argv[1:4]
images = sys.argv[4:]
CORPUS = os.environ.get("ZWORD_CORPUS", os.path.expanduser(r"~\zword-corpus"))
CACHE = os.path.join(CORPUS, r"apple-work\dsc\dyld_shared_cache_arm64e")
WORKTREE = os.environ.get("ZWORD_ROOT", os.getcwd())
AFFINITY = ["cmd", "/c", "start", "/b", "/wait", "/affinity", "3FF00000"]
sys.path.insert(0, WORKTREE + r"\benchmarks\replay\borer-compare")
for k in ("ZWORD_BIN", "ZWORD_MCP_BIN", "BORER_BIN"):
    os.environ.setdefault(k, zword)
os.environ.setdefault("BENCH_OUT", r"C:\zb9-macho\dsc\m4-out")
def run(*args, pinned=False):
    t = time.time()
    p = subprocess.run((AFFINITY if pinned else []) + [zword, *args], capture_output=True, text=True)
    if p.returncode != 0:
        sys.stderr.write(f"FAILED {args[:4]}: {p.stderr[:1500]}\n"); raise SystemExit(1)
    return p.stdout, time.time() - t
import m4_quality as q
for image in images:
    out = rf"C:\zb9-macho\dsc\{label}\{image}"
    os.makedirs(out, exist_ok=True)
    so, select_s = run("dyld-cache", CACHE, "select", "--image", image, "--store", store, pinned=True)
    sel = json.loads(so)
    binary_id = sel.get("binary_id") or sel.get("view", {}).get("binary_id")
    so, prep_s = run("sweep-prepare", binary_id, "--store", store, pinned=True)
    plan = json.loads(so); sweep_id = plan["sweep_id"]
    so, sweep_s = run("sweep-run", binary_id, sweep_id, "--store", store, "--all", "--workers", "1", pinned=True)
    progress = json.loads(run("sweep-progress", binary_id, sweep_id, "--store", store)[0])
    rows, offset = {}, 0
    while offset is not None:
        page = json.loads(run("sweep-page", binary_id, sweep_id, "--store", store, "--offset", str(offset), "--limit", "128")[0])
        for item in page["entries"]:
            cand, res = item["candidate"], item.get("result") or {}
            a = cand["address"]; a = hex(a) if isinstance(a, int) else a
            rows[a] = {"status": res.get("status"), "dec": res.get("decompilation_artifact_id"), "graph": res.get("graph_artifact_id")}
        offset = page.get("next_offset")
    def text(a):
        row = rows[a]
        if not row.get("dec"):
            return a, None
        lines, off = [], 0
        while off is not None:
            p = subprocess.run([zword, "read-decompilation", binary_id, a, row["dec"], "--store", store, "--offset", str(off), "--limit", "128"], capture_output=True, text=True)
            if p.returncode != 0:
                return a, None
            page = json.loads(p.stdout); lines += [l["text"] for l in page["lines"]]; off = page.get("next_offset")
        return a, lines
    with ThreadPoolExecutor(8) as ex:
        texts = dict(ex.map(text, list(rows)))
    calls = {}
    for a, lines in texts.items():
        if lines is None:
            calls[a] = {"has_output": False}; continue
        r = q.analyze_zword(lines, {"status": rows[a]["status"], "instruction_count": 0}, a, frozenset())
        calls[a] = {k: r.get(k) for k in ("has_output", "calls", "named_calls", "calls_with_args", "structured")}
    n = [r for r in calls.values() if r.get("calls")]
    summary = {"label": label, "image": image, "binary_id": binary_id, "sweep_id": sweep_id,
               "select_s": round(select_s, 2), "prepare_s": round(prep_s, 2), "sweep_s": round(sweep_s, 2),
               "plan": {k: plan.get(k) for k in ("candidate_count", "inferred_macho_data_count", "discovery_status", "unexplored_bytes")},
               "progress": {k: progress.get(k) for k in ("status", "candidate_count", "complete", "partial", "unsupported", "failed", "pending")},
               "functions_with_calls": len(n), "functions_with_a_named_call": sum(1 for r in n if r["named_calls"]),
               "functions_with_call_arguments": sum(1 for r in n if r["calls_with_args"]),
               "calls": sum(r["calls"] for r in n), "named_calls": sum(r["named_calls"] for r in n)}
    json.dump(rows, open(out + r"\rows.json", "w")); json.dump(summary, open(out + r"\summary.json", "w"), indent=1)
    json.dump(texts, gzip.open(out + r"\alltexts.json.gz", "wt")); json.dump(calls, open(out + r"\allcalls.json", "w"))
    print(json.dumps(summary))
