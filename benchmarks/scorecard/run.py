#!/usr/bin/env python3
"""Cuts Anything pseudocode scorecard: readability vs a frozen Ghidra reference, correctness gates and an
agent-route proxy, in minutes. Standard library only. See README.md.

    python benchmarks/scorecard/run.py --cuts <cuts-mcp> --out <dir> [--baseline <scorecard.json>]
        [--src <cuts checkout> --pin-tests run|skip|<log>] [--replay] [--inputs DIR] [--reference DIR]

On Windows the script re-runs itself under WSL (the Linux cuts-mcp, Ghidra reference and inputs are
used from there); paths are translated. Exit status: 0 no FAIL/REGRESSION, 2 REGRESSION only, 3 FAIL.
"""
import argparse, concurrent.futures as cf, json, os, re, shutil, statistics, subprocess, sys, tempfile, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

SCHEMA = 1
BIG = {"max_bytes": 1048576, "max_reply_bytes": 1572864}  # the server's largest reply


def winpath_to_wsl(p):
    p = str(p)
    m = re.match(r"^([A-Za-z]):[\\/](.*)$", p)
    return f"/mnt/{m.group(1).lower()}/{m.group(2).replace(chr(92), '/')}" if m else p.replace("\\", "/")


def reexec_under_wsl():
    args = []
    for a in sys.argv[1:]:
        args.append(winpath_to_wsl(a) if re.match(r"^[A-Za-z]:[\\/]", a) or "\\" in a else a)
    cmd = ["wsl", "-e", "python3", winpath_to_wsl(Path(__file__).resolve()), *args]
    raise SystemExit(subprocess.run(cmd).returncode)


if os.name == "nt" and __name__ == "__main__":
    reexec_under_wsl()

import common as C  # noqa: E402
import imagemap  # noqa: E402
import metrics as M  # noqa: E402
from mcpclient import Mcp  # noqa: E402


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


# ------------------------------------------------------------------ Cuts Anything decompile

def decompile_text(m, path, entry):
    """Full pseudocode of the function at entry (paged replies joined). -> record."""
    args = {"path": str(path), "address": entry, "assume_entry": True, **BIG}
    t = time.perf_counter()
    body, size, ms, err = m.poll("decompile", **args)
    text = body.get("pseudocode") or ""
    pages = 1
    while not err and body.get("next_offset") and pages < 64:
        nxt = dict(args, offset=body["next_offset"])
        nxt.pop("path")
        nxt["binary_id"] = body.get("binary_id")
        body2, _, _, err = m.poll("decompile", **nxt)
        text += body2.get("pseudocode") or ""
        body = dict(body, next_offset=body2.get("next_offset"))
        pages += 1
    dec = body.get("decompilation") if isinstance(body.get("decompilation"), dict) else {}
    return {
        "entry": entry, "address": body.get("address"), "status": dec.get("status") or body.get("status"),
        "analysis_status": body.get("analysis_status"), "complete_text": body.get("complete_text"),
        "confidence": (dec.get("confidence") or {}).get("min"), "error": err or body.get("error"),
        "ms": round((time.perf_counter() - t) * 1000, 1), "pages": pages, "text": text,
    }


def readability(cfg, fset, ref, inputs, oracles):
    """Decompile every function of the frozen set (one server per input, inputs in parallel)."""
    texts_dir = cfg.out / "texts"

    def one(name):
        m = Mcp(cfg.cuts, cfg.tmp / f"read-{name}", cfg.inputs, extra=["--jobs", "4"])
        rows = []
        try:
            for f in fset["inputs"][name]:
                rec = decompile_text(m, inputs[name], f["entry"])
                rec["kind"] = f["kind"]
                rows.append(rec)
        finally:
            m.close()
        return name, rows

    cuts = {}
    with cf.ThreadPoolExecutor(len(inputs)) as ex:
        for name, rows in ex.map(one, list(inputs)):
            cuts[name] = rows
    results = {}
    for name, rows in cuts.items():
        image = imagemap.load(inputs[name])
        delta = int(ref[name].get("delta", "0"), 16)
        gby = {int(g["entry"], 16): g for g in ref[name]["functions"]}
        out = []
        for z in rows:
            e = int(z["entry"], 16)
            g = gby.get(e)
            d = texts_dir / name
            d.mkdir(parents=True, exist_ok=True)
            (d / f"{e:x}.cuts.c").write_text(z["text"], encoding="utf-8")
            if g:
                (d / f"{e:x}.ghidra.c").write_text(g.get("c") or "", encoding="utf-8")
            row = {"input": name, "entry": f"{e:#x}", "kind": z["kind"], "cuts_status": z["status"],
                   "cuts_complete_text": z["complete_text"], "cuts_error": z["error"], "cuts_ms": z["ms"],
                   "ghidra_status": g["status"] if g else "absent"}
            if z["text"]:
                row["cuts"] = M.measure(z["text"], image)
            if g and g["status"] == "ok" and g.get("c"):
                row["ghidra"] = M.measure(g["c"], image, delta)
            if "cuts" in row and "ghidra" in row:
                score, per, deficit = M.compare(row["cuts"], row["ghidra"])
                row.update(score=score, per_metric=per, deficit=round(deficit, 3),
                           outcome="win" if score > 0 else "loss" if score < 0 else "tie")
            elif "ghidra" in row:
                row.update(score=-len(M.COMPOSITE), outcome="loss", deficit=999.0, per_metric={})
            elif "cuts" in row:
                row.update(outcome="unscored", reason="no Ghidra text")
            else:
                row.update(outcome="unscored", reason="neither text")
            out.append(row)
        results[name] = out
    return results


def aggregate(rows):
    keys = list(next((r["cuts"] for r in rows if "cuts" in r), {}).keys())
    both = [r for r in rows if "cuts" in r and "ghidra" in r]
    agg = {"functions": len(rows), "compared": len(both),
           "wins": sum(r.get("outcome") == "win" for r in rows),
           "ties": sum(r.get("outcome") == "tie" for r in rows),
           "losses": sum(r.get("outcome") == "loss" for r in rows),
           "unscored": sum(r.get("outcome") == "unscored" for r in rows),
           "cuts_status": {}, "metrics": {}}
    for r in rows:
        agg["cuts_status"][str(r["cuts_status"])] = agg["cuts_status"].get(str(r["cuts_status"]), 0) + 1
    for k in keys:
        zs = [r["cuts"][k] for r in both]
        gs = [r["ghidra"][k] for r in both]
        agg["metrics"][k] = {"cuts_total": sum(zs), "ghidra_total": sum(gs),
                             "cuts_median": statistics.median(zs) if zs else None,
                             "ghidra_median": statistics.median(gs) if gs else None}
    agg["composite_metric_wins"] = {k: {"cuts": sum(r["per_metric"].get(k) == 1 for r in both),
                                        "ghidra": sum(r["per_metric"].get(k) == -1 for r in both)}
                                    for k in M.COMPOSITE}
    return agg


# ------------------------------------------------------------------ gates

def hexspell(v):
    return str(v) if v < 10 else f"{v:#x}"


def task_facts(task, answer):
    """(label, [any of these spellings]) facts the target's pseudocode must show."""
    a = answer
    if task == "tar-syscall":
        return [("syscall number", [hexspell(a["syscall_number"]), str(a["syscall_number"])]),
                ("calls the syscall import", ["syscall("]),
                ("errno fallback compare", [hexspell(a["fallback_errno"]), "ENOSYS"])]
    if task == "notepad-bom":
        return [("read size", [hexspell(a["read_request_bytes"])]), ("ReadFile call", ["ReadFile("]),
                ("UTF-16LE mark", ["0xfeff"]), ("UTF-16BE mark", ["0xfffe"]), ("UTF-8 mark word", ["0xbbef"]),
                ("UTF-8 third byte", [hexspell(a["utf8_third_byte"])]),
                ("results", [f"= {a['utf16le_result']}", f"return {a['utf16le_result']}"])]
    if task == "macho-asn1-depth":
        lim = a["max_accepted_depth"]
        return [("depth limit", [hexspell(lim), hexspell(lim + 1)]),
                ("depth message", ["Max depth exceeded", a["message_address"]]),
                ("rejected return value", [f"= {a['rejected_return']};", f"return {a['rejected_return']};"])]
    if task == "python-method-table":
        return [("sysconf argument", [hexspell(a["library_call_argument"])]), ("calls sysconf", ["sysconf("]),
                ("fallback object", [a["fallback_object_address"], "_Py_NoneStruct"])]
    if task == "ntdll-rtluniform":
        return [("multiplier", [hexspell(a["multiplier"])]), ("increment", [hexspell(a["increment"])]),
                ("modulus", [hexspell(a["modulus"])]), ("seed store", ["*(uint32_t*)rcx =", "*rcx =", "->"])]
    raise ValueError(task)


def gate_tasks(read, oracles):
    out = {}
    for task, o in oracles.items():
        name = C.INPUT_OF[task]
        want = int(o["answer"]["function_address"], 16)
        row = next((r for r in read[name] if r["kind"] == "task"), None)
        text = ""
        path = None
        if row:
            path = Path(read["_texts"]) / name / f"{int(row['entry'], 16):x}.cuts.c"
            text = path.read_text(encoding="utf-8") if path.is_file() else ""
        facts = {}
        for label, spells in task_facts(task, o["answer"]):
            facts[label] = any(s in text for s in spells)
        ok = bool(row) and int(row["entry"], 16) == want and row["cuts_status"] not in (None, "failed") \
            and all(facts.values())
        out[task] = {"function": f"{want:#x}", "cuts_status": row and row["cuts_status"], "facts": facts,
                     "facts_present": sum(facts.values()), "facts_total": len(facts),
                     "result": "PASS" if ok else "FAIL"}
    return out


def gate_sweeps(cfg, inputs):
    def one(name):
        m = Mcp(cfg.cuts, cfg.tmp / f"sweep-{name}", cfg.inputs, extra=["--jobs", "6", "--sweep-jobs", "5"])
        t = time.perf_counter()
        try:
            job, _, _, err = m.call("invoke_tool", name="start_sweep", arguments={"path": str(inputs[name])})
            bid, sid = job.get("binary_id"), job.get("sweep_id")
            st = {}
            while bid and sid and time.perf_counter() - t < cfg.sweep_budget:
                st, _, _, err = m.call("invoke_tool", name="sweep_job_status",
                                       arguments={"binary_id": bid, "sweep_id": sid, "wait_ms": 30000})
                if st.get("status") != "running":
                    break
            pr, _, _, err2 = m.call("invoke_tool", name="sweep_progress", arguments={"binary_id": bid, "sweep_id": sid}) \
                if bid and sid else ({}, 0, 0, err)
        finally:
            m.close()
        keys = ("candidate_count", "complete", "partial", "failed", "unsupported", "pending")
        return name, {"wall_s": round(time.perf_counter() - t, 2), "job_status": st.get("status"),
                      "error": err or err2, **{k: pr.get(k) for k in keys}}
    with cf.ThreadPoolExecutor(len(inputs)) as ex:
        return dict(ex.map(one, list(inputs)))


def gate_pin_tests(cfg):
    mode = cfg.pin_tests
    if mode == "skip" or (mode == "run" and not cfg.src):
        return {"result": "NOT RUN", "detail": "pass --src <checkout> --pin-tests run, or --pin-tests <log>"}
    if mode == "run":
        logf = cfg.out / "pin-tests.log"
        t = time.perf_counter()
        subprocess.run(["bash", str(HERE / "pin_tests.sh"), str(cfg.src), str(logf)])
        wall = round(time.perf_counter() - t, 1)
    else:
        logf, wall = Path(mode), None
    text = logf.read_text(errors="replace") if logf.is_file() else ""
    names = ["pipeline_reproduces_every_legacy_profile_byte_for_byte", "profile_36_pins_the_artifact_of_every_fixture"]
    tests = {n: ("ok" if re.search(rf"{n} \.\.\. ok", text) else
                 "FAILED" if re.search(rf"{n} \.\.\. FAILED", text) else "missing") for n in names}
    result = "PASS" if all(v == "ok" for v in tests.values()) else "FAIL"
    return {"result": result, "tests": tests, "log": str(logf), "wall_s": wall,
            "source": "this run" if mode == "run" else "reported log"}


REPLAY_SEEDS = ("20261119", "20261120")


def gate_replay(cfg):
    """Executed native replay of cuts's text on tar and notepad (slow step, opt-in).

    Runs the fast gate restricted to those binaries and collects its native-replay jobs
    (jobs/<binary>/m5-<seed>/raw/m5-native/<binary>.json, both seeds) as soon as they exist; the
    fast gate's other rows are not part of this gate, so its process group is then stopped."""
    if not cfg.replay:
        return {"result": "NOT RUN", "detail": "opt-in: --replay (about 1 minute; needs BORER_BIN, competitor cache)"}
    out = cfg.out / "replay"
    only = os.environ.get("SCORECARD_REPLAY_ONLY", "elf-x64-tar,pe-x64-notepad.exe").split(",")
    env = dict(os.environ, CUTS_BIN=str(Path(cfg.cuts).with_name("cuts")), CUTS_MCP_BIN=str(cfg.cuts),
               CUTS_SRC=str(cfg.src or C.REPO), FAST_OUT=str(out), FAST_ONLY=",".join(only),
               FAST_GHIDRA="0", FAST_SPEED="0", FAST_WORK=str(cfg.tmp / "fast-replay"))
    env.setdefault("BORER_BIN", os.path.expanduser("~/cuts-bench/peers/borer-v0.3.0/borer"))
    want = {(b, s): out / "jobs" / b / f"m5-{s}" / "raw" / "m5-native" / f"{b}.json" for b in only for s in REPLAY_SEEDS}
    t = time.perf_counter()
    logf = open(cfg.out / "replay.log", "w")
    proc = subprocess.Popen(["bash", str(C.REPO / "benchmarks/replay/fast_gate.sh")], env=env, stdout=logf,
                            stderr=subprocess.STDOUT, start_new_session=True)
    while proc.poll() is None and not all(f.is_file() for f in want.values()) and time.perf_counter() - t < cfg.replay_budget:
        time.sleep(2)
    finished = proc.poll() is not None
    if not finished:
        os.killpg(proc.pid, 15)
        proc.wait()
        # the fixture job's server can outlive its session: stop whatever still runs in this run's scratch
        subprocess.run(["pkill", "-f", str(cfg.tmp / "fast-replay")])
    logf.close()
    wall = round(time.perf_counter() - t, 1)
    rows, missing = {}, []
    for (b, s), f in want.items():
        if not f.is_file():
            missing.append(f"{b}:{s}")
            continue
        d = C.read_json(f)
        d = d["binaries"][b] if "binaries" in d else d
        z = d["tools"]["cuts"]
        rows[f"{b}:{s}"] = {"sampled": d["sampled"], "replayable": d["replayable"], "compiled": z["compiled"],
                            "ran": z["ran"], "passed": z["passed"], "structured_and_passed": z["structured_and_passed"],
                            "failures": z["failures"]}
    return {"result": "FAIL" if missing else "PASS", "missing": missing, "wall_s": wall, "runs": rows,
            "passed_total": sum(r["passed"] for r in rows.values()),
            "fast_gate": "finished" if finished else "stopped after its native-replay jobs"}


# ------------------------------------------------------------------ agent-route proxy

def subst(args, path, bid):
    return {k: (str(path) if v == "$PATH" else bid if v == "$ID" else v) for k, v in args.items()}


def run_calls(cfg, name, path, calls, tag):
    m = Mcp(cfg.cuts, cfg.tmp / f"agent-{tag}", cfg.inputs, client="codex-mcp-client")
    bid = C.INPUT_SHA256[name]
    out = []
    try:
        for c in calls:
            body, size, ms, err = m.poll(c["tool"], **subst(c["arguments"], path, bid))
            if isinstance(body, dict) and not err and (body.get("error") or body.get("status") == "failed"):
                err = str(body.get("error") or body.get("message") or "status failed")[:200]
            out.append({"tool": c["tool"], "reply_bytes": size, "ms": round(ms, 1), "error": err})
    except Exception as e:  # noqa: BLE001 - a dead server is a recorded outcome
        out.append({"tool": "<server>", "reply_bytes": 0, "ms": 0, "error": repr(e)[:200]})
    finally:
        m.close()
    return out


def agent_proxy(cfg, inputs, routes):
    jobs = []
    for task, t in routes["tasks"].items():
        name = t["input"]
        for tr in t["traces"]:
            jobs.append((task, tr["trace"], name, tr["calls"]))
        jobs.append((task, "canonical", name, t["canonical"]["calls"]))
    res = {}
    with cf.ThreadPoolExecutor(cfg.agent_jobs) as ex:
        futs = {ex.submit(run_calls, cfg, name, inputs[name], calls, f"{task}-{tr}"): (task, tr)
                for task, tr, name, calls in jobs}
        for fu in cf.as_completed(futs):
            res[futs[fu]] = fu.result()
    m = Mcp(cfg.cuts, cfg.tmp / "agent-catalog", cfg.inputs)
    catalog = {"initialize_bytes": m.raw["initialize_bytes"], "instructions_bytes": m.instructions_bytes,
               "tools_list_bytes": m.tools_list_bytes()}
    m.close()
    per_tool, errors, tasks = {}, [], {}
    for (task, tr), calls in sorted(res.items()):
        for c in calls:
            if tr != "canonical":
                per_tool.setdefault(c["tool"], []).append(c["reply_bytes"])
            if c["error"]:
                errors.append({"task": task, "trace": tr, "tool": c["tool"], "error": c["error"]})
        if tr == "canonical":
            tasks[task] = {"calls": [c["tool"] for c in calls], "reply_bytes": [c["reply_bytes"] for c in calls],
                           "total_reply_bytes": sum(c["reply_bytes"] for c in calls),
                           "errors": sum(1 for c in calls if c["error"])}
    traced = [c for (task, tr), calls in res.items() if tr != "canonical" for c in calls]
    return {"catalog": catalog,
            "per_tool": {k: {"calls": len(v), "median_bytes": statistics.median(v), "max_bytes": max(v),
                             "total_bytes": sum(v)} for k, v in sorted(per_tool.items())},
            "canonical": tasks, "canonical_total_reply_bytes": sum(t["total_reply_bytes"] for t in tasks.values()),
            "traced_calls": len(traced), "traced_reply_bytes": sum(c["reply_bytes"] for c in traced),
            "errors": len(errors), "error_rows": errors[:40]}


# ------------------------------------------------------------------ baseline diff and report

READ_TOL = 0.02          # a total readability metric worse by more than 2% (and 2 units) is a REGRESSION
WINLOSS_TOL = 2          # wins down or losses up by more than 2 functions is a REGRESSION
AGENT_TOL = 0.05         # canonical route reply bytes up by more than 5% is a REGRESSION
FRAME_KEY = "untyped_frame_locals"
LOWER_IS_BETTER = ["lines", "statements", "max_nesting", "gotos", "labels", "casts", "untyped", "raw_addresses",
                   "raw_named_addresses", "unknowns", "helper_calls", "anonymous_callees"]


def diff(cur, base):
    rows = []

    def add(section, item, before, after, verdict):
        rows.append({"section": section, "item": item, "baseline": before, "current": after, "verdict": verdict})

    for task, g in cur["gates"]["tasks"].items():
        b = base["gates"]["tasks"].get(task, {})
        add("gate: task oracle", task, f"{b.get('facts_present')}/{b.get('facts_total')} {b.get('result')}",
            f"{g['facts_present']}/{g['facts_total']} {g['result']}", "FAIL" if g["result"] != "PASS" else "ok")
    for name, s in cur["gates"]["sweeps"].items():
        b = base["gates"]["sweeps"].get(name, {})
        bad = (s.get("failed") or 0) > (b.get("failed") or 0) or (s.get("complete") or 0) < (b.get("complete") or 0) \
            or s.get("job_status") not in ("finished", "complete", "partial", None) and s.get("pending")
        add("gate: whole-binary", name, f"{b.get('complete')}/{b.get('partial')}/{b.get('failed')} of {b.get('candidate_count')}",
            f"{s.get('complete')}/{s.get('partial')}/{s.get('failed')} of {s.get('candidate_count')}", "FAIL" if bad else "ok")
    for key in ("pin_tests", "replay"):
        g, b = cur["gates"][key], base["gates"].get(key, {})
        add(f"gate: {key}", key, b.get("result"), g.get("result"), "FAIL" if g.get("result") == "FAIL" else "ok")
    for k, g in (cur["gates"]["replay"].get("runs") or {}).items():
        b = (base["gates"]["replay"].get("runs") or {}).get(k)
        if b:
            add("gate: replay passed", k, b["passed"], g["passed"], "FAIL" if g["passed"] < b["passed"] else "ok")
    ca, ba = cur["readability"]["all"], base["readability"]["all"]
    for k in ("wins", "losses"):
        worse = ca[k] < ba[k] - WINLOSS_TOL if k == "wins" else ca[k] > ba[k] + WINLOSS_TOL
        add("readability", k, ba[k], ca[k], "REGRESSION" if worse else "ok")
    for k in LOWER_IS_BETTER:
        a, b = ca["metrics"][k]["cuts_total"], ba["metrics"].get(k, {}).get("cuts_total")
        if b is None:
            continue
        if k == "untyped":
            # Declarations of stack-frame slots and fixed-address globals (local_<hex>, g_<hex>) are
            # the price of not printing their accesses as casts, a price Ghidra pays too: they are
            # reported apart, and the tolerance applies to the other untyped declarations.
            fa = ca["metrics"].get(FRAME_KEY, {}).get("cuts_total")
            fb = ba["metrics"].get(FRAME_KEY, {}).get("cuts_total")
            if fa is not None and fb is not None:
                add("readability total (Cuts Anything)", FRAME_KEY, fb, fa, "ok")
                k, a, b = "untyped other than frame/global locals", a - fa, b - fb
        worse = a > b * (1 + READ_TOL) and a - b >= 2
        add("readability total (Cuts Anything)", k, b, a, "REGRESSION" if worse else "ok")
    for task, t in cur["agent"]["canonical"].items():
        b = base["agent"]["canonical"].get(task, {})
        bb = b.get("total_reply_bytes")
        worse = bb is not None and t["total_reply_bytes"] > bb * (1 + AGENT_TOL)
        add("agent route bytes", task, bb, t["total_reply_bytes"], "REGRESSION" if worse else "ok")
    for k in ("instructions_bytes", "tools_list_bytes"):
        b = base["agent"]["catalog"].get(k)
        a = cur["agent"]["catalog"][k]
        add("agent catalog", k, b, a, "REGRESSION" if b is not None and a > b * (1 + AGENT_TOL) else "ok")
    b = base["agent"].get("errors")
    add("agent route", "errors", b, cur["agent"]["errors"],
        "REGRESSION" if b is not None and cur["agent"]["errors"] > b else "ok")
    return rows


def fmt(v):
    if isinstance(v, float):
        return f"{v:.1f}"
    return str(v)


def report(sc, diff_rows, worst):
    L = []
    c = sc["conditions"]
    L.append(f"# Cuts Anything pseudocode scorecard: {c['cuts_label']}\n")
    L.append(f"Run {c['started']} to {c['finished']} ({c['wall_s']} s) on {c['host']}; load average at start "
             f"{c['load_start']}. cuts-mcp SHA-256 `{c['cuts_sha256'][:16]}`. Ghidra 12.2 reference frozen "
             f"(`{c['reference_manifest_sha256'][:16]}`), {sc['readability']['all']['functions']} functions, "
             f"metrics v{c['metrics_version']}.\n")
    v = sc["verdict"]
    L.append(f"**Verdict: {v}**" + (f" against baseline `{c.get('baseline')}`" if c.get("baseline") else " (no baseline given)") + "\n")
    a = sc["readability"]["all"]
    L.append("## Readability vs Ghidra (frozen set)\n")
    L.append(f"Per-function composite (lines with a 10% margin, gotos, casts, untyped declarations, raw addresses "
             f"where a symbol or string exists, unknown values): **Cuts Anything wins {a['wins']}, ties {a['ties']}, "
             f"loses {a['losses']}** of {a['functions']} ({a['unscored']} unscored).\n")
    L.append("| metric | Cuts Anything total | Ghidra total | Cuts Anything median | Ghidra median |")
    L.append("|---|---:|---:|---:|---:|")
    for k, m in a["metrics"].items():
        L.append(f"| {k} | {m['cuts_total']} | {m['ghidra_total']} | {fmt(m['cuts_median'])} | {fmt(m['ghidra_median'])} |")
    L.append("")
    L.append("| input | functions | wins | ties | losses | Cuts Anything status |")
    L.append("|---|---:|---:|---:|---:|---|")
    for name, ag in sc["readability"]["per_input"].items():
        L.append(f"| {name} | {ag['functions']} | {ag['wins']} | {ag['ties']} | {ag['losses']} | "
                 f"{', '.join(f'{k} {n}' for k, n in sorted(ag['cuts_status'].items()))} |")
    L.append("\nWorst 15 losses (texts side by side in `worst15.md`):\n")
    L.append("| input | entry | kind | lines Z/G | casts Z/G | untyped Z/G | gotos Z/G | raw named Z/G | unknowns Z/G |")
    L.append("|---|---|---|---|---|---|---|---|---|")
    for r in worst:
        z, g = r.get("cuts", {}), r.get("ghidra", {})

        def zg(k):
            return f"{z.get(k, '-')}/{g.get(k, '-')}"
        L.append(f"| {r['input']} | {r['entry']} | {r['kind']} | {zg('lines')} | {zg('casts')} | {zg('untyped')} | "
                 f"{zg('gotos')} | {zg('raw_named_addresses')} | {zg('unknowns')} |")
    L.append("\n## Correctness gates\n")
    L.append("| gate | item | result | detail |")
    L.append("|---|---|---|---|")
    for task, g in sc["gates"]["tasks"].items():
        missing = [k for k, ok in g["facts"].items() if not ok]
        L.append(f"| task oracle | {task} | {g['result']} | {g['facts_present']}/{g['facts_total']} facts, status "
                 f"{g['cuts_status']}{'; missing ' + ', '.join(missing) if missing else ''} |")
    for name, s in sc["gates"]["sweeps"].items():
        L.append(f"| whole-binary sweep | {name} | {s.get('job_status')} | {s.get('complete')} complete, "
                 f"{s.get('partial')} partial, {s.get('failed')} failed of {s.get('candidate_count')} "
                 f"({s['wall_s']} s) |")
    p = sc["gates"]["pin_tests"]
    L.append(f"| byte-identity pins | 2 in-crate tests | {p['result']} | "
             f"{', '.join(f'{k}: {v}' for k, v in (p.get('tests') or {}).items()) or p.get('detail')}"
             f"{'; ' + str(p['wall_s']) + ' s' if p.get('wall_s') else ''} |")
    r = sc["gates"]["replay"]
    runs = "; ".join(f"{k}: {v['passed']} passed of {v['replayable']} replayable ({v['sampled']} sampled)"
                     for k, v in (r.get("runs") or {}).items())
    L.append(f"| executed replay | tar, notepad | {r['result']} | {runs or r.get('detail', '')}"
             f"{'; ' + str(r['wall_s']) + ' s' if r.get('wall_s') else ''} |")
    ag = sc["agent"]
    L.append("\n## Agent-route proxy (no model)\n")
    L.append(f"Catalog: initialize {ag['catalog']['initialize_bytes']} B (instructions {ag['catalog']['instructions_bytes']} B), "
             f"tools/list {ag['catalog']['tools_list_bytes']} B. Replayed {ag['traced_calls']} traced calls "
             f"({ag['traced_reply_bytes']} reply bytes), {ag['errors']} errors.\n")
    L.append("| task | canonical route | reply bytes per call | total |")
    L.append("|---|---|---|---:|")
    for task, t in ag["canonical"].items():
        L.append(f"| {task} | {' > '.join(t['calls'])} | {', '.join(map(str, t['reply_bytes']))} | {t['total_reply_bytes']} |")
    L.append("\n| tool | calls | median bytes | max bytes |")
    L.append("|---|---:|---:|---:|")
    for k, t in ag["per_tool"].items():
        L.append(f"| {k} | {t['calls']} | {fmt(t['median_bytes'])} | {t['max_bytes']} |")
    if diff_rows is not None:
        L.append("\n## Against the baseline\n")
        flagged = [d for d in diff_rows if d["verdict"] != "ok"]
        L.append(f"{len(flagged)} flagged of {len(diff_rows)} rows.\n")
        L.append("| section | item | baseline | current | verdict |")
        L.append("|---|---|---|---|---|")
        for d in sorted(diff_rows, key=lambda d: d["verdict"] == "ok"):
            L.append(f"| {d['section']} | {d['item']} | {d['baseline']} | {d['current']} | {d['verdict']} |")
    return "\n".join(L) + "\n"


def worst15_md(worst, texts):
    L = ["# Worst 15 readability losses vs Ghidra (third-party text: keep out of git)\n"]
    for r in worst:
        e = int(r["entry"], 16)
        d = Path(texts) / r["input"]
        z = (d / f"{e:x}.cuts.c").read_text(encoding="utf-8") if (d / f"{e:x}.cuts.c").is_file() else ""
        g = (d / f"{e:x}.ghidra.c").read_text(encoding="utf-8") if (d / f"{e:x}.ghidra.c").is_file() else ""
        L.append(f"## {r['input']} {r['entry']} ({r['kind']}): score {r.get('score')}, per metric {r.get('per_metric')}\n")
        L.append("### Cuts Anything\n\n```c\n" + z.strip() + "\n```\n\n### Ghidra\n\n```c\n" + g.strip() + "\n```\n")
    return "\n".join(L)


# ------------------------------------------------------------------ main

def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--cuts", required=True, help="Linux cuts-mcp binary (or its directory)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--baseline")
    ap.add_argument("--label", help="build label for the report (default: cuts-mcp SHA-256 prefix)")
    ap.add_argument("--inputs", default=str(C.default_inputs_dir()))
    ap.add_argument("--reference", default=str(C.default_reference_dir()))
    ap.add_argument("--src", help="cuts checkout for the pin tests")
    ap.add_argument("--pin-tests", default="run", help="run | skip | <cargo test log to read>")
    ap.add_argument("--replay", action="store_true", help="also run the executed native replay (slow step)")
    ap.add_argument("--agent-jobs", type=int, default=8)
    ap.add_argument("--sweep-budget", type=float, default=240.0)
    ap.add_argument("--replay-budget", type=float, default=900.0)
    ap.add_argument("--skip", nargs="*", default=[], choices=["readability", "sweeps", "agent"])
    cfg = ap.parse_args()
    cfg.cuts = Path(cfg.cuts)
    if cfg.cuts.is_dir():
        cfg.cuts = cfg.cuts / "cuts-mcp"
    cfg.out = Path(cfg.out).resolve()
    cfg.out.mkdir(parents=True, exist_ok=True)
    cfg.inputs = Path(cfg.inputs)
    cfg.src = Path(cfg.src) if cfg.src else None
    cfg.tmp = Path(tempfile.mkdtemp(prefix="cuts-scorecard-"))
    started, t0, load0 = time.strftime("%FT%T%z"), time.perf_counter(), os.getloadavg()
    try:
        inputs = C.load_inputs(cfg.inputs)
        fset = C.read_json(HERE / "function-set.json")
        ref_dir = Path(cfg.reference)
        ref = {}
        for name in inputs:
            f = ref_dir / f"ghidra-{name}.json"
            digest = C.sha256_file(f)
            if digest != fset["reference_sha256"].get(f.name):
                raise SystemExit(f"Ghidra reference {f} does not match the pinned SHA-256 in function-set.json")
            ref[name] = C.read_json(f)
        routes = C.read_json(HERE / "agent-routes.json")
        oracles = C.task_oracles(inputs)
        log("inputs, reference and oracles verified")
        with cf.ThreadPoolExecutor(4) as ex:
            f_read = ex.submit(readability, cfg, fset, ref, inputs, oracles)
            f_sweep = ex.submit(gate_sweeps, cfg, inputs)
            f_pins = ex.submit(gate_pin_tests, cfg)
            f_replay = ex.submit(gate_replay, cfg)
            read = f_read.result()
            log("readability done")
            sweeps = f_sweep.result()
            log("sweeps done")
            agent = agent_proxy(cfg, inputs, routes)
            log("agent proxy done")
            pins = f_pins.result()
            log("pin tests:", pins["result"])
            replay = f_replay.result()
            log("replay:", replay["result"])
        read["_texts"] = str(cfg.out / "texts")
        tasks = gate_tasks(read, oracles)
        all_rows = [r for k, rows in read.items() if k != "_texts" for r in rows]
        losses = [r for r in all_rows if r.get("outcome") == "loss"]
        worst = sorted(losses, key=lambda r: (r["score"], -r["deficit"]))[:15]
        zsha = C.sha256_file(cfg.cuts)
        sc = {
            "schema": SCHEMA,
            "conditions": {
                "cuts_label": cfg.label or f"cuts-mcp {zsha[:12]}", "cuts": str(cfg.cuts), "cuts_sha256": zsha,
                "started": started, "finished": time.strftime("%FT%T%z"),
                "wall_s": round(time.perf_counter() - t0, 1), "host": f"{os.uname().sysname} {os.uname().release}, "
                f"{os.cpu_count()} CPUs", "load_start": [round(x, 1) for x in load0],
                "load_end": [round(x, 1) for x in os.getloadavg()], "metrics_version": M.METRICS_VERSION,
                "reference_manifest_sha256": C.sha256_file(ref_dir / "manifest.json"),
                "function_set_seed": fset["seed"], "baseline": cfg.baseline,
                "sweeps": "full start_sweep per input on a fresh store (--jobs 6 --sweep-jobs 5), all five in parallel",
            },
            "readability": {"all": aggregate(all_rows),
                            "per_input": {k: aggregate(v) for k, v in read.items() if k != "_texts"},
                            "functions": [{k: v for k, v in r.items()} for r in all_rows],
                            "worst15": [{"input": r["input"], "entry": r["entry"], "score": r["score"],
                                         "per_metric": r.get("per_metric")} for r in worst]},
            "gates": {"tasks": tasks, "sweeps": sweeps, "pin_tests": pins, "replay": replay},
            "agent": agent,
        }
        fails = [t for t, g in tasks.items() if g["result"] != "PASS"]
        fails += [k for k in ("pin_tests", "replay") if sc["gates"][k]["result"] == "FAIL"]
        fails += [n for n, s in sweeps.items() if s.get("error") or s.get("job_status") == "running"]
        diff_rows = None
        if cfg.baseline:
            diff_rows = diff(sc, C.read_json(cfg.baseline))
            sc["baseline_diff"] = diff_rows
        verdicts = {d["verdict"] for d in diff_rows or []}
        sc["verdict"] = "FAIL" if fails or "FAIL" in verdicts else "REGRESSION" if "REGRESSION" in verdicts else "PASS"
        sc["fail_reasons"] = fails
        C.write_json(cfg.out / "scorecard.json", sc)
        (cfg.out / "SCORECARD.md").write_text(report(sc, diff_rows, worst), encoding="utf-8")
        (cfg.out / "worst15.md").write_text(worst15_md(worst, cfg.out / "texts"), encoding="utf-8")
        log(f"{sc['verdict']} in {sc['conditions']['wall_s']} s: {cfg.out / 'SCORECARD.md'}")
        return {"PASS": 0, "REGRESSION": 2}.get(sc["verdict"], 3)
    finally:
        shutil.rmtree(cfg.tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
