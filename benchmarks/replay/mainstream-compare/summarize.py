"""Writes $MS_OUT/summary.md and summary.json from the mainstream comparison's raw results:
one table per axis (a row per binary and measure, a column per tool, the winner of each
row), the conditions, versions and configurations, and every row in which any tool beats
cuts, with the numbers.

Winner rules, the same for every tool:
- cost rows (wall, CPU, RSS, disk, bytes): lowest value among the tools whose answer
  counts for the row. Times within 0.01 s tie (GNU time's resolution), RSS, disk and bytes
  within 2 % tie.
- count rows (functions, quality shares, replay passes): highest value.
- A value that does not count is shown with `*`: a decompile-all that decompiled less than
  95 % of the functions the tool itself listed (its cost is for less work), a first
  answer or warm read without pseudocode for the function asked for, a task answer the
  m6 oracle judged wrong, quality figures from fewer than half of the sample.
- agent tasks: a correct answer first, then fewer calls, then lower CPU.
Cells: `unsup` unsupported, `fail` failed, `t/o` timeout, `n/a` no target for the task on
that binary, `-` not measured / not applicable.
"""
import gzip
import hashlib
import json
import os
import platform
import statistics
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = Path(os.environ.get("MS_OUT", "/root/cuts-bench/results/mainstream-1"))
ORDER = ["pe-x64-notepad.exe", "elf-x64-tar", "macho-arm64-gofmt", "elf-a64-gofmt", "pe-x64-ntdll.dll",
         "elf-x64-python3.12", "macho-arm64-BootabilityBrain", "pe-x64-shell32.dll"]
SHORT = {"pe-x64-notepad.exe": "notepad", "elf-x64-tar": "tar", "macho-arm64-gofmt": "macho-gofmt",
         "elf-a64-gofmt": "a64-gofmt", "pe-x64-ntdll.dll": "ntdll", "elf-x64-python3.12": "python3.12",
         "macho-arm64-BootabilityBrain": "Bootability", "pe-x64-shell32.dll": "shell32"}
TOOLS = ["cuts", "borer", "radare2", "radare2-mcp", "radare2-pdd", "rizin", "rizin-mcp", "ghidra-mcp", "angr", "retdec"]
TASKS = ["find_by_name", "find_by_string", "find_by_address", "decompile", "xrefs_to", "callers"]
STATUS = {"unsupported": "unsup", "failed": "fail", "timeout": "t/o", "no_target": "n/a", "running": "t/o",
          "missing": "-"}
SEEDS = ["20261119", "20261120"]


def rj(path):
    path = Path(path)
    if not path.exists():
        return None
    if path.suffix == ".gz":
        with gzip.open(path, "rt") as f:
            return json.load(f)
    return json.loads(path.read_text())


# Fairness-review re-measurements (scripts/fairness_review.py, CPU 31). Each one replaces
# a figure the review found measured unlike the other tools' (see the run notes).
FR = OUT / "fairness-review"
_FR = {}


def fr(name):
    if name not in _FR:
        _FR[name] = (rj(FR / (name + ".json")) or {}).get("data") or {}
    return _FR[name]


def step(binary, tool, phase, name):
    d = rj(OUT / "raw" / binary / f"{tool}.{phase}.json")
    if d is None:
        return {"status": "missing"}
    return d.get("steps", {}).get(name) or {"status": "missing"}


def res(binary, tool, phase, name):
    st = step(binary, tool, phase, name)
    return (st.get("result") if isinstance(st.get("result"), dict) else None), st


def num(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def secs(v):
    if v is None:
        return "-"
    if v < 0.01:
        return "<0.01"
    if v < 10:
        return f"{v:.2f}"
    return f"{v:.1f}"


def ms(v):
    return "-" if v is None else (f"{v * 1000:.2f} ms" if v < 1 else f"{v:.2f} s")


def mib(kib):
    return "-" if kib is None else f"{kib / 1024:.1f}"


def mb(b):
    return "-" if b is None else f"{b / 1e6:.2f}"


def pct(x):
    return "-" if x is None else f"{100 * x:.1f}%"


def time_tie(best, v):
    return abs(v - best) < 0.01 + 1e-9


def size_tie(best, v):
    return abs(v - best) <= 0.02 * max(abs(best), 1)


def exact_tie(best, v):
    return v == best


class Table:
    def __init__(self, axis, note=""):
        self.axis, self.note = axis, note
        self.rows = []  # (binary, measure, better, tie, {tool: (display, value or None)})

    def row(self, binary, measure, better, tie, cells):
        self.rows.append((binary, measure, better, tie, cells))

    @staticmethod
    def winners(better, tie, cells):
        vals = {t: v for t, (_d, v) in cells.items() if v is not None}
        if not vals:
            return [], None
        best = min(vals.values()) if better == "low" else max(vals.values())
        return [t for t, v in vals.items() if (tie or exact_tie)(best, v)], best


def status_cell(st):
    return STATUS.get(st.get("status"), st.get("status") or "-")


# ------------------------------------------------------------------ axis 1

def analysis_figures(binary, tool):
    """Normalised whole-binary figures of one tool on one binary (None when absent)."""
    a, ast = res(binary, tool, "analyse", "analyse")
    s, sst = res(binary, tool, "analyse", "sweep")
    if a is None:
        return {"status": ast.get("status"), "error": ast.get("error")}
    f = {"status": a.get("status") or ast.get("status"), "found": num(a.get("functions")),
         "an_wall": num(a.get("wall")), "an_cpu": num(a.get("cpu")), "an_rss": num(a.get("rss")),
         "disk": num(a.get("disk")), "repeats": a.get("repeats_done")}
    if tool == "cuts":
        f["decompiled"] = (a.get("complete") or 0) + (a.get("partial") or 0)
        f["partial"] = a.get("partial")
        f["failed"] = (a.get("failed") or 0) + (a.get("unsupported") or 0)
        f["target"] = f["found"]
        # the task indexes (`prepare --wait`) are built after the sweep and are part of
        # the state the tasks use, so they are charged to the analysis
        ip = a.get("index_prepare") or {}
        for k in ("wall", "cpu"):
            if f["an_" + k] is not None and num(ip.get(k)) is not None:
                f["an_" + k] += ip[k]
        if num(ip.get("rss")) is not None and f["an_rss"] is not None:
            f["an_rss"] = max(f["an_rss"], ip["rss"])
        f.update(tot_wall=f["an_wall"], tot_cpu=f["an_cpu"], tot_rss=f["an_rss"], sweep_is_analysis=True)
    elif tool == "borer":
        f["decompiled"] = (num(a.get("decompiled")) or 0) - (a.get("decompile_panics") or 0)
        f["failed"] = a.get("decompile_panics")
        f["target"] = f["found"]
        f.update(tot_wall=f["an_wall"], tot_cpu=f["an_cpu"], tot_rss=f["an_rss"], sweep_is_analysis=True)
    elif tool == "retdec":
        f["decompiled"] = num(a.get("decompiled"))
        f["target"] = f["found"]
        f["failed"] = (f["found"] - f["decompiled"]) if f["found"] is not None and f["decompiled"] is not None else None
        f.update(tot_wall=f["an_wall"], tot_cpu=f["an_cpu"], tot_rss=f["an_rss"], sweep_is_analysis=True)
        f["note"] = a.get("note") or a.get("error")
    elif s is not None:
        if tool in ("radare2", "rizin"):
            c = s.get("counts") or {}
            f["decompiled"] = c.get("decompiled")
            f["failed"] = c.get("failed")
            f["timeouts"] = c.get("timeout", s.get("fn_timeouts"))
            f["not_reached"] = s.get("not_reached")
            f["target"] = (num(s.get("functions")) or 0) - (num(s.get("imports")) or 0)
            f.update(tot_wall=num(s.get("wall")), tot_cpu=num(s.get("cpu")), tot_rss=num(s.get("rss")))
            f["disk"] = num(s.get("disk")) or f["disk"]
        elif tool == "angr":
            c = s.get("counts") or {}
            f["decompiled"] = c.get("complete")
            f["failed"] = c.get("failed")
            f["timeouts"] = c.get("timeout")
            f["not_reached"] = c.get("not_reached")
            f["target"] = num(s.get("functions"))
            f.update(tot_wall=(f["an_wall"] or 0) + (num(s.get("wall")) or 0),
                     tot_cpu=(f["an_cpu"] or 0) + (num(s.get("cpu")) or 0),
                     tot_rss=max(f["an_rss"] or 0, num(s.get("rss")) or 0))
        elif tool == "ghidra-mcp":
            f["decompiled"] = num(s.get("decompiled"))
            f["failed"] = num(s.get("failed"))
            f["target"] = num(s.get("functions"))
            if f["target"] is not None and f["decompiled"] is not None:
                f["not_reached"] = f["target"] - f["decompiled"] - (f["failed"] or 0)
            f.update(tot_wall=(f["an_wall"] or 0) + (num(s.get("wall")) or 0),
                     tot_cpu=(f["an_cpu"] or 0) + (num(s.get("cpu")) or 0),
                     tot_rss=max(f["an_rss"] or 0, num(s.get("rss")) or 0))
        f["sweep_status"] = s.get("status")
    else:
        f["sweep_status"] = sst.get("status")
        f["sweep_error"] = sst.get("error")
    _overlay_analysis(binary, tool, f)
    t, d = f.get("target"), f.get("decompiled")
    f["coverage"] = (d / t) if t and d is not None else None
    f["complete"] = bool(f["coverage"] is not None and f["coverage"] >= 0.95)
    f["cpu_per_fn"] = (f["tot_cpu"] / d) if f.get("tot_cpu") is not None and d else None
    return f


def _overlay_analysis(binary, tool, f):
    """Rows where cuts and radare2/rizin were re-measured side by side on CPU 31 (the
    review found cuts's CPU 30 ntdll wall 2.4x its CPU and the contested rows within a few
    percent): cuts's full pipeline and radare2/rizin's `aaa` + project from one session."""
    comp = fr("competitors").get(binary)
    if not comp:
        return
    if tool == "cuts":
        z = (fr("cuts-phases").get(binary) or {}).get("full")
        if z:
            f["cpu31"] = {"before": {k: f.get("an_" + k) for k in ("cpu", "wall", "rss")}}
            f.update(an_cpu=z["cpu"], an_wall=z["wall"], an_rss=z.get("rss") or f.get("an_rss"))
            f.update(tot_wall=f["an_wall"], tot_cpu=f["an_cpu"], tot_rss=f["an_rss"])
    elif tool in ("radare2", "rizin") and comp.get(tool):
        c = comp[tool]
        f["cpu31"] = {"before": {k: f.get("an_" + k) for k in ("cpu", "wall", "rss")}}
        f.update(an_cpu=c["cpu"], an_wall=c["wall"], an_rss=c["rss"])


def axis_analysis(tools):
    T = Table("1. Whole-binary analysis and decompile-all",
              "Analysis = discovery from an empty state, medians of up to 3 runs (one run when it took > 300 s). "
              "Decompile-all = analysis + one sweep over every function the tool listed, budget SWEEP_BUDGET_S, "
              "per-function limit 60 CPU s (a timeout is a failure). cuts (`sweep-run --all`), Borer (`index`) and "
              "RetDec (whole-program pipeline) decompile everything in their analysis, so for them the two are the "
              "same run (cuts's also includes `prepare --wait`, the task indexes). Functions found are each tool's own count under its own discovery rules (radare2/rizin "
              "include import stubs, which are not swept). `*`: decompile-all below 95 % of the tool's own list.")
    for b in ORDER:
        F = {t: analysis_figures(b, t) for t in tools}
        if not any(f.get("found") is not None for f in F.values()):
            continue

        def cell(t, key, fmt, counted=True):
            f = F[t]
            if f.get("found") is None and key not in ("found",):
                return (STATUS.get(f.get("status"), f.get("status") or "-"), None)
            v = f.get(key)
            if v is None:
                return ("-", None)
            return (fmt(v) + ("" if counted else "*"), v if counted else None)
        T.row(b, "functions found", "high", exact_tie,
              {t: (str(F[t]["found"]) if F[t].get("found") is not None else STATUS.get(F[t].get("status"), "-"),
                   F[t].get("found")) for t in tools})
        T.row(b, "functions decompiled", "high", exact_tie, {t: cell(t, "decompiled", str) for t in tools})
        T.row(b, "share of own list decompiled", "high", lambda best, v: abs(best - v) < 0.0005,
              {t: cell(t, "coverage", pct) for t in tools})
        fails = {}
        for t in tools:
            f = F[t]
            parts = [f"{k}={f[k]}" for k in ("failed", "timeouts", "not_reached") if f.get(k)]
            if f.get("partial"):
                parts.append(f"partial={f['partial']}")
            fails[t] = (", ".join(parts) or ("0" if f.get("decompiled") is not None else "-"), None)
        T.row(b, "failed / timeouts / not reached (shown, no winner)", "low", None, fails)
        T.row(b, "analysis CPU s (cuts/Borer/RetDec: their analysis decompiles everything)", "low", time_tie,
              {t: cell(t, "an_cpu", secs) for t in tools})
        T.row(b, "analysis wall s", "low", time_tie, {t: cell(t, "an_wall", secs) for t in tools})
        T.row(b, "analysis peak RSS MiB", "low", size_tie, {t: cell(t, "an_rss", mib) for t in tools})
        T.row(b, "decompile-all CPU s (analysis + sweep)", "low", time_tie,
              {t: cell(t, "tot_cpu", secs, F[t].get("complete")) for t in tools})
        T.row(b, "decompile-all wall s", "low", time_tie,
              {t: cell(t, "tot_wall", secs, F[t].get("complete")) for t in tools})
        T.row(b, "decompile-all peak RSS MiB", "low", size_tie,
              {t: cell(t, "tot_rss", mib, F[t].get("complete")) for t in tools})
        T.row(b, "CPU ms per decompiled function", "low", lambda best, v: abs(best - v) <= 0.02 * best,
              {t: cell(t, "cpu_per_fn", lambda v: f"{v * 1000:.1f}") for t in tools})
        T.row(b, "retained disk MB", "low", size_tie, {t: cell(t, "disk", mb) for t in tools})
    return T


# ------------------------------------------------------------------ axes 2 and 3

def live_wall(r, binary=None, tool=None):
    # The batch 7 re-timing (peer-compare/retime_live.py: every live client back to back on
    # one CPU, round trip only) comes first when present.
    if binary:
        retimed = ((rj(OUT / "raw" / binary / "live-retime.json") or {}).get("tools") or {}).get(tool)
        if retimed is not None:
            live = retimed.get("live")
            if isinstance(live, dict):
                for k in ("repeat_median", "wall", "median_s", "latency"):
                    if num(live.get(k)) is not None:
                        return live[k]
                return None
            return num(live)
    # angr's first figure was server-side; it and cuts's were re-measured side by side on
    # CPU 31, both as client round trips
    if tool in ("angr", "cuts") and binary:
        a = ((fr("live").get(binary) or {}).get(tool)) or {}
        for k in ("repeat_median", "wall"):
            if num(a.get(k)) is not None:
                return a[k]
    live = r.get("live")
    if isinstance(live, dict):
        for k in ("wall", "repeat_median"):
            if num(live.get(k)) is not None:
                return live[k]
    return num(live)


def axis_first(tools):
    T = Table("2. Time to first decompile of the gate's fixed function (empty state, fresh process)",
              "The gate's m2 target per binary; each tool's fastest documented single-function route from nothing "
              "(radare2/rizin `af` + `pdg`, angr Project + CFGFast + Decompiler, GhidraMCP import + auto-analysis + "
              "decompile, RetDec `--select-ranges`, cuts one-call `decompile`, Borer `decompile`). Counted only "
              "when pseudocode came back for that function. Medians of up to 3 runs.")
    for b in ORDER:
        rows = {}
        for t in tools:
            r, st = res(b, t, "ask", "first_answer")
            rows[t] = (r, st)
        if not any(r for r, _ in rows.values()):
            continue
        for key, label, fmt, tie in (("wall", "wall s", secs, time_tie), ("cpu", "CPU s", secs, time_tie),
                                     ("rss", "peak RSS MiB", mib, size_tie)):
            cells = {}
            for t, (r, st) in rows.items():
                if r is None:
                    cells[t] = (status_cell(st), None)
                    continue
                ok = r.get("text_ok") and r.get("function_matches", True) is not False
                v = num(r.get(key))
                cells[t] = ("-" if v is None else fmt(v) + ("" if ok else "*"), v if ok else None)
            T.row(b, label, "low", tie, cells)
    return T


NOT_COMPARABLE = []


def tool_process(r):
    """True when a CLI warm read is a process of the tool itself, the rule for every tool.
    A read of the tool's output files by another program is not: `tool_process` False, an
    export-files `via`, or mainstream-compare-1's RetDec read (`python3 -I` cutting the
    function out of the whole-binary C, recorded as `source: whole-binary C from analyse`)."""
    if r.get("tool_process") is False:
        return False
    if str(r.get("via") or "").startswith("export-files"):
        return False
    return r.get("source") != "whole-binary C from analyse"


def axis_warm(tools):
    T = Table("3. Warm read of the same function",
              "CLI: a fresh process on the state the analysis persisted (tools that persist no pseudocode "
              "recompute it). Live: per-call latency of repeat reads in one running server or session (MCP for "
              "cuts, Borer, GhidraMCP; one r2/rizin process for radare2/rizin; the adapter's Python session for "
              "angr, whose repeat reads of one function are answered from angr's own decompilation cache). `*`: no "
              "pseudocode; `<N ms~`: below the resolution of radare2/rizin's method (difference of whole-process "
              "runs with 1 and 1+N reads), not ranked.")
    for b in ORDER:
        rows = {t: res(b, t, "ask", "warm_read") for t in tools}
        if not any(r for r, _ in rows.values()):
            continue
        for key, label, fmt, tie in (("wall", "CLI fresh process wall s", secs, time_tie),
                                     ("cpu", "CLI fresh process CPU s", secs, time_tie),
                                     ("rss", "CLI fresh process peak RSS MiB", mib, size_tie),
                                     ("live", "live session, wall per read", ms, lambda best, v: abs(v - best) <= 0.02 * best + 1e-5)):
            cells = {}
            for t, (r, st) in rows.items():
                if r is None:
                    cells[t] = (status_cell(st), None)
                    continue
                ok = bool(r.get("text_ok"))
                if key != "live" and not tool_process(r):
                    cells[t] = ("nc", None)  # a file read by another program: not comparable
                    if key == "wall":
                        NOT_COMPARABLE.append(f"{SHORT[b]} {t}: CLI warm read is a file read "
                                              f"({r.get('via') or r.get('source')}), not a process of the tool")
                    continue
                v = live_wall(r, b, t) if key == "live" else num(r.get(key))
                live = r.get("live") if isinstance(r.get("live"), dict) else {}
                if key == "live" and v is not None and "difference" in str(live.get("method", "")):
                    # whole-process difference of 1 and 1+N reads: GNU time's 10 ms / N
                    resol = 0.01 / max(live.get("calls") or 5, 1)
                    if v < resol:
                        cells[t] = (f"<{resol * 1000:.0f} ms~", None)
                        continue
                cells[t] = ("-" if v is None else fmt(v) + ("" if ok else "*"), v if ok else None)
            T.row(b, label, "low", tie, cells)
    return T


# ------------------------------------------------------------------ axes 4 and 5

def judged(binary):
    return (rj(OUT / "raw" / binary / "judged.json") or {}).get("tools", {})


def task_info(binary, tool, task, J):
    st = step(binary, tool, "ask", "task:" + task)
    r = st.get("result") if isinstance(st.get("result"), dict) else None
    v = (J.get(tool) or {}).get(task) or {}
    if r is None:
        return {"status": st.get("status"), "error": st.get("error")}
    cd = r.get("cost_detail") if isinstance(r.get("cost_detail"), dict) else {}
    agent = r.get("agent") or {}
    correct = v.get("correct")
    if task == "decompile":
        correct = bool(r.get("answer_text_ok"))
    calls, nbytes = r.get("calls"), num(agent.get("bytes_median"))
    if tool == "cuts" and task == "decompile":
        # the documented plain-text route (`decompile --text`), the same kind of output as
        # pdg / Borer's text, when it printed exactly the JSON reply's whole pseudocode
        z = fr("cuts-text").get(binary) or {}
        if z.get("text_equals_pseudocode") and z.get("text_exit") == 0 and z.get("json_next_offset") is None:
            nbytes = z["text_bytes"]
    if tool == "borer" and task == "callers":
        # named callers need one `functions <name>` follow-up each for their entries
        bc = fr("borer-callers").get(binary) or {}
        if bc.get("named"):
            calls = bc["calls_total"]
            nbytes = (nbytes or 0) - bc["callgraph_bytes"] + bc["bytes_total"]
    return {"status": "done", "correct": correct, "calls": calls, "cpu": num((r.get("median") or {}).get("cpu")),
            "wall": num((r.get("median") or {}).get("wall")) or num((r.get("median") or {}).get("wall_driver")),
            "bytes": nbytes, "tokens": None if nbytes is None else round(nbytes / 4),
            "truncated": bool(cd.get("truncated")), "approximate": bool(cd.get("approximate") or v.get("approximate")),
            "agent_side_scan": bool(cd.get("agent_side_scan")), "judge": v.get("judge")}


def axis_tasks(tools):
    T = Table("4. Agent tasks (gate m6) with the m6 oracle",
              "Each cell: correct (ok / WRONG / none), calls needed, median CPU. Winner: correct first, then fewer "
              "calls, then lower CPU (`~` approximate never wins). Each tool in its default task mode on the state "
              "its analysis persisted (cuts/Borer/radare2/rizin/angr/RetDec: fresh CLI process per call; GhidraMCP: "
              "a fresh MCP server per task, setup not counted); `-mcp` rows: one MCP session after open + analysis.")
    for b in ORDER:
        J = judged(b)
        for task in TASKS:
            cells = {}
            for t in tools:
                i = task_info(b, t, task, J)
                if i["status"] != "done":
                    cells[t] = (STATUS.get(i["status"], i["status"] or "-"), None)
                    continue
                mark = "ok" if i["correct"] else ("none" if i["correct"] is None else "WRONG")
                disp = f"{mark} {i['calls']}c {secs(i['cpu'])}s" + ("~" if i["approximate"] else "")
                key = None
                if i["correct"] and not i["approximate"]:
                    key = (i["calls"] or 99) * 1e6 + (i["cpu"] if i["cpu"] is not None else (i["wall"] or 0))
                cells[t] = (disp, key)
            if any(v[1] is not None or v[0] not in ("-",) for v in cells.values()):
                T.row(b, task, "low", lambda best, v: abs(v - best) < 0.01 + 1e-9, cells)
    return T


def axis_agent_cost(tools):
    T = Table("5. Agent cost per task: bytes returned (approx. tokens = bytes/4), calls, complete in one call",
              "Bytes are everything the counted calls printed (CLI stdout) or replied (MCP JSON-RPC reply lines), "
              "medians of 3; approximate tokens are bytes / 4 because no tokenizer is available offline. Cell: "
              "bytes / ~tokens / calls / `1+` when the first call already holds a complete, correct, untruncated "
              "answer. Winner: fewest bytes among correct answers. `*`: wrong or missing answer, or `s`: an answer "
              "printed by the adapter's own script over the tool's output files (RetDec) or Python API (angr); those "
              "tools have no query interface, so the bytes are the script's answer, not tool output, and they are "
              "shown but do not win (they would win most rows if counted).")
    for b in ORDER:
        J = judged(b)
        for task in TASKS:
            cells = {}
            for t in tools:
                i = task_info(b, t, task, J)
                if i["status"] != "done":
                    cells[t] = (STATUS.get(i["status"], i["status"] or "-"), None)
                    continue
                one = bool(i["correct"]) and i["calls"] == 1 and not i["truncated"]
                ok = bool(i["correct"]) and not i["approximate"]
                scan = t in ("retdec", "angr")
                disp = (f"{i['bytes']:,} / ~{i['tokens']:,} / {i['calls']}c" if i["bytes"] is not None else "-") + \
                    (" 1+" if one else "") + (" s" if scan else "") + ("" if ok and not scan else "*")
                cells[t] = (disp, i["bytes"] if ok and not scan else None)
            if any(d != "-" for d, _v in cells.values()):
                T.row(b, task, "low", size_tie, cells)
    return T


def agent_totals(tools):
    """Per tool over every binary and task: answers, correct, complete-in-one-call, median bytes."""
    out = {}
    for t in tools:
        rows = []
        for b in ORDER:
            J = judged(b)
            for task in TASKS:
                i = task_info(b, t, task, J)
                if i["status"] == "done":
                    rows.append(i)
        if not rows:
            continue
        out[t] = {"answered": len(rows), "correct": sum(1 for r in rows if r["correct"]),
                  "complete_in_one_call": sum(1 for r in rows if r["correct"] and r["calls"] == 1 and not r["truncated"]),
                  "median_bytes_correct": statistics.median([r["bytes"] for r in rows if r["correct"] and r["bytes"] is not None])
                  if any(r["correct"] and r["bytes"] is not None for r in rows) else None,
                  "total_calls": sum(r["calls"] or 0 for r in rows)}
    return out


# ------------------------------------------------------------------ axes 6 and 7

def axis_quality(tools):
    T = Table("6. Pseudocode quality on the gate's m4 sample (200 functions per binary)",
              "peer-compare quality.py (borer-compare m4 rules, one parser and one fallback list for every tool; "
              "lines per instruction over Borer's instruction count for every tool; address-derived callee names "
              "(FUN_/fcn./function_/func_/sub_<hex>) all count as unnamed). Shares are of the whole sample; "
              "a tool with output for fewer than half of the sample is shown with `*` and does not win.")
    measures = [("share_output", "share with output", "high"), ("share_structured", "share structured", "high"),
                ("share_goto_free", "share goto-free and fallback-free", "high"),
                ("median_lines_per_instr", "lines per instruction (median)", "low"),
                ("share_named_calls", "share with named call targets", "high"),
                ("share_call_args", "share with call arguments", "high")]
    for b in ORDER:
        q = (rj(OUT / "raw" / b / "quality.json") or {}).get("tools", {})
        if not q:
            continue
        for key, label, better in measures:
            cells = {}
            for t in tools:
                v = q.get(t)
                if not v or "n" not in v:
                    continue
                enough = (v.get("share_output") or 0) >= 0.5
                x = v.get(key)
                d = "-" if x is None else (f"{x:.3f}" if key == "median_lines_per_instr" else pct(x))
                cells[t] = (d + ("" if enough else "*"), x if enough else None)
            T.row(b, label, better, lambda best, v: abs(v - best) < 0.0005, cells)
    return T


def axis_replay(tools):
    T = Table("7. Native behaviour replay (gate m5) on the gate's samples, both seeds",
              "native-replay replay_texts: the same 100 sampled functions per binary and seed as the gate, "
              "the same vectors, patches and comparison for every tool. cuts and Borer keep their dialect rules; "
              "every other tool's text goes through translate.generic_unit plus its own prelude (see the README).")
    for b in ORDER:
        for seed in SEEDS:
            r = rj(OUT / "raw" / b / f"replay-{seed}.json")
            if not r:
                continue
            for key, label in (("passed", "functions passing replay"), ("structured_and_passed", "structured and passing"),
                               ("compiled", "text compiles as C"), ("ran", "text ran to the end on an input")):
                cells = {}
                for t in tools:
                    v = (r.get("tools") or {}).get(t)
                    if v is None:
                        if t in (r.get("tools_without_text") or {}):
                            cells[t] = ("no text", None)
                        continue
                    cells[t] = (str(v.get(key)), v.get(key))
                T.row(b, f"seed {seed}: {label} (of {r.get('sampled')}, {r.get('replayable')} replayable)", "high",
                      exact_tie, cells)
    return T


# ------------------------------------------------------------------ render

def render_table(T, tools, losses, tally):
    used = [t for t in tools if any(t in cells for *_x, cells in T.rows)]
    lines = [f"## {T.axis}", "", T.note, "",
             "| binary | measure | " + " | ".join(used) + " | winner |",
             "| --- | --- | " + " | ".join("---:" for _ in used) + " | --- |"]
    for binary, measure, better, tie, cells in T.rows:
        if tie is None:
            win = []
        else:
            win, best = Table.winners(better, tie, cells)
        for w in win:
            tally.setdefault(w, 0)
            tally[w] += 1
        disp = []
        for t in used:
            d = cells.get(t, ("-", None))[0]
            disp.append(f"**{d}**" if t in win else d)
        lines.append(f"| {SHORT[binary]} | {measure} | " + " | ".join(disp) + f" | {', '.join(win) or '-'} |")
        if tie is not None and win and "cuts" not in win:
            z = cells.get("cuts", ("-", None))
            losses.append({"axis": T.axis, "binary": binary, "measure": measure, "cuts": z[0],
                           "best": {w: cells[w][0] for w in win}})
    lines.append("")
    return lines


def sha256(path):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


def conditions():
    man = rj(OUT / "manifest.json") or {}
    rows = []
    for b in ORDER:
        for t in TOOLS:
            for phase in ("analyse", "ask", "texts"):
                d = rj(OUT / "raw" / b / f"{t}.{phase}.json")
                if d and d.get("load_average_1m") is not None:
                    rows.append(d["load_average_1m"])
    return man, rows


def main():
    tools = [t for t in TOOLS if any((OUT / "raw" / b).glob(f"{t}.*.json") for b in ORDER if (OUT / "raw" / b).exists())]
    tables = [axis_analysis([t for t in tools if t in ("cuts", "borer", "radare2", "rizin", "ghidra-mcp", "angr", "retdec")]),
              axis_first([t for t in tools if "-" not in t or t == "ghidra-mcp"]),
              axis_warm([t for t in tools if "-" not in t or t == "ghidra-mcp"]),
              axis_tasks([t for t in tools if t != "radare2-pdd"]),
              axis_agent_cost([t for t in tools if t != "radare2-pdd"]),
              axis_quality(tools), axis_replay(tools)]
    losses, tally = [], {}
    man, loads = conditions()
    md = ["# Mainstream comparison: cuts vs Borer, radare2, rizin, GhidraMCP, angr, RetDec", "",
          f"Generated {time.strftime('%Y-%m-%d %H:%M')} from `{OUT}` by `benchmarks/replay/mainstream-compare/summarize.py`.", ""]
    body = []
    for T in tables:
        body += render_table(T, tools, losses, tally)
    totals = agent_totals([t for t in tools if t != "radare2-pdd"])
    md += ["## Conditions", ""]
    md += [f"- Host: {man.get('host', {}).get('cpu_model', '?')}, {man.get('host', {}).get('kernel', platform.release())}; "
           f"every measured process pinned to CPU {man.get('cpu', '30')} (`taskset`), one process at a time.",
           f"- Load average (1 min) when units started: median {statistics.median(loads):.1f}, max {max(loads):.1f} "
           "(other agents were using other CPUs; CPU time and RSS are the robust figures)." if loads else "- Load: not recorded.",
           f"- Repetitions: {man.get('settings', {}).get('PEER_REPEAT', 3)} with medians; a run longer than "
           f"{man.get('settings', {}).get('LONG_RUN_S', 300)} s, or a failed one, is not repeated (same rule for every tool).",
           f"- Budgets: sweep {man.get('settings', {}).get('SWEEP_BUDGET_S')} s per tool and binary after the analysis "
           f"(RetDec: {man.get('settings', {}).get('RETDEC_ANALYSE_BUDGET_S')} s for its whole-program run), "
           f"per-function decompile limit {man.get('settings', {}).get('FUNC_TIMEOUT_S')} CPU s (a timeout is a failure), "
           f"sample texts {man.get('settings', {}).get('TEXT_BUDGET_S')} s, per call {man.get('settings', {}).get('CALL_TIMEOUT_S')} s.",
           "- Sandbox: every process of every tool in the peer-harness bubblewrap (read-only /usr, tool and corpus; "
           "one writable directory; no network; --unshare-all), GNU time inside the sandbox around the tool "
           "(GhidraMCP: plus a /proc sampler over the JVM's process tree).", ""]
    md += ["## Versions, SHA-256 and configurations", "", "| tool | version | configuration | SHA-256 |", "| --- | --- | --- | --- |"]
    for t, v in (man.get("tools") or {}).items():
        md.append(f"| {t} | {v.get('version', '')} | {v.get('config', '')} | {'<br>'.join(v.get('sha256', []))} |")
    md += ["", "## Tally of rows won (ties count for every tied tool)", "",
           " ".join(f"{t} {n};" for t, n in sorted(tally.items(), key=lambda kv: -kv[1])), "",
           "## Agent tasks overall (every binary, every task with a target)", "",
           "| tool | answered | correct | complete in one call | median bytes of a correct answer | total calls |",
           "| --- | ---: | ---: | ---: | ---: | ---: |"]
    for t, v in totals.items():
        mbc = "-" if v["median_bytes_correct"] is None else f"{v['median_bytes_correct']:,.0f}"
        md.append(f"| {t} | {v['answered']} | {v['correct']} | {v['complete_in_one_call']} | {mbc} | {v['total_calls']} |")
    md += [""] + body
    md += [f"## Every row any tool beats cuts ({len(losses)})", ""]
    for L in losses:
        best = "; ".join(f"{w} {d}" for w, d in L["best"].items())
        md.append(f"- {L['axis'].split('.')[0]} / {SHORT[L['binary']]} / {L['measure']}: cuts {L['cuts']}; best {best}")
    md.append("")
    if NOT_COMPARABLE:
        md += ["## Not comparable (shown `nc`, never ranked)", ""] + [f"- {l}" for l in NOT_COMPARABLE] + [""]
    notes = OUT / "run-notes.md"  # hand-written notes (run and fairness review), kept across regenerations
    if notes.exists():
        md += [notes.read_text().rstrip(), ""]
    (OUT / "summary.md").write_text("\n".join(md) + "\n")
    js = {"tables": [{"axis": T.axis, "note": T.note,
                      "rows": [{"binary": b, "measure": m, "better": bt,
                                "cells": {t: {"display": d, "value": v} for t, (d, v) in cells.items()},
                                "winners": Table.winners(bt, tie, cells)[0] if tie else []}
                               for b, m, bt, tie, cells in T.rows]} for T in tables],
          "cuts_losses": losses, "tally": tally, "not_comparable": NOT_COMPARABLE, "agent_totals": totals, "manifest": man}
    (OUT / "summary.json").write_text(json.dumps(js, indent=1, default=str) + "\n")
    print(f"wrote {OUT / 'summary.md'}: {sum(len(T.rows) for T in tables)} rows, cuts loses {len(losses)}")


if __name__ == "__main__":
    main()
