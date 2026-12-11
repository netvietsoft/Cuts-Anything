"""Builds summary.md and summary.json for the cuts / Borer / Ghidra comparison from the
raw results of compare.py (GC_OUT). One table per axis; every row names its winner."""
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import compare as C  # noqa: E402

OUT = C.OUT
TOOLS = ["cuts", "borer", "ghidra"]
LABEL = {"cuts": "cuts", "borer": "Borer", "ghidra": "Ghidra"}


def load(path):
    path = Path(path)
    return C.read_json(path) if path.exists() else None


def fmt_s(v):
    if v is None:
        return "n/a"
    if v < 1:
        return f"{v * 1000:.1f} ms"
    return f"{v:.2f} s"


def fmt_mib(kib):
    return "n/a" if kib is None else f"{kib / 1024:.1f} MiB"


def fmt_mb(b):
    return "n/a" if b is None else f"{b / 1e6:.1f} MB"


def fmt_n(v):
    return "n/a" if v is None else (f"{v:.3f}" if isinstance(v, float) else str(v))


def fmt_pct(v):
    return "n/a" if v is None else f"{100 * v:.1f}%"


ROWS = []
# GC_FAST=1 (the fast gate, ../fast-gate): cuts ran on several CPUs at once and the
# competitors' outputs come from the cache, so every timing and resource row is reported
# as not measured instead of being filled with a value.
FAST = os.environ.get("GC_FAST") == "1"
NOT_MEASURED = "not measured: fast gate"
REUSE = load(OUT / "raw" / "reuse.json") or {}
# Ghidra configurations whose metric 1 run was taken over from an earlier comparison.
REUSED = {r["file"].rsplit(".", 2)[-2] for r in REUSE.get("reused", [])} if REUSE.get("all_checks_pass") else set()


def row(axis, binary, measure, values, better, fmt, note="", timing=False):
    """values: tool -> number or None (None: not measured / unsupported / failed, named in
    the note). better: 'low' or 'high'. timing: a wall, CPU, RSS or disk row."""
    if timing and FAST:
        ROWS.append({"axis": axis, "binary": binary, "measure": measure, "values": {t: None for t in TOOLS},
                     "better": better, "winner": NOT_MEASURED, "note": NOT_MEASURED, "timing": True,
                     "cells": {t: NOT_MEASURED for t in TOOLS}})
        return
    present = {t: v for t, v in values.items() if v is not None}
    winner = "n/a"
    if present:
        best = (min if better == "low" else max)(present.values())
        top = [t for t, v in present.items() if v == best]
        winner = LABEL[top[0]] if len(top) == 1 else "tie (" + ", ".join(LABEL[t] for t in top) + ")"
    ROWS.append({"axis": axis, "binary": binary, "measure": measure, "values": values, "better": better,
                 "winner": winner, "note": note, "timing": timing, "cells": {t: fmt(values.get(t)) for t in TOOLS}})


def m1_rows():
    for name in C.binaries():
        peers = load(OUT / "raw" / "peers-m1" / f"{name}.json") or {}
        dflt = load(OUT / "raw" / "ghidra-m1" / f"{name}.default.json") or {}
        tuned = load(OUT / "raw" / "ghidra-m1" / f"{name}.tuned.json") or {}
        z = (peers.get("cuts") or {}).get("summary") or {}
        b = (peers.get("borer") or {}).get("summary") or {}
        ztr = ((peers.get("cuts") or {}).get("trials") or [{}])[0]
        btr = ((peers.get("borer") or {}).get("trials") or [{}])[0]
        quick = load(OUT / "raw" / "ghidra-m1" / f"{name}.fast.json") or {}
        runs = [r for r in (dflt, tuned, quick) if r.get("status") == "complete"]
        timed = [r for r in runs if (r.get("run") or {}).get("cpu_s") is not None]
        fast = min(timed, key=lambda r: r["run"]["cpu_s"]) if timed else {}
        gs = dflt.get("summary") or {}
        fs = fast.get("summary") or {}
        cpus = ", ".join(f"{r.get('config')}{' (reused)' if r.get('config') in REUSED else ''} {r['run']['cpu_s']:.0f} s"
                         for r in timed)
        note = (f"Ghidra speed rows: the fastest configuration ({fast.get('config', 'n/a')}; CPU {cpus}); one run each; "
                f"that run found {fs.get('functions')} functions, decompiled {fs.get('decompiled')}, timeouts "
                f"{fs.get('timeouts')}" if fast else "Ghidra: " + str(dflt.get("status")))
        row("1 whole binary", name, "wall, analysis + decompile every function",
            {"cuts": z.get("median_wall_s"), "borer": b.get("median_wall_s"),
             "ghidra": (fast.get("run") or {}).get("wall_s")}, "low", fmt_s, note, timing=True)
        row("1 whole binary", name, "CPU time",
            {"cuts": z.get("median_cpu_s"), "borer": b.get("median_cpu_s"),
             "ghidra": (fast.get("run") or {}).get("cpu_s")}, "low", fmt_s, timing=True)
        row("1 whole binary", name, "peak RSS (all processes)",
            {"cuts": z.get("median_peak_rss_kib"), "borer": b.get("median_peak_rss_kib"),
             "ghidra": (fast.get("run") or {}).get("peak_rss_kib")}, "low", fmt_mib,
            f"Ghidra -Xmx{dflt.get('heap')}; JVM and decompiler process summed", timing=True)
        row("1 whole binary", name, "retained disk (durable store)",
            {"cuts": ztr.get("retained_bytes"), "borer": btr.get("retained_bytes"),
             "ghidra": dflt.get("project_bytes")}, "low", fmt_mb,
            "Ghidra: project database (default config); it keeps no decompiled C. With the exported C text: "
            + fmt_mb(dflt.get("retained_bytes")), timing=True)
        row("1 whole binary", name, "functions found",
            {"cuts": ztr.get("candidate_count"), "borer": btr.get("indexed"), "ghidra": gs.get("functions")},
            "high", fmt_n, "different discovery rules; cuts candidates, Borer indexed, Ghidra non-external functions")
        zdone = sum(ztr.get(k) or 0 for k in ("complete", "partial")) if ztr else None
        row("1 whole binary", name, "functions decompiled",
            {"cuts": zdone, "borer": (btr.get("indexed") or 0) - (btr.get("panics") or 0) if btr else None,
             "ghidra": gs.get("decompiled")}, "high", fmt_n,
            f"cuts complete+partial (failed {ztr.get('failed')}, unsupported {ztr.get('unsupported')}); "
            f"Borer indexed minus panics; Ghidra timeouts {gs.get('timeouts')} (30 s default), failures {gs.get('failures')}")
        tot = {"cuts": ztr.get("candidate_count"), "borer": btr.get("indexed"), "ghidra": gs.get("functions")}
        dec = {"cuts": zdone, "borer": (btr.get("indexed") or 0) - (btr.get("panics") or 0) if btr else None,
               "ghidra": gs.get("decompiled")}
        row("1 whole binary", name, "share decompiled without timeout/failure",
            {t: (dec[t] / tot[t]) if dec.get(t) is not None and tot.get(t) else None for t in TOOLS}, "high", fmt_pct,
            "cuts counts partial as decompiled here")


def m2_rows():
    for name in C.binaries():
        peers = load(OUT / "raw" / "peers-m2" / f"{name}.json") or {}
        g = load(OUT / "raw" / "ghidra-m2" / f"{name}.json") or {}
        gm6 = load(OUT / "raw" / "ghidra-m6" / f"{name}.json") or {}
        z = (peers.get("cuts") or {}).get("summary") or {}
        b = (peers.get("borer") or {}).get("summary") or {}
        gs = g.get("summary") or {}
        cold = ((gm6.get("tasks") or {}).get("decompile") or {}).get("cli_cold") or {}
        row("2 first answer", name, "cold, one process: wall",
            {"cuts": z.get("median_wall_s"), "borer": b.get("median_wall_s"), "ghidra": gs.get("median_wall_s")},
            "low", fmt_s, f"Ghidra without auto-analysis, JVM -XX:TieredStopAtLevel=1 ({gs.get('ok_trials')}/{gs.get('trials')} ok); "
                          f"with default auto-analysis: {fmt_s(cold.get('wall_s'))}", timing=True)
        row("2 first answer", name, "cold: CPU",
            {"cuts": z.get("median_cpu_s"), "borer": b.get("median_cpu_s"), "ghidra": gs.get("median_cpu_s")},
            "low", fmt_s, f"with auto-analysis: {fmt_s(cold.get('cpu_s'))} (JVM plus the decompiler processes alive "
                          "at the answer; the analyzers' finished decompiler processes are not counted, so a lower bound)",
            timing=True)
        row("2 first answer", name, "cold: peak RSS",
            {"cuts": z.get("median_peak_rss_kib"), "borer": b.get("median_peak_rss_kib"),
             "ghidra": gs.get("median_peak_rss_kib")}, "low", fmt_mib,
            f"with auto-analysis: {fmt_mib(cold.get('peak_rss_kib'))}", timing=True)


def m3_rows():
    for name in C.binaries():
        peers = load(OUT / "raw" / "peers-m3" / f"{name}.json") or {}
        g = load(OUT / "raw" / "ghidra-m3" / f"{name}.json") or {}
        def cli(t):
            return ((peers.get(t) or {}).get("cli_warm") or {}).get("summary") or {}
        gc = (g.get("cli_warm") or {}).get("summary") or {}
        row("3 warm read", name, "CLI, fresh process on the durable store: wall",
            {"cuts": cli("cuts").get("median_wall_s"), "borer": cli("borer").get("median_wall_s"),
             "ghidra": gc.get("median_wall_s")}, "low", fmt_s,
            "Ghidra: analyzeHeadless -process on the saved project, -noanalysis -readOnly, decompile one function; "
            "JVM -XX:TieredStopAtLevel=1", timing=True)
        row("3 warm read", name, "CLI: CPU",
            {"cuts": cli("cuts").get("median_cpu_s"), "borer": cli("borer").get("median_cpu_s"),
             "ghidra": gc.get("median_cpu_s")}, "low", fmt_s, timing=True)
        row("3 warm read", name, "CLI: peak RSS",
            {"cuts": cli("cuts").get("median_peak_rss_kib"), "borer": cli("borer").get("median_peak_rss_kib"),
             "ghidra": gc.get("median_peak_rss_kib")}, "low", fmt_mib, timing=True)
        zl = (peers.get("cuts") or {}).get("live") or {}
        bl = (peers.get("borer") or {}).get("live") or {}
        gl = g.get("live") or {}
        row("3 warm read", name, "live process: wall per read",
            {"cuts": zl.get("median_wall_s"), "borer": bl.get("median_wall_s"), "ghidra": gl.get("median_wall_s")},
            "low", fmt_s, "cuts/Borer: stdio MCP server; Ghidra: one analyzeHeadless process serving requests on stdin",
            timing=True)
        row("3 warm read", name, "live process: peak RSS",
            {"cuts": (zl.get("server") or {}).get("peak_rss_kib"), "borer": (bl.get("server") or {}).get("peak_rss_kib"),
             "ghidra": (gl.get("server") or {}).get("peak_rss_kib")}, "low", fmt_mib, timing=True)


M4 = [("share_with_output", "share with any output", "high", fmt_pct),
      ("share_structured", "share structured (control keyword, no goto, no raw fallback)", "high", fmt_pct),
      ("share_goto_free_no_fallback", "share goto-free and fallback-free", "high", fmt_pct),
      ("median_lines_per_instruction", "lines per instruction (median)", "low", fmt_n),
      ("share_named_call_targets_among_functions_with_calls", "share with named call targets", "high", fmt_pct),
      ("share_call_arguments_among_functions_with_calls", "share with call arguments", "high", fmt_pct)]


def m4_rows():
    for name in C.binaries():
        q = load(OUT / "raw" / "m4-quality" / f"{name}.json")
        if not q:
            continue
        for key, label, better, fmt in M4:
            row("4 quality", name, label, {t: (q.get(t) or {}).get(key) for t in TOOLS}, better, fmt,
                f"n={q['sample_size']}; Ghidra texts: {q.get('ghidra_statuses')}, functions Ghidra lacked and the "
                f"export created: {q.get('ghidra_created_functions')}" if key == "share_with_output" else "")


M5 = [("passed", "functions passing replay (every input agrees)"),
      ("structured_and_passed", "functions structured AND passing"),
      ("compiled", "functions whose text compiles as C"),
      ("ran", "functions whose text ran to the end on an input")]


def m5_rows():
    totals = {}
    for seed in C.SEEDS:
        for name in C.binaries():
            r = load(OUT / "raw" / f"m5-native-seed{seed}" / f"{name}.json")
            if not r or r.get("status") != "ran":
                row("5 native replay", name, f"seed {seed}", {t: None for t in TOOLS}, "high", fmt_n,
                    "replay " + str((r or {}).get("status", "not run")) + " " + str((r or {}).get("error", ""))[:120])
                continue
            for key, label in M5:
                vals = {t: (r["tools"].get(t) or {}).get(key) for t in TOOLS}
                for t, v in vals.items():
                    if v is not None:
                        totals.setdefault((seed, key), {}).setdefault(t, 0)
                        totals[(seed, key)][t] += v
                row("5 native replay", name, f"seed {seed}: {label}", vals, "high", fmt_n,
                    f"of {r['sampled']} sampled; {r['replayable']} replayable" if key == "passed" else "")
    for (seed, key), vals in sorted(totals.items()):
        row("5 native replay", "all eight", f"seed {seed}: {dict(M5)[key]} (total)", vals, "high", fmt_n)


def m6_rows():
    for name in C.binaries():
        peers = load(OUT / "raw" / "peers-m6" / f"{name}.json") or {}
        g = load(OUT / "raw" / "ghidra-m6" / f"{name}.json") or {}
        for task in C.AGENT_TASKS:
            pz = ((peers.get("tasks") or {}).get(task) or {}).get("cuts") or {}
            pb = ((peers.get("tasks") or {}).get(task) or {}).get("borer") or {}
            gt = (g.get("tasks") or {}).get(task) or {}
            zc = pz.get("answer_correct_gate") or pz.get("answer_correct_batch4") or {}
            bc = pb.get("answer_correct_gate") or pb.get("answer_correct_batch4") or {}
            correct = {"cuts": 1 if zc.get("cli_cold") else 0, "borer": 1 if (bc.get("cli") or bc.get("cli_cold")) else 0,
                       "ghidra": 1 if (gt.get("cli_warm") or {}).get("answer_correct") else 0}
            if not C.file_argument(name, task):
                correct = {t: None for t in TOOLS}  # the gate found no query for this binary
            row("6 agent task", name, f"{task}: answered correctly in one call", correct, "high",
                lambda v: "n/a" if v is None else ("yes" if v else "no"),
                f"cuts/Borer: {C.GATE_LABEL} gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, "
                "its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; "
                f"its own answer judged {((gt.get('cli_cold') or {}).get('answer_correct'))}, "
                f"live {((gt.get('live') or {}).get('answer_correct'))})")
            row("6 agent task", name, f"{task}: CLI warm wall",
                {"cuts": (pz.get("cli_warm") or {}).get("median_wall_s"), "borer": (pb.get("cli_warm") or {}).get("median_wall_s"),
                 "ghidra": (gt.get("cli_warm") or {}).get("median_wall_s")}, "low", fmt_s, timing=True)
            row("6 agent task", name, f"{task}: CLI cold wall",
                {"cuts": (pz.get("cli_cold") or {}).get("median_wall_s"), "borer": (pb.get("cli_cold") or {}).get("median_wall_s"),
                 "ghidra": (gt.get("cli_cold") or {}).get("wall_s")}, "low", fmt_s,
                "Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run)", timing=True)
            row("6 agent task", name, f"{task}: live wall per call",
                {"cuts": (pz.get("live") or {}).get("median_wall_s"), "borer": (pb.get("live") or {}).get("median_wall_s"),
                 "ghidra": (gt.get("live") or {}).get("median_wall_s")}, "low", fmt_s, timing=True)


def previous_lines():
    """Against an earlier comparison (GC_PREVIOUS: its results directory): the tally and the
    replay counts per binary and seed, earlier -> now."""
    prev_dir = os.environ.get("GC_PREVIOUS")
    prev = load(Path(prev_dir) / "summary.json") if prev_dir else None
    if not prev:
        return []
    lines = [f"## Against {Path(prev_dir).name}", "",
             "Tally earlier: " + ", ".join(f"{k} {v}" for k, v in sorted(prev["tally"].items(), key=lambda kv: -kv[1])), "",
             "| seed | binary | cuts | Borer | Ghidra |", "| --- | --- | ---: | ---: | ---: |"]
    for seed in C.SEEDS:
        for name in C.binaries():
            now = load(OUT / "raw" / f"m5-native-seed{seed}" / f"{name}.json") or {}
            then = load(Path(prev_dir) / "raw" / f"m5-native-seed{seed}" / f"{name}.json") or {}
            cells = []
            for tool in TOOLS:
                a = ((then.get("tools") or {}).get(tool) or {}).get("passed")
                b = ((now.get("tools") or {}).get(tool) or {}).get("passed")
                cells.append(f"{a} -> {b}")
            lines.append(f"| {seed} | {name} | " + " | ".join(cells) + " |")
    return lines + [""]


def main():
    for fn in (m1_rows, m2_rows, m3_rows, m4_rows, m5_rows, m6_rows):
        try:
            fn()
        except Exception as error:  # noqa: BLE001
            ROWS.append({"axis": fn.__name__, "binary": "-", "measure": "summary error", "values": {},
                         "better": "-", "winner": "n/a", "note": repr(error)[:300], "cells": {}})
    manifest = load(OUT / "manifest.json") or {}
    tally = {}
    for r in ROWS:
        tally[r["winner"]] = tally.get(r["winner"], 0) + 1
    C.write_json(OUT / "summary.json", {"rows": ROWS, "tally": tally, "manifest": manifest})
    lines = ["# cuts versus Borer versus Ghidra", ""]
    gh = manifest.get("ghidra", {})
    lines += [f"Ghidra {gh.get('version')}, zip SHA-256 `{gh.get('zip_sha256')}` (matches the release page: "
              f"{gh.get('zip_sha256') == gh.get('published_sha256')}), from {gh.get('source_url')}; JDK "
              f"{manifest.get('jdk', {}).get('version')} SHA-256 `{manifest.get('jdk', {}).get('sha256')}`.",
              f"cuts {manifest.get('cuts', {}).get('commit')}, Borer SHA-256 `{manifest.get('borer', {}).get('sha256')}`.",
              (f"Host {manifest.get('cpu_model')}, kernel {manifest.get('kernel')}; fast gate: cuts ran in the Borer "
               f"gate's steps (no bubblewrap sandbox), each job pinned to one of {manifest.get('cpu')}; Borer's and "
               "Ghidra's outputs come from the competitor-output cache (recorded inside the comparison's sandbox); "
               "no process was timed." if FAST else
               f"Host {manifest.get('cpu_model')}, kernel {manifest.get('kernel')}; every measured process pinned to CPU "
               f"{manifest.get('cpu')} inside the same bubblewrap sandbox."), "",
              "Tally of rows: " + ", ".join(f"{k} {v}" for k, v in sorted(tally.items(), key=lambda kv: -kv[1])), ""]
    axes = []
    for r in ROWS:
        if r["axis"] not in axes:
            axes.append(r["axis"])
    for axis in axes:
        lines += [f"## {axis}", "", "| binary | measure | cuts | Borer | Ghidra | winner | note |",
                  "| --- | --- | ---: | ---: | ---: | --- | --- |"]
        for r in ROWS:
            if r["axis"] == axis:
                c = r["cells"]
                lines.append(f"| {r['binary']} | {r['measure']} | {c.get('cuts', '')} | {c.get('borer', '')} | "
                             f"{c.get('ghidra', '')} | {r['winner']} | {r['note']} |")
        lines.append("")
    # The replay of cuts and Borer in this run against the gate of the same build: cuts's
    # and Borer's original runs follow the gate's rules exactly (Ghidra's listing and names
    # reach only Ghidra's own original run), so the counts must be equal.
    lines += [f"## cuts and Borer replay: this run against the {C.GATE_LABEL} gate", "",
              f"| seed | binary | cuts passed ({C.GATE_LABEL} gate) | Borer passed ({C.GATE_LABEL} gate) |",
              "| --- | --- | ---: | ---: |"]
    for seed in C.SEEDS:
        sub = "m5-native" if seed == C.SEEDS[0] else f"m5-native-seed{seed}"
        for name in C.binaries():
            now = load(OUT / "raw" / f"m5-native-seed{seed}" / f"{name}.json") or {}
            old = load(C.BATCH4 / "raw" / sub / f"{name}.json") or {}
            def cell(tool):
                a = ((now.get("tools") or {}).get(tool) or {}).get("passed")
                b = ((old.get("tools") or {}).get(tool) or {}).get("passed")
                return f"{a} ({b})"
            lines.append(f"| {seed} | {name} | {cell('cuts')} | {cell('borer')} |")
    lines.append("")
    lines += previous_lines()
    wins = [r for r in ROWS if r["winner"] == "Ghidra"]
    lines += [f"## Every row Ghidra wins ({len(wins)})", ""]
    for r in wins:
        lines.append(f"- {r['axis']}, {r['binary']}, {r['measure']}: cuts {r['cells'].get('cuts')}, "
                     f"Borer {r['cells'].get('borer')}, Ghidra {r['cells'].get('ghidra')}")
    shared = [r for r in ROWS if r["winner"].startswith("tie") and "Ghidra" in r["winner"]]
    lines += ["", f"Rows where Ghidra ties for best: {len(shared)}", ""]
    (OUT / "summary.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines[:12]))


if __name__ == "__main__":
    main()
