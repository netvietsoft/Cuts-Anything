"""Final step: fold the raw per-run JSON into summary.json and summary.md, name a winner
per metric and rank cuts's losses by the size of the gap.

Gate self-check (the same rules for both tools): a step where a tool produced no
evidence at all, a fixture a tool passed in the previous committed batch and passes
none of now, and an agent-task answer judged correct in the previous committed batch
and wrong now are each an explicit FAILED row, listed first in summary.md, counted in
the tally, and make this step exit with status 3. The previous batch is the newest
benchmarks/results/borer-compare-batch<N> of the repository (BENCH_PREVIOUS overrides
it; BENCH_PREVIOUS=none turns the comparison off and says so)."""
import json
import math
import os
import re
import sys
from pathlib import Path

from common import Config, read_json, write_json

LOWER, HIGHER = "lower", "higher"
FAILED = "FAILED"
# BENCH_FAST=1 (the fast gate, ../fast-gate): cuts ran on several CPUs at once, Borer's
# outputs and timings come from the competitor-output cache, metrics 2 and 3 are not run.
# Every timing and resource row is then emitted with no values and the winner
# NOT_MEASURED, never dropped and never filled with a number from this run.
FAST = os.environ.get("BENCH_FAST") == "1"
NOT_MEASURED = "not measured: fast gate"
M2_MEASURES = ("CLI, fresh process: wall", "CLI: CPU", "CLI: peak RSS", "MCP stdio, fresh server: wall",
               "best complete route: wall")
M3_MEASURES = ("CLI, fresh process: wall", "CLI: peak RSS", "live MCP server: wall per read",
               "live MCP server: peak RSS")
# Per-binary fields that are timings or resources of this run.
TIMING_FIELDS = ("wall_s", "cpu_s", "peak_rss_kib", "throughput_functions_per_s", "load_average_1m", "disk",
                 "cuts_latency_s", "borer_cli_latency_s", "borer_mcp_live_latency_s", "cuts_setup_s")
SELF_CHECK = "0 gate self-check"
# The agent-task modes whose answers are judged, per tool.
M6_MODES = {"cuts": ("cuts_one_call", ("cli_cold", "cli_warm", "mcp_live")),
            "borer": ("borer", ("cli", "cli_cold", "mcp_live"))}


def load(path):
    path = Path(path)
    return read_json(path) if path.exists() else None


def previous_results(out):
    """The committed results of the previous batch to compare with, and how it
    was chosen."""
    text = os.environ.get("BENCH_PREVIOUS", "")
    if text.lower() == "none":
        return None, "comparison with a previous batch turned off (BENCH_PREVIOUS=none)"
    if text:
        path = Path(text).expanduser().resolve()
        if (path / "summary.json").exists():
            return path, f"BENCH_PREVIOUS={path}"
        return None, f"BENCH_PREVIOUS={path} has no summary.json; no comparison made"
    repo = Path(os.environ.get("CUTS_SRC") or Path(__file__).resolve().parents[3])
    found = []
    for path in (repo / "benchmarks" / "results").glob("borer-compare-batch*"):
        m = re.fullmatch(r"borer-compare-batch(\d+)", path.name)
        if m and (path / "summary.json").exists() and path.resolve() != Path(out).resolve():
            found.append((int(m.group(1)), path))
    if not found:
        return None, f"no committed borer-compare-batch<N> results under {repo}; no comparison made"
    found.sort()
    return found[-1][1], f"newest committed batch in the repository: {found[-1][1].name}"


def m6_answers(m6):
    """{(tool, task, mode): answer judged correct} of one binary's agent tasks."""
    answers = {}
    for task, pair in ((m6 or {}).get("tasks") or {}).items():
        for tool, (key, modes) in M6_MODES.items():
            entry = pair.get(key) or {}
            for mode in modes:
                run = entry.get(mode)
                if isinstance(run, dict) and "answer_correct" in run:
                    answers[(tool, task, mode)] = bool(run["answer_correct"])
    return answers


def m6_target(m6, task):
    """What a task asked about, to say whether the question itself changed."""
    m6 = m6 or {}
    if task == "find_function_by_name":
        named = m6.get("named_function") or {}
        return f"{named.get('name')} at {named.get('address')}"
    if task == "find_by_string":
        return (m6.get("string") or {}).get("text")
    if task == "find_by_address":
        return m6.get("inside_address")
    return m6.get("address")


def self_check(current, previous, previous_note):
    """FAILED rows: dicts with binary, tool, measure, now, before and note.

    `current` and `previous` hold, per run: "fixture" {tool: {"ran", "vectors_passed",
    "evidence"}}, "native" {binary: {tool: counts}}, "m4" {binary: {tool: share with
    output}}, "m1" {binary: {tool: functions found}}, "m6" {binary: raw m6 JSON}."""
    failed = []

    def fail(binary, tool, measure, now, before, note):
        failed.append({"binary": binary, "tool": tool, "measure": measure, "now": now,
                       "before": before, "note": note})

    for tool, now in (current.get("fixture") or {}).items():
        before = ((previous or {}).get("fixture") or {}).get(tool) or {}
        if now.get("ran") and not now.get("evidence"):
            fail("aarch64-whole fixture", tool, "behaviour replay produced no instruction evidence",
                 now.get("evidence"), before.get("evidence"),
                 "the scorer accounted for no instruction of the export: nothing was compared")
        if now.get("ran") and not now.get("vectors_passed"):
            fail("aarch64-whole fixture", tool, "behaviour replay passed no oracle vector",
                 now.get("vectors_passed"), before.get("vectors_passed"),
                 f"{tool} passed {before.get('vectors_passed')} vectors in the previous batch"
                 if before.get("vectors_passed") else "zero passes")
        elif before.get("vectors_passed") and not now.get("ran"):
            fail("aarch64-whole fixture", tool, "behaviour replay did not run",
                 None, before.get("vectors_passed"),
                 f"{tool} passed {before['vectors_passed']} vectors in the previous batch")
    for binary, tools in (current.get("native") or {}).items():
        for tool, counts in tools.items():
            if not counts.get("sampled"):
                continue
            for key in ("output_present", "passed"):
                if not counts.get(key):
                    before = (((previous or {}).get("native") or {}).get(binary) or {}).get(tool) or {}
                    fail(binary, tool, f"native replay: no function with {key.replace('_', ' ')}",
                         counts.get(key), before.get(key), f"of {counts.get('sampled')} sampled")
    for metric, label in (("m4", "quality sample: no function with output"),
                          ("m1", "sweep: no function found")):
        for binary, tools in (current.get(metric) or {}).items():
            for tool, value in tools.items():
                if value is not None and not value:
                    before = (((previous or {}).get(metric) or {}).get(binary) or {}).get(tool)
                    fail(binary, tool, label, value, before, "")
    if previous is None:
        return failed
    for binary, m6 in (current.get("m6") or {}).items():
        old = (previous.get("m6") or {}).get(binary)
        if not old:
            continue
        before, now = m6_answers(old), m6_answers(m6)
        for (tool, task, mode), was in sorted(before.items()):
            if not was:
                continue
            answer = now.get((tool, task, mode))
            then, asked = m6_target(old, task), m6_target(m6, task)
            same = "the same question" if then == asked else f"the question changed: was {then}, now {asked}"
            if answer is False:
                fail(binary, tool, f"agent task {task} ({mode}): correct before, wrong now", False, True,
                     f"{same}; compared with {previous_note}")
            elif answer is None:
                # The binary's agent tasks ran, but this answer is gone: a
                # crash or a dropped mode must not pass as no change.
                fail(binary, tool, f"agent task {task} ({mode}): correct before, no judged answer now", None,
                     True, f"{same}; compared with {previous_note}")
    return failed


def gate_evidence(raw, summary_rows=None):
    """The quantities the self-check compares, read from one run's raw results."""
    evidence = {"fixture": {}, "native": {}, "m4": {}, "m1": {}, "m6": {}}
    m5 = load(raw / "m5-replay" / "replay.json")
    if m5 and m5.get("steps"):
        steps = {s.get("step"): s for s in m5["steps"]}
        zobs = ((m5.get("cuts") or {}).get("observation") or {})
        if "cuts capture cold" in steps:
            evidence["fixture"]["cuts"] = {
                "ran": True,
                "vectors_passed": (zobs.get("semantic_correctness") or {}).get("vectors_passed"),
                "evidence": (zobs.get("source_evidence") or {}).get("exact_instructions")}
        if "borer capture" in steps:
            bbeh = ((m5.get("borer") or {}).get("behavior") or {})
            normalized = next((s for s in m5["steps"] if s.get("step", "").startswith("borer normalize")), {})
            evidence["fixture"]["borer"] = {
                "ran": True, "vectors_passed": bbeh.get("passed_vectors"),
                "evidence": normalized.get("functions") if normalized.get("exit_code") == 0 else 0}
    for path in sorted((raw / "m5-native").glob("*.json")) if (raw / "m5-native").exists() else []:
        if path.name in ("summary.json", "seeds.json"):
            continue
        result = load(path) or {}
        for tool, counts in (result.get("tools") or {}).items():
            evidence["native"].setdefault(result.get("binary") or path.stem, {})[tool] = {
                k: counts.get(k) for k in ("sampled", "output_present", "passed")}
            evidence["native"][result.get("binary") or path.stem][tool]["sampled"] = result.get("sampled")
    for path in sorted((raw / "m4-quality").glob("*.json")) if (raw / "m4-quality").exists() else []:
        m4 = load(path) or {}
        if "cuts" in m4 and "borer" in m4:
            evidence["m4"][path.stem] = {tool: (m4[tool] or {}).get("share_with_output") for tool in ("cuts", "borer")}
    for path in sorted((raw / "m1-sweep").glob("*.json")) if (raw / "m1-sweep").exists() else []:
        name, _, tool = path.stem.rpartition(".")
        m1 = load(path) or {}
        key = "functions_discovered" if tool == "cuts" else "functions_indexed"
        if m1.get("status") and tool in ("cuts", "borer"):
            evidence["m1"].setdefault(name, {})[tool] = m1.get(key)
    for path in sorted((raw / "m6-agent").glob("*.json")) if (raw / "m6-agent").exists() else []:
        evidence["m6"][path.stem] = load(path)
    return evidence


def marked_complete(tool, record, statuses):
    """Whether a tool marks one sampled function finished without a partial/failed/panic
    flag: the per-function form of the metric 1 row's rule. cuts: its sweep status for
    the entry is complete (raw/inventory, the status its decompile reports); an entry
    with no recorded status is not counted complete. Borer has no partial state; a
    function counts as finished when Borer produced text for it (a panic leaves none)."""
    if tool == "cuts":
        return (statuses.get(record.get("address")) or {}).get("status") == "complete"
    return bool(((record.get("tools") or {}).get(tool) or {}).get("output"))


def finished_and_passing(m5n, statuses):
    """{tool: (functions marked complete AND passing native replay, sampled)} of one
    binary's metric 5 native replay record; None when the record has no functions."""
    functions = (m5n or {}).get("functions")
    if not functions:
        return None
    counts = {}
    for tool in ("cuts", "borer"):
        counts[tool] = (sum(1 for f in functions if marked_complete(tool, f, statuses)
                            and (((f.get("tools") or {}).get(tool) or {}).get("passed"))), len(functions))
    return counts


def scrub_timings(info):
    """Fast gate: removes this run's timings and resources from one binary's details."""
    info.pop("m1_all_runs_wall_s", None)
    for tool in ("cuts", "borer"):
        part = (info.get("m1") or {}).get(tool) or {}
        for k in TIMING_FIELDS:
            if k in part:
                part[k] = NOT_MEASURED
    for task in (info.get("m6") or {}).values():
        for k in TIMING_FIELDS:
            if k in task:
                task[k] = NOT_MEASURED


def verdict(z, b, better):
    """Returns (winner, factor) where factor >= 1 says how many times better the winner is."""
    if z is None or b is None:
        return ("cuts" if b is None and z is not None else "borer" if z is None and b is not None else "n/a"), None
    if z == b:
        return "tie", 1.0
    lo_wins = better == LOWER
    cuts_wins = (z < b) if lo_wins else (z > b)
    big, small = max(z, b), min(z, b)
    factor = math.inf if small <= 0 else big / small
    return ("cuts" if cuts_wins else "borer"), factor


# Rows published with their values, the tool ahead and their note, but counted neither as
# a win nor as a loss. Owner decision of 2026-11-25: Borer has no
# partial state, so its share of functions finished without a partial flag is 100% by
# construction; the row "... AND passing replay" carries the comparison.
INFORMATIONAL = "informational"
INFORMATIONAL_MEASURES = frozenset({"share of functions finished without a partial/failed/panic flag"})
INFORMATIONAL_NOTE = ("informational, not counted as a win or loss (owner decision 2026-11-25: Borer has no "
                      "partial state, so its value is 100% by construction)")


def scored_row(binary, metric, label, z, b, better, unit, comparable=True, note="", timing=False):
    """One table row with its winner. A timing row in fast mode has no values. A row of
    INFORMATIONAL_MEASURES gets the winner INFORMATIONAL and keeps the tool ahead as
    `leader`, so it is published but never counted as a win or a loss."""
    if timing and FAST:
        return {"binary": binary, "metric": metric, "measure": label, "cuts": None, "borer": None,
                "unit": unit, "better": better, "winner": NOT_MEASURED, "factor": None, "note": NOT_MEASURED,
                "timing": True}
    winner, factor = verdict(z, b, better) if comparable else ("n/a", None)
    row = {"binary": binary, "metric": metric, "measure": label, "cuts": z, "borer": b,
           "unit": unit, "better": better, "winner": winner, "factor": factor, "note": note,
           "timing": timing}
    if label in INFORMATIONAL_MEASURES:
        row.update(winner=INFORMATIONAL, leader=winner, informational=True,
                   note=INFORMATIONAL_NOTE + (f"; {note}" if note else ""))
    return row


def tally_rows(rows, failed_rows=()):
    """Winner counts of the table rows. Informational rows and fast-gate timing rows are
    counted on their own, never as wins, losses or ties."""
    wins = sum(1 for r in rows if r["winner"] == "cuts")
    losses = sum(1 for r in rows if r["winner"] == "borer")
    not_measured = sum(1 for r in rows if r["winner"] == NOT_MEASURED)
    informational = sum(1 for r in rows if r["winner"] == INFORMATIONAL)
    out = {"cuts_wins": wins, "borer_wins": losses,
           "ties_or_not_comparable": len(rows) - wins - losses - not_measured - informational,
           "informational": informational, "failed_self_checks": len(failed_rows)}
    if FAST:
        out["not_measured_fast_gate"] = not_measured
    return out


def fmt(value, unit):
    if value is None:
        return "n/a"
    if unit == "s":
        return f"{value:.2f} s" if value >= 1 else f"{value * 1000:.1f} ms"
    if unit == "ms":
        return f"{value * 1000:.2f} ms"
    if unit == "MiB":
        return f"{value / 1024:.1f} MiB"
    if unit == "MB":
        return f"{value / 1e6:.1f} MB"
    if unit == "%":
        return f"{value * 100:.1f}%"
    if unit == "x":
        return f"{value:.2f}"
    if unit == "/s":
        return f"{value:.1f}/s"
    return str(value)


def main():
    cfg = Config()
    raw = cfg.out / "raw"
    manifest = read_json(cfg.out / "manifest.json")
    targets = load(cfg.out / "targets.json") or {}
    rows, losses, wins, unmeasured, notes = [], [], [], [], []
    per_binary = {}

    def add(binary, metric, label, z, b, better, unit, comparable=True, note="", timing=False):
        row = scored_row(binary, metric, label, z, b, better, unit, comparable, note, timing)
        rows.append(row)
        if row["winner"] == "borer":
            losses.append(row)
        elif row["winner"] == "cuts":
            wins.append(row)
        return row

    for entry in manifest["corpus"]:
        name = entry["name"]
        info = per_binary.setdefault(name, {"class": entry["class"], "size": entry.get("size"),
                                            "sha256": entry.get("sha256")})
        # ---- metric 1
        z, b = load(raw / "m1-sweep" / f"{name}.cuts.json"), load(raw / "m1-sweep" / f"{name}.borer.json")
        # Extra single-CPU runs (SWEEP_RUN_LABEL): the headline is each tool's fastest
        # complete run, because interference from the rest of the host only adds time.
        runs = {"cuts": [z], "borer": [b]}
        for extra in sorted(p for p in raw.glob("m1-sweep-*") if not p.name.endswith("w") and "w-" not in p.name):
            for tool in runs:
                more = load(extra / f"{name}.{tool}.json")
                if more:
                    runs[tool].append(more)
        def best(tool):
            good = [r for r in runs[tool] if r and r.get("status") == "complete"]
            return min(good, key=lambda r: r["wall_s"]) if good else runs[tool][0]
        if z and b and (len(runs["cuts"]) > 1 or len(runs["borer"]) > 1):
            walls = {tool: [round(r["wall_s"], 2) for r in runs[tool] if r] for tool in runs}
            cpus_ = {tool: [round(r.get("cpu_s", 0), 2) for r in runs[tool] if r] for tool in runs}
            z, b = best("cuts"), best("borer")
            notes.append(f"{name}: metric 1 single-CPU runs, wall seconds: cuts {walls['cuts']}, Borer {walls['borer']} (CPU seconds: cuts {cpus_['cuts']}, Borer {cpus_['borer']}); the table uses each tool's fastest complete run")
        info["m1"] = {"cuts": z and {k: z.get(k) for k in (
            "status", "wall_s", "cpu_s", "peak_rss_kib", "processes", "sweep_run_calls",
            "functions_discovered", "functions_processed", "complete", "partial", "unsupported",
            "failed", "pending", "coverage_of_discovered", "throughput_functions_per_s",
            "load_average_1m", "candidate_cap_hit", "discovery_limit_warnings", "discovery_limits", "unexplored_bytes",
            "disk", "input_snapshot_bytes", "sweep_run_error_count", "error")},
            "borer": b and {k: b.get(k) for k in (
                "status", "wall_s", "cpu_s", "peak_rss_kib", "functions_indexed", "functions_listed",
                "import_thunks", "exception_funclets", "decompile_panics", "panic_sites",
                "pseudo_c_bytes", "throughput_functions_per_s", "disk")}}
        if z and b:
            zdone, bdone = z.get("status") == "complete", b.get("status") == "complete"
            both = zdone and bdone
            note = "" if both else f"cuts {z.get('status')}, borer {b.get('status')}: totals not like-for-like"
            add(name, "1 sweep", "wall, whole sweep", z.get("wall_s"), b.get("wall_s"), LOWER, "s", both, note, timing=True)
            add(name, "1 sweep", "CPU, process tree", z.get("cpu_s"), b.get("cpu_s"), LOWER, "s", both, note, timing=True)
            add(name, "1 sweep", "peak RSS", z.get("peak_rss_kib"), b.get("peak_rss_kib"), LOWER, "MiB", timing=True)
            add(name, "1 sweep", "retained disk (logical)", (z.get("disk") or {}).get("logical_bytes"),
                (b.get("disk") or {}).get("logical_bytes"), LOWER, "MB", both,
                note or f"cuts store includes its {fmt(z.get('input_snapshot_bytes'), 'MB')} input snapshot; Borer keeps one index file",
                timing=True)
            add(name, "1 sweep", "functions discovered", z.get("functions_discovered"),
                b.get("functions_discovered"), HIGHER, "",
                note="cuts candidates vs Borer indexed functions; cuts capped at 20,000" if z.get("candidate_cap_hit") else "cuts candidates vs Borer indexed functions (different discovery rules)")
            add(name, "1 sweep", "throughput (functions/s)", z.get("throughput_functions_per_s"),
                b.get("throughput_functions_per_s"), HIGHER, "/s", timing=True)
            zshare = (z.get("complete") or 0) / z["functions_discovered"] if z.get("functions_discovered") else None
            bshare = ((b["functions_indexed"] - b.get("decompile_panics", 0)) / b["functions_indexed"]) if b.get("functions_indexed") else None
            add(name, "1 sweep", "share of functions finished without a partial/failed/panic flag", zshare, bshare,
                HIGHER, "%", note="cuts status=complete share of candidates; Borer indexed functions minus panics")
            if not zdone and FAST:
                unmeasured.append(f"{name}: cuts sweep {z.get('status')}: processed {z.get('functions_processed')} "
                                  f"of {z.get('functions_discovered')} candidates (a time-budget result: its counts "
                                  "depend on how fast the sweep ran)")
            elif not zdone:
                unmeasured.append(f"{name}: cuts whole-sweep totals ({z.get('status')}; processed {z.get('functions_processed')} of {z.get('functions_discovered')} candidates in {z.get('wall_s', 0):.0f} s)")
            if not bdone:
                unmeasured.append(f"{name}: Borer index totals ({b.get('status')} after {b.get('wall_s', 0):.0f} s)")
            if z.get("candidate_cap_hit"):
                notes.append(f"{name}: cuts discovery stopped at its 20,000-candidate cap ({'; '.join(z.get('discovery_limit_warnings') or [])})")
            elif z.get("discovery_limit_warnings"):
                notes.append(f"{name}: cuts discovery limits reached: {'; '.join(z['discovery_limit_warnings'])}")
            if b.get("decompile_panics"):
                notes.append(f"{name}: Borer index logged {b['decompile_panics']} decompiler panic(s): {'; '.join(b.get('panic_sites') or [])}")
        else:
            unmeasured.append(f"{name}: metric 1 has no result for {'cuts' if not z else 'borer'}")
        # ---- the row above on the metric 5 native replay sample, and passing replay too
        inventory = load(raw / "inventory" / f"{name}.json.gz")
        statuses = (inventory or {}).get("cuts") or {}
        fp = finished_and_passing(load(raw / "m5-native" / f"{name}.json"), statuses)
        if fp:
            share = {tool: count / n for tool, (count, n) in fp.items()}
            seed = (load(raw / "m5-native" / "summary.json") or {}).get("seed")
            others = []
            for extra in sorted(raw.glob("m5-native-seed*")):
                more = finished_and_passing(load(extra / f"{name}.json"), statuses)
                if more:
                    others.append(f"seed {extra.name[len('m5-native-seed'):]}: cuts {more['cuts'][0]}/{more['cuts'][1]}, "
                                  f"Borer {more['borer'][0]}/{more['borer'][1]}")
            fnote = (f"of {fp['cuts'][1]} native replay functions sampled{f' (seed {seed})' if seed else ''}: "
                     f"cuts {fp['cuts'][0]}, Borer {fp['borer'][0]}; complete = cuts sweep status=complete, "
                     "Borer produced text (no partial state, so this is its passing share)"
                     + "".join(f"; {x}" for x in others))
            add(name, "5 native replay", "share of the replay sample finished without a partial/failed/panic flag AND passing replay",
                share["cuts"] if inventory else None, share["borer"], HIGHER, "%", comparable=bool(inventory),
                note=fnote if inventory else "no raw/inventory record: cuts's per-function status is unknown")
        # ---- metric 1, optional variants
        info["m1_all_runs_wall_s"] = {tool: [r.get("wall_s") for r in runs[tool] if r] for tool in runs}
        for variant in sorted(p.name for p in raw.glob("m1-sweep-*w")):
            zv, bv = load(raw / variant / f"{name}.cuts.json"), load(raw / variant / f"{name}.borer.json")
            if not (zv and bv):
                continue
            label = f"1b sweep, {zv.get('workers')} cuts workers on CPUs {zv.get('cpus')}"
            info.setdefault("m1_variants", {})[variant] = {
                "cuts": {k: zv.get(k) for k in ("status", "wall_s", "cpu_s", "peak_rss_kib", "workers", "cpus", "functions_processed", "throughput_functions_per_s", "complete", "partial", "unsupported", "failed", "pending")},
                "borer": {k: bv.get(k) for k in ("status", "wall_s", "cpu_s", "peak_rss_kib", "cpus", "functions_indexed", "throughput_functions_per_s", "decompile_panics")}}
            both = zv.get("status") == "complete" and bv.get("status") == "complete"
            vnote = "" if both else f"cuts {zv.get('status')}, borer {bv.get('status')}"
            add(name, label, "wall, whole sweep", zv.get("wall_s"), bv.get("wall_s"), LOWER, "s", both, vnote, timing=True)
            add(name, label, "CPU, process tree", zv.get("cpu_s"), bv.get("cpu_s"), LOWER, "s", both, vnote, timing=True)
            add(name, label, "peak RSS", zv.get("peak_rss_kib"), bv.get("peak_rss_kib"), LOWER, "MiB", False,
                "cuts: largest of its concurrent processes, not their sum; not comparable", timing=True)
        # ---- metric 2
        m2 = load(raw / "m2-first" / f"{name}.json")
        if FAST:
            for label in M2_MEASURES:
                add(name, "2 first answer", label, None, None, LOWER, "s", timing=True)
            # The fast gate runs cuts's metric 2 routes once each, untimed, for what they
            # answer: every route must answer, and the preview must be the whole function.
            if m2 and m2.get("routes"):
                s = {route: data["summary"] for route, data in m2["routes"].items()}
                info["m2"] = {"address": m2["address"], "fast_gate": "cuts routes once each, untimed",
                              "routes": {r: {k: v.get(k) for k in ("trials", "ok_trials", "lines", "complete_answer",
                                                                   "full_pseudocode_lines")} for r, v in s.items()}}
                pv = s.get("cuts_mcp_preview") or {}
                if pv.get("ok_trials") and not pv.get("complete_answer"):
                    notes.append(f"{name}: cuts's one-call preview returned {pv.get('lines')} of {pv.get('full_pseudocode_lines')} pseudocode lines (128-line cap), so it does not count as the full answer")
                for route, v in sorted(s.items()):
                    if v.get("trials") and v.get("ok_trials") != v.get("trials"):
                        notes.append(f"{name}: metric 2 route {route} answered {v.get('ok_trials')} of {v.get('trials')} trials")
            else:
                unmeasured.append(f"{name}: metric 2 cuts routes (no raw/m2-first record)")
        elif m2 and m2.get("routes"):
            s = {route: data["summary"] for route, data in m2["routes"].items()}
            info["m2"] = {"address": m2["address"], "routes": s}
            def usable(route):
                x = s.get(route) or {}
                if not x.get("ok_trials"):
                    return None
                if route == "cuts_mcp_preview" and not x.get("complete_answer"):
                    return None
                return x
            add(name, "2 first answer", "CLI, fresh process: wall", (usable("cuts_cli") or {}).get("median_wall_s"),
                (usable("borer_cli") or {}).get("median_wall_s"), LOWER, "s",
                note=f"cuts needs {(s.get('cuts_cli') or {}).get('processes')} processes; Borer 1", timing=True)
            add(name, "2 first answer", "CLI: CPU", (usable("cuts_cli") or {}).get("median_cpu_s"),
                (usable("borer_cli") or {}).get("median_cpu_s"), LOWER, "s", timing=True)
            add(name, "2 first answer", "CLI: peak RSS", (usable("cuts_cli") or {}).get("median_peak_rss_kib"),
                (usable("borer_cli") or {}).get("median_peak_rss_kib"), LOWER, "MiB", timing=True)
            add(name, "2 first answer", "MCP stdio, fresh server: wall",
                (usable("cuts_mcp_durable") or {}).get("median_wall_s"),
                (usable("borer_mcp") or {}).get("median_wall_s"), LOWER, "s",
                note="cuts: import+analyze+decompile+read pages; Borer: load_binary+decompile", timing=True)
            zbest = min((x["median_wall_s"] for x in map(usable, ("cuts_cli", "cuts_mcp_durable", "cuts_mcp_preview")) if x), default=None)
            bbest = min((x["median_wall_s"] for x in map(usable, ("borer_cli", "borer_mcp")) if x), default=None)
            add(name, "2 first answer", "best complete route: wall", zbest, bbest, LOWER, "s", timing=True)
            pv = s.get("cuts_mcp_preview") or {}
            if pv.get("ok_trials") and not pv.get("complete_answer"):
                notes.append(f"{name}: cuts's one-call preview answered in {fmt(pv.get('median_wall_s'), 's')} but returned {pv.get('lines')} of {pv.get('full_pseudocode_lines')} pseudocode lines (128-line cap), so it does not count as the full answer")
            for route, x in s.items():
                if x.get("failed_trials"):
                    notes.append(f"{name}: metric 2 route {route} failed {x['failed_trials']} of {x['trials']} trials")
        else:
            unmeasured.append(f"{name}: metric 2 (time to first answer)")
        # ---- metric 3
        m3 = load(raw / "m3-warm" / f"{name}.json")
        if FAST:
            for label in M3_MEASURES:
                add(name, "3 warm read", label, None, None, LOWER, "s", timing=True)
            if m3 and m3.get("routes"):
                s = {route: data["summary"] for route, data in m3["routes"].items()}
                info["m3"] = {"address": m3["address"], "fast_gate": "cuts routes, untimed",
                              "routes": {r: {k: v.get(k) for k in ("trials", "ok_trials", "lines", "error")}
                                         for r, v in s.items()}, "notes": m3.get("notes")}
                for route, v in sorted(s.items()):
                    if not v.get("trials") or v.get("ok_trials") != v.get("trials"):
                        notes.append(f"{name}: metric 3 route {route} answered {v.get('ok_trials')} of {v.get('trials')} reads")
            else:
                unmeasured.append(f"{name}: metric 3 cuts routes (no raw/m3-warm record)")
        elif m3 and m3.get("routes"):
            s = {route: data["summary"] for route, data in m3["routes"].items()}
            info["m3"] = {"address": m3["address"], "routes": {k: {kk: vv for kk, vv in v.items() if kk != "walls_s"} for k, v in s.items()}, "notes": m3.get("notes")}
            ok = lambda r: (s.get(r) or {}) if (s.get(r) or {}).get("ok_trials") else {}
            add(name, "3 warm read", "CLI, fresh process: wall", ok("cuts_cli").get("median_wall_s"),
                ok("borer_cli").get("median_wall_s"), LOWER, "s",
                note=f"cuts pages by pin ({ok('cuts_cli').get('processes')} processes); Borer re-runs decompile",
                timing=True)
            add(name, "3 warm read", "CLI: peak RSS", ok("cuts_cli").get("median_peak_rss_kib"),
                ok("borer_cli").get("median_peak_rss_kib"), LOWER, "MiB", timing=True)
            add(name, "3 warm read", "live MCP server: wall per read", ok("cuts_mcp_live").get("median_wall_s"),
                ok("borer_mcp_live").get("median_wall_s"), LOWER, "ms", timing=True)
            add(name, "3 warm read", "live MCP server: peak RSS", ok("cuts_mcp_live").get("server_peak_rss_kib"),
                ok("borer_mcp_live").get("server_peak_rss_kib"), LOWER, "MiB", timing=True)
        else:
            unmeasured.append(f"{name}: metric 3 (warm read)")
        # ---- metric 4
        m4 = load(raw / "m4-quality" / f"{name}.json")
        if m4 and "cuts" in m4:
            info["m4"] = {k: m4[k] for k in ("sample_size", "cuts", "borer", "branching_subset", "problems", "token_audit")}
            info["m4"]["errors"] = {k: len(v) for k, v in m4["errors"].items()}
            zq, bq = m4["cuts"], m4["borer"]
            n = m4["sample_size"]
            tag = f"n={n}"
            add(name, "4 quality", "share with any output", zq["share_with_output"], bq["share_with_output"], HIGHER, "%", note=tag)
            add(name, "4 quality", "share structured (control keyword, no goto, no raw fallback)", zq["share_structured"], bq["share_structured"], HIGHER, "%",
                note=tag + f"; cuts ignoring its entry-label jump: {fmt(zq.get('share_structured_ignoring_entry_jump'), '%')}")
            add(name, "4 quality", "share goto-free and fallback-free", zq["share_goto_free_no_fallback"], bq["share_goto_free_no_fallback"], HIGHER, "%",
                note=tag + f"; cuts ignoring its entry-label jump: {fmt(zq.get('share_goto_free_ignoring_entry_jump'), '%')}")
            add(name, "4 quality", "lines per instruction (median)", zq["median_lines_per_instruction"], bq["median_lines_per_instruction"], LOWER, "x",
                note="fewer lines per instruction reads as more condensed output; each tool's own instruction count")
            add(name, "4 quality", "share with named call targets (functions with calls)", zq["share_named_call_targets_among_functions_with_calls"],
                bq["share_named_call_targets_among_functions_with_calls"], HIGHER, "%")
            add(name, "4 quality", "share with call arguments (functions with calls)", zq["share_call_arguments_among_functions_with_calls"],
                bq["share_call_arguments_among_functions_with_calls"], HIGHER, "%")
            if n < cfg.sample:
                notes.append(f"{name}: quality sample is {n}, below the requested {cfg.sample} (too few common function entries)")
            for tool in ("cuts", "borer"):
                if m4["errors"][tool]:
                    notes.append(f"{name}: {len(m4['errors'][tool])} sampled function(s) errored or timed out in {tool}; counted as no output")
        else:
            unmeasured.append(f"{name}: metric 4 (quality proxy)")
        # ---- metric 5, native replay on this binary
        m5n = load(raw / "m5-native" / f"{name}.json")
        if m5n and m5n.get("tools"):
            zt, bt = m5n["tools"]["cuts"], m5n["tools"]["borer"]
            n, rep = m5n["sampled"], m5n["replayable"]
            info["m5_native"] = {"sampled": n, "replayable": rep, "vectors_per_function": m5n.get("vectors_per_function"),
                                 "sample_rule": m5n.get("sample_rule"),
                                 "cuts": {k: v for k, v in zt.items() if k != "failure_examples"},
                                 "borer": {k: v for k, v in bt.items() if k != "failure_examples"},
                                 "failure_examples": {"cuts": zt.get("failure_examples"), "borer": bt.get("failure_examples")}}
            tag = f"of {n} sampled; {rep} replayable (the original code completed on at least one input)"
            aside = m5n.get("set_aside") or {}
            if "set_aside" in m5n:
                info["m5_native"]["set_aside"] = {k: v for k, v in aside.items() if k != "examples"}
                info["m5_native"]["original_runs"] = m5n.get("original_runs")
            if aside.get("vectors"):
                # Inputs whose original run is not reproducible are compared for no tool.
                tag += (f"; {aside['vectors']} input(s) of {aside['functions']} function(s) set aside "
                        "(original run not reproducible)")
                notes.append(f"{name}: native replay set aside {aside['vectors']} input(s) of {aside['functions']} "
                             f"function(s) whose original run is not reproducible ("
                             + ", ".join(f"{k} {v}" for k, v in (aside.get("reasons") or {}).items())
                             + f"); {aside.get('functions_without_a_reproducible_vector')} function(s) left without a "
                             "reproducible input pass for neither tool")
            if (m5n.get("original_runs") or {}).get("budget_note"):
                notes.append(f"{name}: native replay: {m5n['original_runs']['budget_note']}")
            for key, label in (("output_present", "functions with output"),
                               ("structured", "functions structured (m4 definition)"),
                               ("compiled", "functions whose text compiles as C"),
                               ("ran", "functions whose text ran to the end on an input"),
                               ("passed", "functions passing replay (every input agrees)"),
                               ("structured_and_passed", "functions structured AND passing replay")):
                add(name, "5 native replay", label, zt.get(key), bt.get(key), HIGHER, "", note=tag)
            for tool, t in (("cuts", zt), ("borer", bt)):
                fails = ", ".join(f"{k} {v}" for k, v in (t.get("failures") or {}).items())
                if fails:
                    notes.append(f"{name}: native replay, {tool} failures: {fails}")
        elif m5n:
            unmeasured.append(f"{name}: metric 5 native replay {m5n.get('status')}: {(m5n.get('error') or '')[:200]}")
        else:
            unmeasured.append(f"{name}: metric 5 native replay (no result file)")
        # ---- metric 6
        m6 = load(raw / "m6-agent" / f"{name}.json")
        if m6 and m6.get("tasks"):
            compact = {}
            for task, pair in m6["tasks"].items():
                zw, bo = pair.get("cuts", {}), pair.get("borer", {})
                # A build with one-call tools is scored on them: correct from a cold
                # store in one CLI process (the driver sets one_call accordingly).
                one = pair.get("cuts_one_call") or {}
                if one.get("cli_cold") or one.get("one_call") is not None:
                    zw = dict(one, cli=one.get("cli_cold"))
                    if zw.get("one_call") is None and zw.get("cli_cold"):
                        zw["one_call"] = bool(zw["cli_cold"].get("answer_correct"))
                    if not zw.get("one_call") and zw.get("cli_cold"):
                        zw["reason"] = "one call answered from a cold store but the answer was judged incorrect: " + \
                            (zw["cli_cold"].get("answer_head") or "")[:120]
                zlat = (zw.get("cli") or zw.get("mcp_live") or {}).get("median_wall_s")
                compact[task] = {
                    "cuts_one_call": zw.get("one_call"), "cuts_capability": zw.get("capability"),
                    "cuts_command": zw.get("cli_command") or zw.get("mcp_tool"),
                    "cuts_latency_s": zlat, "cuts_reason": zw.get("reason") or zw.get("cli_note"),
                    "cuts_truncated": zw.get("one_call_truncated"),
                    "cuts_one_call_with_prebuilt_index": zw.get("one_call_with_prebuilt_index"),
                    "cuts_setup_s": (zw.get("xref_build") or {}).get("wall_s"),
                    "borer_one_call": bo.get("one_call"), "borer_command": bo.get("cli_command"),
                    "borer_cli_latency_s": (bo.get("cli") or {}).get("median_wall_s"),
                    "borer_mcp_live_latency_s": (bo.get("mcp_live") or {}).get("median_wall_s"),
                    "borer_skipped": bo.get("skipped"),
                }
                row = {"binary": name, "metric": "6 agent task", "measure": f"{task} in one call",
                       "cuts": zw.get("one_call"), "borer": bo.get("one_call"), "unit": "bool",
                       "better": HIGHER, "factor": None,
                       "note": (zw.get("reason") or zw.get("cli_note") or "")[:200]}
                # In fast mode every latency in a note is "not measured"; the correctness
                # part of the note (lines returned, whether the prebuilt index answered) stays.
                ms = (lambda v, unit: NOT_MEASURED) if FAST else fmt
                if zw.get("one_call_truncated"):
                    row["note"] = (f"one MCP call exists (preview_native_function, {ms(zlat, 'ms')}) but it returned "
                                   f"{zw.get('preview_lines')} of {zw.get('full_pseudocode_lines')} lines (128-line cap); the full text needs 3+ calls")
                elif zw.get("capability") == "needs_setup":
                    row["note"] = (f"needs import + sweep + xref-build first (xref-build {ms((zw.get('xref_build') or {}).get('wall_s'), 's')}); "
                                   f"with that index one xref-to call answers in {ms((zw.get('cli') or {}).get('median_wall_s'), 's')} "
                                   f"(correct={zw.get('one_call_with_prebuilt_index')}, cuts rows={zw.get('cuts_reference_total')}, Borer xrefs={zw.get('borer_xref_count')})")
                elif zw.get("one_call") and zlat:
                    row["note"] = ("latencies " + NOT_MEASURED) if FAST else \
                        f"cuts {fmt(zlat, 'ms')} per call; Borer CLI {fmt((bo.get('cli') or {}).get('median_wall_s'), 's')}"
                if task == "xrefs_to" and zw.get("cuts_reference_total") == 0 and (zw.get("borer_xref_count") or 0) > 0:
                    notes.append(f"{name}: cuts's reference index returned no reference to {m6.get('address')} although Borer lists {zw.get('borer_xref_count')}; the xref answer is wrong or incomplete there")
                if bo.get("skipped"):
                    row["note"] += f" [Borer not exercised: {bo['skipped']}]"
                judged = (m6.get("reference_checks") or {}).get(task)
                if judged:
                    def tally(v):
                        if not v:
                            return "-"
                        if v.get("inconclusive"):
                            return "inconclusive"
                        got = v.get("matched", v.get("covered"))
                        return f"{got}/{v.get('reference_sites')}{' ok' if v.get('pass') else ' FAIL'}"
                    row["note"] += (f" [gate reference: cuts {tally(judged.get('cuts_cli_cold'))}, "
                                    f"Borer {tally(judged.get('borer_cli'))}]")
                elif task in ("xrefs_to", "callers", "find_by_string") and (m6.get("reference") or {}).get("error"):
                    row["note"] += " [gate reference unavailable: legacy checks]"
                row["winner"] = ("tie" if zw.get("one_call") == bo.get("one_call") else
                                 "borer" if bo.get("one_call") else "cuts" if zw.get("one_call") else "n/a")
                if row["winner"] == "borer":
                    row["factor"] = math.inf
                    losses.append(row)
                elif row["winner"] == "cuts":
                    wins.append(row)
                rows.append(row)
            info["m6"] = compact
        else:
            unmeasured.append(f"{name}: metric 6 (agent tasks)")
        if FAST:
            scrub_timings(info)
        info["target"] = (targets.get(name) or {}).get("target")
        info["inventory"] = {k: (targets.get(name) or {}).get(k) for k in (
            "cuts_candidates", "borer_functions", "common_entries", "cuts_only", "borer_only",
            "cuts_candidates_with_name_evidence")}

    m5 = load(raw / "m5-replay" / "replay.json")
    replay = {"status": "not_run"}
    if m5:
        replay = {"status": m5.get("status"), "missing": m5.get("missing"), "scope_note": m5.get("scope_note"),
                  "fixture_matches": m5.get("fixture_matches"),
                  "failed_steps": [s for s in m5.get("steps", []) if s.get("exit_code") != 0]}
        zobs = ((m5.get("cuts") or {}).get("observation") or {})
        bbeh = ((m5.get("borer") or {}).get("behavior") or {})
        sem = zobs.get("semantic_correctness") or {}
        replay["cuts"] = {"vectors_passed": sem.get("vectors_passed"), "vectors_total": sem.get("vectors_total"),
                           "statuses": (zobs.get("coverage") or {}).get("statuses"),
                           "durable_reopened": (zobs.get("coverage") or {}).get("durable_reopened"),
                           "exact_instructions": (zobs.get("source_evidence") or {}).get("exact_instructions"),
                           "semantic_basis": zobs.get("semantic_basis"), "text_replay": zobs.get("text_replay")}
        replay["borer"] = {"vectors_passed": bbeh.get("passed_vectors"), "vectors_total": bbeh.get("total_vectors"),
                           "routine_counts": bbeh.get("routine_counts"),
                           "return_omitted_functions": (m5.get("borer") or {}).get("return_omitted_functions"),
                           "not_run": (m5.get("borer") or {}).get("not_run")}
        if replay["cuts"]["vectors_total"] and replay["borer"]["vectors_total"]:
            add("aarch64-whole fixture", "5 behaviour replay", "oracle vectors passed (share)",
                replay["cuts"]["vectors_passed"] / replay["cuts"]["vectors_total"],
                replay["borer"]["vectors_passed"] / replay["borer"]["vectors_total"], HIGHER, "%",
                note=f"cuts {replay['cuts']['vectors_passed']}/{replay['cuts']['vectors_total']}, Borer {replay['borer']['vectors_passed']}/{replay['borer']['vectors_total']}; 97-function compiler fixture only")
        if m5.get("status") != "ran":
            unmeasured.append(f"metric 5 fixture replay: {m5.get('status')}; missing {m5.get('missing')}")
    else:
        unmeasured.append("metric 5 fixture replay (97-function AArch64 fixture): no result file")
    native = load(raw / "m5-native" / "summary.json")
    if native:
        totals = {tool: {k: sum((b.get("tools") or {}).get(tool, {}).get(k) or 0 for b in native["binaries"].values())
                         for k in ("sampled", "output_present", "structured", "compiled", "ran", "passed",
                                   "structured_and_passed")} for tool in ("cuts", "borer")}
        replay["native"] = {"sample_per_binary": native.get("sample"), "seed": native.get("seed"), "totals": totals}
        for key, label in (("passed", "functions passing replay, all eight binaries"),
                           ("structured_and_passed", "functions structured AND passing replay, all eight binaries")):
            add("all binaries", "5 native replay", label, totals["cuts"][key], totals["borer"][key], HIGHER, "",
                note=f"{totals['cuts']['sampled']} functions sampled in all")
        unmeasured.append("metric 5 native replay: the original code is the oracle on generated inputs; callees are "
                          "replaced by recorders in both runs, so a callee's own behaviour is not checked, and inputs on "
                          "which the original faults are skipped")
    else:
        unmeasured.append("metric 5 native replay on the real corpus: no result (raw/m5-native/summary.json missing)")

    # ---- gate self-check: zero evidence, lost fixture passes, m6 answers turned wrong
    previous_dir, previous_note = previous_results(cfg.out)
    failed = self_check(gate_evidence(raw),
                        gate_evidence(previous_dir / "raw") if previous_dir else None, previous_note)
    failed_rows = [{"binary": check["binary"], "metric": SELF_CHECK, "tool": check["tool"],
                    "measure": check["measure"], "now": check["now"], "before": check["before"],
                    "winner": FAILED, "note": check["note"]} for check in failed]

    def gap(row):
        factor = row.get("factor")
        return math.inf if factor is None else factor
    losses.sort(key=gap, reverse=True)
    wins.sort(key=gap, reverse=True)
    clean = lambda r: dict(r, factor=("inf" if r.get("factor") == math.inf else r.get("factor")))
    counts = tally_rows(rows, failed_rows)
    not_measured = sum(1 for r in rows if r["winner"] == NOT_MEASURED)
    informational = counts["informational"]
    other = counts["ties_or_not_comparable"]
    summary = {
        "schema": "borer-compare-summary-v1",
        "tools": manifest["tools"], "conditions": manifest["conditions"],
        "corpus": [{k: e.get(k) for k in ("name", "class", "size_class", "origin", "size", "sha256")} for e in manifest["corpus"]],
        "per_binary": per_binary, "behaviour_replay": replay,
        "rows": [clean(r) for r in rows],
        "cuts_losses_ranked": [clean(r) for r in losses],
        "cuts_wins_ranked": [clean(r) for r in wins],
        "tally": counts,
        "fast_gate": FAST,
        "self_check": {"previous": str(previous_dir) if previous_dir else None,
                       "previous_note": previous_note, "failed": failed_rows},
        "unmeasured": unmeasured, "notes": notes,
    }
    write_json(cfg.out / "summary.json", summary)

    def show(row, side):
        value = row[side]
        if row["unit"] == "bool":
            return {True: "yes", False: "no", None: "n/a"}[value]
        return fmt(value, row["unit"])

    def factor_text(row):
        f = row.get("factor")
        if f is None:
            return ""
        return "cannot vs can" if f == math.inf and row["unit"] == "bool" else ("inf" if f == math.inf else f"{f:.1f}x")

    lines = ["# cuts versus Borer gate summary", "",
             f"cuts `{manifest['tools']['cuts']['sha256'][:16]}` ({manifest['tools']['cuts'].get('source_commit', 'commit not recorded')[:12]}), "
             f"cuts-mcp `{manifest['tools']['cuts_mcp']['sha256'][:16]}`, Borer `{manifest['tools']['borer']['version']}` `{manifest['tools']['borer']['sha256'][:16]}`.",
             f"Host: {manifest['conditions']['cpu_model'].strip()}, {manifest['conditions']['uname']}, work dir on {manifest['conditions']['filesystem_work']}, pinned CPU {manifest['conditions']['pinned_cpu']}.",
             f"Tally of comparable rows: cuts wins {len(wins)}, Borer wins {len(losses)}, tie or not comparable {other}"
             + (f", {NOT_MEASURED} {not_measured} (timing and resource rows; the fast gate measures correctness only)" if FAST else "")
             + (f"; {informational} informational row(s) published but not counted ({INFORMATIONAL_NOTE})." if informational else "."),
             f"Gate self-check: {len(failed_rows)} FAILED ({previous_note}).", ""]
    lines += ["", "## Gate self-check", "",
              "A FAILED row is a step where a tool produced no evidence, a fixture it passed in the previous "
              "committed batch that it passes none of now, or an agent-task answer judged correct before and "
              "wrong or missing now. The rules are the same for both tools.", ""]
    if failed_rows:
        lines += ["| binary | tool | check | now | before | result | note |", "| --- | --- | --- | ---: | ---: | --- | --- |"]
        lines += [f"| {r['binary']} | {r['tool']} | {r['measure']} | {r['now']} | {r['before']} | **FAILED** | {r['note']} |"
                  for r in failed_rows]
    else:
        lines.append("No check failed.")
    current = None
    for row in rows:
        if row["binary"] != current:
            current = row["binary"]
            lines += ["", f"## {current}", "", "| metric | measure | cuts | Borer | winner | gap | note |", "| --- | --- | ---: | ---: | --- | ---: | --- |"]
        winner = row["winner"] + (f" ({row['leader']} ahead)" if row.get("informational") else "")
        lines.append(f"| {row['metric']} | {row['measure']} | {show(row, 'cuts')} | {show(row, 'borer')} | {winner} | {factor_text(row)} | {row['note']} |")
    lines += ["", "## cuts losses, largest gap first", "", "| # | binary | metric | measure | cuts | Borer | gap |", "| ---: | --- | --- | --- | ---: | ---: | ---: |"]
    for index, row in enumerate(losses, 1):
        lines.append(f"| {index} | {row['binary']} | {row['metric']} | {row['measure']} | {show(row, 'cuts')} | {show(row, 'borer')} | {factor_text(row)} |")
    lines += ["", "## cuts wins, largest gap first", "", "| # | binary | metric | measure | cuts | Borer | gap |", "| ---: | --- | --- | --- | ---: | ---: | ---: |"]
    for index, row in enumerate(wins, 1):
        lines.append(f"| {index} | {row['binary']} | {row['metric']} | {row['measure']} | {show(row, 'cuts')} | {show(row, 'borer')} | {factor_text(row)} |")
    lines += ["", "## Not measured or not comparable", ""] + [f"- {x}" for x in unmeasured]
    lines += ["", "## Notes", ""] + [f"- {x}" for x in notes]
    (cfg.out / "summary.md").write_text("\n".join(lines) + "\n")
    print(f"summary: cuts wins {len(wins)}, Borer wins {len(losses)}, other {other}"
          + (f", {NOT_MEASURED} {not_measured}" if FAST else "") + f", informational {informational}; "
          f"{len(unmeasured)} unmeasured item(s). Wrote {cfg.out / 'summary.json'} and summary.md")
    for row in failed_rows:
        print(f"FAILED self-check: {row['binary']} {row['tool']}: {row['measure']} (now {row['now']}, "
              f"before {row['before']}) {row['note']}", file=sys.stderr)
    return 3 if failed_rows else 0


if __name__ == "__main__":
    sys.exit(main())
