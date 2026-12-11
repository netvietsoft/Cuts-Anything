"""The fast gate's one summary: every row of the Borer gate and of the Ghidra comparison
against the published baselines, and every correctness quantity behind them.

Rows: per row the winner now and in the baseline, cuts's value now and then, and a
status. Timing and resource rows (wall, CPU, RSS, disk, throughput, latencies) are listed
as "not measured: fast gate", never dropped and never given a value. Correctness rows are
"same", "improved", "REGRESSED" (cuts worse, or the winner moved away from cuts; judged
before any competitor change), "changed" (no order defined), "COMPETITOR CHANGED" (cuts
unchanged or better but a competitor's value differs with unchanged inputs: the cache served
another output, or the competitor side is not deterministic), COMPETITOR_INPUTS_CHANGED (the
same after cuts's sample or targets changed: not a fault), "MISSING", "new row", NOT_RUN and
NOT_COMPARABLE_SUBSET (FAST_ONLY).

Facts: the quantities the correctness rows are made of, read from the raw results (sweep
counts, inventory and samples, every metric 4 aggregate, every replay count and the set of
passing functions per tool and seed, the fixture, every agent-task verdict per mode),
compared value by value.

write() returns {"verdict": "PASS" | "PARTIAL PASS" | "FAIL", "reasons": [...]}."""
import gzip
import json
import math
from pathlib import Path

import competitor_cache as CC
import speed_guard as SG

NOT_MEASURED = "not measured: fast gate"
NOT_CACHED = "not measured: Ghidra output not cached"
GATE_M1_TIMING = {"wall, whole sweep", "CPU, process tree", "peak RSS", "retained disk (logical)",
                  "throughput (functions/s)"}
GC_M1_TIMING = {"wall, analysis + decompile every function", "CPU time", "peak RSS (all processes)",
                "retained disk (durable store)"}
# Correctness quantities whose value depends on time by design. Reported when they occur.
TIMING_DEPENDENT = [
    "metric 1: a sweep that exhausts SWEEP_BUDGET_S (900 s) stops with budget_exhausted; its counts depend on speed",
    "metric 5: a replay run ends as a timeout at its instruction budget, the same point of the run on every host and "
    "under any load, so that outcome is not timing-dependent. A run that ends at the CPU-time or wall limit instead "
    "(the budget itself on a host without an instruction counter) is: for an original run that input is set aside "
    "for every tool, for a text it is listed below",
    "metric 6: cuts's one-call answers run with --budget-ms 600000; a reply saying it is still preparing would be "
    "timing-dependent (the default-budget run, which tests exactly that, is left out of the fast gate)",
    "Ghidra: decompile timeouts (30 s per function), in its whole-binary run and in its exported texts; cached as "
    "Ghidra recorded them (the fast gate never runs Ghidra), marked timing-dependent, each reused one listed below",
    "competitor replay results whose run ended at the CPU-time or wall limit are never stored: they are replayed again "
    "in every run",
]


def load(path):
    path = Path(path)
    if not path.exists():
        return None
    if path.suffix == ".gz":
        with gzip.open(path, "rt", encoding="utf-8") as f:
            return json.load(f)
    return json.loads(path.read_text())


# ------------------------------------------------------------------ row classification

def gate_timing(row):
    m = row.get("metric", "")
    return bool(row.get("timing")) or m.startswith("1b") or m in ("2 first answer", "3 warm read") or \
        (m == "1 sweep" and row.get("measure") in GATE_M1_TIMING)


def gc_timing(row):
    a = row.get("axis", "")
    return bool(row.get("timing")) or a in ("2 first answer", "3 warm read") or \
        (a == "1 whole binary" and row.get("measure") in GC_M1_TIMING) or \
        (a == "6 agent task" and "wall" in row.get("measure", ""))


def _num(v):
    if isinstance(v, bool):
        return int(v)
    if isinstance(v, (int, float)) and not (isinstance(v, float) and math.isnan(v)):
        return v
    if v == "inf":
        return math.inf
    return None


def direction(better):
    return 1 if better in ("higher", "high") else -1 if better in ("lower", "low") else 0


def cuts_rank(winner):
    """2: cuts wins alone; 1: cuts ties for best (the gate's plain "tie" is cuts and
    Borer equal); 0: a competitor is ahead, or no winner."""
    w = (winner or "").lower()
    if w == "cuts":
        return 2
    if w == "tie" or (w.startswith("tie") and "cuts" in w):
        return 1
    return 0


def cuts_side(winner):
    return cuts_rank(winner) > 0


COMPETITOR_INPUTS_CHANGED = "competitor changed with cuts's sample"
NOT_RUN = "not run: FAST_ONLY"
NOT_COMPARABLE_SUBSET = "not comparable: FAST_ONLY ran a subset"
AGGREGATES = ("all binaries", "all eight")


# The gate's winner for rows published but not counted as a win or a loss
# (borer-compare/summarize.py INFORMATIONAL_MEASURES).
INFORMATIONAL = "informational"


def cuts_status(base, now, bv, nv):
    """The row's status from cuts's side alone (value and winner rank). An informational
    row (in the baseline or now) has no winner to lose: only cuts's value is judged."""
    if INFORMATIONAL in (base.get("winner"), now.get("winner")):
        if bv.get("cuts") == nv.get("cuts"):
            return "same"
        b, n, d = _num(bv.get("cuts")), _num(nv.get("cuts")), direction(now.get("better") or base.get("better"))
        if b is None or n is None or not d:
            return "changed"
        return "improved" if (n - b) * d > 0 else "REGRESSED"
    if bv.get("cuts") == nv.get("cuts"):
        if base.get("winner") == now.get("winner"):
            return "same"
        return "REGRESSED" if cuts_rank(now.get("winner")) < cuts_rank(base.get("winner")) else "winner changed"
    b, n, d = _num(bv.get("cuts")), _num(nv.get("cuts")), direction(now.get("better") or base.get("better"))
    if cuts_rank(now.get("winner")) < cuts_rank(base.get("winner")):
        return "REGRESSED"
    if b is None or n is None or not d:
        return "changed"
    return "improved" if (n - b) * d > 0 else "REGRESSED"


def classify(base, now, timing, competitors, values):
    """Status of one row. cuts's side is judged first, so a row where cuts got worse
    is REGRESSED whether or not a competitor value moved too (the row then also carries
    competitor_changed). A competitor change with cuts unchanged or better is
    COMPETITOR CHANGED."""
    if timing:
        if now is None:
            return NOT_MEASURED + " (row absent)"
        return NOT_MEASURED
    if now is None:
        return "MISSING"
    if base is None:
        return "new row"
    bv, nv = values(base), values(now)
    status = cuts_status(base, now, bv, nv)
    if status == "REGRESSED":
        return status
    if any(bv.get(c) != nv.get(c) for c in competitors):
        return "COMPETITOR CHANGED"
    return status


def compare_rows(base_rows, now_rows, key, timing, competitors, values, uncached=frozenset(),
                 inputs_changed=frozenset(), ran=None, input_bound=lambda k: True):
    """inputs_changed: binaries whose competitor inputs (the sample, the targets) differ
    from the baseline's, so a competitor value of their sampled rows may change with them:
    such a change is COMPETITOR_INPUTS_CHANGED, not a cache fault. ran: the binaries this
    run covered (None: all); other binaries' rows are NOT_RUN and the all-binaries rows
    NOT_COMPARABLE_SUBSET. input_bound(key): whether a row depends on the sample."""
    index_b = {key(r): r for r in base_rows}
    index_n = {key(r): r for r in now_rows}
    order = list(index_b) + [k for k in index_n if k not in index_b]
    out = []
    for k in order:
        b, n = index_b.get(k), index_n.get(k)
        row = n or b
        is_timing = timing(row)
        status = classify(b, n, is_timing, competitors, values)
        competitor_moved = bool(b and n and any(values(b).get(c) != values(n).get(c) for c in competitors))
        if k[1] in uncached and not is_timing and "ghidra" in competitors:
            status = NOT_CACHED
        elif status == "COMPETITOR CHANGED" and input_bound(k) and (
                k[1] in inputs_changed or (k[1] in AGGREGATES and inputs_changed)):
            status = COMPETITOR_INPUTS_CHANGED
        if ran is not None and not is_timing:
            if k[1] in AGGREGATES:
                status = NOT_COMPARABLE_SUBSET
            elif k[1] not in ran and k[1] != "aarch64-whole fixture":
                status = NOT_RUN
        out.append({"key": list(k), "status": status, "timing": is_timing, "competitor_changed": competitor_moved,
                    "winner_now": (n or {}).get("winner"), "winner_baseline": (b or {}).get("winner"),
                    "values_now": values(n) if n else None, "values_baseline": values(b) if b else None})
    return out


def tally(rows, which):
    t = {}
    for r in rows:
        if r["timing"] or r["status"] in (NOT_RUN, NOT_COMPARABLE_SUBSET):
            continue
        w = r[which]
        if w is not None:
            t[w] = t.get(w, 0) + 1
    return t


# ------------------------------------------------------------------ facts

def gate_facts(d):
    """Correctness quantities of one Borer gate results directory, flattened."""
    d = Path(d)
    raw = d / "raw"
    facts = {}
    manifest = load(d / "manifest.json") or {}
    targets = load(d / "targets.json") or {}
    for row in manifest.get("corpus", []):
        b = row["name"]
        z = load(raw / "m1-sweep" / f"{b}.cuts.json") or {}
        for k in ("status", "functions_discovered", "complete", "partial", "unsupported", "failed", "pending"):
            facts[f"m1/{b}/cuts/{k}"] = z.get(k)
        bo = load(raw / "m1-sweep" / f"{b}.borer.json") or {}
        for k in ("status", "functions_indexed", "functions_listed", "import_thunks", "exception_funclets",
                  "decompile_panics", "functions_discovered"):
            facts[f"m1/{b}/borer/{k}"] = bo.get(k)
        t = targets.get(b) or {}
        for k in ("cuts_candidates", "cuts_candidates_with_name_evidence", "borer_functions", "common_entries",
                  "cuts_only", "borer_only", "sample_size"):
            facts[f"inventory/{b}/{k}"] = t.get(k)
        facts[f"inventory/{b}/sample_sha256"] = CC.digest(t.get("sample")) if "sample" in t else None
        facts[f"inventory/{b}/target"] = (t.get("target") or {}).get("address")
        facts[f"inventory/{b}/named_function"] = CC.canonical({k: (t.get("named_function") or {}).get(k)
                                                               for k in ("address", "name", "src")})
        facts[f"inventory/{b}/string"] = CC.canonical(t.get("string"))
        m4 = load(raw / "m4-quality" / f"{b}.json") or {}
        for tool in ("cuts", "borer"):
            for k, v in sorted((m4.get(tool) or {}).items()):
                facts[f"m4/{b}/{tool}/{k}"] = CC.canonical(v) if isinstance(v, (dict, list)) else v
            for k, v in sorted(((m4.get("branching_subset") or {}).get(tool) or {}).items()):
                facts[f"m4/{b}/branching/{tool}/{k}"] = CC.canonical(v) if isinstance(v, (dict, list)) else v
            facts[f"m4/{b}/errors/{tool}"] = len((m4.get("errors") or {}).get(tool) or [])
        facts[f"m4/{b}/branching/size"] = (m4.get("branching_subset") or {}).get("size")
        # Metrics 2 and 3: their rows are timings, but what cuts's routes answer is
        # correctness: every trial answered, the line count, and whether the bounded preview
        # is the whole function. Borer's routes are not run by the fast gate.
        m2 = load(raw / "m2-first" / f"{b}.json") or {}
        for route, data in sorted((m2.get("routes") or {}).items()):
            if not route.startswith("cuts"):
                continue
            s = data.get("summary") or {}
            facts[f"m2/{b}/{route}/cuts_all_trials_ok"] = bool(s.get("trials")) and s.get("ok_trials") == s.get("trials")
            for k in ("lines", "complete_answer", "full_pseudocode_lines"):
                facts[f"m2/{b}/{route}/cuts_{k}"] = s.get(k)
        m3 = load(raw / "m3-warm" / f"{b}.json") or {}
        for route, data in sorted((m3.get("routes") or {}).items()):
            if not route.startswith("cuts"):
                continue
            s = data.get("summary") or {}
            facts[f"m3/{b}/{route}/cuts_all_reads_ok"] = bool(s.get("trials")) and s.get("ok_trials") == s.get("trials")
            facts[f"m3/{b}/{route}/cuts_lines"] = s.get("lines")
        m6 = load(raw / "m6-agent" / f"{b}.json") or {}
        for task, pair in sorted((m6.get("tasks") or {}).items()):
            zo, bo6, zb = pair.get("cuts_one_call") or {}, pair.get("borer") or {}, pair.get("cuts") or {}
            facts[f"m6/{b}/{task}/cuts_one_call/one_call"] = zo.get("one_call")
            for route, part in (("cuts_baseline_route", zb), ("cuts_one_call", zo)):
                for k in ("one_call_truncated", "one_call_with_prebuilt_index", "capability", "preview_lines",
                          "full_pseudocode_lines"):
                    if k in part:
                        facts[f"m6/{b}/{task}/{route}/{k}"] = part.get(k)
            for mode in ("cli_cold", "cli_warm", "mcp_live"):
                facts[f"m6/{b}/{task}/cuts_one_call/{mode}"] = (zo.get(mode) or {}).get("answer_correct")
            facts[f"m6/{b}/{task}/cuts_baseline_route/one_call"] = zb.get("one_call")
            facts[f"m6/{b}/{task}/borer/one_call"] = bo6.get("one_call")
            for mode in ("cli", "cli_cold", "mcp_live"):
                facts[f"m6/{b}/{task}/borer/{mode}"] = (bo6.get(mode) or {}).get("answer_correct")
        for task, checks in sorted((m6.get("reference_checks") or {}).items()):
            for who, v in sorted(checks.items()):
                facts[f"m6/{b}/{task}/reference/{who}"] = (v or {}).get("pass")
    for sub in sorted(p.name for p in raw.glob("m5-native*") if p.is_dir()):
        summary = load(raw / sub / "summary.json") or {}
        seed = summary.get("seed") or sub.replace("m5-native-seed", "")
        for b in (summary.get("binaries") or {}):
            rec = load(raw / sub / f"{b}.json") or {}
            facts[f"m5/{seed}/{b}/sampled"] = rec.get("sampled")
            facts[f"m5/{seed}/{b}/replayable"] = rec.get("replayable")
            facts[f"m5/{seed}/{b}/sample_sha256"] = CC.digest([f["address"] for f in rec.get("functions", [])])
            for tool in ("cuts", "borer"):
                counts = (rec.get("tools") or {}).get(tool) or {}
                for k in ("output_present", "structured", "compiled", "ran", "passed", "structured_and_passed"):
                    facts[f"m5/{seed}/{b}/{tool}/{k}"] = counts.get(k)
                facts[f"m5/{seed}/{b}/{tool}/failures"] = CC.canonical(counts.get("failures"))
                facts[f"m5/{seed}/{b}/{tool}/passed_functions_sha256"] = CC.digest(sorted(
                    f["address"] for f in rec.get("functions", []) if (f["tools"].get(tool) or {}).get("passed")))
            # Inputs whose original run is not reproducible, set aside for every tool, and the
            # budget that ended the runs (native-replay/README.md, "Reproducible original runs").
            # Absent from a result older than the rule.
            if "set_aside" in rec:
                for k in ("functions", "vectors", "completed_vectors", "functions_without_a_reproducible_vector"):
                    facts[f"m5/{seed}/{b}/set_aside/{k}"] = rec["set_aside"].get(k)
                facts[f"m5/{seed}/{b}/set_aside/vectors_sha256"] = CC.digest(sorted(
                    [f["address"], v["vector"]] for f in rec.get("functions", []) for v in f.get("native_set_aside") or []))
                facts[f"m5/{seed}/{b}/budget"] = (rec.get("original_runs") or {}).get("budget")
    rep = load(raw / "m5-replay" / "replay.json") or {}
    zobs = ((rep.get("cuts") or {}).get("observation") or {})
    sem = zobs.get("semantic_correctness") or {}
    facts["fixture/status"] = rep.get("status")
    facts["fixture/cuts/vectors_passed"] = sem.get("vectors_passed")
    facts["fixture/cuts/vectors_total"] = sem.get("vectors_total")
    facts["fixture/cuts/exact_instructions"] = (zobs.get("source_evidence") or {}).get("exact_instructions")
    facts["fixture/cuts/statuses"] = CC.canonical((zobs.get("coverage") or {}).get("statuses"))
    beh = ((rep.get("borer") or {}).get("behavior") or {})
    facts["fixture/borer/vectors_passed"] = beh.get("passed_vectors")
    facts["fixture/borer/vectors_total"] = beh.get("total_vectors")
    facts["fixture/borer/routine_counts"] = CC.canonical(beh.get("routine_counts"))
    facts["fixture/borer/return_omitted_functions"] = (rep.get("borer") or {}).get("return_omitted_functions")
    summary = load(d / "summary.json") or {}
    facts["self_check/failed"] = len(((summary.get("self_check") or {}).get("failed")) or [])
    return facts


def gc_facts(d):
    d = Path(d)
    facts = {}
    summary = load(d / "summary.json") or {}
    for r in summary.get("rows", []):
        if gc_timing(r):
            continue
        for tool, v in (r.get("values") or {}).items():
            facts[f"gc/{r['axis']}/{r['binary']}/{r['measure']}/{tool}"] = v
    for sub in sorted(p.name for p in (d / "raw").glob("m5-native-seed*") if p.is_dir()):
        for path in sorted((d / "raw" / sub).glob("*.json")):
            rec = load(path) or {}
            for tool in ("cuts", "borer", "ghidra"):
                facts[f"gc/m5/{sub}/{path.stem}/{tool}/passed_functions_sha256"] = CC.digest(sorted(
                    f["address"] for f in rec.get("functions", []) if (f["tools"].get(tool) or {}).get("passed")))
    for path in sorted((d / "raw" / "m4-quality").glob("*.json")) if (d / "raw" / "m4-quality").exists() else []:
        rec = load(path) or {}
        for tool in ("cuts", "borer", "ghidra"):
            for k, v in sorted((rec.get(tool) or {}).items()):
                facts[f"gc/m4/{path.stem}/{tool}/{k}"] = CC.canonical(v) if isinstance(v, (dict, list)) else v
    return facts


def fact_binary(fact, names):
    """The corpus binary a fact is about, or None (an all-binaries or fixture fact)."""
    return next((p for p in fact.split("/") if p in names), None)


# cuts facts whose True records a defect, not a check that held: the bounded
# preview stopped short of the whole function. Their regression is False to True.
DEFECT_FACTS = ("one_call_truncated",)


def cuts_fact_regressed(fact, base, now):
    """A cuts fact whose change is a regression on its own: a verdict or check that held
    and no longer does (True to False or None, "pass"/"complete" to anything else). For a
    fact that records a defect (DEFECT_FACTS) the direction is the other one: a defect
    that appears."""
    if fact.split("/")[-1] in DEFECT_FACTS:
        return base is not True and now is True
    if base is True and now is not True:
        return True
    if isinstance(base, str) and base in ("complete", "pass", "ok") and now != base:
        return True
    return False


def compare_facts(base, now, names=(), inputs_changed=frozenset(), ran=None):
    """Value-by-value comparison. ran: the binaries this run covered (None: all); facts of
    other binaries are not compared. inputs_changed: binaries whose sample or targets
    changed, whose competitor facts may change with them (listed apart, not a cache fault)."""
    out = {"compared": 0, "equal": 0, "cuts_changed": [], "cuts_regressed": [], "competitor_changed": [],
           "competitor_changed_with_inputs": [], "other_changed": [], "missing_now": [], "new_now": [],
           "not_run": 0}
    for k in sorted(set(base) | set(now)):
        b = fact_binary(k, names)
        if ran is not None and b is not None and b not in ran:
            out["not_run"] += 1
            continue
        if k not in now:
            out["missing_now"].append(k)
            continue
        if k not in base:
            out["new_now"].append(k)
            continue
        out["compared"] += 1
        if base[k] == now[k]:
            out["equal"] += 1
            continue
        item = {"fact": k, "baseline": base[k], "now": now[k]}
        parts = k.split("/")
        if "cuts" in parts or "cuts_one_call" in parts or "cuts_baseline_route" in parts or \
                any(p.startswith("cuts_") for p in parts):
            out["cuts_changed"].append(item)
            if cuts_fact_regressed(k, base[k], now[k]):
                out["cuts_regressed"].append(item)
        elif "borer" in parts or "ghidra" in parts or any(p.startswith("borer_") for p in parts):
            if b in inputs_changed and not k.startswith(("m1/", "gc/1 whole binary/")):
                out["competitor_changed_with_inputs"].append(item)
            else:
                out["competitor_changed"].append(item)
        else:
            out["other_changed"].append(item)
    return out


def inputs_changed_of(base_facts, now_facts, names):
    """Binaries whose competitor inputs differ from the baseline's: the metric 4 sample,
    the target, the named function, the string, or a native replay sample. Competitor
    values of the rows drawn from them may then change legitimately."""
    out = set()
    for k in set(base_facts) | set(now_facts):
        if (k.startswith("inventory/") and k.rsplit("/", 1)[-1] in ("sample_sha256", "target", "named_function",
                                                                    "string")) or \
                (k.startswith("m5/") and k.endswith("/sample_sha256")):
            if base_facts.get(k) != now_facts.get(k):
                b = fact_binary(k, names)
                if b:
                    out.add(b)
    return out


# ------------------------------------------------------------------ timing-dependent outcomes

def timing_dependent_events(out, coverage=None):
    raw = Path(out) / "raw"
    events = []
    for b, rep in sorted((coverage or {}).items()):
        events += list(rep.get("timing_dependent") or [])
    for path in sorted((raw / "m1-sweep").glob("*.json")):
        rec = load(path) or {}
        if rec.get("status") not in (None, "complete"):
            events.append(f"{path.stem}: sweep status {rec.get('status')}")
    for sub in sorted(p for p in raw.glob("m5-native*") if p.is_dir()):
        for path in sorted(sub.glob("*.json")):
            if path.name in ("summary.json", "seeds.json"):
                continue
            rec = load(path) or {}
            for f in rec.get("functions", []):
                # A timeout at the instruction budget is the same on every host; one at the
                # CPU-time or wall limit depends on load. A result older than the budget does
                # not say which limit it was: every timeout of it is listed.
                limits = f.get("native_timeouts")
                timed = (f.get("native") or {}).get("timeout") or 0
                loaded = timed if limits is None else sum(n for limit, n in limits.items() if limit != "instructions")
                if loaded:
                    events.append(f"{sub.name}/{path.stem} {f['address']}: original run timed out on "
                                  f"{loaded} input(s)" + ("" if limits is None else
                                                          f" at a load-dependent limit {sorted(limits)}; set aside"))
                for tool, res in (f.get("tools") or {}).items():
                    if res.get("failure") == "timeout" and not (res.get("detail") or "").startswith("timeout instructions"):
                        events.append(f"{sub.name}/{path.stem} {f['address']}: {tool} text timed out"
                                      f" ({res.get('detail') or 'limit not recorded'})")
    for path in sorted((raw / "m6-agent").glob("*.json")):
        rec = load(path) or {}
        for task, pair in (rec.get("tasks") or {}).items():
            for mode in ("cli_cold", "cli_warm"):
                statuses = ((pair.get("cuts_one_call") or {}).get(mode) or {}).get("statuses") or []
                odd = [s for s in statuses if s not in (None, "complete", "ok", "partial")]
                if odd:
                    events.append(f"{path.stem} {task} {mode}: cuts reply statuses {odd}")
    return events


def replay_set_aside(out):
    """Per replay seed and binary: how many functions and inputs the native replay set aside
    because their original run is not reproducible, why, and which budget ended the runs."""
    raw = Path(out) / "raw"
    rows = []
    for sub in sorted(p for p in raw.glob("m5-native*") if p.is_dir()):
        seed = (load(sub / "summary.json") or {}).get("seed") or sub.name.replace("m5-native-seed", "")
        for path in sorted(sub.glob("*.json")):
            rec = load(path) or {}
            if path.name in ("summary.json", "seeds.json") or "set_aside" not in rec:
                continue
            aside, runs = rec["set_aside"], rec.get("original_runs") or {}
            rows.append({"seed": seed, "binary": rec.get("binary") or path.stem, "sampled": rec.get("sampled"),
                         "functions": aside.get("functions"), "vectors": aside.get("vectors"),
                         "completed_vectors": aside.get("completed_vectors"),
                         "functions_without_a_reproducible_vector": aside.get("functions_without_a_reproducible_vector"),
                         "reasons": aside.get("reasons") or {}, "examples": aside.get("examples") or [],
                         "budget": runs.get("budget"), "budget_note": runs.get("budget_note"),
                         "second_execution_seconds": runs.get("second_execution_seconds")})
    return rows


# ------------------------------------------------------------------ write

FAILING = ("REGRESSED", "COMPETITOR CHANGED", "MISSING", "winner changed")


def write(out, borer_baseline, ghidra_baseline, conditions, jobs, coverage):
    """Verdict: PASS, FAIL, or PARTIAL PASS when nothing failed but the run covered less
    than the baseline (FAST_ONLY, FAST_GHIDRA=0): `partial` says what was left out."""
    out = Path(out)
    reasons, partial = [], []
    now = load(out / "summary.json") or {}
    base = load(Path(borer_baseline) / "summary.json") or {}
    names = [r["name"] for r in (load(Path(borer_baseline) / "manifest.json") or {}).get("corpus", [])]
    ran_list = (conditions or {}).get("binaries")
    ran = set(ran_list) if ran_list is not None and set(ran_list) != set(names) else None
    if ran is not None:
        partial.append(f"FAST_ONLY: {len(ran)} of {len(names)} binaries ran ({', '.join(sorted(ran))}); the other "
                       "binaries' rows are not run and the all-binaries rows are not comparable")
    gate_base_facts, gate_now_facts = gate_facts(borer_baseline), gate_facts(out)
    inputs_changed = inputs_changed_of(gate_base_facts, gate_now_facts, names)
    gate_key = lambda r: (r["metric"], r["binary"], r["measure"])  # noqa: E731
    gate_vals = lambda r: {"cuts": r.get("cuts"), "borer": r.get("borer")}  # noqa: E731
    sample_bound = lambda k: not str(k[0]).startswith("1")  # noqa: E731  metric 1 reads the whole binary
    gate_rows = compare_rows(base.get("rows", []), now.get("rows", []), gate_key, gate_timing, ("borer",), gate_vals,
                             inputs_changed=inputs_changed, ran=ran, input_bound=sample_bound)
    for r in (now.get("self_check") or {}).get("failed", []):
        reasons.append(f"gate self-check FAILED: {r['binary']} {r['tool']} {r['measure']}")
    proof = load(out / "raw" / "competitor-reuse.json.gz") or {}
    result = {"schema": "fast-gate-summary-v2", "conditions": conditions, "jobs": jobs,
              "baselines": {"borer": str(borer_baseline), "ghidra": str(ghidra_baseline) if ghidra_baseline else None},
              "gate": {"rows": gate_rows, "tally_now": tally(gate_rows, "winner_now"),
                       "tally_baseline": tally(gate_rows, "winner_baseline")},
              "inputs_changed": sorted(inputs_changed),
              "competitor_sources": proof.get("reuse_sources") or CC.reuse_sources(proof.get("events") or []),
              "timing_dependent_by_design": TIMING_DEPENDENT,
              "timing_dependent_events": timing_dependent_events(out, coverage),
              "replay_set_aside": replay_set_aside(out)}
    result["gate"]["facts"] = compare_facts(gate_base_facts, gate_now_facts, names, inputs_changed, ran)
    sections = [("gate", gate_rows)]
    if ghidra_baseline:
        gnow = load(out / "ghidra-compare" / "summary.json") or {}
        gbase = load(Path(ghidra_baseline) / "summary.json") or {}
        gc_key = lambda r: (r["axis"], r["binary"], r["measure"])  # noqa: E731
        uncached = {b for b, c in (coverage or {}).items() if not c.get("complete")}
        gc_rows = compare_rows(gbase.get("rows", []), gnow.get("rows", []), gc_key, gc_timing, ("borer", "ghidra"),
                               lambda r: dict(r.get("values") or {}), uncached, inputs_changed, ran, sample_bound)
        result["ghidra"] = {"rows": gc_rows, "tally_now": tally(gc_rows, "winner_now"),
                            "tally_baseline": tally(gc_rows, "winner_baseline"),
                            "facts": compare_facts(gc_facts(ghidra_baseline), gc_facts(out / "ghidra-compare"), names,
                                                   inputs_changed, ran),
                            "coverage": {b: {"complete": c.get("complete"), "missing": len(c.get("missing") or [])}
                                         for b, c in (coverage or {}).items()}}
        sections.append(("ghidra", gc_rows))
        if uncached:
            reasons.append(f"Ghidra outputs not cached for {sorted(uncached)}: those Ghidra rows are not measured")
    else:
        result["ghidra"] = {"skipped": "FAST_GHIDRA=0: the Ghidra comparison was not run; no Ghidra row was compared"}
        partial.append(result["ghidra"]["skipped"])
    for label, rows in sections:
        bad = [r for r in rows if r["status"] in FAILING]
        if bad:
            reasons.append(f"{label}: {len(bad)} row(s) regressed, changed winner, lost or show a changed competitor "
                           "value with unchanged competitor inputs")
    for label in ("gate", "ghidra"):
        facts = (result.get(label) or {}).get("facts")
        if facts and (facts["competitor_changed"] or facts["missing_now"] or facts["cuts_regressed"]):
            reasons.append(f"{label}: {len(facts['cuts_regressed'])} cuts fact(s) regressed (a verdict or check that "
                           f"held no longer does), {len(facts['competitor_changed'])} competitor fact(s) changed with "
                           f"unchanged inputs, {len(facts['missing_now'])} fact(s) missing")
    # The instruction-count guard: one-worker sweep instructions per binary against its baseline.
    speed = SG.section(out, ran=ran, enabled=(conditions or {}).get("speed_guard"))
    result["speed"] = speed
    reasons += speed["reasons"]
    partial += speed["partial"]
    failed_jobs = [n for n, j in (jobs or {}).items() if j.get("status") != "ok"]
    if failed_jobs:
        reasons.append(f"jobs failed or skipped: {failed_jobs}")
    result["verdict"] = "FAIL" if reasons else ("PARTIAL PASS" if partial else "PASS")
    result["reasons"] = reasons
    result["partial"] = partial
    (out / "fast-gate-summary.json").write_text(json.dumps(result, indent=1, default=str) + "\n")
    (out / "fast-gate-summary.md").write_text(markdown(result) + "\n")
    return {"verdict": result["verdict"], "reasons": reasons}


def _cell(v):
    if v is None:
        return "n/a"
    if isinstance(v, float):
        return f"{v:.4g}"
    return str(v)


def markdown(res):
    c = res["conditions"]
    partial = res.get("partial") or []
    lines = ["# Fast gate summary", "",
             f"Verdict: **{res['verdict']}**" + (": " + "; ".join(res["reasons"]) if res["reasons"] else
                                                  (" (every correctness row that ran equals the baseline or improves "
                                                   "on it; the run is PARTIAL: " + "; ".join(partial) + ")") if partial
                                                  else " (every correctness row equals the baseline or improves on it)"),
             "",
             "| | |", "|---|---|",
             f"| Started / finished | {c.get('started')} / {c.get('finished')} |",
             f"| Wall | {c.get('wall_s')} s (jobs {c.get('jobs_wall_s')} s) |",
             f"| CPUs | {','.join(map(str, c.get('cpus') or []))}: the driver and every job are pinned to them, one job "
             f"per CPU ({c.get('jobs')} jobs) |",
             f"| Load average at start / end | {c.get('load_average_start')} / {c.get('load_average_end')} |",
             f"| cuts | `{c.get('cuts_bin')}` (source {c.get('cuts_src')}) |",
             f"| Borer baseline | {res['baselines']['borer']} |",
             f"| Ghidra baseline | {res['baselines']['ghidra'] or 'NOT RUN: FAST_GHIDRA=0, no Ghidra row was compared'} |",
             f"| Competitor cache | `{c.get('cache')}`: " + "; ".join(
                 f"{step} " + ", ".join(f"{k} {v}" for k, v in sorted(ev.items()))
                 for step, ev in sorted((c.get("cache_events") or {}).items())) + " |", ""]
    if partial:
        lines += ["**Partial run**: " + "; ".join(partial) + ".", ""]
    if res.get("inputs_changed"):
        lines += [f"cuts's sample or targets changed for {', '.join(res['inputs_changed'])}: competitor values of the "
                  "rows drawn from them may change with them (status `" + COMPETITOR_INPUTS_CHANGED + "`).", ""]
    sources = res.get("competitor_sources") or {}
    lines += ["## Where the cached competitor values came from", "",
              "Every reused competitor output by step, with the run or import that stored it and when.", "",
              "| step | source | reused | stored (first / last) |", "| --- | --- | ---: | --- |"]
    for step, by in sorted(sources.items()):
        for label, s in sorted(by.items()):
            lines.append(f"| {step} | {label} | {s['reused']} | {s.get('first_stored')} / {s.get('last_stored')} |")
    if not sources:
        lines.append("| (none) | | | |")
    lines.append("")
    for label, title in (("gate", "Borer gate"), ("ghidra", "Ghidra comparison")):
        sec = res.get(label)
        if not sec:
            continue
        if sec.get("skipped"):
            lines += [f"## {title}", "", f"NOT RUN: {sec['skipped']}.", ""]
            continue
        rows = sec["rows"]
        counts = {}
        for r in rows:
            counts[r["status"]] = counts.get(r["status"], 0) + 1
        lines += [f"## {title}", "", "Rows by status: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())), "",
                  "Winners of the non-timing rows, now / baseline: " +
                  ", ".join(f"{k} {sec['tally_now'].get(k, 0)} / {sec['tally_baseline'].get(k, 0)}"
                            for k in sorted(set(sec["tally_now"]) | set(sec["tally_baseline"]))) +
                  (" (equal)" if sec["tally_now"] == sec["tally_baseline"] else " (DIFFERENT)"), ""]
        f = sec["facts"]
        lines += [f"Correctness facts compared: {f['compared']}, equal {f['equal']}; cuts changed "
                  f"{len(f['cuts_changed'])} (regressed {len(f['cuts_regressed'])}), competitor changed "
                  f"{len(f['competitor_changed'])} (with changed inputs {len(f['competitor_changed_with_inputs'])}), "
                  f"other changed {len(f['other_changed'])}, missing now {len(f['missing_now'])}, new now "
                  f"{len(f['new_now'])}" + (f", not run {f['not_run']}" if f.get("not_run") else "") + ".", ""]
        order = {"REGRESSED": 0, "COMPETITOR CHANGED": 1, "MISSING": 2, "winner changed": 3, NOT_CACHED: 4,
                 COMPETITOR_INPUTS_CHANGED: 5, "changed": 6, "improved": 7, "new row": 8, NOT_RUN: 9,
                 NOT_COMPARABLE_SUBSET: 10}
        changed = sorted((r for r in rows if r["status"] in order), key=lambda r: order[r["status"]])
        lines += [f"### Rows that changed against the baseline ({len(changed)}; regressions first)", ""]
        if changed:
            lines += ["| status | row | cuts now | cuts baseline | winner now | winner baseline |",
                      "| --- | --- | ---: | ---: | --- | --- |"]
            for r in changed:
                st = r["status"] + (" (a competitor value moved too)" if r["status"] == "REGRESSED"
                                    and r.get("competitor_changed") else "")
                lines.append(f"| {st} | {' / '.join(r['key'])} | {_cell((r['values_now'] or {}).get('cuts'))} | "
                             f"{_cell((r['values_baseline'] or {}).get('cuts'))} | {r['winner_now']} | {r['winner_baseline']} |")
        else:
            lines.append("None.")
        for kind in ("cuts_regressed", "cuts_changed", "competitor_changed", "competitor_changed_with_inputs",
                     "other_changed", "missing_now"):
            if f[kind]:
                lines += ["", f"Facts, {kind.replace('_', ' ')} ({len(f[kind])}):", ""]
                for item in f[kind][:200]:
                    lines.append(f"- {item['fact']}: baseline {item['baseline']}, now {item['now']}"
                                 if isinstance(item, dict) else f"- {item}")
        losses = [r for r in rows if not r["timing"] and r["winner_now"]
                  and r["status"] not in (NOT_CACHED, NOT_RUN, NOT_COMPARABLE_SUBSET)
                  and not cuts_side(r["winner_now"]) and r["winner_now"] not in ("n/a", INFORMATIONAL)]
        lines += ["", f"### Every loss now ({len(losses)}: a competitor is ahead of cuts)", ""]
        if losses:
            lines += ["| row | values now | winner | status |", "| --- | --- | --- | --- |"]
            for r in losses:
                vals = ", ".join(f"{k} {_cell(v)}" for k, v in (r["values_now"] or {}).items())
                lines.append(f"| {' / '.join(r['key'])} | {vals} | {r['winner_now']} | {r['status']} |")
        else:
            lines.append("None.")
        timing = [r for r in rows if r["timing"]]
        lines += ["", f"### Timing and resource rows ({len(timing)}): {NOT_MEASURED}", "",
                  "Run the full timed gate (`run_gate.sh`, `run_ghidra.sh`) for these.", ""]
        by = {}
        for r in timing:
            by.setdefault((r["key"][0], r["key"][2]), []).append(r["key"][1])
        lines += ["| metric | measure | binaries | status |", "| --- | --- | --- | --- |"]
        for (metric, measure), binaries in sorted(by.items()):
            lines.append(f"| {metric} | {measure} | {len(binaries)}: {', '.join(binaries)} | {NOT_MEASURED} |")
        lines.append("")
    if res.get("speed"):
        lines += SG.markdown(res["speed"])
    aside = res.get("replay_set_aside") or []
    if aside:
        lines += ["## Native replay: original runs set aside", "",
                  "Every original run is executed twice, the second time under address-space randomization. An input "
                  "on which the two executions differ, or which ended at a limit that depends on the host's load, is "
                  "set aside: recorded with its reason and compared for no tool "
                  "(native-replay/README.md, \"Reproducible original runs\").", "",
                  f"Set aside in this run: {sum(r['vectors'] or 0 for r in aside)} input(s) of "
                  f"{sum(r['functions'] or 0 for r in aside)} function(s); budget: "
                  f"{', '.join(sorted({str(r['budget']) for r in aside}))}; second executions: "
                  f"{round(sum(r['second_execution_seconds'] or 0 for r in aside), 1)} s of job time in all.", "",
                  "| seed | binary | functions with an input set aside | inputs set aside | of them completed | "
                  "functions left without a reproducible input | reasons | second executions (s) |",
                  "| --- | --- | ---: | ---: | ---: | ---: | --- | ---: |"]
        for r in aside:
            reasons = ", ".join(f"{k} {v}" for k, v in r["reasons"].items()) or "-"
            lines.append(f"| {r['seed']} | {r['binary']} | {r['functions']} | {r['vectors']} | {r['completed_vectors']} | "
                         f"{r['functions_without_a_reproducible_vector']} | {reasons} | {r['second_execution_seconds']} |")
        for r in aside:
            for e in r["examples"]:
                lines.append(f"- seed {r['seed']} {r['binary']} {e['address']} input {e['vector']}: {e['reason']}: "
                             f"{e['detail']}")
        for note in sorted({r["budget_note"] for r in aside if r.get("budget_note")}):
            lines.append(f"- {note}")
        lines.append("")
    lines += ["## Timing-dependent by design", ""] + [f"- {x}" for x in res["timing_dependent_by_design"]]
    ev = res["timing_dependent_events"]
    lines += ["", f"Timing-dependent outcomes in this run: {len(ev)}" + ("" if ev else " (none)."), ""]
    lines += [f"- {x}" for x in ev[:100]]
    lines += ["", "## Jobs", "", "| job | CPU | seconds | status |", "| --- | ---: | ---: | --- |"]
    for name, j in sorted((res.get("jobs") or {}).items(), key=lambda kv: -(kv[1].get("seconds") or 0)):
        lines.append(f"| {name} | {j.get('cpu')} | {j.get('seconds')} | {j.get('status')} |")
    return "\n".join(lines)
