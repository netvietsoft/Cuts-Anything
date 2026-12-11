"""Instruction-count guard of the fast gate: the user-mode instructions of metric 1's one-worker
whole-binary sweep per binary, counted by `perf stat -e instructions:u`, plus its peak RSS.

The count is a speed metric that does not depend on the host's load: the same build, binary and
arguments retire nearly the same instructions on a busy and on an idle machine (speed-profile-1
measured the run-to-run spread). Wall and CPU time stay with the full timed gate.

Per binary, one job (`speed:<binary>` in fast_gate.py) runs the gate's metric 1 commands on a
fresh store, each under perf stat, on the job's CPU:

    cuts import <binary> --store S
    cuts sweep-prepare <id> --store S $CUTS_PREPARE_ARGS
    cuts sweep-run <id> <sweep> --store S --all --workers 1 --time-budget $SWEEP_BUDGET_S

with cuts = FAST_SPEED_CUTS if set, else CUTS_BIN. The baseline is of one cargo profile
(`build_profile`, the gate profile: release with one codegen unit, `cargo build --profile gate`),
so that a count moves only when the work moves; a run of another profile reads `not comparable`.
The profile is read from a build-info.json next to the executable, else from the cargo target
directory it is in (target/<profile>/cuts), else from FAST_SPEED_PROFILE (declared).

It writes <FAST_OUT>/jobs/<binary>/speed/speed.json: instructions per step and in total, peak
RSS (GNU time over perf and cuts), the sweep's counts and the conditions. Without a working
perf (none found, or the PMU does not count instructions:u, as in many VMs) the record says
`not measured: <reason>` and nothing is compared.

compare() judges each binary against the baseline (speed-baseline.json next to this file):
REGRESSED when the instructions exceed the baseline's by more than FAST_SPEED_THRESHOLD percent
(default 3) or the peak RSS by more than FAST_RSS_THRESHOLD percent (default 10), improved
when the instructions are lower by more than the threshold, same otherwise. A binary whose
sweep counts differ from the baseline's is marked so: a build that finishes more functions may
need more instructions, and the baseline is then updated on purpose (`baseline` command).

Usage:
    python3 speed_guard.py run                     inside a fast gate job (env as fast_gate.py sets it)
    python3 speed_guard.py baseline <fast out>... [--out FILE] [--commit C]
                                                   write a baseline from one or more fast gate runs
                                                   (the median count of the runs per binary)
    python3 speed_guard.py compare <fast out>      print the comparison of a run with the baseline
Python 3 stdlib only."""
import glob
import json
import os
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "borer-compare"))

BASELINE = HERE / "speed-baseline.json"
SCHEMA = "fast-gate-speed-v1"
BASELINE_SCHEMA = "fast-gate-speed-baseline-v1"
DEFAULT_THRESHOLD_PCT = 3.0
DEFAULT_RSS_THRESHOLD_PCT = 10.0
STEPS = ("import", "prepare", "run")
COUNTS = ("candidate_count", "complete", "partial", "unsupported", "failed", "pending")
NOT_MEASURED = "not measured"


# ------------------------------------------------------------------ perf

def perf_candidates():
    env = os.environ.get("FAST_PERF")
    if env:
        return [env]
    found = [shutil.which("perf")] if shutil.which("perf") else []
    # Ubuntu's /usr/bin/perf is a wrapper that refuses kernels without a matching package
    # (WSL); the versioned binaries work on any kernel.
    return found + sorted(glob.glob("/usr/lib/linux-tools/*/perf"), reverse=True)


def parse_perf_csv(text, event="instructions:u"):
    """The count of `event` in `perf stat -x,` output, or (None, reason)."""
    for line in text.splitlines():
        parts = line.split(",")
        if len(parts) >= 3 and parts[2].strip() == event:
            value = parts[0].strip()
            if value.isdigit():
                return int(value), None
            return None, f"perf reports {value or 'nothing'} for {event}"
    return None, f"perf printed no {event} line"


def find_perf():
    """(perf path, None) for a perf that counts instructions:u here, or (None, reason)."""
    reasons = []
    for perf in perf_candidates():
        try:
            proc = subprocess.run([perf, "stat", "-x,", "-e", "instructions:u", "--", "true"],
                                  capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired) as error:
            reasons.append(f"{perf}: {error}")
            continue
        count, why = parse_perf_csv(proc.stderr)
        if count:
            return perf, None
        reasons.append(f"{perf}: {why or 'exit ' + str(proc.returncode)}")
    return None, "perf unavailable (" + ("; ".join(reasons) if reasons else "no perf binary found") + ")"


# ------------------------------------------------------------------ run (inside a fast gate job)

def run_step(perf, argv, cpu, env, timeout, stat_file):
    from common import run_measured
    rec = run_measured([perf, "stat", "-x,", "-e", "instructions:u", "-o", str(stat_file), "--", *argv],
                       cpus=cpu, env=env, timeout=timeout)
    text = Path(stat_file).read_text() if Path(stat_file).exists() else ""
    count, why = parse_perf_csv(text)
    return rec, count, why


def build_profile(cuts):
    """The cargo profile `cuts` was built with, and where that was read: the `profile` of a
    `build-info.json` next to it (scripts/pgo-build.sh writes one), else the profile directory
    cargo put it in (target/<profile>/cuts or target/<triple>/<profile>/cuts; `debug` is the
    dev profile). (None, reason) when neither says."""
    declared = os.environ.get("FAST_SPEED_PROFILE")
    if declared:
        return declared, "FAST_SPEED_PROFILE (declared, not read from the build)"
    path = Path(cuts)
    info = path.parent / "build-info.json"
    if info.exists():
        try:
            data = json.loads(info.read_text())
        except ValueError:
            data = {}
        if isinstance(data, dict) and data.get("profile"):
            return data["profile"] + (" + PGO" if data.get("pgo") else ""), str(info)
    parts = path.resolve().parts
    if len(parts) >= 4 and (parts[-3] == "target" or (len(parts) >= 5 and parts[-4] == "target")):
        return ("dev" if parts[-2] == "debug" else parts[-2]), "the cargo target directory"
    return None, f"no build-info.json next to {cuts} and not in a cargo target directory"


def run():
    from common import Config, loadavg, write_json
    cfg = Config()
    names = [row for row in cfg.binaries()]
    if len(names) != 1:
        raise SystemExit("speed_guard.py run measures exactly one binary (BENCH_ONLY)")
    row = names[0]
    out = cfg.out / "speed.json"
    # The guard may measure another build of the same commit than the correctness jobs
    # (FAST_SPEED_CUTS): its baseline is of the gate profile, one codegen unit.
    cuts = os.environ.get("FAST_SPEED_CUTS") or cfg.cuts
    profile, profile_from = build_profile(cuts)
    rec = {"schema": SCHEMA, "binary": row["name"], "cpu": cfg.sweep_cpus, "workers": 1,
           "prepare_args": cfg.prepare_args, "cuts": cuts, "build_profile": profile,
           "build_profile_from": profile_from, "load_average_start": loadavg(),
           "started": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
    perf, why = find_perf()
    if not perf:
        rec.update(status=NOT_MEASURED, reason=why)
        write_json(out, rec)
        return 0
    rec["perf"] = perf
    version = subprocess.run([perf, "--version"], capture_output=True, text=True).stdout.strip()
    rec["perf_version"] = version
    store = cfg.work / "speed-store"
    shutil.rmtree(store, ignore_errors=True)
    env = cfg.cuts_env()
    steps = {}
    z = cuts

    def step(name, argv, timeout):
        r, count, reason = run_step(perf, argv, cfg.sweep_cpus, env, timeout, cfg.work / f"speed-{name}.stat")
        steps[name] = {"instructions": count, "peak_rss_kib": r["peak_rss_kib"], "exit_code": r["exit_code"],
                       "timed_out": r["timed_out"], **({"reason": reason} if reason else {})}
        if r["exit_code"] != 0 or r["timed_out"]:
            steps[name]["stderr_head"] = r["stderr"][:400]
        return r

    imp = step("import", [z, "import", row["path"], "--store", str(store)], cfg.call_timeout_s)
    ok = imp["exit_code"] == 0
    if ok:
        binary_id = json.loads(imp["stdout"])["binary_id"]
        prep = step("prepare", [z, "sweep-prepare", binary_id, "--store", str(store), *cfg.prepare_args],
                    cfg.sweep_budget_s)
        plan = json.loads(prep["stdout"]) if prep["exit_code"] == 0 else {}
        ok = bool(plan.get("sweep_id"))
    if ok:
        sweep_id = plan["sweep_id"]
        step("run", [z, "sweep-run", binary_id, sweep_id, "--store", str(store), "--all", "--workers", "1",
                     "--time-budget", str(int(cfg.sweep_budget_s))], cfg.sweep_budget_s + 120)
        from common import run_measured
        prog = run_measured([z, "sweep-progress", binary_id, sweep_id, "--store", str(store)],
                            cpus=cfg.sweep_cpus, env=env, timeout=cfg.call_timeout_s)
        try:
            progress = json.loads(prog["stdout"])
        except ValueError:
            progress = {}
        rec["counts"] = {k: progress.get(k) for k in COUNTS}
    rec["steps"] = steps
    counts = [steps.get(s, {}).get("instructions") for s in STEPS]
    failed = [s for s in STEPS if s not in steps or steps[s]["exit_code"] != 0 or steps[s]["timed_out"]]
    if failed:
        rec.update(status="failed", reason=f"step(s) failed: {failed}")
    elif any(c is None for c in counts):
        rec.update(status=NOT_MEASURED, reason="; ".join(steps[s].get("reason", "") for s in STEPS
                                                          if steps[s].get("instructions") is None))
    else:
        rec.update(status="measured", instructions=sum(counts),
                   peak_rss_kib=max(steps[s]["peak_rss_kib"] for s in STEPS))
    rec["load_average_end"] = loadavg()
    rec["finished"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    write_json(out, rec)
    shutil.rmtree(store, ignore_errors=True)
    return 1 if rec["status"] == "failed" else 0


# ------------------------------------------------------------------ results and baseline

def load_json(path):
    path = Path(path)
    return json.loads(path.read_text()) if path.exists() else None


def results_of(out):
    """{binary: speed record} of a fast gate results directory."""
    res = {}
    paths = sorted((Path(out) / "raw" / "speed").glob("*.json")) or sorted(Path(out).glob("jobs/*/speed/speed.json"))
    for path in paths:
        rec = load_json(path)
        if rec:
            res[rec["binary"]] = rec
    return res


def make_baseline(runs, commit=None, note=None):
    """A baseline from one or more runs' records ({binary: record} each): the median count."""
    binaries = {}
    names = sorted({b for r in runs for b in r})
    for b in names:
        recs = [r[b] for r in runs if b in r and r[b].get("status") == "measured"]
        if not recs:
            continue
        ins = [x["instructions"] for x in recs]
        rss = [x["peak_rss_kib"] for x in recs]
        binaries[b] = {"instructions": int(statistics.median(ins)), "peak_rss_kib": int(statistics.median(rss)),
                       "runs": len(recs), "instructions_runs": ins, "peak_rss_kib_runs": rss,
                       "spread_pct": round(100.0 * (max(ins) - min(ins)) / min(ins), 3) if len(ins) > 1 else None,
                       "steps": {s: int(statistics.median(x["steps"][s]["instructions"] for x in recs)) for s in STEPS},
                       "counts": recs[0].get("counts"), "prepare_args": recs[0].get("prepare_args")}
    profiles = sorted({str(r[b].get("build_profile")) for r in runs for b in r if r[b].get("status") == "measured"})
    if len(profiles) > 1:
        raise SystemExit(f"the runs measured builds of different profiles ({', '.join(profiles)}); "
                         "a baseline is of one profile")
    return {"schema": BASELINE_SCHEMA, "commit": commit, "note": note,
            "build_profile": next((r[b].get("build_profile") for r in runs for b in r
                                   if r[b].get("status") == "measured"), None),
            "threshold_pct": DEFAULT_THRESHOLD_PCT, "rss_threshold_pct": DEFAULT_RSS_THRESHOLD_PCT,
            "perf_version": next((r[b].get("perf_version") for r in runs for b in r if r[b].get("perf_version")), None),
            "binaries": binaries}


def compare(now, baseline, threshold_pct=None, rss_threshold_pct=None, ran=None):
    """Per binary: {"status": same | improved | REGRESSED | not measured: ... | not run | new binary, ...}.
    `now` is {binary: record}; `ran` the binaries this run covered (None: all of the baseline's)."""
    base = (baseline or {}).get("binaries") or {}
    thr = float(threshold_pct if threshold_pct is not None else (baseline or {}).get("threshold_pct",
                                                                                        DEFAULT_THRESHOLD_PCT))
    rthr = float(rss_threshold_pct if rss_threshold_pct is not None else (baseline or {}).get(
        "rss_threshold_pct", DEFAULT_RSS_THRESHOLD_PCT))
    rows = []
    for b in sorted(set(base) | set(now)):
        rec, ref = now.get(b), base.get(b)
        row = {"binary": b, "threshold_pct": thr, "rss_threshold_pct": rthr,
               "baseline_instructions": (ref or {}).get("instructions"),
               "baseline_peak_rss_kib": (ref or {}).get("peak_rss_kib")}
        if rec is None:
            row["status"] = "not run" if ran is not None and b not in ran else "MISSING"
        elif rec.get("status") == "failed":
            row.update(status="FAILED", reason=rec.get("reason"))
        elif rec.get("status") != "measured":
            row.update(status=f"{NOT_MEASURED}: {rec.get('reason', 'no count')}")
        elif ref is None:
            row.update(status="new binary", instructions=rec["instructions"], peak_rss_kib=rec["peak_rss_kib"])
        else:
            ins, rss = rec["instructions"], rec["peak_rss_kib"]
            d = 100.0 * (ins - ref["instructions"]) / ref["instructions"]
            dr = 100.0 * (rss - ref["peak_rss_kib"]) / ref["peak_rss_kib"] if ref.get("peak_rss_kib") else 0.0
            row.update(instructions=ins, peak_rss_kib=rss, delta_pct=round(d, 3), rss_delta_pct=round(dr, 2),
                       steps_delta_pct={s: round(100.0 * (rec["steps"][s]["instructions"] - ref["steps"][s]) /
                                                 ref["steps"][s], 3) for s in STEPS
                                        if ref.get("steps", {}).get(s) and rec.get("steps", {}).get(s)})
            want = (baseline or {}).get("build_profile")
            row["build_profile"] = rec.get("build_profile")
            if want and rec.get("build_profile") != want:
                row["status"] = (f"not comparable: measured a {rec.get('build_profile') or 'unknown'} build "
                                 f"({rec.get('build_profile_from') or 'no profile recorded'}), the baseline is of "
                                 f"the {want} profile (cargo build --profile {want}; FAST_SPEED_CUTS)")
            elif ref.get("prepare_args") is not None and rec.get("prepare_args") != ref.get("prepare_args"):
                row["status"] = "not comparable: CUTS_PREPARE_ARGS differ from the baseline's"
            elif d > thr or dr > rthr:
                row["status"] = "REGRESSED"
                row["why"] = "; ".join(x for x in (f"instructions +{d:.2f}% > {thr}%" if d > thr else "",
                                                   f"peak RSS +{dr:.1f}% > {rthr}%" if dr > rthr else "") if x)
            elif d < -thr:
                row["status"] = "improved"
            else:
                row["status"] = "same"
            if ref.get("counts") and rec.get("counts") and ref["counts"] != rec["counts"]:
                row["work_changed"] = {k: [ref["counts"].get(k), rec["counts"].get(k)] for k in COUNTS
                                       if ref["counts"].get(k) != rec["counts"].get(k)}
        rows.append(row)
    return rows


def section(out, baseline_path=None, ran=None, enabled=None):
    """The fast gate summary's speed section: {"rows", "reasons", "partial", "baseline"}. enabled=None
    (a run recorded before the guard existed) means: judged when the run has speed records."""
    if enabled is None:
        enabled = bool(results_of(out))
        if not enabled:
            return {"skipped": "this run has no speed records (it predates the instruction-count guard)",
                    "rows": [], "reasons": [], "partial": []}
    if not enabled:
        return {"skipped": "FAST_SPEED=0: the instruction-count guard did not run", "rows": [],
                "reasons": [], "partial": ["FAST_SPEED=0: the instruction-count guard did not run"]}
    baseline_path = Path(baseline_path or os.environ.get("FAST_SPEED_BASELINE") or BASELINE)
    baseline = load_json(baseline_path)
    thr = os.environ.get("FAST_SPEED_THRESHOLD")
    rthr = os.environ.get("FAST_RSS_THRESHOLD")
    rows = compare(results_of(out), baseline, float(thr) if thr else None, float(rthr) if rthr else None, ran)
    reasons, partial = [], []
    bad = [r["binary"] for r in rows if r["status"] in ("REGRESSED", "MISSING", "FAILED")]
    if bad:
        reasons.append(f"speed guard: {len(bad)} binar{'y' if len(bad) == 1 else 'ies'} regressed, failed or "
                       f"missing ({', '.join(bad)})")
    unmeasured = [r["binary"] for r in rows if r["status"].startswith(NOT_MEASURED) or
                  r["status"].startswith("not comparable")]
    if unmeasured:
        partial.append(f"speed guard not measured for {', '.join(unmeasured)}: "
                       + next(r["status"] for r in rows if r["binary"] == unmeasured[0]))
    if baseline is None:
        partial.append(f"speed guard: no baseline at {baseline_path}")
    return {"baseline": str(baseline_path), "baseline_commit": (baseline or {}).get("commit"),
            "baseline_build_profile": (baseline or {}).get("build_profile"),
            "rows": rows, "reasons": reasons, "partial": partial}


def markdown(sec):
    lines = ["## Speed guard (instructions:u of the one-worker sweep)", ""]
    if sec.get("skipped"):
        return lines + [f"NOT RUN: {sec['skipped']}.", ""]
    lines += [f"Baseline: `{sec.get('baseline')}` (commit {sec.get('baseline_commit')}, build profile "
              f"{sec.get('baseline_build_profile') or 'not recorded'}). A binary regresses at "
              "more instructions than the threshold over the baseline, or more peak RSS than the RSS threshold. "
              "Instructions count import, sweep-prepare and sweep-run, user mode only.", "",
              "| binary | status | instructions | baseline | delta | peak RSS KiB | baseline | delta | sweep counts |",
              "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |"]
    for r in sec["rows"]:
        fmt = lambda v: f"{v:,}" if isinstance(v, int) else "n/a"  # noqa: E731
        pct = lambda v: f"{v:+.2f}%" if isinstance(v, (int, float)) else "n/a"  # noqa: E731
        work = ", ".join(f"{k} {a}->{b}" for k, (a, b) in (r.get("work_changed") or {}).items()) or "unchanged"
        status = r["status"] + (f" ({r['why']})" if r.get("why") else "")
        lines.append(f"| {r['binary']} | {status} | {fmt(r.get('instructions'))} | "
                     f"{fmt(r.get('baseline_instructions'))} | {pct(r.get('delta_pct'))} | "
                     f"{fmt(r.get('peak_rss_kib'))} | {fmt(r.get('baseline_peak_rss_kib'))} | "
                     f"{pct(r.get('rss_delta_pct'))} | {work} |")
    return lines + [""]


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "run"
    if cmd == "run":
        return run()
    if cmd == "baseline":
        args = sys.argv[2:]
        dest, commit, note = BASELINE, None, None
        for flag in ("--out", "--commit", "--note"):
            if flag in args:
                i = args.index(flag)
                value = args[i + 1]
                del args[i:i + 2]
                if flag == "--out":
                    dest = Path(value)
                elif flag == "--commit":
                    commit = value
                else:
                    note = value
        base = make_baseline([results_of(a) for a in args], commit, note)
        Path(dest).write_text(json.dumps(base, indent=1) + "\n")
        print(f"wrote {dest}: {len(base['binaries'])} binaries")
        return 0
    if cmd == "compare":
        sec = section(sys.argv[2])
        print("\n".join(markdown(sec)))
        return 3 if sec["reasons"] else 0
    raise SystemExit(__doc__)


if __name__ == "__main__":
    sys.exit(main())
