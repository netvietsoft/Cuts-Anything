"""Metric 1: whole-binary durable sweep (cuts sweep versus `borer index`).

cuts runs `sweep-run --all --workers N`: one process that sweeps to completion with N
worker threads (N = CUTS_SWEEP_WORKERS, 1 for the single-CPU row). Builds without `--all`,
and any build when CUTS_SWEEP_SLICED=1 is set, use the older loop of 32-candidate
`sweep-run` processes, N loops at a time, so old and new builds stay comparable."""
import json
import os
import re
import shutil
import sys
import threading
import time

from common import Config, combine, loadavg, run_measured, strip, tree_bytes, warm_file, write_json

SLICE = 32  # cuts's per-call maximum (MAX_SWEEP_SLICE_CANDIDATES)


def supports_all(cfg):
    """True when this build's sweep-run can run to completion in one process."""
    import subprocess
    usage = subprocess.run([cfg.cuts, "sweep-run", "--help"], capture_output=True, text=True).stdout
    return "--all" in usage


def sweep_mode(cfg):
    if os.environ.get("CUTS_SWEEP_SLICED") == "1":
        return "sliced"
    return "all" if supports_all(cfg) else "sliced"


def run_all(cfg, binary_id, sweep_id, store, env, started):
    """One `sweep-run --all` process. Returns (runs, errors, budget_hit, report)."""
    left = cfg.sweep_budget_s - (time.perf_counter() - started)
    if left <= 0:
        return [], [], True, {}
    run = run_measured([cfg.cuts, "sweep-run", binary_id, sweep_id, "--store", str(store),
                        "--all", "--workers", str(cfg.sweep_workers),
                        "--time-budget", str(max(1, int(left)))],
                       cpus=cfg.sweep_cpus, env=env, timeout=left + 120)
    try:
        report = json.loads(run["stdout"])
    except ValueError:
        report = {}
    errors = [] if run["exit_code"] == 0 and report and not run["timed_out"] else [strip(run)]
    budget_hit = run["timed_out"] or report.get("stop_reason") == "time_budget"
    return [run], errors, budget_hit, report


def cuts_sweep(cfg, row, work):
    store = work / "cuts-store"
    shutil.rmtree(store, ignore_errors=True)
    env = cfg.cuts_env()
    z = cfg.cuts
    mode = sweep_mode(cfg)
    result = {"tool": "cuts", "store": str(store), "slice": SLICE if mode == "sliced" else None,
              "sweep_mode": mode,
              "sweep_command": ("sweep-run --all --workers %d" % cfg.sweep_workers) if mode == "all"
              else ("%d concurrent loops of sweep-run --max-candidates %d" % (cfg.sweep_workers, SLICE)),
              "workers": cfg.sweep_workers, "cpus": cfg.sweep_cpus,
              "budget_s": cfg.sweep_budget_s, "load_average_1m": loadavg()}
    started = time.perf_counter()
    imp = run_measured([z, "import", row["path"], "--store", str(store)], cpus=cfg.sweep_cpus,
                       env=env, timeout=cfg.call_timeout_s)
    result["import"] = strip(imp)
    if imp["exit_code"] != 0:
        result.update(status="failed", error="import failed")
        return result
    binary_id = json.loads(imp["stdout"])["binary_id"]
    prep = run_measured([z, "sweep-prepare", binary_id, "--store", str(store), *cfg.prepare_args],
                        cpus=cfg.sweep_cpus, env=env, timeout=cfg.sweep_budget_s)
    result["prepare"] = strip(prep)
    result["binary_id"] = binary_id
    try:
        plan = json.loads(prep["stdout"])
    except ValueError:
        plan = {}
    result["plan"] = plan
    if prep["exit_code"] != 0 or not plan.get("sweep_id") or plan.get("status") == "failed":
        result.update(status="failed", error="sweep-prepare failed",
                      wall_s=time.perf_counter() - started)
        return result
    sweep_id = plan["sweep_id"]
    result["sweep_id"] = sweep_id
    lock = threading.Lock()
    runs, errors = [], []
    stop = threading.Event()
    state = {"budget_hit": False}

    def worker():
        idle = 0
        while not stop.is_set():
            left = cfg.sweep_budget_s - (time.perf_counter() - started)
            if left <= 0:
                state["budget_hit"] = True
                return
            run = run_measured([z, "sweep-run", binary_id, sweep_id, "--store", str(store),
                                "--max-candidates", str(SLICE)], cpus=cfg.sweep_cpus, env=env,
                               timeout=left + 30)
            with lock:
                runs.append(run)
            if run["exit_code"] != 0 or run["timed_out"]:
                with lock:
                    errors.append(strip(run))
                if run["timed_out"]:
                    state["budget_hit"] = True
                    return
                if len(errors) > 16:
                    return
                continue
            try:
                progress = json.loads(run["stdout"])
            except ValueError:
                with lock:
                    errors.append(strip(run))
                return
            if progress.get("pending", 0) == 0:
                stop.set()
                return
            if progress.get("processed_this_call", 0) == 0:
                idle += 1
                if idle > 50:
                    return
                time.sleep(0.02)
            else:
                idle = 0

    report = {}
    if mode == "all":
        runs, errors, state["budget_hit"], report = run_all(cfg, binary_id, sweep_id, store, env, started)
    else:
        threads = [threading.Thread(target=worker) for _ in range(cfg.sweep_workers)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    loop_wall = time.perf_counter() - started
    result["run_report"] = {k: report.get(k) for k in (
        "stop_reason", "workers", "published", "panicked", "deadline_expired",
        "transient_retries", "retries_exhausted", "abandoned_workers", "elapsed_ms")} if report else None
    final = run_measured([z, "sweep-progress", binary_id, sweep_id, "--store", str(store)],
                         cpus=cfg.sweep_cpus, env=env, timeout=cfg.call_timeout_s)
    try:
        progress = json.loads(final["stdout"])
    except ValueError:
        progress = {}
    agg = combine([imp, prep, *runs])
    done = sum(progress.get(k) or 0 for k in ("complete", "partial", "unsupported", "failed"))
    warnings = plan.get("discovery_warnings", [])
    count = progress.get("candidate_count", plan.get("candidate_count"))
    result.update(
        status="complete" if progress.get("pending") == 0 else
               ("budget_exhausted" if state["budget_hit"] else "stalled"),
        wall_s=loop_wall,
        cpu_s=agg["cpu_s"],
        peak_rss_kib=agg["peak_rss_kib"],
        peak_rss_note=("one process holding every worker thread" if mode == "all" else
                       "largest single process; with more than one worker the concurrent total is higher"),
        processes=agg["processes"],
        sweep_run_calls=len(runs),
        sweep_run_errors=errors[:8],
        sweep_run_error_count=len(errors),
        progress=progress,
        functions_discovered=count,
        functions_processed=done,
        complete=progress.get("complete"), partial=progress.get("partial"),
        unsupported=progress.get("unsupported"), failed=progress.get("failed"),
        pending=progress.get("pending"),
        coverage_of_discovered=(done / count) if count else None,
        throughput_functions_per_s=(done / loop_wall) if loop_wall else None,
        candidate_cap_hit=any("candidate limit" in w for w in warnings),
        discovery_limit_warnings=[w for w in warnings if "limit" in w],
        discovery_limits=plan.get("discovery_limits", {}),
        unexplored_bytes=plan.get("unexplored_bytes"),
        disk=tree_bytes(store),
        input_snapshot_bytes=row["size"],
    )
    result["disk"]["logical_bytes_minus_input_snapshot"] = result["disk"]["logical_bytes"] - row["size"]
    return result


def borer_index(cfg, row, work):
    state = work / "borer-state"
    shutil.rmtree(state, ignore_errors=True)
    env = cfg.borer_env(state)
    result = {"tool": "borer", "state": str(state), "cpus": cfg.sweep_cpus,
              "budget_s": cfg.sweep_budget_s, "load_average_1m": loadavg()}
    run = run_measured([cfg.borer, "index", row["path"]], cpus=cfg.sweep_cpus, env=env,
                       timeout=cfg.sweep_budget_s)
    result["index"] = strip(run)
    match = re.search(r"indexed (\d+) functions, (\d+) bytes of pseudo-C", run["stdout"])
    panics = len(re.findall(r"panicked at", run["stderr"]))
    panic_sites = sorted(set(re.findall(r"panicked at ([^\n]+)", run["stderr"])))
    disk = tree_bytes(state)
    listing = run_measured([cfg.borer, "functions", row["path"], "", "0", "1"], cpus=cfg.sweep_cpus,
                           env=env, timeout=cfg.sweep_budget_s)
    head = listing["stdout"].splitlines()[0] if listing["stdout"] else ""
    listed = re.search(r"of (\d+) functions", head)
    thunks = re.search(r"(\d+) import thunks left out", head)
    funclets = re.search(r"(\d+) exception funclets left out", head)
    result.update(
        status="timeout" if run["timed_out"] else ("complete" if run["exit_code"] == 0 and match else "failed"),
        wall_s=run["wall_s"], cpu_s=run["cpu_s"], peak_rss_kib=run["peak_rss_kib"], processes=1,
        functions_indexed=int(match.group(1)) if match else None,
        pseudo_c_bytes=int(match.group(2)) if match else None,
        functions_listed=int(listed.group(1)) if listed else None,
        import_thunks=int(thunks.group(1)) if thunks else 0,
        exception_funclets=int(funclets.group(1)) if funclets else 0,
        decompile_panics=panics, panic_sites=panic_sites[:8],
        stderr_tail=run["stderr"][-600:],
        throughput_functions_per_s=(int(match.group(1)) / run["wall_s"]) if match else None,
        disk=disk,
    )
    result["functions_discovered"] = result["functions_indexed"] or (
        (result["functions_listed"] or 0) + result["import_thunks"] + result["exception_funclets"])
    return result


def main():
    import borer_cache
    cfg = Config()
    label = "" if cfg.sweep_workers == 1 and cfg.sweep_cpus == cfg.cpu else f"-{cfg.sweep_workers}w"
    # SWEEP_RUN_LABEL=repeat stores an extra run beside the first one (raw/m1-sweep-repeat)
    # without touching the stores the later metrics read; summarize.py reports the best run.
    if os.environ.get("SWEEP_RUN_LABEL"):
        label += "-" + os.environ["SWEEP_RUN_LABEL"]
    tools = sys.argv[1:] or ["cuts", "borer"]
    for index, row in enumerate(cfg.binaries()):
        work = cfg.work / (row["name"] + label)
        work.mkdir(parents=True, exist_ok=True)
        warm_file(row["path"])
        order = tools if index % 2 == 0 else tools[::-1]
        for tool in order:
            # Borer's index goes through the competitor-output cache when COMPETITOR_CACHE is
            # set (borer_cache.py: recorded in the full gate, reused in the fast gate).
            result = cuts_sweep(cfg, row, work) if tool == "cuts" else borer_cache.borer_index(cfg, row, work)
            result["binary"] = row["name"]
            write_json(cfg.out / "raw" / f"m1-sweep{label}" / f"{row['name']}.{tool}.json", result)
            print(f"m1 {row['name']:30} {tool:6} {result['status']:16} wall={result.get('wall_s', 0):9.2f}s "
                  f"cpu={result.get('cpu_s', 0):9.2f}s rss={result.get('peak_rss_kib', 0) / 1024:7.1f}MiB "
                  f"functions={result.get('functions_discovered')} "
                  f"processed={result.get('functions_processed', result.get('functions_indexed'))}",
                  flush=True)


if __name__ == "__main__":
    main()
