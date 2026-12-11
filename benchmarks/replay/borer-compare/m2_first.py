"""Metric 2: time to first answer. Every trial is a fresh process on a fresh store or
cache directory and must return the pseudocode of the fixed function.

cuts routes: cuts_cli, cuts_mcp_durable and cuts_mcp_preview are the baseline routes
(several calls, or a bounded preview). The one-call routes need a build with the
`decompile` command and tool, and are skipped on older builds:
  cuts_cli_onecall        `cuts decompile <path> <address>`: import, function index,
                           analysis and the whole pseudocode in one process;
  cuts_cli_onecall_entry  the same with --assume-entry, which skips the function index
                           because the address is a known function start;
  cuts_mcp_onecall        one `decompile` tool call with the path on a fresh server."""
import os
import shutil
import time

from common import Config, loadavg, read_json, summarize_trials, warm_file, write_json
from mcpclient import McpError
from onecall_tools import mcp_decompile, supports_one_call, cuts_cli_decompile
from tools import (Borer, Cuts Anything, borer_cli_decompile, borer_has_body, cuts_cli_first)

BASELINE_ROUTES = ["cuts_cli", "borer_cli", "cuts_mcp_durable", "borer_mcp", "cuts_mcp_preview"]
ONE_CALL_ROUTES = ["cuts_cli_onecall", "cuts_cli_onecall_entry", "cuts_mcp_onecall"]
ROUTES = list(BASELINE_ROUTES)
# BENCH_FAST=1 (the fast gate): cuts's routes only, one recorded trial each and no
# warm-up. Only what each route answers is read (every timing row is "not measured").
FAST = os.environ.get("BENCH_FAST") == "1"
if FAST:
    ROUTES = [r for r in ROUTES if not r.startswith("borer")]


def fresh(path):
    shutil.rmtree(path, ignore_errors=True)
    path.mkdir(parents=True)
    return path


def mcp_trial(server_factory, answer):
    """Wall is spawn-to-answer; CPU and peak RSS are the server's rusage at exit."""
    start = time.perf_counter()
    server, meta, lines = None, {}, []
    try:
        server = server_factory()
        lines, meta = answer(server)
        wall = time.perf_counter() - start
        ok = bool(lines)
    except McpError as error:
        wall, ok = time.perf_counter() - start, False
        meta = {"error": str(error)[:300]}
    usage = server.close() if server else None
    return {"wall_s": wall, "ok": ok, "processes": 1,
            "cpu_s": usage["cpu_s"] if usage else None,
            "peak_rss_kib": usage["peak_rss_kib"] if usage else None,
            "timed_out": meta.get("error") == "timeout"}, lines, meta


def trial(cfg, route, row, address, scratch):
    name, path = row["name"], row["path"]
    if route == "cuts_cli":
        return cuts_cli_first(cfg, path, address, fresh(scratch) / "store")
    if route == "borer_cli":
        return borer_cli_decompile(cfg, cfg.borer_env(fresh(scratch)), path, address)
    if route == "cuts_mcp_durable":
        def answer(z):
            return z.decompile(z.import_artifact(name), address)
        return mcp_trial(lambda: Cuts Anything(cfg, fresh(scratch) / "store"), answer)
    if route == "cuts_mcp_preview":
        def answer(z):
            reply = z.call("preview_native_function", path=name, address=address,
                           max_lines=128, max_instructions=1024)
            cov = reply.get("coverage", {})
            return [l["text"] for l in reply.get("lines", [])], {
                "status": reply.get("decompilation_status"), "coverage": cov,
                "output_limited": cov.get("output_limited"),
                "line_total": next((reply[k] for k in ("line_count", "total_lines") if k in reply), None)}
        return mcp_trial(lambda: Cuts Anything(cfg, fresh(scratch) / "store"), answer)
    if route == "cuts_cli_onecall":
        return cuts_cli_decompile(cfg, fresh(scratch) / "store", path, address)
    if route == "cuts_cli_onecall_entry":
        return cuts_cli_decompile(cfg, fresh(scratch) / "store", path, address, "--assume-entry")
    if route == "cuts_mcp_onecall":
        def answer(z):
            return mcp_decompile(z, path=name, address=address)
        return mcp_trial(lambda: Cuts Anything(cfg, fresh(scratch) / "store"), answer)
    if route == "borer_mcp":
        def answer(b):
            lines = b.decompile(address)
            return (lines if borer_has_body(lines) else []), {}
        return mcp_trial(lambda: Borer(cfg, fresh(scratch), path), answer)
    raise ValueError(route)


def main():
    cfg = Config()
    targets = read_json(cfg.out / "targets.json")
    if supports_one_call(cfg):
        ROUTES.extend(ONE_CALL_ROUTES)
    for row in cfg.binaries():
        name = row["name"]
        address = targets[name]["target"]["address"]
        result = {"binary": name, "address": address, "rounds": 1 if FAST else cfg.first_rounds, "cpu": cfg.cpu,
                  "fast_gate": FAST,
                  "one_call_routes": [r for r in ROUTES if r in ONE_CALL_ROUTES],
                  "load_average_1m": loadavg(), "routes": {},
                  "definition": "fresh process(es), empty store or cache, warm page cache; answer = full pseudocode of the function (cuts_mcp_preview is cuts's bounded one-call preview, at most 128 lines; complete_answer says whether that covered the whole pseudocode)"}
        if not address:
            result["error"] = "no target function"
            write_json(cfg.out / "raw" / "m2-first" / f"{name}.json", result)
            continue
        warm_file(row["path"])
        trials = {route: [] for route in ROUTES}
        sample = {}
        for round_index in (range(1, 2) if FAST else range(cfg.first_rounds + 1)):  # round 0: unrecorded warm-up
            order = ROUTES[round_index % len(ROUTES):] + ROUTES[:round_index % len(ROUTES)]
            for route in order:
                agg, lines, meta = trial(cfg, route, row, address, cfg.work / name / "first-scratch")
                agg.update(lines=len(lines), meta={k: v for k, v in meta.items()
                                                    if k in ("status", "error", "output_limited",
                                                             "complete_answer", "line_count")})
                if round_index:
                    trials[route].append(agg)
                sample.setdefault(route, lines[:6])
        for route in ROUTES:
            summary = summarize_trials(trials[route])
            summary["lines"] = trials[route][0]["lines"] if trials[route] else 0
            summary["processes"] = trials[route][0]["processes"] if trials[route] else 0
            summary["meta"] = trials[route][0]["meta"] if trials[route] else {}
            if route == "cuts_mcp_preview" or route in ONE_CALL_ROUTES:
                # The multi-call route returns every line, so its count is the whole function.
                full = result["routes"].get("cuts_cli", {}).get("summary", {}).get("lines") or 0
                summary["complete_answer"] = bool(summary["lines"]) and summary["lines"] >= full
                summary["full_pseudocode_lines"] = full
            result["routes"][route] = {"summary": summary, "trials": trials[route],
                                       "first_lines": sample.get(route)}
            print(f"m2 {name:30} {route:18} ok={summary['ok_trials']}/{summary['trials']} "
                  f"wall={1000 * (summary['median_wall_s'] or 0):9.1f}ms "
                  f"cpu={1000 * (summary['median_cpu_s'] or 0):9.1f}ms "
                  f"rss={(summary['median_peak_rss_kib'] or 0) / 1024:7.1f}MiB lines={summary['lines']} "
                  f"{summary['meta']}", flush=True)
        write_json(cfg.out / "raw" / "m2-first" / f"{name}.json", result)
        shutil.rmtree(cfg.work / name / "first-scratch", ignore_errors=True)


if __name__ == "__main__":
    main()
