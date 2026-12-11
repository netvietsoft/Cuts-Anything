"""Metric 3: warm read. The function's decompilation already exists (cuts sweep store,
Borer index cache); each trial reads it again.

cuts_cli and cuts_mcp_live are the baseline routes: pages read by artifact pin. The CLI
reads pages of 128 lines; the live server reads pages of the largest size its
read_decompilation tool advertises (inputSchema limit maximum, 128 when none is given),
as Borer's live route asks for every line in one call. With a build that has the one-call `decompile`, two more routes read the same
function whole in ONE call by binary_id and address: cuts_cli_onecall (a fresh process)
and cuts_mcp_onecall_live (repeat calls on the running server)."""
import os
import time

from common import Config, loadavg, median, read_json, summarize_trials, warm_file, write_json
from mcpclient import McpError
from onecall_tools import mcp_decompile, supports_one_call, cuts_cli_decompile
from tools import PAGE, Borer, Cuts Anything, borer_cli_decompile, borer_has_body, cuts_cli_read

# BENCH_FAST=1 (the fast gate): cuts's routes only, one recorded read each after the
# unrecorded first one. Only what each route answers is read.
FAST = os.environ.get("BENCH_FAST") == "1"


def cuts_page_limit(z):
    """The largest read_decompilation page this server accepts, from its tool schema."""
    for tool in z.mcp.tools():
        if tool.get("name") == "read_decompilation":
            limit = ((tool.get("inputSchema") or {}).get("properties") or {}).get("limit") or {}
            maximum = limit.get("maximum")
            if isinstance(maximum, (int, float)) and maximum >= PAGE:
                return int(maximum)
    return PAGE


def cuts_read(z, binary_id, address, artifact_id, page):
    lines, offset = [], 0
    while offset is not None:
        reply = z.call("read_decompilation", binary_id=binary_id, address=address,
                       artifact_id=artifact_id, offset=offset, limit=page)
        lines += [row["text"] for row in reply["lines"]]
        offset = reply.get("next_offset")
    return lines


def live(calls, rounds):
    walls, lines, error = [], 0, None
    try:
        calls()  # warm-up, not recorded
        for _ in range(rounds):
            start = time.perf_counter()
            lines = len(calls())
            walls.append(time.perf_counter() - start)
    except McpError as error_:
        error = str(error_)[:300]
    return {"trials": len(walls), "median_wall_s": median(walls), "min_wall_s": min(walls, default=None),
            "max_wall_s": max(walls, default=None), "lines": lines, "error": error,
            "ok_trials": len(walls) if lines else 0, "walls_s": walls}


def main():
    cfg = Config()
    targets = read_json(cfg.out / "targets.json")
    one_call = supports_one_call(cfg)
    rounds = 1 if FAST else cfg.warm_rounds
    for row in cfg.binaries():
        name = row["name"]
        work = cfg.work / name
        target = targets[name]["target"]
        address = target["address"]
        sweep = read_json(cfg.out / "raw" / "m1-sweep" / f"{name}.cuts.json")
        result = {"binary": name, "address": address, "rounds": rounds, "cpu": cfg.cpu, "fast_gate": FAST,
                  "load_average_1m": loadavg(), "routes": {}, "notes": [],
                  "definition": "cli routes: one fresh process per page/answer against the persisted sweep store (cuts, by artifact pin) or the index cache (borer decompile). live routes: repeat calls on an already running stdio MCP server after one unrecorded call."}
        if not address or not sweep.get("binary_id"):
            result["error"] = "no target function or no cuts store"
            write_json(cfg.out / "raw" / "m3-warm" / f"{name}.json", result)
            continue
        warm_file(row["path"])
        binary_id, store = sweep["binary_id"], sweep["store"]
        pin = (target.get("cuts") or {}).get("dec")
        z = b = None
        try:
            z = Cuts Anything(cfg, store)
            if pin:
                # targets.json may come from a run of another build, whose pins this
                # store does not hold. Check the pin before timing reads of it.
                try:
                    z.call("read_decompilation", binary_id=binary_id, address=address,
                           artifact_id=pin, offset=0, limit=1)
                except McpError:
                    result["notes"].append("the recorded pin is not in this store (another build made it)")
                    pin = None
            if not pin:
                _, meta = z.decompile(binary_id, address)
                pin = meta["artifact_id"]
                result["notes"].append("the function was decompiled once before timing to obtain its pin")
        except McpError as error:
            result["notes"].append(f"cuts server: {error}")
        if not FAST:
            try:
                b = Borer(cfg, work / "borer-state", row["path"])
            except McpError as error:
                result["notes"].append(f"borer server: {error}")
        benv = cfg.borer_env(work / "borer-state")
        cli = {"cuts_cli": []} if FAST else {"cuts_cli": [], "borer_cli": []}
        if one_call:
            cli["cuts_cli_onecall"] = []
        for round_index in range(rounds + 1):
            order = list(cli) if round_index % 2 == 0 else list(cli)[::-1]
            for route in order:
                if route == "cuts_cli_onecall":
                    # Round 0 is not recorded: it builds the function index on this store.
                    agg, lines, _ = cuts_cli_decompile(cfg, store, binary_id, address)
                elif route == "cuts_cli":
                    if not pin:
                        agg = {"ok": False, "wall_s": 0, "error": "no pin"}
                        lines = []
                    else:
                        agg, lines, _ = cuts_cli_read(cfg, binary_id, address, pin, store)
                else:
                    agg, lines, _ = borer_cli_decompile(cfg, benv, row["path"], address)
                agg["lines"] = len(lines)
                if round_index:
                    cli[route].append(agg)
        for route, trials in cli.items():
            summary = summarize_trials(trials)
            summary["lines"] = trials[0]["lines"]
            summary["processes"] = trials[0].get("processes")
            result["routes"][route] = {"summary": summary, "trials": trials}
        if z and pin:
            page = cuts_page_limit(z)
            result["cuts_mcp_page_lines"] = page
            result["routes"]["cuts_mcp_live"] = {"summary": live(
                lambda: cuts_read(z, binary_id, address, pin, page), rounds)}
        if z and one_call:
            def whole():
                lines, meta = mcp_decompile(z, binary_id=binary_id, address=address)
                if meta.get("error"):
                    raise McpError(meta["error"])
                return lines
            result["routes"]["cuts_mcp_onecall_live"] = {"summary": live(whole, rounds)}
        if b:
            def borer_read():
                lines = b.decompile(address)
                return lines if borer_has_body(lines) else []
            result["routes"]["borer_mcp_live"] = {"summary": live(borer_read, rounds)}
        for server, labels in ((z, ("cuts_mcp_live", "cuts_mcp_onecall_live")), (b, ("borer_mcp_live",))):
            if server:
                usage = server.close()
                for label in labels:
                    if label in result["routes"] and usage:
                        result["routes"][label]["summary"]["server_peak_rss_kib"] = usage["peak_rss_kib"]
                        result["routes"][label]["summary"]["server_cpu_s_total"] = usage["cpu_s"]
        for route, data in result["routes"].items():
            s = data["summary"]
            print(f"m3 {name:30} {route:16} ok={s.get('ok_trials')}/{s.get('trials')} "
                  f"wall={1000 * (s.get('median_wall_s') or 0):9.2f}ms lines={s.get('lines')} "
                  f"rss={(s.get('median_peak_rss_kib') or s.get('server_peak_rss_kib') or 0) / 1024:7.1f}MiB",
                  flush=True)
        write_json(cfg.out / "raw" / "m3-warm" / f"{name}.json", result)


if __name__ == "__main__":
    main()
