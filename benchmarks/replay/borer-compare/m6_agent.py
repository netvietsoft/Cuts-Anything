"""Metric 6: six agent tasks. For each tool: can it be answered in ONE CLI or MCP call,
with which command, how fast, and was the answer right.

cuts has two rows per task:
  cuts           the baseline route (the commands the first gate run used), so old and new
                  builds stay comparable;
  cuts_one_call  the one-call tools (find-function, find-string, function-at, decompile,
                  xrefs, callers), each given only the file path, measured three ways:
                    cli_cold  one fresh process on a NEW EMPTY store per run (import, index
                              preparation and the answer inside the one call);
                    cli_warm  one fresh process on a store the same command already used;
                    mcp_live  repeat calls by binary_id on a running stdio server.
Borer gets the matching cli_cold row (a new empty state directory per run) beside its
original cli row, which reads the index cache metric 1 left behind.

find_function_by_name, find_by_address and decompile are checked against the binary's own
symbol table (by name) and the function start the target was sampled at. xrefs_to, callers
and find_by_string are judged for BOTH tools by the same rule against a reference answer
the gate computes itself from a third-party disassembly and the image's own metadata
(reference.py); the earlier comparisons with the other tool's answer are kept beside it
as `legacy_check`. The compared sets and every verdict are stored."""
import json
import os
import re
import subprocess
import time
import traceback

from common import Config, loadavg, median, read_json, run_measured, strip, warm_file, write_json
from mcpclient import McpError
from onecall_tools import (RSS_NOTE, answered, borer_direct_callers, borer_name_addresses,
                           borer_same_code_labels, borer_string_functions, resolve_label_list,
                           borer_xref_sites, fresh, gnu_time_peak_rss_kib, label_matches, reply_of,
                           supports_one_call, cuts_one_call, cuts_one_call_rss_kib)
from tools import Cuts Anything, borer_has_body
import borer_cache
import reference

# BENCH_FAST=1 (the fast gate, ../fast-gate): one run per route, no extra GNU time runs
# and no default-budget run. Only the verdicts are read; every latency and RSS of this
# step is reported as "not measured: fast gate".
FAST = os.environ.get("BENCH_FAST") == "1"
RUNS = 1 if FAST else 5
COLD_RUNS = 1 if FAST else 3
TASKS = ["find_function_by_name", "find_by_string", "find_by_address", "decompile", "xrefs_to", "callers"]
REFERENCE_TASKS = ("xrefs_to", "callers", "find_by_string")
MODES = ("cli_cold", "cli_warm", "mcp_live")


def timed_cli(make_run, check, runs=RUNS):
    done = [make_run() for _ in range(runs)]
    good = [r for r in done if r["exit_code"] == 0 and not r["timed_out"]]
    return {"runs": runs, "ok_runs": len(good),
            "median_wall_s": median([r["wall_s"] for r in good]),
            "median_cpu_s": median([r["cpu_s"] for r in good]),
            "peak_rss_kib": max((r["peak_rss_kib"] for r in good), default=None),
            "answer_correct": bool(good) and bool(check(good[-1]["stdout"])),
            "answer_head": good[-1]["stdout"][:300] if good else done[-1]["stderr"][:300]}


def timed_live(call, check):
    walls, text, error = [], "", None
    try:
        for _ in range(RUNS + 1):
            start = time.perf_counter()
            text = call()
            walls.append(time.perf_counter() - start)
    except McpError as error_:
        error = str(error_)[:300]
    first = walls[0] if walls else None
    walls = walls[1:]
    text = text if isinstance(text, str) else json.dumps(text)
    return {"runs": len(walls), "median_wall_s": median(walls), "first_call_wall_s": first,
            "answer_correct": bool(walls) and bool(check(text)), "error": error, "answer_head": text[:300]}


def cuts_capabilities(cfg):
    """Names every CLI subcommand and MCP tool, so 'absent' is a recorded fact."""
    cli = subprocess.run([cfg.cuts, "--help"], capture_output=True, text=True).stdout
    commands = re.findall(r"^  ([a-z0-9-]+)\s", cli, re.M)
    return commands


def cuts_one_call_rows(cfg, row, info, work, borer_text, result):
    """The one-call routes. `borer_text` holds Borer's full answers per task."""
    name, path = row["name"], row["path"]
    target = info["target"]
    address, inside = target["address"], target["inside_address"]
    named, string = info.get("named_function"), info.get("string")
    tasks = result["tasks"]
    inventory_file = cfg.out / "raw" / "inventory" / f"{name}.json.gz"
    borer_names = borer_name_addresses(
        read_json(inventory_file).get("borer") if inventory_file.exists() else None)
    scratch = work / "onecall-cold"
    warm_store = fresh(work / "onecall-warm-store")
    compared = result.setdefault("cuts_one_call_checks", {})

    # ---- correctness checks: each takes the parsed JSON reply
    def check_name(reply):
        # "functions": replies recorded before find_function renamed its rows to "matches".
        got = sorted(f.get("address") for f in (reply.get("matches") or reply.get("functions") or []))
        compared["find_function_by_name"] = {"basis": "symbol table address of the name", "want": named["address"], "cuts": got[:8]}
        return answered(reply) and named["address"] in got

    def check_string(reply):
        rows = reply.get("strings", [])
        got = sorted({f["address"] for s in rows for f in s.get("functions", [])})
        borer = sorted(borer_string_functions(borer_text.get("find_by_string", "")))
        sampled = string["function"] in got
        # Every string cuts answers with must hold the query in its own text, and
        # its users must include a function Borer also lists for the query.
        texts_hold_query = bool(rows) and all(string["text"] in (s.get("text") or "") for s in rows)
        agreed = sorted(set(got) & set(borer))
        compared["find_by_string"] = {
            "basis": "the function the string was sampled from (the sample is Borer's own "
                     "fstrings answer); else every string cuts returns contains the query and "
                     "cuts's users of it share a function with Borer's list for the query",
            "cuts_via_fragment": sorted({f["address"] for s in rows
                                          for f in s.get("functions", []) if f.get("via_fragment")})[:32],
            "want": string["function"], "sampled_function_listed": sampled,
            "cuts_texts_hold_query": texts_hold_query, "agreed_with_borer": agreed[:32],
            "cuts": got[:64], "borer": borer[:64],
            "borer_not_in_cuts": sorted(set(borer) - set(got))[:32],
            "cuts_not_in_borer": sorted(set(got) - set(borer))[:32]}
        return answered(reply) and (sampled or (texts_hold_query and bool(agreed)))

    def check_address(reply):
        got = (reply.get("function") or {}).get("address")
        compared["find_by_address"] = {"basis": "the function start the interior address was sampled from",
                                       "want": address, "cuts": got, "match": reply.get("match")}
        return answered(reply) and got == address

    def check_decompile(reply):
        lines = (reply.get("pseudocode") or "").splitlines()
        dec = reply.get("decompilation") or {}
        full = result.get("cuts_full_pseudocode_lines")
        compared["decompile"] = {
            "basis": "whole function in one answer: next_offset is null, the line count equals the artifact's, and it equals the multi-call route's line count when that route ran",
            "lines": len(lines), "artifact_line_count": dec.get("line_count"),
            "multi_call_route_lines": full, "status": dec.get("status"),
            "address": reply.get("address")}
        return (bool(lines) and reply.get("complete_text") is True and reply.get("next_offset") is None
                and len(lines) == dec.get("line_count") and reply.get("address") == address
                and (full is None or len(lines) == full))

    def check_xrefs(reply):
        got = sorted({r["source"] for r in reply.get("references", [])})
        borer, shown = borer_xref_sites(borer_text.get("xrefs_to", ""))
        missing = sorted(borer - set(got))
        compared["xrefs_to"] = {
            "basis": "every reference site Borer lists must be listed by cuts",
            "cuts_total": reply.get("total"), "cuts_by_kind": reply.get("by_kind"),
            "cuts_sites": got[:64], "borer_sites": sorted(borer)[:64], "borer_shown_of": shown,
            "borer_not_in_cuts": missing[:32],
            "cuts_not_in_borer": sorted(set(got) - borer)[:32]}
        return answered(reply) and bool(got) and not missing

    def check_callers(reply):
        callers = reply.get("callers", [])
        borer = borer_direct_callers(borer_text.get("callers", ""))
        missing = [label for label in borer if not label_matches(label, callers, borer_names)]
        compared["callers"] = {
            "basis": "every direct caller in Borer's call graph must be a cuts caller, compared by "
                     "entry address: each Borer label is resolved through Borer's own function "
                     "listing (sub_<hex> labels carry the address); a label the listing does not "
                     "resolve is compared by name",
            "borer_label_addresses": {label: sorted(borer_names.get(label, ()))[:4] for label in borer[:64]},
            "cuts_total": reply.get("total"),
            "cuts_callers": [{k: c.get(k) for k in ("address", "name", "demangled", "fragment_of") if c.get(k)}
                              for c in callers[:64]],
            "borer_direct_callers": borer[:64], "borer_not_in_cuts": missing[:32]}
        return answered(reply) and bool(callers) and not missing

    replies = result.setdefault("_cuts_replies", {})

    def kept(task, mode, check):
        def judge(text):
            reply = reply_of(text)
            replies.setdefault(task, {})[mode] = reply
            return check(reply)
        return judge

    plan = []
    if named:
        plan.append(("find_function_by_name", "find-function", [named["name"]], "find_function",
                     {"name": named["name"]}, check_name))
    if string:
        plan.append(("find_by_string", "find-string",
                     [string["text"], "--max-references", "128", "--limit", "32"],
                     "find_string", {"text": string["text"], "max_references": 128, "limit": 32},
                     check_string))
    plan += [
        ("find_by_address", "function-at", [inside], "function_at", {"address": inside}, check_address),
        ("decompile", "decompile", [address], "decompile", {"address": address}, check_decompile),
        ("xrefs_to", "xrefs", [address, "--limit", "256"], "xrefs", {"address": address, "limit": 256}, check_xrefs),
        ("callers", "callers", [address, "--limit", "256"], "callers", {"address": address, "limit": 256}, check_callers),
    ]
    z = None
    binary_id = None
    try:
        z = Cuts Anything(cfg, fresh(work / "onecall-live-store"))
        binary_id = z.call("prepare_binary", path=name, budget_ms=600000).get("binary_id")
    except McpError as error:
        result["cuts_one_call_server_error"] = str(error)[:300]
    for task, command, args, tool, tool_args, check in plan:
        entry = {"cli_command": "cuts %s <path> %s" % (command, " ".join(args)),
                 "mcp_tool": "%s %s" % (tool, json.dumps(dict(tool_args, path="<path>")))}
        cold_states = []

        def cold():
            run = cuts_one_call(cfg, fresh(scratch) / "store", command, path, *args, "--budget-ms", "600000")
            cold_states.append(reply_of(run["stdout"]).get("status"))
            return run
        entry["cli_cold"] = timed_cli(cold, kept(task, "cli_cold", check), runs=COLD_RUNS)
        entry["cli_cold"]["statuses"] = cold_states
        if not FAST:
            entry["cli_cold"]["peak_rss_kib_gnu_time"] = cuts_one_call_rss_kib(
                cfg, fresh(scratch) / "store", command, path, *args, "--budget-ms", "600000")
            # Default budget on a cold store: does one call answer, or say it is preparing?
            # (Timing-dependent by design, so the fast gate leaves it out.)
            first = cuts_one_call(cfg, fresh(scratch) / "store", command, path, *args)
            entry["cli_cold_default_budget"] = dict(strip(first), status=reply_of(first["stdout"]).get("status"))
        # Warm: the first run on this store prepares it and is not recorded.
        cuts_one_call(cfg, warm_store, command, path, *args, "--budget-ms", "600000")
        entry["cli_warm"] = timed_cli(lambda: cuts_one_call(cfg, warm_store, command, path, *args),
                                      kept(task, "cli_warm", check))
        if not FAST:
            entry["cli_warm"]["peak_rss_kib_gnu_time"] = cuts_one_call_rss_kib(cfg, warm_store, command, path, *args)
        if z and binary_id:
            entry["mcp_live"] = timed_live(lambda: z.call(tool, binary_id=binary_id, **tool_args),
                                           kept(task, "mcp_live", check))
        entry["one_call"] = bool(entry["cli_cold"]["answer_correct"])
        entry["answer_correct"] = {k: entry[k]["answer_correct"] for k in ("cli_cold", "cli_warm", "mcp_live") if k in entry}
        tasks[task]["cuts_one_call"] = entry
    for task in TASKS:
        tasks[task].setdefault("cuts_one_call", {"one_call": None, "skipped": "no target for this task in the common set"})
    if z:
        usage = z.close()
        result["cuts_one_call_server"] = usage
    return binary_id


# ------------------------------------------------------------ reference verdicts

def cuts_listing(task, reply):
    """What a cuts one-call reply lists for a task: (entries or sites, truncated)."""
    if task == "xrefs_to":
        return ({int(r["source"], 16) for r in reply.get("references", []) if r.get("source")},
                reply.get("next_offset") is not None)
    if task == "callers":
        entries = set()
        for caller in reply.get("callers", []):
            for function in (caller, caller.get("fragment_of") or {}):
                if function.get("address"):
                    entries.add(int(function["address"], 16))
        return entries, reply.get("next_offset") is not None
    entries, truncated = set(), reply.get("next_offset") is not None
    for row in reply.get("strings", []):
        truncated |= bool(row.get("references_truncated"))
        for function in row.get("functions", []):
            for each in (function, function.get("fragment_of") or {}):
                if each.get("address"):
                    entries.add(int(each["address"], 16))
    return entries, truncated


def borer_listing(task, text, borer_names):
    shown = re.search(r"showing (\d+) of (\d+)", text)
    truncated = bool(shown and int(shown.group(1)) < int(shown.group(2)))
    # `borer callgraph` ends with `%% ... cap 30, N callers not shown`: the answer says
    # it is cut short, as cuts's next_offset does.
    hidden = re.search(r"(\d+) (?:callers|callees) not shown", text)
    truncated |= bool(hidden and int(hidden.group(1)) > 0)
    if task == "xrefs_to":
        sites, _ = borer_xref_sites(text)
        return {int(s, 16) for s in sites}, truncated
    if task == "callers":
        entries = set()
        for label in borer_direct_callers(text):
            addresses = set(borer_names.get(label, ()))
            unnamed = re.fullmatch(r"sub_([0-9a-f]+)", label)
            if unnamed:
                addresses.add("0x" + unnamed.group(1))
            entries.update(int(a, 16) for a in addresses)
        return entries, truncated
    entries = {int(a, 16) for a in borer_string_functions(text)}
    # Functions Borer names on a row as running the same code are listed too.
    for listed in borer_same_code_labels(text):
        addresses, _ = resolve_label_list(listed, borer_names)
        entries.update(int(a, 16) for a in addresses)
    return entries, truncated


def produced(timing):
    """True when a timed route returned an answer at all (a CLI run that exited 0, or a
    live call without an error)."""
    if "ok_runs" in timing:
        return timing["ok_runs"] > 0
    return bool(timing.get("runs")) and not timing.get("error")


def verdict(task, ref, listed, truncated):
    if task == "xrefs_to":
        return reference.judge_sites(ref, listed, truncated)
    if task == "callers":
        return reference.judge_cover(ref, ref["call_sites"], listed, truncated)
    sites = sorted({site for site, _ in ref["string_sites"]})
    if not sites:
        return {"pass": bool(listed), "inconclusive": True,
                "basis": "the reference found no code reference to the string, so it cannot judge; "
                         "a non-empty answer passes for both tools"}
    return reference.judge_cover(ref, sites, listed, truncated)


def apply_reference(cfg, row, info, result, borer_text, replies):
    """Judge xrefs_to, callers and find_by_string of both tools against one reference."""
    tasks = result["tasks"]
    checks = result.setdefault("reference_checks", {})
    inventory_file = cfg.out / "raw" / "inventory" / f"{row['name']}.json.gz"
    borer_names = borer_name_addresses(
        read_json(inventory_file).get("borer") if inventory_file.exists() else None)
    listings = {}
    for task in REFERENCE_TASKS:
        for mode, reply in (replies.get(task) or {}).items():
            listings[(task, "cuts", mode)] = cuts_listing(task, reply)
        if task in borer_text:
            listings[(task, "borer", "cli")] = borer_listing(task, borer_text[task], borer_names)
    probe = {site for (task, _, _), (listed, _) in listings.items() if task == "xrefs_to" for site in listed}
    try:
        started = time.time()
        ref = reference.reference(row["path"], int(info["target"]["address"], 16),
                                  (info.get("string") or {}).get("text"), probe)
        result["reference"] = {k: v for k, v in ref.items() if k not in ("ownership", "probed", "string_sites")}
        result["reference"].update(
            seconds=round(time.time() - started, 2),
            call_sites=[hex(s) for s in ref["call_sites"][:256]],
            jump_sites=[hex(s) for s in ref["jump_sites"][:256]],
            string_sites=[[hex(a), hex(b)] for a, b in ref["string_sites"][:256]],
            rules=reference.__doc__.split("Rules, applied identically to both tools:")[1].strip())
    except Exception as error:  # the reference is optional: keep the legacy checks
        result["reference"] = {"error": f"{error!r}", "trace": traceback.format_exc()[-1200:]}
        return
    for task in REFERENCE_TASKS:
        per_task = checks.setdefault(task, {})
        zw = tasks[task].get("cuts_one_call") or {}
        for mode in MODES:
            if (task, "cuts", mode) in listings and isinstance(zw.get(mode), dict):
                judged = verdict(task, ref, *listings[(task, "cuts", mode)])
                per_task[f"cuts_{mode}"] = judged
                reply = replies[task][mode]
                zw[mode]["legacy_check"] = zw[mode].get("answer_correct")
                zw[mode]["answer_correct"] = bool(produced(zw[mode]) and answered(reply) and judged["pass"])
        if zw.get("cli_cold"):
            zw["one_call"] = bool(zw["cli_cold"]["answer_correct"])
            zw["answer_correct"] = {k: zw[k]["answer_correct"] for k in MODES if isinstance(zw.get(k), dict)}
            zw["judged_by"] = "gate reference"
        bo = tasks[task].get("borer") or {}
        if (task, "borer", "cli") in listings and bo.get("cli"):
            judged = verdict(task, ref, *listings[(task, "borer", "cli")])
            per_task["borer_cli"] = judged
            for mode in ("cli", "cli_cold", "mcp_live"):
                if isinstance(bo.get(mode), dict):
                    bo[mode]["legacy_check"] = bo[mode].get("answer_correct")
                    bo[mode]["answer_correct"] = bool(produced(bo[mode]) and judged["pass"])
            bo["one_call"] = bool(bo["cli"]["answer_correct"] or (bo.get("mcp_live") or {}).get("answer_correct"))
            bo["judged_by"] = "gate reference (the CLI answer's listing; the MCP answer is the same query)"


def main():
    cfg = Config()
    targets = read_json(cfg.out / "targets.json")
    commands = cuts_capabilities(cfg)
    one_call = supports_one_call(cfg)
    for row in cfg.binaries():
        name, path = row["name"], row["path"]
        work = cfg.work / name
        info = targets[name]
        target = info["target"]
        address = target["address"]
        sweep_file = cfg.out / "raw" / "m1-sweep" / f"{name}.cuts.json"
        sweep = read_json(sweep_file) if sweep_file.exists() else {}
        result = {"binary": name, "address": address, "load_average_1m": loadavg(),
                  "named_function": info.get("named_function"), "string": info.get("string"),
                  "inside_address": target.get("inside_address"),
                  "cuts_cli_commands": commands, "cuts_has_one_call_tools": one_call,
                  "peak_rss_note": RSS_NOTE,
                  "tasks": {t: {} for t in TASKS}}
        if FAST:
            result["fast_gate"] = {"runs_per_route": RUNS, "cold_runs": COLD_RUNS,
                                   "timings": "not measured: fast gate (one run per route; Borer's answers and "
                                              "timings come from the competitor-output cache)"}
        if not address:
            result["error"] = "no target function"
            write_json(cfg.out / "raw" / "m6-agent" / f"{name}.json", result)
            continue
        warm_file(path)
        tasks = result["tasks"]
        benv = cfg.borer_env(work / "borer-state")
        want = address[2:]
        named, string, inside = info.get("named_function"), info.get("string"), target["inside_address"]
        borer_text = {}

        # ------------------------------------------------------------ Borer
        b = None
        try:
            b = borer_cache.borer(cfg, "m6_agent", work / "borer-state", path)
        except McpError as error:
            result["borer_server_error"] = str(error)[:300]

        # Borer's CLI answers go through the competitor-output cache when COMPETITOR_CACHE
        # is set: recorded (Borer runs) in the full gate, reused in the fast gate.
        def bcli(env, *cli_args, state=borer_cache.STATE_INDEXED):
            return borer_cache.cli(cfg, "m6_agent", env, *cli_args, state=state)

        def borer_task(task, cli_args, mcp_tool, mcp_args, check):
            entry = {"one_call": True, "cli_command": "borer " + " ".join(cli_args),
                     "cli": timed_cli(lambda: bcli(benv, *cli_args), check)}
            # The whole answer, for comparison with cuts's.
            borer_text[task] = bcli(benv, *cli_args)["stdout"]
            entry["cli_cold"] = timed_cli(
                lambda: bcli(cfg.borer_env(fresh(work / "borer-cold-state")), *cli_args,
                             state=borer_cache.STATE_FRESH),
                check, runs=COLD_RUNS)
            if not FAST:
                entry["cli_cold"]["peak_rss_kib_gnu_time"] = gnu_time_peak_rss_kib(
                    cfg, [cfg.borer, *cli_args], env=cfg.borer_env(fresh(work / "borer-cold-state")))
                entry["cli"]["peak_rss_kib_gnu_time"] = gnu_time_peak_rss_kib(cfg, [cfg.borer, *cli_args], env=benv)
            if b:
                entry["mcp_tool"] = f"{mcp_tool} {json.dumps(mcp_args)}"
                entry["mcp_live"] = timed_live(lambda: b.call(mcp_tool, **mcp_args), check)
            entry["one_call"] = entry["cli"]["answer_correct"] or bool(entry.get("mcp_live", {}).get("answer_correct"))
            tasks[task]["borer"] = entry
            return entry

        if named:
            borer_task("find_function_by_name", ["functions", path, named["name"]], "functions",
                       {"filter": named["name"]}, lambda out: named["address"] in out)
        else:
            tasks["find_function_by_name"]["borer"] = {"one_call": None, "skipped": "no named function in the common set"}
        if string:
            # Borer groups functions that run the same code and then lists them by name only.
            inventory = read_json(cfg.out / "raw" / "inventory" / f"{name}.json.gz")
            string_owner = next((r["name"] for r in inventory["borer"] if r["address"] == string["function"]), None)
            result["string"] = dict(string, function_name=string_owner)
            borer_task("find_by_string", ["findstr", path, string["text"]], "find_function_by_string",
                       {"filter": string["text"]},
                       lambda out: string["function"] in out or bool(string_owner and string_owner in out))
        else:
            tasks["find_by_string"]["borer"] = {"one_call": None, "skipped": "no plain string found in the sample"}
        borer_task("find_by_address", ["addr", path, inside], "function", {"address": inside},
                   lambda out: want in out)
        borer_task("decompile", ["decompile", path, address], "decompile", {"address": address},
                   lambda out: borer_has_body(out.splitlines()))
        entry = borer_task("xrefs_to", ["xrefs", path, address], "xrefs", {"address": address},
                           lambda out: bool(re.search(r"# [1-9]\d* xrefs? to", out)))
        m = re.search(r"# (\d+) xrefs? to", entry["cli"]["answer_head"])
        result["borer_xref_count"] = int(m.group(1)) if m else None
        borer_task("callers", ["callgraph", path, address, "callers"], "callgraph",
                   {"address": address, "callers": True}, lambda out: 'n1["' in out)
        if b:
            b.close()

        # ------------------------------------------------------------ cuts, baseline routes
        absent = lambda why, workaround: {"one_call": False, "capability": "absent", "reason": why,
                                          "workaround": workaround}
        tasks["find_function_by_name"]["cuts"] = absent(
            "baseline route: no command took a function or symbol name against a binary without a prepared sweep (source-symbols covers Rust source snapshots only)",
            "PE only: page pe-exports and filter client-side (many calls); otherwise none")
        tasks["find_by_string"]["cuts"] = absent(
            "baseline route: string references need strings-build, a prepared and run sweep, and xref-build --include-data before strings-xrefs answers",
            "none in one call")
        tasks["find_by_address"]["cuts"] = absent(
            "baseline route: functions --containing needs a prepared and run sweep; analyze at an interior address starts a new graph there",
            "page every sweep row and every graph to test ranges client-side")
        # decompile: MCP preview was the only one-call route.
        z = None
        try:
            z = Cuts Anything(cfg, sweep.get("store") or fresh(work / "agent-store"))
            full_lines = None
            if sweep.get("binary_id"):
                lines, _meta = z.decompile(sweep["binary_id"], address)
                full_lines = len(lines)
            result["cuts_full_pseudocode_lines"] = full_lines
            state = {}

            def preview():
                reply = z.call("preview_native_function", path=name, address=address,
                               max_lines=128, max_instructions=1024)
                state["lines"] = len(reply.get("lines", []))
                state["status"] = reply.get("decompilation_status")
                return "\n".join(l["text"] for l in reply.get("lines", []))
            live = timed_live(preview, lambda out: bool(out.strip()))
            complete = full_lines is not None and state.get("lines", 0) >= full_lines
            tasks["decompile"]["cuts"] = {
                "one_call": bool(live["answer_correct"]) and complete,
                "one_call_truncated": bool(live["answer_correct"]) and not complete,
                "mcp_tool": f"preview_native_function {{path, address: {address}, max_lines: 128, max_instructions: 1024}}",
                "mcp_live": live, "preview_lines": state.get("lines"), "full_pseudocode_lines": full_lines,
                "status": state.get("status"),
                "cli_command": None,
                "cli_note": "baseline CLI route: analyze + decompile-id + read-decompilation (one more per 128 lines); see metric 2 for its latency",
            }
        except McpError as error:
            tasks["decompile"]["cuts"] = {"one_call": False, "error": str(error)[:300]}
        if z:
            z.close()
        # xrefs / callers: need a reference index built from a sweep.
        xref = {"one_call": False, "capability": "needs_setup",
                "reason": "baseline route: xref-to needs an index_id from xref-build, which needs a prepared and run sweep (import, sweep-prepare, sweep-run, xref-build)"}
        if sweep.get("sweep_id"):
            zenv = cfg.cuts_env()
            build = run_measured([cfg.cuts, "xref-build", sweep["binary_id"], sweep["sweep_id"],
                                  "--store", sweep["store"]], cpus=cfg.cpu, env=zenv,
                                 timeout=cfg.sweep_budget_s)
            xref["xref_build"] = strip(build)
            try:
                built = json.loads(build["stdout"])
            except ValueError:
                built = {}
            xref["index_status"] = built.get("status")
            xref["index_coverage"] = built.get("coverage")
            if built.get("index_id"):
                args = ["xref-to", sweep["binary_id"], built["index_id"], address, "--store",
                        sweep["store"], "--limit", "128"]
                state = {}

                def check(out):
                    reply = json.loads(out)
                    state["total"] = reply.get("total")
                    state["callers"] = sorted({hex(r["function_address"]) for r in reply["references"]
                                               if r.get("kind") == "call"})
                    return reply.get("total", 0) > 0
                cli = timed_cli(lambda: run_measured([cfg.cuts, *args], cpus=cfg.cpu, env=zenv,
                                                     timeout=cfg.call_timeout_s), check)
                xref.update(one_call_with_prebuilt_index=cli["answer_correct"],
                            cli_command="cuts " + " ".join(args[:1] + ["<binary-id>", "<index-id>", address]),
                            cli=cli, cuts_reference_total=state.get("total"),
                            cuts_call_source_functions=state.get("callers"),
                            borer_xref_count=result.get("borer_xref_count"))
        tasks["xrefs_to"]["cuts"] = xref
        tasks["callers"]["cuts"] = dict(xref, note="same xref-to call; rows with kind=call carry function_address")

        # ------------------------------------------------------------ cuts, one-call routes
        if one_call:
            cuts_one_call_rows(cfg, row, info, work, borer_text, result)
        else:
            for task in TASKS:
                tasks[task]["cuts_one_call"] = {"one_call": False, "capability": "absent",
                                                 "reason": "this build has no one-call commands"}
        apply_reference(cfg, row, info, result, borer_text, result.pop("_cuts_replies", {}))
        ms = lambda value: "%.1fms" % (1000 * value) if value else "-"
        for task in TASKS:
            zw, bo, zo = tasks[task].get("cuts", {}), tasks[task].get("borer", {}), tasks[task].get("cuts_one_call", {})
            print(f"m6 {name:28} {task:22} "
                  f"cuts(base) one_call={zw.get('one_call')!s:5} | "
                  f"cuts one_call={zo.get('one_call')!s:5} cold={ms((zo.get('cli_cold') or {}).get('median_wall_s'))} "
                  f"warm={ms((zo.get('cli_warm') or {}).get('median_wall_s'))} "
                  f"live={ms((zo.get('mcp_live') or {}).get('median_wall_s'))} "
                  f"correct={zo.get('answer_correct')} | "
                  f"borer cold={ms((bo.get('cli_cold') or {}).get('median_wall_s'))} "
                  f"cached={ms((bo.get('cli') or {}).get('median_wall_s'))} "
                  f"live={ms((bo.get('mcp_live') or {}).get('median_wall_s'))}", flush=True)
        write_json(cfg.out / "raw" / "m6-agent" / f"{name}.json", result)


if __name__ == "__main__":
    main()
