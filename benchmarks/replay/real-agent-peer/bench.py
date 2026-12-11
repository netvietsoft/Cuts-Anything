"""Run matched Codex CLI turns against native WSL MCP peers on public libraries."""

import argparse
from base64 import b64decode
from binascii import Error as Base64Error
import ctypes
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
from statistics import median
import struct
import subprocess
import sys
from time import perf_counter_ns

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "agent-cold-gate"))
from gate import Client
from model_gate import observed_bytes, run_agent, wsl_command, wsl_output

TASKS = {
    "zlib": {
        "source": "/usr/lib/x86_64-linux-gnu/libz.so.1.3",
        "sha256": "f61677c7bdb7c2aa2a243ea781bfd16afcb361cede7b4ef76127a9d8eb9a5242",
        "symbol": "compressBound",
        "entry": 0x112D0,
        "inputs": [0, 4096, 16384, 33554432],
        "fields": {
            "right_shifts": {"type": "array", "items": {"type": "integer"}},
            "additive_constant": {"type": "integer"},
        },
        "behavior": {"right_shifts": [12, 14, 25], "additive_constant": 13},
        "witnesses": {"first_logical_shift": 0x112DA, "additive_constant": 0x112E2},
        "question": (
            "Give the ascending list of right-shift counts contributing to the result, "
            "and the fixed additive constant. Cite the first logical right-shift instruction "
            "and the instruction that first adds the fixed constant."
        ),
    },
    "lz4": {
        "source": "/usr/lib/x86_64-linux-gnu/liblz4.so.1.9.4",
        "sha256": "40bffd0a098387368b16b992abd5f7cf43c0fa2f05cabe5a6d483719554adfda",
        "symbol": "LZ4_compressBound",
        "entry": 0x4840,
        "inputs": [-1, 0, 254, 255, 256, 2113929217],
        "fields": {
            "max_accepted_input": {"type": "integer"},
            "additive_constant": {"type": "integer"},
        },
        "behavior": {"max_accepted_input": 2113929216, "additive_constant": 16},
        "witnesses": {"limit_check": 0x4846, "limit_branch": 0x484C, "additive_constant": 0x4868},
        "question": (
            "Give the largest accepted nonnegative input and the fixed additive constant "
            "on the accepted path. Cite the limit comparison, its conditional branch, "
            "and the instruction that adds the fixed constant."
        ),
    },
}
MCP_PROTOCOL = "2025-11-25"


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def strict_object(properties):
    return {"type": "object", "properties": properties, "required": list(properties),
            "additionalProperties": False}


def schema(task):
    citation = strict_object({"address": {"type": "string"}, "bytes": {"type": "string"}})
    return strict_object(task["fields"] | {
        "returns": {"type": "array", "items": {"type": "integer"}},
        "citations": strict_object({name: citation for name in task["witnesses"]}),
    })


def prompt(task, path):
    return (
        f"Use only the configured subject MCP server to analyze the public binary at {path}. "
        f"The target is its exported function {task['symbol']}, preferred virtual address "
        f"{task['entry']:#x}. Begin from the file path. Do not use a shell, execute the binary, "
        "read the file directly, or use other tools. Base the answers on successful MCP "
        f"responses. {task['question']} Give original instruction bytes and preferred virtual "
        f"address for each named citation, and return values for inputs {task['inputs']} in "
        "that order. If available, request pseudocode and original bytes in the same analysis "
        "call. Use a separate byte-bearing instruction view when needed."
    )


def file_witnesses(task, path, original):
    if original[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", original, 18)[0] != 62:
        raise ValueError("expected a little-endian x86-64 ELF")
    phoff, = struct.unpack_from("<Q", original, 32)
    phentsize, phnum = struct.unpack_from("<HH", original, 54)
    segments = [struct.unpack_from("<IIQQQQQQ", original, phoff + i * phentsize)
                for i in range(phnum)]
    listing = subprocess.check_output(
        ["objdump", "-d", "-w", "--disassemble=" + task["symbol"], path], text=True,
    )
    match = re.search(r"(?m)^([0-9a-f]+) <" + re.escape(task["symbol"]) + r"(?:@@[^>]+)?>:$", listing)
    if match is None or int(match[1], 16) != task["entry"]:
        raise ValueError("the pinned export entry does not match the original")
    rows = {int(addr, 16): bytes.fromhex(encoded) for addr, encoded in re.findall(
        r"(?m)^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}[ \t]+)+)", listing
    )}
    result = {}
    for name, address in task["witnesses"].items():
        encoded = rows[address]
        offsets = [offset + address - va for kind, flags, offset, va, _, size, _, _ in segments
                   if kind == 1 and flags & 1 and va <= address and address + len(encoded) <= va + size]
        if len(offsets) != 1 or original[offsets[0]:offsets[0] + len(encoded)] != encoded:
            raise ValueError(f"cannot map {name} to one original executable PT_LOAD")
        result[name] = {"address": f"{address:#x}", "bytes": encoded.hex()}
    return result


def build_oracle(task, path):
    original = path.read_bytes()
    if sha256(original).hexdigest() != task["sha256"]:
        raise ValueError("public library SHA-256 does not match the pinned benchmark")
    citations = file_witnesses(task, path, original)
    library = ctypes.CDLL(str(path))
    export = getattr(library, task["symbol"])
    behavior = task["behavior"]
    if task["symbol"] == "compressBound":
        export.argtypes = [ctypes.c_ulong]
        export.restype = ctypes.c_ulong
        shifts = behavior["right_shifts"]
        probes = [n for scale in shifts for n in ((1 << scale) - 1, 1 << scale, (1 << scale) + 1)]

        def expected(n):
            return n + sum(n >> s for s in shifts) + behavior["additive_constant"]
    else:
        export.argtypes = [ctypes.c_int]
        export.restype = ctypes.c_int
        maximum = behavior["max_accepted_input"]
        probes = [-2147483648, -2, 510, 1000001, maximum - 1, maximum, maximum + 1, 2147483647]

        def expected(n):
            return n + n // 255 + behavior["additive_constant"] if 0 <= n <= maximum else 0
    for n in [*task["inputs"], *probes]:
        if export(n) != expected(n):
            raise ValueError(f"executed public-library oracle disagreed at input {n}")
    return behavior | {"returns": [export(n) for n in task["inputs"]], "citations": citations}


def witness_set(rows):
    return {(int(row["address"], 16), bytes.fromhex(row["bytes"])) for row in rows.values()}


def reply_body(reply):
    return reply.get("structuredContent") or json.loads(reply["content"][0]["text"])


def byte_witnesses(reply):
    yield from observed_bytes(reply)
    if not isinstance(reply, dict) or reply.get("isError") or reply.get("is_error"):
        return
    try:
        body = reply_body(reply)
    except (AttributeError, IndexError, KeyError, TypeError, ValueError):
        return
    windows = [body] if isinstance(body, dict) else []
    while windows:
        window = windows.pop()
        for row in window.get("observed", []):
            try:
                va = row["address"]
                encoded = b64decode(row["data_base64"], validate=True)
                if len(encoded) == row["size"]:
                    yield (int(va, 16) if isinstance(va, str) else va, encoded)
            except (Base64Error, KeyError, TypeError, ValueError):
                continue
        for name in ("previews",):
            windows.extend(child for child in window.get(name, []) if isinstance(child, dict))


def analyze(events, final, expected):
    calls, replies = {}, {}
    complete, outside, usage = False, False, None
    for event in events:
        kind = event.get("type")
        if kind in {"item.started", "item.completed"}:
            item = event["item"]
            if item.get("type") == "mcp_tool_call":
                if item.get("server") != "subject":
                    outside = True
                    continue
                calls[item["id"]] = item["tool"]
                if kind == "item.completed" and item.get("status") == "completed":
                    replies[item["id"]] = item.get("result")
            elif item.get("type") in {"command_execution", "file_change", "web_search",
                                      "collab_agent_tool_call", "dynamic_tool_call"}:
                outside = True
        elif kind == "turn.completed":
            complete, usage = True, event.get("usage")
    tokens = None
    names = ("input_tokens", "cached_input_tokens", "output_tokens")
    if isinstance(usage, dict) and all(type(usage.get(key)) is int and usage[key] >= 0 for key in names):
        if usage["cached_input_tokens"] <= usage["input_tokens"]:
            tokens = {key: usage[key] for key in names}
    required = witness_set(expected["citations"])
    observed = {witness for reply in replies.values() for witness in byte_witnesses(reply)}
    observed_all = required <= observed
    try:
        final_citations = final["citations"]
        semantic = {k: v for k, v in expected.items() if k != "citations"}
        submitted = {k: v for k, v in final.items() if k != "citations"}
        # JSON booleans must never qualify as integer answers.
        answered = json.dumps(semantic, sort_keys=True) == json.dumps(submitted, sort_keys=True)
        cited = final_citations.keys() == expected["citations"].keys() and all(
            witness_set({role: row}) == witness_set({role: expected["citations"][role]})
            for role, row in final_citations.items()
        )
    except (AttributeError, KeyError, TypeError, ValueError):
        answered = cited = False

    correct = complete and answered and cited and observed_all and not outside
    failed = ("outside_mcp_workflow" if outside else
              "turn_incomplete" if not complete else
              "wrong_behavior_or_citations" if not (answered and cited) else
              "missing_mcp_evidence" if not observed_all else
              "missing_usage" if tokens is None else None)
    return {"correct": correct, "failure": failed, "verified_mcp_evidence": observed_all,
            "mcp_tool_calls": len(calls), "tools": list(calls.values()), "tokens": tokens}


def server_args(args, arm, executable, fixture, state):
    env = [f"XDG_{var}_HOME={state}/{var.lower()}" for var in ("CACHE", "DATA", "STATE", "CONFIG")]
    if arm == "borer":
        env.append("BORER_NO_UPDATE_CHECK=1")
        options = []
    else:
        options = ["--store", state + "/store", "--import-root", fixture.rsplit("/", 1)[0],
                   "--tools", args.cuts_tools]
    return wsl_command(args.wsl_distribution, "env", "--", *env, executable, *options)


def preflight(args, command, arm, task, fixture, expected, directory):
    directory.mkdir()
    receipts = []
    with (directory / "stderr.log").open("wb") as log:
        client = Client(command, log)
        try:
            client.request("initialize", protocolVersion=MCP_PROTOCOL, capabilities={},
                           clientInfo={"name": "real-agent-peer-preflight", "version": "1"})
            client.request("notifications/initialized")
            listing, listing_bytes = client.request("tools/list")

            def call(name, **arguments):
                start = perf_counter_ns()
                result, size = client.request("tools/call", name=name, arguments=arguments)
                receipts.append({"name": name, "result": result, "wire_bytes": size,
                                 "rpc_ms": (perf_counter_ns() - start) / 1e6})

            address = f"{task['entry']:#x}"
            if arm == "cuts":
                tool = next(tool for tool in listing["tools"] if tool["name"] == "decompile")
                arguments = {"path": fixture, "address": address, "assume_entry": True,
                             "compact_evidence": True}
                if "instruction_limit" in tool["inputSchema"].get("properties", {}):
                    arguments["instruction_limit"] = 16
                call("decompile", **arguments)
                already = set(byte_witnesses(receipts[-1]["result"]))
                # Read the complete small body if the compact answer elides an instruction.
                if not witness_set(expected["citations"]) <= already:
                    body = reply_body(receipts[-1]["result"])
                    if body.get("binary_id"):
                        call("instructions_at", binary_id=body["binary_id"], address=address, count=16)
            else:
                call("load_binary", path=fixture)
                call("decompile", address=address)
                call("disassemble_function", address=address, bytes=True)
        finally:
            client.close()
    write_json(directory / "receipts.json", receipts)
    expected_bytes = witness_set(expected["citations"])
    observed = {pair for receipt in receipts for pair in byte_witnesses(receipt["result"])}
    decompiled = next(row["result"] for row in receipts if row["name"] == "decompile")
    if arm == "cuts":
        body = reply_body(decompiled)
        has_code = body.get("status") == "complete" and body.get("complete_text") is True
    else:
        body = decompiled["content"][0]["text"]
        has_code = f"{task['symbol']} @ {task['entry']:#x}" in body and "return" in body
    core = {"ok": expected_bytes <= observed and has_code and
            not any(receipt["result"].get("isError") for receipt in receipts),
            "mcp_tool_calls": len(receipts), "wire_bytes": sum(r["wire_bytes"] for r in receipts),
            "native_call_ms": sum(r["rpc_ms"] for r in receipts),
            "pseudocode_witnesses": len(expected_bytes & set(byte_witnesses(decompiled))),
            "mcp_tool_count": len(listing["tools"]), "catalog_wire_bytes": listing_bytes,
            "catalog_sha256": sha256(json.dumps(listing, sort_keys=True).encode()).hexdigest()}
    return core


def trial(args, codex, command, window, expected, arm, directory):
    directory.mkdir()
    final_path = directory / "final.json"
    override = "mcp_servers={subject={command=" + json.dumps(command[0]) + ",args=" + json.dumps(
        command[1:]) + "}}"
    argv = [
        codex, "exec", "--json", "--ephemeral", "--skip-git-repo-check",
        "--model", args.model, "-c", f"model_reasoning_effort={json.dumps(args.effort)}",
        "-c", override, "-C", str(directory), "--output-schema", str(window["schema"]),
        "--output-last-message", str(final_path), window["prompt"],
    ]
    exit_code, wall_ms, timings, lines = run_agent(argv, directory, args.timeout)
    try:
        events = [json.loads(line) for line in lines if line]
        final = json.loads(final_path.read_bytes()) if final_path.is_file() else None
        score = analyze(events, final, expected)
    except (ValueError, UnicodeError, KeyError, TypeError):
        score = {"correct": False, "failure": "invalid_cli_receipt", "tokens": None}
    if exit_code != 0:
        score.update(correct=False, failure="cli_timeout" if exit_code is None else "cli_failed")
    return {"arm": arm, "process_wall_ms": wall_ms, "exit_code": exit_code, **timings, **score}


def summarize(rows, pairs):
    by_arm = {a: [r for r in rows if r["arm"] == a] for a in ("cuts", "borer")}
    summary = {}
    for arm, trials in by_arm.items():
        qualified = [r for r in trials if r["correct"] and r["tokens"] is not None
                     and r.get("process_to_turn_completed_ms") is not None]
        summary[arm] = {"qualified": len(qualified), "trials": pairs}
        if qualified:
            receipt = summary[arm]
            for key in ("process_to_turn_completed_ms", "process_wall_ms", "mcp_tool_calls"):
                receipt["median_" + key] = median(row[key] for row in qualified)
            receipt["median_tokens"] = {key: median(row["tokens"][key] for row in qualified)
                                        for key in qualified[0]["tokens"]}
            receipt["median_uncached_input_tokens"] = median(
                row["tokens"]["input_tokens"] - row["tokens"]["cached_input_tokens"]
                for row in qualified
            )
            def first_tool_ms(row):
                return row.get("process_to_first_mcp_call_ms")

            def last_tool_to_answer_ms(row):
                calls = row.get("mcp_call_events", [])
                if not calls:
                    return None
                return row["process_to_turn_completed_ms"] - max(call["completed_at_ms"] for call in calls)

            for key, derive in (("process_to_first_mcp_call_ms", first_tool_ms),
                                ("last_mcp_call_to_turn_completed_ms", last_tool_to_answer_ms)):
                values = [value for row in qualified if (value := derive(row)) is not None]
                receipt["median_" + key] = median(values) if values else None
    summary["qualifies"] = all(summary[a]["qualified"] == pairs for a in by_arm)
    if summary["qualifies"]:
        delta = [b["process_to_turn_completed_ms"] - z["process_to_turn_completed_ms"]
                 for z, b in zip(by_arm["cuts"], by_arm["borer"], strict=True)]
        summary["cuts_wins"] = sum(value > 0 for value in delta)
        summary["median_paired_advantage_ms"] = median(delta)
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--oracle-task", choices=TASKS, help=argparse.SUPPRESS)
    parser.add_argument("--oracle-path", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--task", choices=TASKS, action="append")
    parser.add_argument("--wsl-distribution", default="Ubuntu-24.04")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--cuts-mcp")
    parser.add_argument("--cuts-tools", default="compact")
    parser.add_argument("--borer")
    parser.add_argument("--codex", default="codex")
    parser.add_argument("--model")
    parser.add_argument("--effort", default="low", choices=("low", "medium", "high"))
    parser.add_argument("--pairs", type=int, default=2)
    parser.add_argument("--timeout", type=float, default=90)
    parser.add_argument("--live", action="store_true", help="enable actual provider turns after local preflight")
    args = parser.parse_args()
    if args.oracle_task:
        print(json.dumps(build_oracle(TASKS[args.oracle_task], args.oracle_path)))
        return 0
    if os.name != "nt" or not args.output or not args.cuts_mcp or not args.borer:
        parser.error("run from Windows with --output, --cuts-mcp and --borer")
    executables = {"cuts": args.cuts_mcp, "borer": args.borer}
    if not all(exe.startswith("/") for exe in executables.values()):
        parser.error("MCP executables need absolute WSL paths")
    if args.pairs not in (2, 4, 6, 8, 10, 12) or not 1 <= args.timeout <= 180:
        parser.error("use an even number of pairs from 2 through 12 and a timeout of 1 through 180 seconds")
    codex = shutil.which(args.codex) if args.live else None
    if args.live and (not codex or not args.model):
        parser.error("--live requires a Codex CLI executable and --model")
    tasks = list(dict.fromkeys(args.task or TASKS.keys()))
    output = args.output.resolve()
    output.mkdir(parents=True)
    wsl = lambda *params: wsl_output(args.wsl_distribution, *params)
    scratch = wsl("mktemp", "-d", "/tmp/cuts-real-agent.XXXXXX")
    storage = wsl("findmnt", "-n", "-o", "FSTYPE", "--target", scratch)
    if storage != "ext4":
        raise ValueError(f"expected ext4 benchmark state, got {storage}")
    script = wsl("wslpath", "-a", str(Path(__file__).resolve()))
    config = {
        "model": args.model, "reasoning_effort": args.effort, "pairs": args.pairs,
        "cuts_tools": args.cuts_tools, "wsl_distribution": args.wsl_distribution,
        "wsl_state": scratch, "wsl_storage": storage, "wsl_kernel": wsl("uname", "-r"),
        "tools_sha256": {a: wsl("sha256sum", "--", exe).split()[0] for a, exe in executables.items()},
        "codex_version": subprocess.check_output([codex, "--version"], text=True).strip() if codex else None,
        "primary_clock": "client-launch-to-turn.completed",
        "tasks": {},
    }
    windows = {}
    for task_name in tasks:
        task = TASKS[task_name]
        dest = output / task_name
        dest.mkdir()
        wsl_dir = scratch + "/" + task_name
        wsl("mkdir", "-p", wsl_dir + "/input")
        fixture = wsl_dir + "/input/" + Path(task["source"]).name
        wsl("cp", "--", task["source"], fixture)
        expected = json.loads(wsl("python3", "-B", script, "--oracle-task", task_name,
                                  "--oracle-path", fixture))
        write_json(dest / "oracle.json", expected)
        schema_path = dest / "answer-schema.json"
        write_json(schema_path, schema(task))
        instructions = prompt(task, fixture)
        (dest / "prompt.txt").write_text(instructions + "\n", encoding="utf-8")
        config["tasks"][task_name] = {
            "input_sha256": task["sha256"],
            "prompt_sha256": sha256(instructions.encode()).hexdigest(),
            "schema_sha256": sha256(schema_path.read_bytes()).hexdigest(),
            "fixture": fixture,
            "preflight": {arm: preflight(
                args, server_args(args, arm, exe, fixture, wsl_dir + "/preflight-" + arm),
                arm, task, fixture, expected, dest / ("preflight-" + arm),
            ) for arm, exe in executables.items()},
        }
        windows[task_name] = {"schema": schema_path, "prompt": instructions, "expected": expected,
                              "fixture": fixture, "wsl_dir": wsl_dir, "directory": dest}
    write_json(output / "config.json", config)
    good = all(row["ok"] for task in config["tasks"].values() for row in task["preflight"].values())
    print(json.dumps(config, indent=2), flush=True)
    if not args.live or not good:
        return 0 if good else 1
    rows = {name: [] for name in tasks}
    for sequence in range(args.pairs):
        for index, name in enumerate(tasks):
            window = windows[name]
            order = ("cuts", "borer") if (sequence + index) % 2 == 0 else ("borer", "cuts")
            for arm in order:
                tag = f"{sequence + 1:02}-{arm}"
                command = server_args(args, arm, executables[arm], window["fixture"],
                                      window["wsl_dir"] + "/" + tag)
                row = trial(args, codex, command, window, window["expected"], arm, window["directory"] / tag)
                rows[name].append({"pair": sequence + 1, **row})
                write_json(output / "trials.json", rows)
    summaries = {name: summarize(values, args.pairs) for name, values in rows.items()}
    write_json(output / "results.json", {"summary": summaries, "trials": rows})
    print(json.dumps(summaries, indent=2))
    return 0 if all(s["qualifies"] for s in summaries.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
