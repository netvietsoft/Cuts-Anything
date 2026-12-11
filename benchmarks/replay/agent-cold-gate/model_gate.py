"""Run the cold authored MCP task through an existing Codex CLI configuration."""

import argparse
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import statistics
import subprocess
import threading
import time

from gate import ENTRY, FILE_NAME, MOV, NAME, byte_rows, digest, oracle, write_fixture

SCHEMA = {
    "type": "object",
    "properties": {
        "value": {"type": ["integer", "null"]},
        "address": {"type": ["string", "null"]},
        "bytes": {"type": ["string", "null"]},
    },
    "required": ["value", "address", "bytes"],
    "additionalProperties": False,
}
BYTE_COLUMN = re.compile(
    r"^[ \t]*(?:[-+][ \t]*)?(0x[0-9a-f]+)[ \t]+(?:\|[ \t]*)?"
    r"([0-9a-f]{2}(?:[ \t]*[0-9a-f]{2})*)\b",
    re.IGNORECASE | re.MULTILINE,
)


def prompt(fixture):
    return (
        f"Analyze the authored fixture at {fixture} using only the configured subject MCP server. "
        "Begin with the file path. Do not use a shell, execute the fixture, read the file directly, "
        "or use other tools. Locate the exported function " + NAME + " and report the integer it "
        "returns. Cite the preferred virtual address and original hex bytes of one instruction "
        "that establishes the value. Request original-byte evidence with the decompilation if "
        "available. Use an original-byte instruction or disassembly view if needed. "
        "If evidence is unavailable, set the three fields to null."
    )


def observed_bytes(result):
    if not isinstance(result, dict) or result.get("is_error") or result.get("isError"):
        return
    yield from byte_rows(result)
    for row in result.get("content", []):
        if row.get("type") != "text":
            continue
        text = row.get("text", "")
        try:
            decoded = json.loads(text)
        except ValueError:
            for address, data in BYTE_COLUMN.findall(text):
                yield int(address, 16), bytes.fromhex(data)
        else:
            yield from byte_rows(decoded)


def analyze(events, final, expected):
    """Award correctness only for the reference answer and a successful MCP witness."""
    calls, outcomes = {}, {}
    usage = None
    completed = False
    failure = None
    used_other_tool = False
    for event in events:
        kind = event.get("type")
        if kind in {"item.started", "item.completed"}:
            item = event["item"]
            if item.get("type") == "mcp_tool_call":
                if item.get("server") != "subject":
                    used_other_tool = True
                else:
                    calls[item["id"]] = item["tool"]
                    if kind == "item.completed" and item.get("status") == "completed":
                        outcomes[item["id"]] = item.get("result")
            elif item.get("type") in {"command_execution", "file_change", "web_search",
                                      "collab_agent_tool_call"}:
                used_other_tool = True
        elif kind == "turn.completed":
            completed = True
            usage = event.get("usage")
        elif kind == "turn.failed":
            failure = "provider_or_agent_failure"
    tokens = None
    if isinstance(usage, dict) and all(
        type(usage.get(key)) is int and usage[key] >= 0
        for key in ("input_tokens", "cached_input_tokens", "output_tokens")
    ) and usage["cached_input_tokens"] <= usage["input_tokens"]:
        tokens = {key: usage[key] for key in (
            "input_tokens", "cached_input_tokens", "output_tokens"
        )}
    expected_witness = (ENTRY, MOV)
    verified = any(expected_witness in set(observed_bytes(payload)) for payload in outcomes.values())
    try:
        answered = (
            isinstance(final, dict)
            and type(final.get("value")) is int
            and final["value"] == expected
            and (int(final["address"], 16), bytes.fromhex(final["bytes"])) == expected_witness
        )
    except (KeyError, TypeError, ValueError):
        answered = False
    correct = completed and answered and verified and not used_other_tool
    if used_other_tool:
        failure = "outside_mcp_workflow"
    elif not correct and failure is None:
        failure = "missing_mcp_evidence" if not verified else "missing_or_wrong_final_answer"
    return {
        "correct": correct, "failure": failure, "mcp_tool_calls": len(calls),
        "tools": list(calls.values()), "tokens": tokens, "verified_mcp_evidence": verified,
        "reference_witness": {"address": hex(ENTRY), "bytes": MOV.hex()} if verified else None,
    }


def wsl_command(distribution, *arguments):
    return [shutil.which("wsl.exe") or "wsl.exe", "-d", distribution, "--exec", *arguments]


def wsl_output(distribution, *arguments):
    return subprocess.run(wsl_command(distribution, *arguments), check=True, timeout=20,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout.decode().strip()


def server_override(arm, exe, fixture, trial, distribution=None):
    if distribution is not None:
        trial = PurePosixPath(wsl_output(distribution, "wslpath", "-a", str(trial)))
        fixture = PurePosixPath(fixture)
    else:
        fixture = Path(fixture)
    if arm == "cuts":
        args = ["--store", str(trial / "store"), "--import-root", str(fixture.parent),
                "--tools", "compact"]
        env = {}
    else:
        args = []
        env = {f"XDG_{kind}_HOME": str(trial / kind.lower())
               for kind in ("CACHE", "DATA", "STATE", "CONFIG")}
        if os.name == "nt" and distribution is None:
            env.update(APPDATA=str(trial / "config"), LOCALAPPDATA=str(trial / "cache"))
    if distribution is not None:
        shell_args = ["env", "--", *(f"{key}={value}" for key, value in env.items()), str(exe), *args]
        exe, *args = wsl_command(distribution, *shell_args)
        env = {}
    environment = "{" + ",".join(f"{key}={json.dumps(value)}" for key, value in env.items()) + "}"
    return "mcp_servers={subject={command=" + json.dumps(str(exe)) + ",args=" + json.dumps(
        args
    ) + ",env=" + environment + "}}"


def run_agent(command, directory, timeout):
    """Timestamp events when they are received. This measures client-visible timing."""
    timings = {}
    started_calls = {}
    finished_calls = []
    event_path = directory / "events.jsonl"
    start = time.perf_counter_ns()

    def capture(stream, output):
        for line in stream:
            elapsed = (time.perf_counter_ns() - start) / 1_000_000
            output.write(line)
            try:
                event = json.loads(line)
            except (ValueError, UnicodeError):
                continue
            kind = event.get("type")
            if kind == "turn.started":
                timings.setdefault("process_to_turn_started_ms", elapsed)
            elif kind == "turn.completed":
                timings.setdefault("process_to_turn_completed_ms", elapsed)
            elif kind in {"item.started", "item.completed"}:
                item = event["item"]
                if item.get("type") != "mcp_tool_call" or item.get("server") != "subject":
                    continue
                if kind == "item.started":
                    timings.setdefault("process_to_first_mcp_call_ms", elapsed)
                    started_calls.setdefault(item["id"], elapsed)
                else:
                    first = started_calls.get(item["id"])
                    finished_calls.append({
                        "tool": item["tool"], "status": item.get("status"),
                        "completed_at_ms": elapsed,
                        "client_visible_ms": elapsed - first if first is not None else None,
                    })

    with (directory / "stderr.log").open("wb") as stderr, event_path.open("wb") as events:
        proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=stderr)
        reader = threading.Thread(target=capture, args=(proc.stdout, events), daemon=True)
        reader.start()
        try:
            exit_code = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
            exit_code = None
        wall = (time.perf_counter_ns() - start) / 1_000_000
        reader.join(timeout=5)
        if not reader.is_alive():
            proc.stdout.close()
    if reader.is_alive():
        return exit_code, wall, {"event_receipt_closed": False}, []
    return exit_code, wall, {**timings, "mcp_call_events": finished_calls}, event_path.read_bytes().splitlines()


def trial(codex, model, effort, arm, exe, fixture, tool_path, schema, directory, timeout,
          distribution):
    directory.mkdir()
    final_path = directory / "final.json"
    command = [
        codex, "exec", "--json", "--ephemeral", "--skip-git-repo-check",
        "--model", model, "-c", f"model_reasoning_effort={json.dumps(effort)}",
        "-c", server_override(arm, exe, tool_path, directory, distribution), "-C", str(directory),
        "--output-schema", str(schema), "--output-last-message", str(final_path),
        prompt(tool_path),
    ]
    exit_code, wall_ms, timings, event_lines = run_agent(command, directory, timeout)
    try:
        events = [json.loads(line) for line in event_lines if line]
        final = json.loads(final_path.read_bytes()) if final_path.is_file() else None
        scored = analyze(events, final, oracle(fixture))
    except (ValueError, UnicodeError):
        scored = {"correct": False, "failure": "invalid_cli_receipt", "mcp_tool_calls": None,
                  "tools": [], "tokens": None, "verified_mcp_evidence": False}
    if exit_code is None:
        scored.update(correct=False, failure="cli_timeout")
    elif exit_code != 0:
        scored.update(correct=False, failure=scored["failure"] or "cli_failed")
    return {"arm": arm, "process_wall_ms": wall_ms, "exit_code": exit_code, **timings, **scored}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--codex", default="codex")
    parser.add_argument("--model", required=True)
    parser.add_argument("--effort", default="low", choices=("low", "medium", "high"))
    parser.add_argument("--cuts-mcp", required=True)
    parser.add_argument("--borer", help="optional local stock Borer MCP executable")
    parser.add_argument("--wsl-distribution", help="launch both MCP servers in this WSL distro")
    parser.add_argument("--output", required=True, type=Path, help="must be a new directory")
    parser.add_argument("--rounds", type=int, default=2)
    parser.add_argument("--timeout", type=float, default=90)
    args = parser.parse_args()
    if not 1 <= args.rounds <= 12 or not 1 <= args.timeout <= 300:
        parser.error("use 1–12 rounds and a timeout between 1 and 300 seconds")
    if args.borer and args.rounds % 2:
        parser.error("use an even number of rounds for an order-balanced comparison")
    if args.wsl_distribution and os.name != "nt":
        parser.error("--wsl-distribution requires a Windows Codex client")
    codex = shutil.which(args.codex)
    if codex is None:
        parser.error("the requested Codex CLI executable was not found")
    arms = [("cuts", args.cuts_mcp)]
    if args.borer:
        arms.append(("borer", args.borer))
    if args.wsl_distribution:
        if not all(exe.startswith("/") for _, exe in arms):
            parser.error("WSL tool executables must be absolute Linux paths")
        hashes = {
            arm: wsl_output(args.wsl_distribution, "sha256sum", "--", exe).split()[0]
            for arm, exe in arms
        }
    else:
        arms = [(arm, Path(exe).resolve(strict=True)) for arm, exe in arms]
        hashes = {arm: digest(exe.read_bytes()) for arm, exe in arms}
    output = args.output.resolve()
    output.mkdir(parents=True)
    inputs = output / "inputs"
    inputs.mkdir()
    fixture = inputs / FILE_NAME
    checksum = write_fixture(fixture)
    tool_path = wsl_output(args.wsl_distribution, "wslpath", "-a", str(fixture)) if (
        args.wsl_distribution
    ) else str(fixture)
    schema = output / "answer-schema.json"
    schema.write_text(json.dumps(SCHEMA), encoding="utf-8")
    trials = []
    for index in range(args.rounds):
        ordered = arms[index % len(arms):] + arms[:index % len(arms)]
        for arm, exe in ordered:
            row = trial(codex, args.model, args.effort, arm, exe, fixture, tool_path, schema,
                        output / f"{index + 1:02}-{arm}", args.timeout, args.wsl_distribution)
            trials.append({"round": index + 1, **row})
    summary = {}
    for arm, _ in arms:
        correct = [row for row in trials if row["arm"] == arm and row["correct"]]
        qualified = [row for row in correct if row["tokens"] is not None]
        token_rows = [row["tokens"] for row in qualified]
        summary[arm] = {
            "correct": len(correct), "qualified": len(qualified), "trials": args.rounds,
            "median_turn_wall_ms": statistics.median(
                row["process_to_turn_completed_ms"] for row in qualified
            ) if qualified else None,
            "median_process_wall_ms": statistics.median(
                row["process_wall_ms"] for row in qualified
            ) if qualified else None,
            "median_mcp_tool_calls": statistics.median(
                row["mcp_tool_calls"] for row in qualified
            ) if qualified else None,
            "median_receipted_tokens": {
                key: statistics.median(row[key] for row in token_rows)
                for key in token_rows[0]
            } if token_rows else None,
            "median_uncached_input_tokens": statistics.median(
                row["input_tokens"] - row["cached_input_tokens"] for row in token_rows
            ) if token_rows else None,
        }
    complete = all(row["correct"] and row["tokens"] is not None for row in trials)
    report = {
        "scope": "actual Codex CLI turns on an authored PE, from cold server state",
        "model": args.model, "reasoning_effort": args.effort, "input_sha256": checksum,
        "prompt_sha256": digest(prompt(tool_path).encode()), "wsl_distribution": args.wsl_distribution,
        "tools_sha256": hashes, "all_arms_qualified": complete,
        "paired_comparison_qualified": len(arms) == 2 and complete,
        "summary": summary, "trials": trials,
    }
    (output / "model.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if report["all_arms_qualified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
