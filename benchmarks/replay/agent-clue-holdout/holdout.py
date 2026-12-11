"""Cold file-to-cited-answer holdout tasks for stock MCP peers.

Runs one task from tasks.py with the shared trial, resource, scoring and
summary machinery of trial.py, imported unchanged. See README.md
for the three differences (catalog-only preflight, incremental results,
early launch checks).
"""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import trial as base  # noqa: E402
from tasks import TASKS, answer_schema  # noqa: E402

# base.score_turn names two hexadecimal fields of its original task. The adapter supplies
# them as equal constants on both sides so every other rule runs unchanged.
BASE_HEX_FIELDS = ("helper_address", "failure_payload_value")


def write_json(path, value):
    """Replace path in one step so an interrupted run never leaves half a file."""
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, default=str) + "\n", encoding="utf-8")
    os.replace(temporary, path)


def score_turn(events, final, oracle, exit_code, resource):
    """base.score_turn with the task's own hexadecimal fields.

    A hexadecimal field passes exactly when base would pass it: the answer is
    a string that base.int_or_none reads as the expected number.
    """
    expected, hex_fields = oracle["answer"], oracle["hex_fields"]
    if set(BASE_HEX_FIELDS) & expected.keys():
        raise ValueError("task field name collides with the base scorer")

    def adapt(row):
        row = {name: base.int_or_none(value) if name in hex_fields else value
               for name, value in row.items()}
        row.update({name: "0x0" for name in BASE_HEX_FIELDS})
        return row

    adapted = final
    if isinstance(final, dict):
        adapted = adapt(final)
        if final.keys() != expected.keys():
            adapted["field_set_differs_from_schema"] = None
    return base.score_turn(events, adapted, {"answer": adapt(expected)}, exit_code, resource)


def check_codex(path, live):
    """Codex version string, or None for a preflight without a usable client."""
    try:
        if not path:
            raise OSError("no Codex executable on PATH")
        return subprocess.check_output([path, "--version"], text=True, timeout=60).strip()
    except (OSError, subprocess.SubprocessError) as error:
        if live:
            raise ValueError(f"--codex is not a runnable Codex CLI: {error}") from error
        return None


def preflight(arm, exe, fixture, output, required):
    """Stock catalog only. No clue route is called, so the holdout stays unseen."""
    state = output / arm
    state.mkdir()
    environment = [f"XDG_{name}_HOME={state / name.lower()}"
                   for name in ("CACHE", "CONFIG", "DATA", "STATE")]
    for name in ("cache", "config", "data", "state"):
        (state / name).mkdir()
    command = ["env", "--", *environment, exe]
    if arm == "borer":
        command.insert(-1, "BORER_NO_UPDATE_CHECK=1")
    else:
        command.extend(["--tools", "compact", "--store", str(state / "store"),
                        "--import-root", str(fixture.parent)])
    with (output / f"preflight-{arm}.stderr").open("wb") as stderr:
        client = base.Client(command, stderr)
        try:
            client.request("initialize", protocolVersion="2025-11-25", capabilities={},
                           clientInfo={"name": "clue-holdout-preflight", "version": "1"})
            client.request("notifications/initialized")
            listing, size = client.request("tools/list")
        finally:
            client.close()
    tools = [row["name"] for row in listing["tools"]]
    missing = sorted(set(required) - set(tools))
    if missing:
        raise ValueError(f"{arm} stock catalog lacks {', '.join(missing)}")
    return {"tools": tools, "catalog_wire_bytes": size, "required_tools": required,
            "clue_route_called": False,
            "catalog_sha256": sha256(json.dumps(listing, sort_keys=True).encode()).hexdigest()}


def run_trial(args, arm, fixture, task, oracle, output, state):
    """base.run_trial with this module's scorer."""
    output.mkdir()
    state.mkdir()
    resource = state / "time.txt"
    final_path = output / "final.json"
    command = [args.codex, "exec", "--json", "--ephemeral", "--skip-git-repo-check",
               "--approve-for-me", "--model", args.model,
               "-c", f"model_reasoning_effort={json.dumps(args.effort)}",
               "-c", base.server_override(args, arm, fixture, state, resource),
               "-C", base.winpath(output), "--output-schema", base.winpath(task["schema"]),
               "--output-last-message", base.winpath(final_path), task["prompt"]]
    probe = base.ServerRssProbe(args.cuts if arm == "cuts" else args.borer, state)
    probe.start()
    try:
        exit_code, wall_ms, timings, event_lines = base.run_agent(command, output, args.timeout)
    finally:
        observed = probe.stop()
        write_json(output / "server-rss-probe.json", observed)
    try:
        events = [json.loads(line) for line in event_lines if line]
        final = json.loads(final_path.read_bytes()) if final_path.is_file() else None
        score = score_turn(events, final, oracle, exit_code,
                           base.read_resource(resource, observed))
    except (UnicodeError, ValueError, KeyError, TypeError) as error:
        score = {"correct": False, "failure": "invalid_cli_receipt", "detail": str(error)}
    return {"arm": arm, "process_wall_ms": wall_ms, "exit_code": exit_code,
            **timings, **score}


def record_progress(output, rows, pairs, stop_reason=None):
    """Rewrite trials.json and results.json after every trial."""
    summary = base.summarize(rows, pairs)
    complete = len(rows) == pairs * 2
    if stop_reason:
        summary = {"paired_speed_score": "unranked", "stop_reason": stop_reason}
    write_json(output / "trials.json", rows)
    write_json(output / "results.json", {"complete": complete and not stop_reason,
                                         "trials_recorded": len(rows),
                                         "trials_planned": pairs * 2,
                                         "summary": summary, "trials": rows})
    return summary


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--task", choices=sorted(TASKS), required=True)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--source-revision", required=True,
                        help="full Git commit of the exact Cuts Anything executable source")
    parser.add_argument("--cuts", required=True, help="absolute WSL Linux cuts-mcp path")
    parser.add_argument("--borer", required=True, help="absolute WSL Linux stock Borer path")
    parser.add_argument("--output", type=Path, required=True, help="new private output path")
    parser.add_argument("--distro", default="Ubuntu-24.04")
    parser.add_argument("--codex", default=shutil.which("codex.exe"),
                        help="Codex CLI path; required with --live when not on PATH")
    parser.add_argument("--model", default="gpt-6.2-sol")
    parser.add_argument("--effort", default="medium")
    parser.add_argument("--cpu", type=int, default=28)
    parser.add_argument("--pairs", type=int, default=2)
    parser.add_argument("--timeout", type=float, default=180)
    parser.add_argument("--sandbox", choices=("workspace-write", "read-only"),
                        default="workspace-write")
    parser.add_argument("--live", action="store_true")
    args = parser.parse_args(argv)
    task = TASKS[args.task]
    # Everything that can refuse the launch runs before the output directory exists.
    try:
        base.validate_agent_sandbox(args.sandbox, args.live)
        codex_version = check_codex(args.codex, args.live)
    except ValueError as error:
        parser.error(str(error))
    if os.name != "posix" or not Path("/proc").is_dir():
        parser.error("run under Ubuntu WSL with Windows Codex interop")
    if args.pairs < 2 or args.pairs % 2 or args.pairs > 40:
        parser.error("pairs must be an even number from 2 through 40")
    if not 1 <= args.timeout <= 300:
        parser.error("timeout must be 1 through 300 seconds")
    if not all(path.startswith("/") for path in (args.cuts, args.borer)):
        parser.error("tool executable paths must be absolute WSL paths")
    if re.fullmatch(r"[0-9a-f]{40}", args.source_revision) is None:
        parser.error("--source-revision must be a full Git commit")
    output = args.output.resolve()
    if output.exists():
        parser.error("--output already exists; every cohort needs a new directory")
    try:
        task["oracle"](args.input)
    except (OSError, ValueError) as error:
        parser.error(f"--input fails the {args.task} oracle: {error}")
    tools = {"cuts": args.cuts, "borer": args.borer}
    try:
        cuts_banner = subprocess.check_output([args.cuts, "--version"], text=True,
                                               timeout=15).strip()
        tool_hashes = {arm: sha256(Path(exe).read_bytes()).hexdigest()
                       for arm, exe in tools.items()}
    except (OSError, subprocess.SubprocessError) as error:
        parser.error(f"tool executable is not usable: {error}")
    if args.source_revision[:12] not in cuts_banner:
        parser.error("Cuts Anything MCP build banner does not match --source-revision")

    output.mkdir(parents=True, exist_ok=False)
    scratch = Path(subprocess.check_output(["mktemp", "-d", "/tmp/cuts-clue-holdout.XXXXXX"],
                                           text=True).strip())
    fixture = scratch / "input" / task["fixture"]
    fixture.parent.mkdir()
    shutil.copyfile(args.input, fixture)
    oracle = task["oracle"](fixture)
    schema_path = output / "answer-schema.json"
    write_json(schema_path, answer_schema(oracle))
    instructions = task["prompt"](fixture)
    (output / "prompt.txt").write_text(instructions + "\n", encoding="utf-8")
    write_json(output / "oracle.json", oracle)
    config = {
        "scope": f"holdout clue-to-code agent task {args.task}; frozen before any tool run",
        "task": args.task, "clue_type": task["clue_type"],
        "input_sha256": oracle["input_sha256"],
        "source_revision": args.source_revision,
        "prompt_sha256": sha256(instructions.encode()).hexdigest(),
        "schema_sha256": sha256(schema_path.read_bytes()).hexdigest(),
        "model": args.model, "effort": args.effort, "pairs": args.pairs,
        "timeout_seconds": args.timeout, "cpu": args.cpu,
        "wsl_state": str(scratch), "filesystem": subprocess.check_output(
            ["findmnt", "-n", "-o", "FSTYPE", "--target", str(scratch)], text=True).strip(),
        "tools_sha256": tool_hashes, "cuts_build_banner": cuts_banner,
        "codex_version": codex_version,
        "primary_clock": "Codex client launch through turn.completed",
        "server_resource_clock": "server process lifetime through exit",
        "state": "fresh server and store each trial; original input copy and OS page cache shared",
        "permissions": (f"Codex {args.sandbox} sandbox with automatic approval review; "
                        "only subject MCP allowed by scorer"),
    }
    preflight_dir = output / "preflight"
    preflight_dir.mkdir()
    config["catalogs"] = {arm: preflight(arm, exe, fixture, preflight_dir,
                                         task["required_tools"][arm])
                          for arm, exe in tools.items()}
    write_json(output / "config.json", config)
    if not args.live:
        print(json.dumps({"preflight": "complete", "task": args.task, "output": str(output),
                          "catalogs": {arm: len(row["tools"])
                                       for arm, row in config["catalogs"].items()}}))
        return 0
    trial_task = {"schema": schema_path, "prompt": instructions}
    rows = []
    record_progress(output, rows, args.pairs)
    for pair in range(1, args.pairs + 1):
        order = ("cuts", "borer") if pair % 2 else ("borer", "cuts")
        for arm in order:
            row = run_trial(args, arm, fixture, trial_task, oracle,
                            output / f"{pair:02}-{arm}", scratch / f"{pair:02}-{arm}")
            rows.append({"pair": pair, **row})
            rejected = bool(row.get("approval_errors"))
            summary = record_progress(output, rows, args.pairs,
                                      "automatic_approval_rejected" if rejected else None)
            print(json.dumps({"pair": pair, "arm": arm, "correct": row["correct"],
                              "turn_ms": row.get("process_to_turn_completed_ms"),
                              "failure": row["failure"]}), flush=True)
            if rejected:
                return 3
    print(json.dumps(summary, indent=2))
    return 0 if all(row["correct"] for row in rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
