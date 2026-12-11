#!/usr/bin/env python3
"""Time Cuts Anything's complete pseudocode export in the shared offline benchmark sandbox."""

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import sys


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def key_sizes(path):
    return sum(item.stat().st_size for item in path.rglob("*")
               if item.is_file() and not item.is_symlink())


def write(path, record):
    path.write_text(json.dumps(record, indent=2) + "\n")


def record_cli_export(stdout, archive, input_sha256):
    report = json.loads(stdout)
    identity = {key: report[key] for key in ("binary_id", "sweep_id", "candidate_count")}
    plan = report["prepare"]
    sweep = report["sweep"]
    progress = sweep["progress"]
    count = identity["candidate_count"]
    if (identity["binary_id"] != input_sha256
            or any(stage[key] != value for stage in (plan, progress) for key, value in identity.items())):
        raise ValueError("the sweep did not correspond to the pinned input and plan")
    if report["prepared_pending"] != count or plan["pending"] != count:
        raise ValueError("the timed sweep did not start with all candidates pending")
    if sweep["stop_reason"] != "finished" or progress["pending"] != 0 or sweep["workers"] != 1:
        raise ValueError("the timed sweep did not finish with one worker")
    if sweep["published"] != count or report["exported"] != count:
        raise ValueError("whole sweep publication or export count differs from the fresh plan")

    states = Counter()
    previous = -1
    with archive.open(encoding="utf-8") as stream:
        for line in stream:
            address, state, _, details = line.split("\t", 3)
            current = int(address, 16)
            if current <= previous or not details.endswith("\n"):
                raise ValueError("export addresses are unordered or the final row is incomplete")
            previous = current
            states[state] += 1
    expected = {name: progress[name] for name in ("complete", "partial", "unsupported", "failed")}
    if states != Counter(expected) or sum(states.values()) != count:
        raise ValueError("published sweep states differ from the exported rows")

    phases = {
        "input_sha256": input_sha256,
        "prepare_s": report["prepare_ms"] / 1000,
        "through_native_persistence_s": (report["prepare_ms"] + report["sweep_ms"]) / 1000,
        "export_s": report["export_ms"] / 1000,
        "reported_status_counts": dict(states),
    }
    # Retain the native plan report for the independent MCP reopen check.
    write(archive.parent / "prepare.json", plan)
    write(archive.parent / "sweep.json", sweep)
    write(archive.parent / "phases.json", phases)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--executable-dir", type=Path, required=True)
    parser.add_argument("--harness", type=Path, required=True)
    parser.add_argument("--corpus", type=Path, required=True)
    parser.add_argument("--input", required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--cpu", type=int, default=28)
    parser.add_argument("--deadline", type=float, default=420)
    parser.add_argument("--route", choices=("mcp", "cli"), default="mcp",
                        help="export via the CLI and MCP or the direct CLI sweep-export")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    source = args.corpus / args.input
    if source.parent != args.corpus or sha256(source) != args.sha256:
        raise ValueError("original executable does not match the reference input")

    here = Path(__file__).resolve().parent
    os.environ["BENCH_CORPUS"] = str(args.corpus)
    sys.path.insert(0, str(args.harness))
    import ghidra_adapter

    ghidra_adapter.CPU = args.cpu
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / "home").mkdir()
    executables = ("cuts", "cuts-mcp") if args.route == "mcp" else ("cuts",)
    tools = {name: sha256(args.executable_dir / name) for name in executables}
    mounts = [(args.executable_dir, "/tool")]
    if args.route == "cli":
        command = [
            "/tool/cuts", "sweep-export", f"/corpus/{args.input}", "--store", "/out/store",
            "--output", "/out/functions.tsv", "--workers", "1",
        ]
    else:
        command = [
            "/usr/bin/python3", "-IB", "/bench/cuts_export.py",
            "--cli", "/tool/cuts", "--mcp", "/tool/cuts-mcp",
            "--mcp-client-dir", "/mcp-client", "--input", f"/corpus/{args.input}",
            "--sha256", args.sha256, "--output", "/out",
        ]
        mounts.extend([(here, "/bench"), (here.parent / "borer-compare", "/mcp-client")])
    run = ghidra_adapter.measured(command, args.output, ro=mounts, timeout=args.deadline)
    (args.output / "stdout.txt").write_text(run["stdout"])
    (args.output / "stderr.txt").write_text(run["stderr"])
    output = args.output / "functions.tsv"
    phases = args.output / "phases.json"
    route_error = None
    exited = run["exit_code"] == 0 and not run["timed_out"]
    if exited and args.route == "cli":
        try:
            record_cli_export(run["stdout"], output, args.sha256)
        except (OSError, KeyError, TypeError, ValueError) as exc:
            route_error = str(exc)
    report = {
        "tool": "cuts",
        "route": args.route,
        "tool_sha256": tools,
        "input_sha256": args.sha256,
        "cpu": args.cpu,
        "metrics": ghidra_adapter.slim(run),
        "phases": json.loads(phases.read_bytes()) if phases.exists() else None,
        "text_archive_sha256": sha256(output) if output.exists() else None,
        "text_archive_bytes": output.stat().st_size if output.exists() else None,
        "native_store_logical_bytes": key_sizes(args.output / "store"),
        "pipeline_complete": exited and output.is_file() and phases.is_file() and route_error is None,
    }
    if route_error is not None:
        report["route_error"] = route_error
    write(args.output / "evidence.json", report)
    print(json.dumps(report, indent=2), flush=True)
    if not report["pipeline_complete"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
