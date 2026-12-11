#!/usr/bin/env python3
"""Persist a native sweep, then export every saved pseudocode line through public MCP."""

import argparse
import base64
from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import sys
import time


def call(server, name, **arguments):
    payload, is_error, _ = server.call(name, _timeout=120, **arguments)
    if is_error:
        raise ValueError(f"{name}: {str(payload)[:500]}")
    return json.loads(payload) if isinstance(payload, str) else payload


def iter_entries(server, binary_id, sweep_id, count):
    offset = 0
    seen = 0
    while offset is not None:
        page = call(server, "read_sweep_page", binary_id=binary_id, sweep_id=sweep_id,
                    offset=offset, limit=128)
        if page["offset"] != seen or page["binary_id"] != binary_id or page["sweep_id"] != sweep_id:
            raise ValueError("unexpected sweep page")
        items = page["entries"]
        seen += len(items)
        offset = page["next_offset"]
        if offset is not None and (offset != seen or not items or seen >= count):
            raise ValueError("invalid sweep page cursor")
        yield from items
    if seen != count:
        raise ValueError("sweep did not export all candidate rows")


def read_text(server, binary_id, address, pin):
    offset = 0
    rows = []
    metadata = None
    while offset is not None:
        page = call(server, "read_decompilation", binary_id=binary_id, address=address,
                    artifact_id=pin, offset=offset, limit=128)
        if page["artifact_id"] != pin or page["offset"] != len(rows):
            raise ValueError(f"{address}: paged artifact identity or offset changed")
        if metadata is None:
            metadata = {key: page[key] for key in ("status", "coverage", "line_count")}
        lines = page["lines"]
        rows.extend(item["text"] for item in lines)
        offset = page["next_offset"]
        if offset is not None and (offset != len(rows) or not lines):
            raise ValueError(f"{address}: invalid pseudocode page cursor")
    if len(rows) != metadata["line_count"]:
        raise ValueError(f"{address}: pseudocode line count changed")
    return "\n".join(rows), metadata


def export(server, args, plan):
    binary_id = plan["binary_id"]
    sweep_id = plan["sweep_id"]
    count = plan["candidate_count"]
    previous = -1
    states = Counter()
    output = args.output / "functions.tsv"
    pending = output.with_suffix(".tmp")
    with pending.open("w", encoding="utf-8", newline="") as stream:
        for entry in iter_entries(server, binary_id, sweep_id, count):
            address = entry["candidate"]["address"]
            if isinstance(address, str):
                address = int(address, 0)
            if previous >= address:
                raise ValueError("sweep did not return unique ordered addresses")
            previous = address
            result = entry["result"]
            if result is None:
                raise ValueError(f"{address:#x}: sweep result is missing")
            status = result["status"]
            details = {"sweep_status": status, "graph_artifact_id": result.get("graph_artifact_id")}
            pin = result.get("decompilation_artifact_id")
            text = ""
            if pin:
                text, metadata = read_text(server, binary_id, hex(address), pin)
                details.update(metadata, decompilation_artifact_id=pin)
            states[status] += 1
            encoded = base64.b64encode(text.encode()).decode()
            stream.write(f"{address:#x}\t{status}\t{encoded}\t{json.dumps(details, separators=(',', ':'))}\n")
        stream.flush()
        os.fsync(stream.fileno())
    pending.replace(output)
    fd = os.open(args.output, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return dict(states)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--mcp", type=Path, required=True)
    parser.add_argument("--mcp-client-dir", type=Path, required=True)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    sys.path.insert(0, str(args.mcp_client_dir))
    from mcpclient import Mcp

    store = args.output / "store"
    started = time.perf_counter()
    plan = json.loads(subprocess.check_output([
        args.cli, "sweep-prepare", args.input, "--store", store,
    ]))
    if plan["binary_id"] != args.sha256 or plan["pending"] != plan["candidate_count"]:
        raise ValueError("fresh sweep input or population does not match")
    prepared = time.perf_counter()
    (args.output / "prepare.json").write_text(json.dumps(plan, indent=2) + "\n")
    with (args.output / "sweep-progress.jsonl").open("wb") as log:
        sweep = json.loads(subprocess.check_output([
            args.cli, "sweep-run", plan["binary_id"], plan["sweep_id"],
            "--all", "--workers", "1", "--store", store,
        ], stderr=log))
    persisted = time.perf_counter()
    progress = sweep["progress"]
    if sweep["stop_reason"] != "finished" or progress["pending"] != 0:
        raise ValueError("the timed sweep left pending work")
    if sweep["published"] != plan["candidate_count"]:
        raise ValueError("whole sweep publication count differs")
    (args.output / "sweep.json").write_text(json.dumps(sweep, indent=2) + "\n")
    server = Mcp([
        str(args.mcp), "--store", str(store), "--import-root", str(args.input.parent),
        "--jobs", "1", "--sweep-jobs", "1", "--tools", "read_sweep_page,read_decompilation",
    ], stderr_path=args.output / "export-stderr.txt")
    try:
        states = export(server, args, plan)
    finally:
        server.close()
    ended = time.perf_counter()
    metrics = {
        "input_sha256": args.sha256,
        "prepare_s": prepared - started,
        "through_native_persistence_s": persisted - started,
        "export_and_reopen_s": ended - persisted,
        "reported_status_counts": states,
    }
    (args.output / "phases.json").write_text(json.dumps(metrics, indent=2) + "\n")


if __name__ == "__main__":
    main()
