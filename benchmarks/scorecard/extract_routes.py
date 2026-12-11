#!/usr/bin/env python3
"""Freeze the agent-route proxy's call lists from recorded agent traces (run once; standard library only).

Reads <traces>/35df-<task>-agent40/NN-cuts/events.jsonl for NN = 01..10, keeps the first
FIRST_CALLS MCP tool calls of each trace (tool name and arguments only, never reply text), and
writes benchmarks/scorecard/agent-routes.json. Path arguments become "$PATH" (the scorecard's
pinned input); binary_id arguments become "$ID" (the SHA-256, the same for the pinned input).
The canonical 4-call route of a task is the first four calls of its lowest-numbered trace that
made at least four calls (ntdll's agents answer in fewer: there the longest available prefix).

Usage: python extract_routes.py <traces dir> [--first 6]
"""
import argparse, json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import common as C  # noqa: E402

TASK_DIRS = {
    "tar-syscall": "35df-tar-syscall-agent40",
    "notepad-bom": "35df-notepad-bom-agent40",
    "ntdll-rtluniform": "35df-ntdll-rtluniform-agent40",
    "macho-asn1-depth": "35df-macho-asn1-depth-agent40",
    "python-method-table": "35df-python-method-table-agent40",
}


def calls_of(events):
    out = []
    for line in events.read_text(encoding="utf-8").splitlines():
        e = json.loads(line)
        item = e.get("item") or {}
        if e.get("type") == "item.started" and item.get("type") == "mcp_tool_call":
            args = dict(item.get("arguments") or {})
            for key in list(args):
                if key == "path":
                    args[key] = "$PATH"
                elif key == "binary_id":
                    args[key] = "$ID"
            out.append({"tool": item["tool"], "arguments": args})
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("traces")
    ap.add_argument("--first", type=int, default=6)
    o = ap.parse_args()
    routes = {"source": "35df-*-agent40/NN-cuts/events.jsonl, traces 01-10 (recorded cohort of 35df6592)",
              "first_calls": o.first, "tasks": {}}
    for task, d in TASK_DIRS.items():
        traces = []
        for n in range(1, 11):
            events = Path(o.traces) / d / f"{n:02d}-cuts" / "events.jsonl"
            if events.is_file():
                traces.append({"trace": f"{n:02d}", "calls": calls_of(events)[:o.first]})
        width = max((min(4, len(t["calls"])) for t in traces), default=0)
        canonical = next((t for t in traces if len(t["calls"]) >= width), None)
        routes["tasks"][task] = {
            "input": C.INPUT_OF[task],
            "canonical": {"trace": canonical["trace"], "calls": canonical["calls"][:4]} if canonical else None,
            "traces": traces,
        }
        print(task, len(traces), "traces; canonical", canonical and canonical["trace"],
              [c["tool"] for c in (canonical or {"calls": []})["calls"][:4]])
    C.write_json(HERE / "agent-routes.json", routes)


if __name__ == "__main__":
    main()
