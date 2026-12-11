#!/usr/bin/env python3
"""Verify timed whole-text exports against original metadata and entry bytes."""

import argparse
import base64
from collections import Counter, defaultdict
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
from statistics import median


@dataclass
class Entry:
    status: str
    text: str
    detail: str


def read(path):
    return json.loads(path.read_bytes())


def parse_export(path, digest=None):
    blob = path.read_bytes()
    observed_hash = hashlib.sha256(blob).hexdigest()
    if digest is not None and observed_hash != digest:
        raise ValueError(f"{path}: output digest does not match measurement")
    rows = {}
    for number, line in enumerate(blob.decode().splitlines(), start=1):
        address, state, payload, detail = line.split("\t", 3)
        address = int(address, 16)
        if address < 0 or address in rows or not state:
            raise ValueError(f"{path}:{number}: invalid or duplicated entry address or status")
        code = base64.b64decode(payload, validate=True).decode()
        rows[address] = Entry(state, code, detail)
    return observed_hash, rows


def original(path, ref_path):
    ref = read(ref_path)
    source = path.read_bytes()
    digest = hashlib.sha256(source).hexdigest()
    if digest != ref["sha256"]:
        raise ValueError("the original image differs from the independent reference")
    anchors = {}
    for row in ref["starts"]:
        address = int(row["address"], 16)
        if address in anchors:
            raise ValueError(f"duplicate independent reference address {address:#x}")
        for address_field, data_field in (
            ("entry_file_offset", "entry_bytes"), ("metadata_file_offset", "metadata_bytes")
        ):
            offset = int(row[address_field], 16)
            expected = bytes.fromhex(row[data_field])
            if offset < 0 or not expected or expected != source[offset:offset + len(expected)]:
                raise ValueError(f"original witness differs at {address:#x} ({data_field})")
        anchors[address] = row
    if not anchors or len(anchors) != ref["denominator"]:
        raise ValueError("invalid independent denominator")
    return digest, anchors


def trial_files(role, root, expected_input):
    evidence_path = root / "evidence.json"
    evidence = read(evidence_path) if evidence_path.exists() else {}
    if role in {"borer", "re-argo"} and "timer_boundary" in evidence:
        pin, cpu = evidence["sha256"], evidence["cpu"]
        metrics = evidence["timing"]
        output = root / "whole-pseudocode.tsv"
        digest = evidence["raw_artifacts"][output.name]["sha256"]
        complete = metrics["exit_code"] == 0 and not metrics["timed_out"]
        if role == "re-argo":
            complete = complete and evidence["stock_list_agrees"] and evidence["stock_summary_agrees"]
        status = evidence["status"]
    elif role == "borer":
        d = read(root / "report.json")
        pin = d["input"]["sha256"]
        cpu = d["conditions"]["cpu"]
        metrics = d["measurement"]
        output = root / "pseudocode.tsv"
        digest = d["export"]["normalized_pseudocode"]["sha256"]
        complete = metrics["exit_code"] == 0 and not metrics["timed_out"]
        status = "text_delivered" if complete else "failed"
    else:
        d = evidence
        if role == "ghidra":
            pin = d["manifest"]["binary"]["sha256"]
            cpu = d["manifest"]["conditions"]["cpu"]
            metrics = d["run"]
            output = root / "results" / "functions.tsv"
            digest = d["export"]["tsv_sha256"]
            complete = d["status"] == "complete"
            status = d["status"]
        elif role == "re-argo":
            pin, cpu = d["input_sha256"], d["cpu"]
            metrics = d["timing"]
            output = root / "whole-pseudocode.tsv"
            digest = d["pseudocode_export_sha256"]
            complete = d["stock_list_matches_result_addresses"] and metrics["exit_code"] == 0
            status = "route_finished" if complete else "failed"
        else:
            pin, cpu = d["input_sha256"], d["cpu"]
            metrics = d["metrics"]
            output = root / "functions.tsv"
            digest = d["text_archive_sha256"]
            complete = d["pipeline_complete"]
            status = "route_finished" if complete else "failed"
    if pin != expected_input:
        raise ValueError(f"{root}: wrong input SHA-256 in trial evidence")
    return cpu, metrics, output, digest, complete, status


def score(role, root, input_pin, anchors, expected_cpu):
    cpu, metrics, output, digest, complete, status = trial_files(role, root, input_pin)
    if cpu != expected_cpu:
        raise ValueError(f"{root}: timing was recorded on CPU {cpu}, expected {expected_cpu}")
    archive_hash, rows = parse_export(output, digest)
    all_text = {addr for addr, row in rows.items() if row.text.strip()}
    anchor_text = all_text & anchors.keys()
    empty_entry = []
    for addr in sorted(anchors.keys() - anchor_text):
        row = rows.get(addr)
        empty_entry.append({
            "address": hex(addr),
            "name": anchors[addr].get("name"),
            "comparison_status": row.status if row else "absent",
            "reported_detail": row.detail if row else None,
            "entry_bytes": anchors[addr]["entry_bytes"],
        })
    return {
        "path": str(root),
        "timed_route_completed": complete,
        "reported_route_status": status,
        "archive_sha256": archive_hash,
        "whole_export_rows": len(rows),
        "whole_rows_with_text": len(all_text),
        "reference_entries_listed": len(rows.keys() & anchors.keys()),
        "reference_entries_with_text": len(anchor_text),
        "reference_status_counts": dict(Counter(rows[addr].status for addr in sorted(anchor_text))),
        "reference_bytes_of_text": sum(len(rows[addr].text.encode()) for addr in anchor_text),
        "delivery_gate_satisfied": complete and not empty_entry,
        "undelivered_reference_entries": empty_entry,
        "metrics": {field: metrics[field] for field in (
            "wall_s", "outer_wall_s", "cpu_s", "peak_rss_kib", "exit_code", "timed_out"
        )},
    }


def summarize(groups):
    output = {}
    for role, rows in sorted(groups.items()):
        completed = [row for row in rows if row["timed_route_completed"]]
        output[role] = {
            "trials": rows,
            "timed_routes_completed": len(completed),
            "qualified_trials": sum(row["delivery_gate_satisfied"] for row in rows),
            "archive_stable": len({row["archive_sha256"] for row in rows}) == 1,
            "medians": {
                field: median(row["metrics"][field] for row in completed)
                for field in ("wall_s", "outer_wall_s", "cpu_s", "peak_rss_kib")
            } if completed else {},
        }
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--trial", action="append", required=True, metavar="TOOL=PATH")
    parser.add_argument("--cpu", type=int, default=28)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    input_pin, anchors = original(args.input, args.reference)
    groups = defaultdict(list)
    unique_paths = set()
    for descriptor in args.trial:
        role, path = descriptor.split("=", 1)
        if role not in {"cuts", "borer", "re-argo", "ghidra"}:
            parser.error(f"unknown tool {role}")
        root = Path(path).resolve()
        if root in unique_paths:
            parser.error(f"trial repeated: {root}")
        unique_paths.add(root)
        groups[role].append(score(role, root, input_pin, anchors, args.cpu))
    args.output.write_text(json.dumps({
        "input_sha256": input_pin,
        "independent_entry_count": len(anchors),
        "cpu": args.cpu,
        "tools": summarize(groups),
    }, indent=2) + "\n")


if __name__ == "__main__":
    main()
