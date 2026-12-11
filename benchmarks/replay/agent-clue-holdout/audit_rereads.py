"""Count instruction windows already witnessed before their MCP request started."""

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import re

from cohort_score import INPUT_HASHES, cohort_paths, read_json


WINDOW = "instructions_at"
SEARCH_TOOLS = {"search_bytes", "search_constants", "search_instructions"}
METADATA_FIELDS = {
    "instruction", "immediates", "target", "target_kind", "target_wraps", "target_name",
    "target_name_source", "target_name_truncated", "target_name_inferred_from", "resolved",
    "resolved_wraps", "resolved_from", "resolved_name", "resolved_name_source",
    "resolved_name_truncated", "resolved_name_inferred_from",
}
COUNTERS = (
    "traces", "missing_traces", "invalid_traces", "incomplete_traces", "completed_window_replies",
    "successful_windows", "partial_windows", "windows_with_invalid_rows",
    "windows_without_matched_start", "audited_windows",
    "rows", "previously_observed_rows", "partially_observed_windows", "fully_observed_windows",
    "fully_observed_without_search_hits", "exact_rereads_without_new_metadata", "confirmed_byte_only_rereads",
    "fully_observed_with_new_metadata", "fully_observed_requesting_immediates",
    "fully_observed_with_new_immediates",
)


def request(item):
    tool, arguments = item.get("tool"), item.get("arguments")
    arguments = arguments if isinstance(arguments, dict) else {}
    if tool in ("invoke_tool", "invoke_read_tool"):
        tool, arguments = arguments.get("name"), arguments.get("arguments")
    return tool, arguments if isinstance(arguments, dict) else {}


def reply_body(result):
    if not isinstance(result, dict) or result.get("isError") or result.get("is_error"):
        return None
    for field in ("structured_content", "structuredContent"):
        value = result.get(field)
        if isinstance(value, dict):
            return value
    for block in result.get("content") or []:
        if isinstance(block, dict) and block.get("type") == "text":
            try:
                value = json.loads(block.get("text", ""))
            except (TypeError, ValueError):
                continue
            if isinstance(value, dict):
                return value
    return None


def binary_identity(body, arguments):
    resolved = body.get("resolved_input") or {}
    returned = {identity.lower() for identity in (body.get("binary_id"), resolved.get("binary_id"))
                if isinstance(identity, str) and re.fullmatch(r"[a-fA-F0-9]{64}", identity)}
    if returned:
        return next(iter(returned)) if len(returned) == 1 else None
    identity = arguments.get("binary_id")
    if (isinstance(identity, str) and re.fullmatch(r"[a-fA-F0-9]{64}", identity)
            and not arguments.get("image") and not arguments.get("path")):
        return identity.lower()
    return None


def row_key(binary, row):
    if binary is None or not isinstance(row, dict) or row.get("observed") is False:
        return None
    address, encoded = row.get("address"), row.get("bytes")
    if isinstance(address, str) and re.fullmatch(r"0[xX][a-fA-F0-9]+", address):
        address = int(address, 16)
    if (type(address) is not int or address < 0 or not isinstance(encoded, str)
            or not re.fullmatch(r"(?:[a-fA-F0-9]{2})+", encoded)):
        return None
    data = bytes.fromhex(encoded)
    offset, source = row.get("file_offset"), row.get("source_index", 0)
    if (type(offset) is not int or offset < 0 or type(source) is not int or source < 0
            or row.get("size", len(data)) != len(data)):
        return None
    return binary, source, offset, address, data


def row_metadata(row):
    fields = {key: value for key, value in row.items() if key in METADATA_FIELDS and value is not None}
    if "instruction" not in fields and isinstance(row.get("text"), str):
        fields["instruction"] = row["text"]
    return fields


def observed_rows(tool, body, binary, fixture):
    if tool == WINDOW:
        if body.get("status") in ("complete", "partial"):
            return body.get("instructions") or []
    elif tool in ("decompile", "read_decompilation"):
        evidence = body.get("instruction_evidence") or {}
        if evidence.get("observed") is True and evidence.get("source") == "original_file_bytes":
            return evidence.get("rows") or []
    elif tool in SEARCH_TOOLS and binary == fixture and body.get("status") in ("complete", "partial"):
        return [hit for hit in body.get("hits") or [] if isinstance(hit, dict)
                and (tool == "search_bytes" or hit.get("reached") == "linear_scan")]
    return []


def audit_window(counts, rows, keys, observed, start, arguments):
    counts["audited_windows"] += 1
    counts["rows"] += len(keys)
    prior = [[(tool, metadata) for at, tool, metadata in observed[key] if at < start] for key in keys]
    observed_count = sum(bool(matches) for matches in prior)
    counts["previously_observed_rows"] += observed_count
    if observed_count < len(keys):
        counts["partially_observed_windows"] += bool(observed_count)
        return
    counts["fully_observed_windows"] += 1
    counts["fully_observed_without_search_hits"] += all(
        any(tool not in SEARCH_TOOLS for tool, _ in matches) for matches in prior)
    added = set()
    for row, matches in zip(rows, prior):
        for key, value in row_metadata(row).items():
            if not any(metadata.get(key) == value for _, metadata in matches):
                added.add(key)
    asked_for_immediates = arguments.get("immediates") is True
    counts["fully_observed_requesting_immediates"] += asked_for_immediates
    counts["fully_observed_with_new_metadata"] += bool(added)
    counts["fully_observed_with_new_immediates"] += "immediates" in added
    counts["exact_rereads_without_new_metadata"] += not added
    counts["confirmed_byte_only_rereads"] += not added and not asked_for_immediates


def audit_trace(events, fixture):
    counts = Counter(traces=1)
    starts, observed = {}, defaultdict(list)
    completed = False
    for at, event in enumerate(events):
        kind = event.get("type")
        if kind == "turn.started":
            completed = False
            starts.clear()
            observed.clear()
        if kind == "turn.completed":
            completed = True
            starts.clear()
            observed.clear()
        item = event.get("item") or {}
        if item.get("type") != "mcp_tool_call" or item.get("server") != "subject":
            continue
        ident = item.get("id")
        tool, arguments = request(item)
        if kind == "item.started" and isinstance(ident, str):
            starts[ident] = at, (tool, arguments)
        if kind != "item.completed":
            continue
        start = starts.pop(ident, None)
        body = reply_body(item.get("result")) if item.get("status") == "completed" else None
        if tool == WINDOW and item.get("status") == "completed":
            counts["completed_window_replies"] += 1
        if body is None:
            continue
        binary = binary_identity(body, arguments)
        rows = observed_rows(tool, body, binary, fixture)
        if not isinstance(rows, list) or not rows:
            continue
        keys = [row_key(binary, row) for row in rows]
        if tool == WINDOW:
            counts["successful_windows"] += 1
            counts["partial_windows"] += body.get("status") == "partial"
            if None in keys:
                counts["windows_with_invalid_rows"] += 1
            elif start is None or start[1] != (tool, arguments):
                counts["windows_without_matched_start"] += 1
            else:
                audit_window(counts, rows, keys, observed, start[0], arguments)
        for key, row in zip(keys, rows):
            if key is not None:
                observed[key].append((at, tool, row_metadata(row)))
    counts["incomplete_traces"] += not completed
    return counts


def audit_task(directory, fixture):
    counts = Counter()
    result_path = directory / "results.json"
    trials = read_json(result_path)["trials"] if result_path.exists() else read_json(directory / "trials.json")
    for row in trials:
        if row.get("arm") != "cuts":
            continue
        path = directory / f"{row['pair']:02d}-cuts" / "events.jsonl"
        try:
            with path.open(encoding="utf-8") as stream:
                events = [json.loads(line) for line in stream if line.strip()]
            counts.update(audit_trace(events, fixture))
        except FileNotFoundError:
            counts["missing_traces"] += 1
        except (AttributeError, OSError, ValueError, TypeError):
            counts["invalid_traces"] += 1
    return counts


def audit(root):
    directories, statuses = cohort_paths(root)
    tasks, total = {}, Counter()
    for name, directory in sorted(directories.items()):
        try:
            counts = audit_task(directory, INPUT_HASHES[name])
        except (OSError, ValueError, TypeError, KeyError) as error:
            tasks[name] = {"error": str(error), "status": statuses[name]}
            continue
        tasks[name] = {"status": statuses[name], **{key: counts[key] for key in COUNTERS}}
        total.update(counts)
    return {"tasks": tasks, "total": {key: total[key] for key in COUNTERS}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="Directory containing the six cohort task receipts")
    args = parser.parse_args()
    try:
        report = audit(args.root)
    except (OSError, ValueError, TypeError, KeyError) as error:
        parser.error(str(error))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
