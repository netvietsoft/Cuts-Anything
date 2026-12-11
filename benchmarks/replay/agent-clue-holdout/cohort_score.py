"""Report the five frozen cold-agent comparisons from their local receipts."""

import argparse
from collections import Counter
from decimal import Decimal
import json
import math
from pathlib import Path
import re
from statistics import median

import holdout
import reply_usage


ARMS = ("cuts", "borer")
PAIRS = 40
INPUT_HASHES = {name: task["sha256"] for name, task in holdout.TASKS.items()}
MATCH_FIELDS = (
    "source_revision", "tools_sha256", "cuts_build_banner", "codex_version", "model",
    "effort", "cpu", "timeout_seconds", "primary_clock", "server_resource_clock",
    "filesystem", "state", "permissions",
)
WALL_FIELD = "process_to_turn_completed_ms"
QUALIFICATION_FIELDS = (
    "correct", "semantic_correct", "citations_correct",
    "original_bytes_in_successful_subject_replies",
)


def read_json(path):
    return json.loads(path.read_bytes())


def present_number(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def samples(values):
    return [value for value in values if present_number(value)]


def tree_rss(row):
    resource = row.get("server_resource") or {}
    if resource.get("peak_rss_source") == "procfs_tree_vmrss":
        return resource.get("peak_rss_kib")
    return None


def per_arm(directory, rows, catalog):
    usage = reply_usage.summarize_arm(directory, rows)
    wall = [value for value in samples(row.get(WALL_FIELD) for row in rows) if value > 0]
    return {
        "attempted": len(rows),
        "qualification": {key: sum(row.get(key) is True for row in rows)
                          for key in QUALIFICATION_FIELDS},
        "failures": dict(Counter(row.get("failure") or "unspecified" for row in rows
                                 if row.get("correct") is not True)),
        "wall_ms": reply_usage.measure(wall, len(rows)),
        "p95_wall_ms": holdout.base.p95(wall) if wall else None,
        "tool_calls": reply_usage.measure(samples(row.get("mcp_tool_calls") for row in rows),
                                            len(rows)),
        "calls_by_tool": dict(Counter(name for row in rows for name in row.get("tools", []))),
        "peak_tree_rss_kib": reply_usage.measure(samples(tree_rss(row) for row in rows), len(rows)),
        "rss_sources": dict(Counter((row.get("server_resource") or {}).get("peak_rss_source")
                                    or "missing" for row in rows)),
        "provider_tokens": usage["provider_tokens"],
        "mcp_reply_text_bytes": usage["mcp_text_bytes_per_trial"],
        "catalog_wire_bytes": catalog.get("catalog_wire_bytes"),
    }


def valid_digest(value, length):
    return isinstance(value, str) and re.fullmatch(f"[0-9a-f]{{{length}}}", value) is not None


def match_issues(config, label, pins):
    issues = [f"missing config field {key}" for key in MATCH_FIELDS if config.get(key) is None]
    if config.get("task") != label:
        issues.append("receipt task does not match its label")
    if config.get("input_sha256") != INPUT_HASHES[label]:
        issues.append("input does not match the frozen fixture")
    if not valid_digest(config.get("source_revision"), 40):
        issues.append("invalid source revision")
    tools = config.get("tools_sha256") or {}
    if not isinstance(tools, dict) or not all(valid_digest(tools.get(arm), 64) for arm in ARMS):
        issues.append("missing exact tool binary digests")
    if config.get("pairs") != PAIRS:
        issues.append(f"config does not specify {PAIRS} pairs")
    if pins is not None:
        if pins.get("mode") != "live":
            issues.append("cohort manifest is for preflight")
        for key in (*MATCH_FIELDS, "pairs"):
            if key in pins and config.get(key) != pins[key]:
                issues.append(f"task differs from cohort manifest in {key}")
        fixture = pins.get("fixtures", {}).get(label, {})
        if fixture.get("sha256") != config.get("input_sha256"):
            issues.append("task fixture differs from cohort manifest")
    return issues


def paired_wall(indexed):
    ratios = []
    for pair in range(1, PAIRS + 1):
        cuts, borer = (indexed[pair, arm].get(WALL_FIELD) for arm in ARMS)
        if not all(present_number(value) and value > 0 for value in (cuts, borer)):
            raise ValueError("qualified pair lacks positive turn-completion timing")
        ratios.append(Decimal(str(cuts)) / Decimal(str(borer)))
    return {
        "cuts_faster_pairs": sum(ratio < 1 for ratio in ratios),
        "borer_faster_pairs": sum(ratio > 1 for ratio in ratios),
        "tied_pairs": ratios.count(1),
        "median_cuts_over_borer": str(median(ratios)),
        "median_ratio_95_interval": [str(value) for value in holdout.base.median_interval(ratios)],
    }


def winner(cuts, borer):
    if cuts < borer:
        return "cuts"
    if borer < cuts:
        return "borer"
    return "tie"


def read_task(directory, config, label, pins, status):
    task = {"directory": str(directory), "input_sha256": config.get("input_sha256"),
            "issues": match_issues(config, label, pins), "arms": {}}
    issues = task["issues"]
    if status is not None and status != "complete":
        issues.append(f"cohort runner status is {status}")
    try:
        receipt = read_json(directory / "results.json")
        rows = receipt["trials"]
    except FileNotFoundError:
        receipt = {}
        try:
            rows = read_json(directory / "trials.json")
        except FileNotFoundError:
            rows = []
        issues.append("final results receipt is pending")
    expected = [(pair, arm) for pair in range(1, PAIRS + 1)
                for arm in (ARMS if pair % 2 else ARMS[::-1])]
    indexed = {}
    for row in rows:
        pair, arm = row.get("pair"), row.get("arm")
        if type(pair) is not int or (pair, arm) not in expected or (pair, arm) in indexed:
            raise ValueError("invalid or duplicate trial pair/arm")
        indexed[pair, arm] = row
    if (list(indexed) != expected or receipt.get("complete") is False
            or receipt.get("trials_planned", PAIRS * 2) != PAIRS * 2
            or receipt.get("trials_recorded", len(rows)) != len(rows)
            or receipt.get("summary", {}).get("stop_reason")):
        issues.append("missing or out-of-order matched trials")
    if any(row.get(key) is not True for row in rows for key in QUALIFICATION_FIELDS):
        issues.append("some answers or original-byte citations are unqualified")

    catalogs = config.get("catalogs") or {}
    for arm in ARMS:
        data = per_arm(directory, [row for row in rows if row["arm"] == arm], catalogs.get(arm, {}))
        task["arms"][arm] = data
        tokens = data["provider_tokens"]
        for key, measured in (("wall time", data["wall_ms"]), ("process-tree RAM", data["peak_tree_rss_kib"]),
                              ("total tokens", tokens["input_plus_output_tokens"]),
                              ("uncached input tokens", tokens["uncached_input_tokens"])):
            if measured["samples"] != PAIRS:
                issues.append(f"{arm} has incomplete {key} samples")

    if not issues:
        wall = paired_wall(indexed)
        task["paired_wall"] = wall
        cuts, borer = (task["arms"][arm] for arm in ARMS)
        task["winners"] = {
            "paired_wall": winner(Decimal(wall["median_cuts_over_borer"]), 1),
            "p95_wall": winner(cuts["p95_wall_ms"], borer["p95_wall_ms"]),
            "peak_tree_rss": winner(cuts["peak_tree_rss_kib"]["median"], borer["peak_tree_rss_kib"]["median"]),
            **{key: winner(cuts["provider_tokens"][key]["median"], borer["provider_tokens"][key]["median"])
               for key in ("input_plus_output_tokens", "uncached_input_tokens")},
        }
    return task


def score(directories, pins=None, statuses=None):
    statuses = statuses or {}
    tasks, configs = {}, {}
    for label, directory in sorted(directories.items()):
        try:
            config = read_json(directory / "config.json")
            if not isinstance(config, dict):
                raise ValueError("task config is not a JSON object")
            configs[label] = config
            tasks[label] = read_task(directory, config, label, pins, statuses.get(label))
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
            tasks[label] = {"directory": str(directory), "issues": [str(error)], "arms": {}}

    matching_conditions = {}
    if configs:
        matching_conditions = {key: next(iter(configs.values())).get(key) for key in MATCH_FIELDS}
    mismatched = [key for key, value in matching_conditions.items()
                  if any(config.get(key) != value for config in configs.values())]
    if mismatched:
        for task in tasks.values():
            task["issues"].append("across-task mismatch in " + ", ".join(mismatched))
            task.pop("winners", None)
    matched = sum(not task["issues"] for task in tasks.values())
    cuts_leads = None
    if matched == len(INPUT_HASHES):
        cuts_leads = all(all(arm == "cuts" for arm in task["winners"].values())
                          and Decimal(task["paired_wall"]["median_ratio_95_interval"][1]) < 1
                          for task in tasks.values())
    return {
        "pairs_per_task": PAIRS, "matched_tasks": matched, "expected_tasks": len(INPUT_HASHES),
        "cuts_leads_all_tasks": cuts_leads, "conditions": matching_conditions, "tasks": tasks,
        "measurement": {
            "input_plus_output_tokens": "Provider input includes cached input, plus provider output.",
            "uncached_input_tokens": "Provider input less cached input, without output.",
            "mcp_reply_text_bytes": "Successful recorded MCP text content, excluding the wire envelope.",
        },
    }


def cohort_paths(root):
    progress_path = root / "progress.json"
    progress = read_json(progress_path)["tasks"] if progress_path.exists() else {}
    directories, statuses = {}, {}
    for label in INPUT_HASHES:
        attempt = progress.get(label, {})
        name = attempt.get("directory", label)
        if re.fullmatch(rf"{re.escape(label)}(?:-attempt-[1-9][0-9]*)?", name) is None:
            raise ValueError(f"invalid attempt directory for {label}")
        directories[label] = root / name
        statuses[label] = attempt.get("status")
    return directories, statuses


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="Directory containing the five task directories")
    parser.add_argument("--task-dir", action="append", default=[], metavar="TASK=PATH",
                        help="Use an explicit receipt directory for one task")
    args = parser.parse_args(argv)
    try:
        directories, statuses = cohort_paths(args.root)
        manifest = args.root / "cohort.json"
        pins = read_json(manifest) if manifest.exists() else None
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
        parser.error(f"cannot read cohort manifest or progress files: {error}")
    seen = set()
    for override in args.task_dir:
        label, _, path = override.partition("=")
        if label not in INPUT_HASHES or not path or label in seen:
            parser.error("--task-dir needs a unique known TASK=PATH")
        seen.add(label)
        directories[label] = Path(path)
        statuses.pop(label, None)
    print(json.dumps(score(directories, pins, statuses), indent=2))


if __name__ == "__main__":
    main()
