#!/usr/bin/env python3
"""Score timed start lists against metadata derived from the original inputs."""

import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
from statistics import median


def read(path):
    return json.loads(path.read_bytes())


def reference(path):
    data = read(path)
    if "fde_or_image_entry" in data:
        starts = {int(value) for value in data["fde_or_image_entry"]}
        dynamic = {int(value) for value in data["defined_dynamic_functions"]}
        return data["input_sha256"], starts, dynamic
    if "primary_unwind_owners" in data:
        starts = {int(value) for value in data["primary_unwind_owners"]}
        return data["input_sha256"], starts, set()
    return data["sha256"], {int(row["address"], 16) for row in data["starts"]}, set()


def score(root, references, trials):
    data = read(root / "evidence.json")
    manifest = data.get("manifest", data)
    cpu = manifest.get("conditions", manifest)["cpu"]
    for row in data["trials"]:
        image, tool, trial = row["image"], row["tool"], row["trial"]
        expected_sha, anchor_set, dynamic_set = references[image]
        input_pin = manifest["inputs"][image]
        image_sha = input_pin["sha256"] if isinstance(input_pin, dict) else input_pin
        path = root / image / f"{trial:02}-{tool}" / "starts.json"
        payload = path.read_bytes()
        if image_sha != expected_sha or row.get("input_sha256", image_sha) != image_sha:
            raise ValueError(f"{image}: reference and trial input digests differ")
        if hashlib.sha256(payload).hexdigest() != row["starts_sha256"]:
            raise ValueError(f"{path}: start list digest mismatch")
        addresses = [int(addr, 16) for addr in json.loads(payload)]
        starts = set(addresses)
        if addresses != sorted(starts) or len(starts) != row["distinct_starts"]:
            raise ValueError(f"{path}: inconsistent start list")
        missing = sorted(anchor_set - starts)
        missing_dynamic = sorted(dynamic_set - starts)
        record = {
            "trial": trial,
            "cpu": cpu,
            "status": row["status"],
            "start_list_sha256": row["starts_sha256"],
            "distinct_starts": len(starts),
            "anchors_matched": len(anchor_set) - len(missing),
            "anchors_total": len(anchor_set),
            "missing": list(map(hex, missing)),
            "defined_dynamic_functions_missing": list(map(hex, missing_dynamic)),
            "qualified": row["status"] == "complete" and not (missing or missing_dynamic),
        }
        for key in ("wall_s", "outer_wall_s", "cpu_s", "peak_rss_kib"):
            record[key] = row["metrics"][key]
        trials[image, tool].append(record)


def summarize(trials):
    result = {}
    for (image, tool), values in sorted(trials.items()):
        values = sorted(values, key=lambda row: row["trial"])
        ids = [row["trial"] for row in values]
        if len(ids) != len(set(ids)):
            raise ValueError(f"{image} {tool}: duplicate trial IDs")
        complete = [row for row in values if row["status"] == "complete"]
        matched = [row["anchors_matched"] for row in values]
        result.setdefault(image, {})[tool] = {
            "anchors_total": values[0]["anchors_total"],
            "anchors_matched_range": [min(matched), max(matched)],
            "start_lists_stable": len({row["start_list_sha256"] for row in values}) == 1,
            "trials_qualified": sum(row["qualified"] for row in values),
            "trials_total": len(values),
            "complete_trial_medians": {
                key: median(row[key] for row in complete)
                for key in ("wall_s", "outer_wall_s", "cpu_s", "peak_rss_kib")
            } if complete else {},
            "trials": values,
        }
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", action="append", required=True, metavar="NAME=PATH")
    parser.add_argument("--trials", action="append", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    references = {
        name: reference(Path(path))
        for name, path in (item.split("=", 1) for item in args.reference)
    }
    if len(references) != len(args.reference) or any(not row[1] for row in references.values()):
        parser.error("each input needs a unique name and nonempty reference")
    trials = defaultdict(list)
    for root in args.trials:
        score(root, references, trials)
    args.output.write_text(json.dumps(summarize(trials), indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
