#!/usr/bin/env python3
"""Compare two replay runs using one scorer and one frozen sample."""

import argparse
import json
from pathlib import Path


def replay_rows(path):
    result = json.loads(path.read_bytes())
    rows = result["functions"]
    if len(rows) != result["sampled"] or len({row["address"] for row in rows}) != len(rows):
        raise ValueError(f"{path} has a missing or repeated sample entry")
    return result, rows


def compare(before_path, after_path):
    before, baseline = replay_rows(before_path)
    after, candidate = replay_rows(after_path)
    for field in ("binary", "arch", "abi", "sample_rule", "vectors_per_function"):
        if before[field] != after[field]:
            raise ValueError(f"inconsistent replay field {field}")
    improved, regressed, unresolved_peer_wins = [], [], []
    for old, new in zip(baseline, candidate, strict=True):
        for field in ("address", "extent", "native", "native_defined_vectors"):
            if old[field] != new[field]:
                raise ValueError(f"inconsistent {field} at {old['address']}")
        if old["tools"]["borer"] != new["tools"]["borer"]:
            raise ValueError(f"the fixed peer changed at {old['address']}")
        baseline_success = old["tools"]["cuts"]["passed"]
        candidate_result = new["tools"]["cuts"]
        address = new["address"]
        if candidate_result["passed"] and not baseline_success:
            improved.append(address)
        elif baseline_success and not candidate_result["passed"]:
            regressed.append(address)
        if new["tools"]["borer"]["passed"] and not candidate_result["passed"]:
            unresolved_peer_wins.append({
                "address": address,
                "outcome": candidate_result["failure"],
                "detail": candidate_result.get("detail"),
            })

    return {
        "binary": after["binary"],
        "sample_rule": after["sample_rule"],
        "sampled": len(candidate),
        "replayable": after["replayable"],
        "passed": {
            "baseline_cuts": sum(row["tools"]["cuts"]["passed"] for row in baseline),
            "candidate_cuts": sum(row["tools"]["cuts"]["passed"] for row in candidate),
            "borer": sum(row["tools"]["borer"]["passed"] for row in candidate),
        },
        "candidate_passes_added": improved,
        "candidate_passes_lost": regressed,
        "borer_only_pass_rows": unresolved_peer_wins,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args()
    print(json.dumps(compare(args.baseline, args.candidate), indent=2))


if __name__ == "__main__":
    main()
