#!/usr/bin/env python3
"""Compare two Cuts Anything sweep exports against original PE runtime-function rows."""

import argparse
import base64
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "whole-function-inventory"))
from pe_reference import read_pe, unwind_records


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read_export(path):
    rows = {}
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            address, sweep, encoded, details = line.rstrip("\n").split("\t")
            start = int(address, 16)
            metadata = json.loads(details)
            if start in rows or metadata["sweep_status"] != sweep:
                raise ValueError(f"{path} has an invalid or duplicate row at {address}")
            text = base64.b64decode(encoded, validate=True)
            rows[start] = (sweep, metadata.get("status"), text)
    return rows


def compare(before, after, starts):
    common = starts & before.keys() & after.keys()
    base = Counter(before[start][0] for start in starts & before.keys())
    candidate = Counter(after[start][0] for start in starts & after.keys())
    transitions = Counter(f"{before[start][0]}->{after[start][0]}" for start in common)
    text_transitions = Counter(
        f"{before[start][1]}->{after[start][1]}" for start in common
    )
    return {
        "starts": len(starts),
        "baseline_missing": len(starts - before.keys()),
        "candidate_missing": len(starts - after.keys()),
        "baseline_sweep_status": dict(sorted(base.items())),
        "candidate_sweep_status": dict(sorted(candidate.items())),
        "sweep_transitions": dict(sorted(transitions.items())),
        "decompilation_transitions": dict(sorted(text_transitions.items())),
        "lost_pseudocode": [hex(start) for start in sorted(common)
                            if before[start][2] and not after[start][2]],
        "changed_pseudocode_rows": sum(before[start][2] != after[start][2] for start in common),
        "sweep_status_changes": [
            [hex(start), before[start][0], after[start][0]] for start in sorted(common)
            if before[start][0] != after[start][0]
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("output", type=Path, help="new directory for result and GNU metadata")
    args = parser.parse_args()
    data = args.input.read_bytes()
    base, _, runtime_rva, runtime_size, sections = read_pe(data)
    args.output.mkdir()
    records = unwind_records(data, base, runtime_rva, runtime_size, sections, args.input, args.output)
    primary = {address for address, row in records.items() if "chain_owner" not in row}
    before = read_export(args.baseline)
    after = read_export(args.candidate)
    result = {
        "input_sha256": hashlib.sha256(data).hexdigest(),
        "baseline_sha256": digest(args.baseline),
        "candidate_sha256": digest(args.candidate),
        "primary": compare(before, after, primary),
        "all_candidates": compare(before, after, before.keys() | after.keys()),
        "chained_rows": len(records) - len(primary),
    }
    (args.output / "coverage.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    for label in ("primary", "all_candidates"):
        summary = {key: value for key, value in result[label].items()
                   if key != "sweep_status_changes"}
        print(f"{label} {json.dumps(summary, sort_keys=True)}")


if __name__ == "__main__":
    main()
