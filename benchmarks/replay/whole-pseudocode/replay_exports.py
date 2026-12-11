#!/usr/bin/env python3
"""Replay saved whole-export text on the original frozen Go function sample."""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import sys
from types import SimpleNamespace

from score_exports import original, parse_export, read


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--frozen-sample", type=Path, required=True)
    parser.add_argument("--frozen-inventory", type=Path, required=True)
    parser.add_argument("--export", action="append", required=True, metavar="TOOL=PATH")
    parser.add_argument("--cpu", type=int, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    source_sha, anchors = original(args.input, args.reference)
    sample = read(args.frozen_sample)
    name = args.input.name
    if sample["binary"] != name:
        raise ValueError("frozen sample belongs to a different input")
    seed = int(sample["sample_rule"]["seed"].split(":")[1])
    picked = [hex(int(row["address"], 16)) for row in sample["functions"]]
    if len(picked) != len(set(picked)) or any(int(addr, 16) not in anchors for addr in picked):
        raise ValueError("frozen sample contains duplicate or unverified entries")

    texts = {}
    pins = {}
    for spec in args.export:
        role, path = spec.split("=", 1)
        if role in texts:
            raise ValueError(f"duplicate export {role}")
        digest, entries = parse_export(Path(path))
        pins[role] = digest
        texts[role] = {hex(addr): row.text.splitlines() for addr, row in entries.items()
                       if hex(addr) in picked and row.text.strip()}

    # The archived seed also fixes the discovery context used to mark calls
    # during original execution. A different function list would change its oracle.
    root = args.output
    root.mkdir(parents=True, exist_ok=False)
    inventory = root / "raw" / "inventory"
    inventory.mkdir(parents=True)
    shutil.copyfile(args.frozen_inventory, inventory / f"{name}.json.gz")
    here = Path(__file__).resolve().parent
    sys.path.insert(0, str(here.parent / "native-replay"))
    import replay

    work = root / "work"
    work.mkdir()
    config = SimpleNamespace(out=root, work=work, seed=seed, cpu=str(args.cpu))
    tc = replay.Toolchain(work, str(args.cpu))
    dialects = {key: ("cuts" if key == "cuts" else "generic") for key in texts}
    report = replay.replay_texts(
        config, {"name": name, "path": str(args.input)}, picked, texts, dialects, tc,
        lambda _tool, lines, _address: (False, bool(lines)),
    )
    report["input_sha256"] = source_sha
    report["export_sha256"] = pins
    report["frozen_sample_sha256"] = hashlib.sha256(args.frozen_sample.read_bytes()).hexdigest()
    report["frozen_inventory_sha256"] = hashlib.sha256(args.frozen_inventory.read_bytes()).hexdigest()
    report["cpu"], report["seed"] = args.cpu, seed
    report["scope"] = "Raw whole-export text using the Cuts Anything and shared generic dialect adapters"
    deltas = []
    for baseline, current in zip(sample["functions"], report["functions"], strict=True):
        old, new = baseline["native_defined_vectors"], current["native_defined_vectors"]
        if old != new:
            deltas.append({"address": current["address"], "archived_vectors": old, "current_vectors": new})
    report["original_replayability_changes"] = deltas
    (root / "replay.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"seed": seed, "sampled": report["sampled"],
                      "replayable": report["replayable"], "tools": report["tools"]}, indent=2))


if __name__ == "__main__":
    main()
