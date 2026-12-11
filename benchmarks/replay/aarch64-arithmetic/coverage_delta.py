"""Check that a Libm semantic upgrade preserves source and existing effects."""

from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path


def instructions(blocks):
    return {int(row["address"], 0) if isinstance(row["address"], str) else row["address"]: row
            for block in blocks for row in block["instructions"]}


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("pair", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--baseline-ir", type=int, default=29)
    parser.add_argument("--upgraded-rows", type=int, default=88)
    args = parser.parse_args()
    pair = args.pair
    trials = read(pair / "measurements.json")
    baseline, current = (pair / f"{label}-artifacts.json" for label in ("baseline", "current"))
    geometry = read(pair / "summary.json")
    executable, = [segment for segment in geometry["segments"] if segment["protection"] & 4]
    changes = []
    by_mnemonic = Counter()
    unchanged = Counter()
    for old, new in zip(read(baseline), read(current), strict=True):
        assert old["candidate"] == new["candidate"]
        assert old["blocks"] == new["blocks"]
        assert old["result"]["graph_artifact_id"] == new["result"]["graph_artifact_id"]
        assert old["result"]["status"] == new["result"]["status"]
        old_ir, new_ir = (row["ir"]["document"] for row in (old, new))
        assert (old_ir["schema_version"], new_ir["schema_version"]) == (
            args.baseline_ir, args.baseline_ir + 1)
        old_insns, new_insns = (instructions(ir["blocks"]) for ir in (old_ir, new_ir))
        graph = instructions(new["blocks"])
        assert old_insns.keys() == new_insns.keys() == graph.keys()
        for address, old_insn in old_insns.items():
            new_insn = new_insns[address]
            if old_insn == new_insn:
                unchanged[old_insn["status"]] += 1
                continue
            assert old_insn["status"] == "opaque" and new_insn["status"] == "exact"
            assert new_insn["bytes"] == old_insn["bytes"] == graph[address]["bytes"]
            offset = address - executable["address"]
            assert 0 <= offset <= executable["stored_size"] - new_insn["size"]
            mnemonic = graph[address]["text"].split()[0]
            by_mnemonic[mnemonic] += 1
            changes.append(dict(function=new["candidate"]["address"], address=hex(address),
                                file_offset=executable["file_offset"] + offset,
                                bytes=new_insn["bytes"], mnemonic=mnemonic))

    assert len(changes) == args.upgraded_rows
    assert len(changes) + sum(unchanged.values()) == 2228
    assert all(trial["proof"]["source_tuples_sha256"] == trials[0]["proof"]["source_tuples_sha256"]
               for trial in trials)
    assert all(trial["unexplored_ranges"] == trials[0]["unexplored_ranges"] for trial in trials)
    report = dict(input_sha256=geometry["input_sha256"],
                  baseline_export_sha256=sha256(baseline.read_bytes()).hexdigest(),
                  current_export_sha256=sha256(current.read_bytes()).hexdigest(),
                  source_tuples_sha256=trials[0]["proof"]["source_tuples_sha256"],
                  unchanged_by_status=unchanged, upgraded_by_mnemonic=by_mnemonic,
                  unique_upgraded_addresses=len({row["address"] for row in changes}), changed=changes)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
