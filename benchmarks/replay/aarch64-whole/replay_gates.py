"""Apply the Rust runner's common gates to recorded, independently scored captures."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory


def verify(bench, image, results, captures, workload):
    gate = results / f"{workload}-gates.json"
    gate_sha = sha256(gate.read_bytes()).hexdigest()
    with TemporaryDirectory(prefix="cuts-qualification-") as tmp:
        scratch = Path(tmp)
        identities = {}
        commands = []
        for capture in captures:
            engine = capture.get("tool") or capture["engine"]
            label = f"{engine}-{capture['trial']}"
            identities[label] = (engine, capture["trial"])
            observation = scratch / f"{label}.json"
            relevant = {"first": capture["first"]} if workload == "first" else capture
            observation.write_text(json.dumps(relevant, separators=(",", ":")) + "\n")
            commands.append(dict(name=label, version=capture.get("tool_version", "pinned in measurements.json"),
                workers=1, settings="Replay of independently scored observation", argv=["/usr/bin/cat", str(observation)]))
        case = dict(name=f"AArch64 whole-image / {workload}", workload=workload,
            host_conditions="Qualification replay only. Engine latency is recorded separately.",
            input=dict(path=str(image), sha256="d8242f045ffd937600f036c6f61808019e481e4fa55a29065c2d7b8662e927fc"),
            oracle=dict(path=str(gate), sha256=gate_sha), commands=commands)
        case_path = scratch / "case.json"
        case_path.write_text(json.dumps(case, indent=2) + "\n")
        replay = subprocess.run([bench, str(case_path), "--cache", "cold", "--trials", "1"],
                                check=True, capture_output=True, text=True)
        report = json.loads(replay.stdout)

    assert report["schema_version"] == 3 and not report["errors"]
    assert report["input_sha256_after"] == case["input"]["sha256"]
    assert report["oracle_sha256_after"] == gate_sha
    outcomes = []
    for trial in report["trials"]:
        assert not trial["errors"], trial["errors"]
        engine, index = identities[trial["command"]]
        assessment = trial["qualification"]
        outcomes.append(dict(engine=engine, trial=index, qualifies=assessment["qualifies"],
            execution_ok=assessment["execution_ok"], function_discovery=assessment["function_discovery"],
            semantic_correctness=assessment["semantic_correctness"],
            source_evidence=assessment["source_evidence"], coverage=assessment["coverage"]))
    return dict(oracle_sha256=gate_sha, trials=outcomes)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bench", type=Path)
    parser.add_argument("image", type=Path)
    parser.add_argument("results", type=Path)
    args = parser.parse_args()
    results = args.results.resolve()
    captures = json.loads((results / "observations.json").read_text())
    report = {workload: verify(args.bench.resolve(), args.image.resolve(), results, captures, workload)
              for workload in ("first", "whole")}
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
