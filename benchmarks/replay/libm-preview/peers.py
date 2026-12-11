"""Capture and qualify Kuna's ordinary CLI responses for the Libm_start source witness."""

from argparse import ArgumentParser
from hashlib import file_digest
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter

from oracle import ADDRESS, MEMBER, SIZE, verify_fixture

KUNA_SHA256 = "be2664ed0a727fdef33300706aec1a1bd73b1f1cd58de094bcb8e29bf6576530"
KUNA_VERSION = "kuna 1.1000"


def verify_kuna(executable):
    with Path(executable).open("rb") as source:
        digest = file_digest(source, "sha256").hexdigest()
    if digest != KUNA_SHA256:
        raise ValueError("Kuna executable SHA-256 differs from the pinned release")
    version = subprocess.check_output([executable, "--version"], text=True, timeout=15).strip()
    if version != KUNA_VERSION:
        raise ValueError("Kuna version differs from the pinned release")
    return {"path": str(executable), "sha256": digest, "version": version}


def capture_kuna(executable, image, work):
    """Capture two fresh CLI processes on an already staged source."""
    replies = {}
    started = perf_counter()
    for name, extra in (("decompile", []), ("read", ["--bytes", str(SIZE)])):
        argv = [
            str(executable), name, str(image), f"{ADDRESS:#x}",
            "--addr", "--json", *extra, "--option", "kernelcache", MEMBER,
        ]
        result = subprocess.run(argv, cwd=work, capture_output=True, text=True, timeout=90)
        reply = {"argv": argv, "exit_status": result.returncode,
                 "stdout": result.stdout, "stderr": result.stderr}
        replies[name] = reply
        try:
            reply["reply"] = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            reply["json_error"] = str(exc)
    return (perf_counter() - started) * 1000, replies


def observe_kuna(raw, expected):
    for name in ("decompile", "read"):
        reply = raw[name]
        if reply["exit_status"] != 0:
            raise ValueError(f"Kuna {name} exited with {reply['exit_status']}")
        selected = (
            f"loaded {MEMBER} (entry {expected['fileset_ordinal'] + 1} "
            f"of {expected['fileset_entry_count']},"
        )
        if selected not in reply["stderr"]:
            raise ValueError(f"Kuna {name} did not report the pinned fileset member")

    decompilation = raw["decompile"]["reply"]
    source = raw["read"]["reply"]
    function, = decompilation["functions"]
    provenance, = source["provenance"]
    row, = source["rows"]
    expression, = re.findall(r"(?m)^\s*return\s+([^;\r\n]+);\s*$", function["code"])
    if (
        decompilation["error"] or function["error"]
        or (decompilation["count"], function["address"], function["size"]) != (1, ADDRESS, SIZE)
        or (source["start"], source["end"], source["bytes"]) != (ADDRESS, ADDRESS + SIZE, SIZE)
        or source["truncated"] or source["fixups_coverage"] != "none" or source["fixups"]
        or (provenance["source"], provenance["start"], provenance["end"], provenance["size"])
        != ("file", ADDRESS, ADDRESS + SIZE, SIZE)
        or provenance["overlaps"]
        or (row["address"], row["size"], row["bytes"]) != (ADDRESS, SIZE, source["hex"])
    ):
        raise ValueError("Kuna function extent or source provenance did not match")
    segment = provenance["segment"]
    expected_segment = expected["segment"]
    if (
        segment["permissions"] != "r-x"
        or (segment["name"], segment["start"], segment["file_offset"], segment["file_size"])
        != (expected_segment["name"], expected_segment["address"],
            expected_segment["file_offset"], expected_segment["file_size"])
    ):
        raise ValueError("Kuna read is outside the expected executable segment")
    return {
        "address": function["address"],
        "file_offset": provenance["file_offset"],
        "bytes": source["hex"],
        "size": function["size"],
        "function_name": function["name"],
        "return_expression": expression,
        "return_value": int(expression, 0),
    }


def peer_trial(executable, image, work, expected):
    """Capture both CLI commands, then score address, extent, byte provenance, and return."""
    work.mkdir()
    elapsed, raw = capture_kuna(executable, image, work)
    result = {"engine": "kuna", "elapsed_ms": elapsed, "raw": raw}
    try:
        observation = observe_kuna(raw, expected)
    except (KeyError, IndexError, TypeError, ValueError) as exc:
        result.update(status="rejected", reason=str(exc))
    else:
        fields = ("address", "file_offset", "bytes", "size", "return_value")
        mismatches = [key for key in fields if observation[key] != expected[key]]
        result.update(status="rejected" if mismatches else "accepted", observation=observation)
        if mismatches:
            result["reason"] = f"Kuna differed from the source witness on {', '.join(mismatches)}"
    return result


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("--kuna", type=Path, required=True)
    parser.add_argument("--cpu", type=int, required=True)
    args = parser.parse_args()
    if args.cpu not in set(range(12)) & os.sched_getaffinity(0):
        parser.error("--cpu must be an available Linux CPU in the 0–11 acceptance range")
    os.sched_setaffinity(0, {args.cpu})
    image = args.image.resolve()
    executable = args.kuna.resolve()
    expected = verify_fixture(image)
    release = verify_kuna(executable)
    with TemporaryDirectory(prefix="cuts-libm-kuna-", dir="/tmp") as directory:
        trial = peer_trial(executable, image, Path(directory) / "work", expected)
    print(json.dumps({
        "source_sha256": expected["sha256"],
        "cpu": args.cpu,
        "release": release,
        "trial": trial,
    }, indent=2))
    return int(trial["status"] != "accepted")


if __name__ == "__main__":
    sys.exit(main())
