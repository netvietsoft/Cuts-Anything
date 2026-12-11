"""Capture pinned peer responses for the selected return routine in the PS5 ELF."""

from argparse import ArgumentParser
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter

sys.path.append(str(Path(__file__).resolve().parent.parent / "aarch64-whole"))
from paired_crossover import Stdio

SOURCE_SHA256 = "039e3f62a14deb0f87b710a697215065a4d621d3552f69af7b6207e8d1c02c2c"
ADDRESS = "0x7110"
SIZE = 8
RELEASES = {
    "borer": "7c160f4d5dc067855576567774b328539315986dd8aab5950176d8974c20cf6a",
    "kuna": "be2664ed0a727fdef33300706aec1a1bd73b1f1cd58de094bcb8e29bf6576530",
}


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def response_text(reply):
    if reply.get("isError"):
        raise ValueError(reply)
    payload = reply.get("structuredContent")
    return payload if isinstance(payload, str) else reply["content"][0]["text"]


def capture_borer(executable, image, work):
    environment = os.environ | {
        "BORER_NO_UPDATE_CHECK": "1",
        "XDG_CACHE_HOME": str(work / "cache"),
        "XDG_CONFIG_HOME": str(work / "config"),
        "XDG_DATA_HOME": str(work / "data"),
    }
    replies = {}
    with (work / "stderr.log").open("w+") as stderr:
        start_time = perf_counter()
        with subprocess.Popen(
            [executable], cwd=work, env=environment, text=True,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr,
        ) as process:
            try:
                with Stdio(process) as client:
                    for name, arguments in (
                        ("load_binary", {"path": str(image)}),
                        ("decompile", {"address": ADDRESS}),
                        ("disassemble_function", {"address": ADDRESS, "bytes": True}),
                    ):
                        reply = client.send("tools/call", {"name": name, "arguments": arguments})
                        replies[name] = reply
                        if reply.get("isError"):
                            break
                elapsed = (perf_counter() - start_time) * 1000
            finally:
                process.stdin.close()
                try:
                    process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=15)
        stderr.seek(0)
        return elapsed, {"exit_status": process.returncode, "stderr": stderr.read(), "replies": replies}


def capture_kuna(executable, image, work):
    replies = {}
    start_time = perf_counter()
    for name, flags in (("decompile", []), ("read", ["--bytes", str(SIZE)])):
        argv = [executable, name, image, ADDRESS, "--addr", "--json", *flags]
        completed = subprocess.run(argv, cwd=work, capture_output=True, text=True, timeout=90)
        replies[name] = {
            "exit_status": completed.returncode,
            "stderr": completed.stderr,
            "stdout": completed.stdout,
        }
        if completed.returncode:
            break
        try:
            replies[name]["reply"] = json.loads(completed.stdout)
        except json.JSONDecodeError:
            break
    return (perf_counter() - start_time) * 1000, replies


def observe_borer(raw):
    if raw["exit_status"] != 0:
        raise ValueError(f"Borer exited with {raw['exit_status']}")
    replies = raw["replies"]
    loaded = response_text(replies["load_binary"])
    code = response_text(replies["decompile"])
    disassembly = response_text(replies["disassemble_function"])
    load = re.search(
        r"(?m)^\s*LOAD0\s+0x0\s+0x[0-9a-f]+\s+(0x[0-9a-f]+)\s+0x[0-9a-f]+\s+--x\s",
        loaded,
    )
    signature = f" @ {ADDRESS}: 2 instructions, 1 blocks"
    target = re.search(r"(?m)^return &g64_([0-9a-f]+);$", code)
    rows = re.findall(r"(?m)^(0x[0-9a-f]+) +((?:[0-9a-f]{2} )*[0-9a-f]{2}) +([^\n]+)$", disassembly)
    if SOURCE_SHA256 not in loaded or not load or signature not in code or signature not in disassembly:
        raise ValueError("Borer identity, executable mapping or routine header did not match")
    if not target or len(rows) != 2 or rows[0][0] != ADDRESS or rows[1][0] != "0x7117":
        raise ValueError("Borer return statement or two disassembly rows did not match")
    if rows[0][2] != f"lea rax,[rel {target[1]}h]" or rows[1][2].strip() != "ret":
        raise ValueError("Borer return address and disassembly disagree")
    return {
        "address": int(ADDRESS, 16),
        "file_offset": int(ADDRESS, 16) + int(load[1], 16),
        "bytes": "".join(row[1].replace(" ", "") for row in rows),
        "return_value": int(target[1], 16),
    }


def observe_kuna(raw):
    for reply in raw.values():
        if reply["exit_status"] != 0:
            raise ValueError(f"Kuna exited with {reply['exit_status']}")
    decompilation = raw["decompile"]["reply"]
    source = raw["read"]["reply"]
    function, = decompilation["functions"]
    provenance, = source["provenance"]
    row, = source["rows"]
    address = int(ADDRESS, 16)
    target = re.search(r"(?m)^  return (0x[0-9a-f]+);$", function["code"])
    if (decompilation["error"] or function["error"] or not target
            or function["address"] != address or source["start"] != address
            or source["bytes"] != SIZE or source["truncated"]
            or (provenance["source"], provenance["start"], provenance["size"]) != ("file", address, SIZE)
            or (row["address"], row["size"], row["bytes"]) != (address, SIZE, source["hex"])):
        raise ValueError("Kuna return statement or source provenance did not match")
    return {
        "address": address, "file_offset": provenance["file_offset"], "bytes": source["hex"],
        "return_value": int(target[1], 16),
    }


def peer_trial(engine, executable, image, work, expected):
    """Use an already staged and checked input, returning elapsed time and raw and scored evidence."""
    work.mkdir()
    capture, observe = {
        "borer": (capture_borer, observe_borer),
        "kuna": (capture_kuna, observe_kuna),
    }[engine]
    elapsed, raw = capture(executable, image, work)
    result = {"engine": engine, "elapsed_ms": elapsed, "raw": raw}
    try:
        observation = observe(raw)
    except (KeyError, IndexError, TypeError, ValueError) as exc:
        result.update(status="rejected", reason=str(exc))
    else:
        matches = all(value == expected[key] for key, value in observation.items())
        result.update(status="accepted" if matches else "rejected", observation=observation)
        if not matches:
            result["reason"] = "Peer observation differed from the independent fixture oracle"
    return result


def main():
    from oracle import verify_fixture

    parser = ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("--borer", type=Path, required=True)
    parser.add_argument("--kuna", type=Path, required=True)
    parser.add_argument("--cpu", type=int, required=True)
    parser.add_argument("--rounds", type=int, default=4)
    args = parser.parse_args()
    if args.rounds < 2 or args.rounds % 2:
        parser.error("--rounds must be a positive multiple of two")
    if args.cpu not in os.sched_getaffinity(0):
        parser.error("--cpu must be available in the current Linux process affinity")
    os.sched_setaffinity(0, {args.cpu})
    source = args.image.resolve()
    expected = verify_fixture(source)
    paths = {engine: getattr(args, engine).resolve() for engine in RELEASES}
    releases = {}
    for engine, path in paths.items():
        actual = digest(path)
        if actual != RELEASES[engine]:
            parser.error(f"{engine} executable SHA-256 differs from the pinned release")
        version = subprocess.check_output([path, "--version"], text=True, timeout=15).strip()
        releases[engine] = {"path": str(path), "sha256": actual, "version": version}
    result = {
        "source_sha256": expected["sha256"],
        "cpu": args.cpu,
        "kernel": platform.release(),
        "python": platform.python_version(),
        "releases": releases,
        "timing": (
            "Wall milliseconds from before spawning the first process through decoding the last "
            "peer reply. Borer uses a fresh MCP session and fresh XDG directories. Kuna uses "
            "two fresh CLI processes. Staging, cache warming, scoring and Borer shutdown are excluded."
        ),
        "trials": [],
    }
    with TemporaryDirectory(prefix="cuts-ps5-peers-", dir="/tmp") as root:
        root = Path(root)
        result["storage"] = subprocess.check_output(
            ["findmnt", "-n", "-o", "FSTYPE", "--target", root], text=True,
        ).strip()
        for sequence in range(args.rounds):
            order = list(paths) if sequence % 2 == 0 else list(reversed(paths))
            for engine in order:
                trial = root / f"{sequence}-{engine}"
                trial.mkdir()
                image = Path(shutil.copyfile(source, trial / source.name))
                if digest(image) != expected["sha256"]:
                    raise ValueError("Staged source identity differs from the oracle")
                digest(paths[engine])
                trial_result = peer_trial(engine, paths[engine], image, trial / "work", expected)
                result["trials"].append(dict(trial_result, round=sequence + 1))
    print(json.dumps(result, indent=2))
    return int(any(trial["status"] != "accepted" for trial in result["trials"]))


if __name__ == "__main__":
    sys.exit(main())
