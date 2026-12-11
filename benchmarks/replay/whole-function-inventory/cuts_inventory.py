#!/usr/bin/env python3
"""Time the public MCP discovery and inventory export with the peer runner's sandbox."""

import argparse
from datetime import datetime, timezone
import importlib.util
import json
from pathlib import Path
import re
import signal
import subprocess
import sys
import time


def load_adapter(path):
    spec = importlib.util.spec_from_file_location("peer_inventory", path)
    peer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(peer)
    return peer


def address(row):
    value = row["candidate"]["address"]
    return int(value, 0) if isinstance(value, str) else value


def inventory(rpc, image, input_sha256, phases, started):
    def call(name, **arguments):
        result = json.loads(rpc.call(name, **arguments))
        if result.get("status") in {"failed", "unsupported"}:
            raise ValueError(f"{name} returned {result.get('status')}: {str(result)[:500]}")
        return result

    imported = call("import_artifact", path=f"/corpus/{image}")
    if imported["binary_id"] != input_sha256:
        raise ValueError("imported binary does not match the pinned input")
    phases["imported_wall_s"] = time.monotonic() - started
    plan = call("prepare_sweep", binary_id=input_sha256)
    phases["prepared_wall_s"] = time.monotonic() - started
    count = plan["candidate_count"]
    if count == 0 or plan["pending"] != count:
        raise ValueError("a fresh inventory should contain pending candidates")
    offset = 0
    entries = []
    while offset is not None:
        page = call("read_sweep_page", binary_id=input_sha256, sweep_id=plan["sweep_id"],
                    offset=offset, limit=128)
        if page["offset"] != len(entries):
            raise ValueError("unexpected inventory page offset")
        entries.extend(page["entries"])
        offset = page["next_offset"]
        if offset is not None and (offset != len(entries) or offset >= count):
            raise ValueError("inconsistent inventory cursor")
        if len(entries) > count:
            raise ValueError("inventory returned more rows than announced")
    if len(entries) != count:
        raise ValueError("inventory did not return every candidate")
    phases["last_inventory_reply_wall_s"] = time.monotonic() - started
    return plan, entries


def run_trial(peer, tool, home, image, expected_sha, trial_number, cpu):
    home.mkdir(parents=True)
    env = peer.state(home)
    G = peer.G
    inner = [
        f"/tool/{tool.name}", "--jobs", "1", "--sweep-jobs", "1", "--jobs-per-binary", "1",
        "--store", "/out/store", "--import-root", "/corpus",
        "--tools", "import_artifact,prepare_sweep,read_sweep_page",
    ]
    argv = [
        "taskset", "-c", str(cpu),
        *G.sandbox(home, [(tool.parent, "/tool"), (G.HERE, "/gctool")], env=env),
        "/usr/bin/python3", "-I", "/gctool/timer.py", "/out/tmp/precise.json",
        G.GNU_TIME, "-q", "-f", "%e %U %S %M", "-o", "/out/tmp/time.txt", *inner,
    ]
    transcript = []
    phases = {}
    plan = None
    entries = []
    error = None
    timed_out = False
    with (home / "stderr.txt").open("wb") as stderr:
        started = time.monotonic()
        proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=stderr, start_new_session=True)
        sampler = G.TreeSampler(proc.pid)
        sampler.start()
        rpc = peer.Rpc(proc, started + peer.TIME_BUDGET_S, transcript)
        try:
            rpc.send("initialize", {
                "protocolVersion": "2024-11-05", "capabilities": {},
                "clientInfo": {"name": "native-inventory-benchmark", "version": "1"},
            })
            rpc.send("notifications/initialized", {}, notify=True)
            phases["initialized_wall_s"] = time.monotonic() - started
            plan, entries = inventory(rpc, image, expected_sha, phases, started)
        except (RuntimeError, TimeoutError, EOFError, OSError, ValueError, KeyError) as exc:
            timed_out = isinstance(exc, TimeoutError)
            error = f"{type(exc).__name__}: {exc}"
        finally:
            rpc.close()
            proc.stdin.close()
            try:
                proc.wait(timeout=4)
            except subprocess.TimeoutExpired:
                proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=8)
                timed_out = True
            outer = time.monotonic() - started
            proc.stdout.close()
            sampler.stop_flag.set()
            sampler.join()

    starts = [address(row) for row in entries]
    if sorted(set(starts)) != starts:
        error = "inventory must contain unique sorted starts"
    starts_path = home / "starts.json"
    peer.dump(starts_path, [hex(value) for value in starts])
    peer.dump(home / "reported.json", entries)
    peer.dump(home / "rpc.json", transcript)
    peer.dump(home / "prepared.json", plan)
    precise_path = home / "tmp/precise.json"
    gnu_time_path = home / "tmp/time.txt"
    precise = json.loads(precise_path.read_text()) if precise_path.exists() else {}
    gnu_time = gnu_time_path.read_text().strip().splitlines() if gnu_time_path.exists() else []
    gnu_rss = int(gnu_time[-1].split()[3]) if gnu_time and len(gnu_time[-1].split()) == 4 else None
    metrics = {
        "argv": inner, "wall_s": precise.get("wall_s"), "outer_wall_s": outer,
        "cpu_s": precise["user_s"] + precise["sys_s"] if precise else None,
        "peak_rss_kib_gnu_time": gnu_rss, "peak_rss_kib_tree_sampled": sampler.peak_kib,
        "peak_rss_kib": max(gnu_rss or 0, sampler.peak_kib),
        "exit_code": proc.returncode, "timed_out": timed_out, "phases": phases,
    }
    store_bytes = sum(path.stat().st_size for path in (home / "store").rglob("*")
                      if path.is_file() and not path.is_symlink())
    complete = bool(starts and precise and not error)
    result = {
        "image": image, "tool": "cuts", "trial": trial_number, "cpu": cpu,
        "input_sha256": expected_sha, "status": peer.status_for(metrics, complete),
        "metrics": metrics, "reported_rows": len(entries), "distinct_starts": len(set(starts)),
        "original_address_delta_subtracted": "0x0", "starts_sha256": peer.digest(starts_path),
        "plan_discovery_status": plan.get("discovery_status") if plan else None,
        "retained_store_bytes": store_bytes, "error": error,
    }
    peer.dump(home / "trial.json", result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer-adapter", type=Path, required=True)
    parser.add_argument("--tool", type=Path, required=True)
    parser.add_argument("--expect-tool-sha", required=True)
    parser.add_argument("--cpu", type=int, default=28)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("inputs", nargs="+", help="Pinned corpus names and SHA-256 values as name=sha")
    args = parser.parse_args()
    if args.rounds < 1 or any(not re.fullmatch(r"[\w.\-]+=[0-9a-f]{64}", s) for s in args.inputs):
        parser.error("positive rounds and input names with SHA-256 pins are required")
    inputs = dict(item.split("=") for item in args.inputs)
    if len(inputs) != len(args.inputs):
        parser.error("duplicate input names")
    peer = load_adapter(args.peer_adapter)
    peer.CPU = args.cpu
    peer.G.CPU = args.cpu
    tool = args.tool.resolve()
    if peer.digest(tool) != args.expect_tool_sha:
        raise ValueError("wrong Cuts Anything executable digest")
    for name, digest in inputs.items():
        if peer.digest(peer.CORPUS / name) != digest:
            raise ValueError(f"wrong input digest for {name}")
    args.output.mkdir(parents=True, exist_ok=False)
    measurements = {
        "started_utc": datetime.now(timezone.utc).isoformat(), "cpu": args.cpu,
        "tool": {"version": subprocess.check_output([tool, "--version"], text=True).strip(),
                 "sha256": args.expect_tool_sha},
        "peer_adapter_sha256": peer.digest(args.peer_adapter), "inputs": inputs, "trials": [],
    }
    for trial in range(1, args.rounds + 1):
        order = list(inputs) if trial % 2 else list(reversed(inputs))
        for name in order:
            result = run_trial(peer, tool, args.output / name / f"{trial:02}-cuts", name,
                               inputs[name], trial, args.cpu)
            measurements["trials"].append(result)
            peer.dump(args.output / "evidence.json", measurements)
            print(name, trial, result["status"], result["distinct_starts"],
                  result["metrics"]["wall_s"], flush=True)
    measurements["finished_utc"] = datetime.now(timezone.utc).isoformat()
    peer.dump(args.output / "evidence.json", measurements)
    return 0 if all(row["status"] == "complete" for row in measurements["trials"]) else 1


if __name__ == "__main__":
    sys.exit(main())
