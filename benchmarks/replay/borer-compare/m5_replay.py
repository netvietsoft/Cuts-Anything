"""Metric 5: behaviour replay.

Main measure: native replay of each tool's decompiled C on the eight real corpus
binaries (benchmarks/replay/native-replay): for a seeded sample of functions per
binary the original machine code runs on generated inputs, each tool's text is
compiled as C against its dialect shim and run on the same inputs, and a function
passes when every input agrees. Results in raw/m5-native/.

Extra row: the repository's oracle-based replay of the 97-function AArch64 fixture
(benchmarks/replay/aarch64-whole) for cuts and Borer, when the local toolchain
allows it, recording exactly what is missing when it does not. Results in
raw/m5-replay/replay.json.

M5_NATIVE=0 or M5_FIXTURE=0 skips one part; REPLAY_SAMPLE sets the functions
sampled per binary (default 100). The native replay runs once per seed: the
gate's BENCH_SEED into raw/m5-native/ (the rows of the summary), then every
seed of M5_EXTRA_SEEDS (default: BENCH_SEED + 1; empty for none) into
raw/m5-native-seed<seed>/; raw/m5-native/seeds.json lists each seed's counts
per binary and tool and their spread (largest minus smallest)."""
import copy
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import borer_cache
from common import Config, loadavg, sha256_file, write_json

FIXTURE_SHA256 = "d8242f045ffd937600f036c6f61808019e481e4fa55a29065c2d7b8662e927fc"


def find_repo():
    src = os.environ.get("CUTS_SRC")
    if src and (Path(src) / "benchmarks/replay/aarch64-whole/oracle.py").exists():
        return Path(src)
    return Path(__file__).resolve().parents[3]


def step(steps, label, argv, cwd, env, timeout=900, stdout_path=None):
    try:
        run = subprocess.run(argv, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)
        record = {"step": label, "argv": [str(a) for a in argv], "exit_code": run.returncode,
                  "stdout_tail": run.stdout[-1500:], "stderr_tail": run.stderr[-1500:]}
        if stdout_path:
            Path(stdout_path).write_text(run.stdout)
    except subprocess.TimeoutExpired:
        record = {"step": label, "argv": [str(a) for a in argv], "exit_code": None, "timed_out": True}
    steps.append(record)
    return record.get("exit_code") == 0


COUNTS = ("passed", "structured_and_passed", "ran", "compiled", "structured")


def extra_seeds(cfg):
    text = os.environ.get("M5_EXTRA_SEEDS")
    if text is None:
        return [cfg.seed + 1]
    return [int(s) for s in text.split(",") if s.strip()]


def native_replay_seeds(cfg):
    """The native replay under the gate's seed and every extra seed, and the
    per-seed counts with their spread."""
    seeds = {cfg.seed: native_replay(cfg, cfg.out / "raw" / "m5-native")}
    for seed in extra_seeds(cfg):
        if seed in seeds:
            continue
        other = copy.copy(cfg)
        other.seed = seed
        seeds[seed] = native_replay(other, cfg.out / "raw" / f"m5-native-seed{seed}")
    write_seeds(cfg.out, seeds)


def write_seeds(out, seeds):
    """raw/m5-native/seeds.json from {seed: {binary: result}} (also used by the fast gate,
    which runs each binary and seed as its own job)."""
    table = {}
    for seed, results in seeds.items():
        for name, result in results.items():
            for tool, row in (result.get("tools") or {}).items():
                for count in COUNTS:
                    table.setdefault(name, {}).setdefault(tool, {}).setdefault(count, {})[str(seed)] = row[count]
                table[name][tool].setdefault("replayable", {})[str(seed)] = result.get("replayable")
    totals = {}
    for name, tools in table.items():
        for tool, counts in tools.items():
            for count, by_seed in counts.items():
                values = [v for v in by_seed.values() if v is not None]
                counts[count] = {"by_seed": by_seed, "spread": (max(values) - min(values)) if values else None}
                if count in COUNTS:
                    for seed, value in by_seed.items():
                        slot = totals.setdefault(tool, {}).setdefault(count, {})
                        slot[seed] = slot.get(seed, 0) + value
    write_json(Path(out) / "raw" / "m5-native" / "seeds.json",
               {"seeds": [str(s) for s in seeds], "binaries": table, "totals": totals})
    for tool, counts in totals.items():
        print(f"m5-native seeds {tool}: passed {counts.get('passed')} "
              f"structured+passed {counts.get('structured_and_passed')}", flush=True)


def native_replay(cfg, out):
    """Native replay on every corpus binary; one JSON per binary and a summary."""
    here = Path(__file__).resolve().parent
    sys.path.insert(0, str(here.parent / "native-replay"))
    import replay  # noqa: E402  (benchmarks/replay/native-replay/replay.py)

    sample = int(os.environ.get("REPLAY_SAMPLE", "100"))
    tc = replay.Toolchain(cfg.work / "native-replay", cfg.cpu)
    (cfg.work / "native-replay").mkdir(parents=True, exist_ok=True)
    results = {}
    for row in cfg.binaries():
        try:
            result = replay.replay_binary(cfg, row, sample, tc, keep_sources=False)
        except Exception as error:  # one binary's failure must not hide the others
            result = {"binary": row["name"], "status": "failed", "error": repr(error)[:1500]}
            write_json(out / f"{row['name']}.json", result)
            results[row["name"]] = result
            print(f"m5-native {row['name']:30} failed: {error!r}"[:300], flush=True)
            continue
        result["status"] = "ran"
        write_json(out / f"{row['name']}.json", result)
        results[row["name"]] = {k: v for k, v in result.items() if k != "functions"}
        z, b = result["tools"]["cuts"], result["tools"]["borer"]
        print(f"m5-native seed {cfg.seed} {row['name']:30} n={result['sampled']} replayable={result['replayable']} "
              f"cuts passed={z['passed']} structured+passed={z['structured_and_passed']} | "
              f"borer passed={b['passed']} structured+passed={b['structured_and_passed']} ({result['seconds']} s)",
              flush=True)
    write_json(out / "summary.json", {"seed": cfg.seed, "sample": sample, "cpu": cfg.cpu,
                                      "load_average_1m": loadavg(), "binaries": results})
    return results


def main():
    cfg = Config()
    if os.environ.get("M5_NATIVE", "1") != "0":
        native_replay_seeds(cfg)
    if os.environ.get("M5_FIXTURE", "1") != "0":
        fixture_replay(cfg)


def fixture_replay(cfg):
    repo = find_repo()
    replay = repo / "benchmarks/replay/aarch64-whole"
    work = cfg.work / "behaviour-replay"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    qemu = os.environ.get("QEMU_AARCH64") or shutil.which("qemu-aarch64") or shutil.which("qemu-aarch64-static")
    bench = Path(cfg.cuts).with_name("cuts-bench")
    need = {
        "qemu-aarch64 (user mode; PATH or QEMU_AARCH64)": qemu,
        "clang": shutil.which("clang"),
        "ld.lld": shutil.which("ld.lld"),
        "llvm-objdump": shutil.which("llvm-objdump"),
        "readelf": shutil.which("readelf"),
        "replay scripts (benchmarks/replay/aarch64-whole)": str(replay) if (replay / "oracle.py").exists() else None,
    }
    result = {"fixture": "97-function AArch64 ELF, benchmarks/replay/aarch64-whole/fixture.c",
              "fixture_sha256_expected": FIXTURE_SHA256, "prerequisites": need,
              "missing": [k for k, v in need.items() if not v], "steps": [],
              "scope_note": "Behaviour is replayed for this one compiler-generated AArch64 fixture only. No oracle exists in the repository for the real corpus binaries, so their output is not behaviour-checked by this gate."}
    out_path = cfg.out / "raw" / "m5-replay" / "replay.json"
    if result["missing"]:
        result["status"] = "not_run"
        write_json(out_path, result)
        print("m5 not run; missing:", ", ".join(result["missing"]))
        return
    env = dict(os.environ, REPLAY=str(replay), CUTS_MCP=cfg.cuts_mcp, CUTS_BENCH=str(bench),
               CUTS_BENCH_WORK=str(work), PYTHONDONTWRITEBYTECODE="1", QEMU_AARCH64=qemu,
               SPECIMEN=str(work / "corpus-aarch64.elf"), ORACLE=str(work / "oracle.json"),
               BORER_BIN=cfg.borer, BORER_NO_UPDATE_CHECK="1",
               PATH=str(Path(qemu).parent) + os.pathsep + os.environ["PATH"])
    steps = result["steps"]
    py = sys.executable
    cpu = cfg.cpu
    if not step(steps, "oracle", [py, replay / "oracle.py"], work, env):
        result["status"] = "oracle_failed"
        write_json(out_path, result)
        print("m5 oracle failed")
        return
    result["fixture_sha256"] = sha256_file(work / "corpus-aarch64.elf")
    result["fixture_matches"] = result["fixture_sha256"] == FIXTURE_SHA256
    oracle = json.loads((work / "oracle.json").read_text())
    routines = oracle.get("routines", {})
    result["oracle_routines"] = len(routines)
    result["oracle_vectors"] = sum(len(r.get("vectors") or []) for r in routines.values())

    # cuts: cold capture, reopen on a fresh server, score against the oracle.
    cuts = {"tool": "cuts"}
    ok = step(steps, "cuts capture cold", ["taskset", "-c", cpu, py, replay / "capture.py", "cold", "cuts-1", cpu], work, env)
    ok = ok and step(steps, "cuts capture reopen", ["taskset", "-c", cpu, py, replay / "capture.py", "reopen", "cuts-1", cpu, "1"], work, env)
    ok = ok and step(steps, "cuts score", [py, replay / "score.py", "cuts-1/export.json", work / "oracle.json",
                                           "cuts-1/restart.json", "cuts-1/observation.json"], work, env)
    cuts["ran"] = ok
    observation = work / "cuts-1/observation.json"
    if observation.exists():
        obs = json.loads(observation.read_text())
        cuts["observation"] = {k: v for k, v in obs.items() if not isinstance(v, (list, dict)) or len(json.dumps(v)) < 1500}
        shutil.copyfile(observation, cfg.out / "raw" / "m5-replay" / "cuts-observation.json") if (cfg.out / "raw" / "m5-replay").exists() else None
    cold = work / "cuts-1/cold.json"
    if cold.exists():
        cuts["cold"] = json.loads(cold.read_text())
    result["cuts"] = cuts

    # Borer: the repository's capture driver, its normalizer (Borer branch only), then
    # the C scorer that compiles the recovered C and runs it under QEMU.
    borer = {"tool": "borer"}
    (work / "borer").mkdir()
    capture = ["taskset", "-c", cpu, py, replay / "capture_competitor.py", "borer", "borer/trial-1"]
    # Through the competitor-output cache when COMPETITOR_CACHE is set (borer_cache.py).
    ok = borer_cache.fixture_capture(
        cfg, steps, capture, work,
        lambda: step(steps, "borer capture", capture, work, env, stdout_path=work / "borer/trial-1.timing"),
        result["fixture_sha256"], replay.parent)
    if ok:
        source = (replay / "adapt_competitors.py").read_text().split("\nkuna = ")[0]
        scope = {}
        cwd = os.getcwd()
        argv = sys.argv
        try:
            os.chdir(work)
            sys.argv = ["adapt_competitors.py", "trial-1"]
            exec(compile(source, "adapt_competitors.py", "exec"), scope)
            text = (work / "borer/trial-1/retained.c").read_text()
            chunks = re.split(r"(?m)^// (\w+) @ (0x[\da-f]+): \d+ instructions, \d+ blocks\n", text)
            scope["score_input"]("borer", [(addr, name, body) for name, addr, body in
                                           zip(chunks[1::3], chunks[2::3], chunks[3::3])])
            steps.append({"step": "borer normalize (score_input from adapt_competitors.py)", "exit_code": 0,
                          "functions": len(chunks) // 3})
        except Exception as error:  # the normalizer asserts on any unexpected rendered form
            ok = False
            steps.append({"step": "borer normalize (score_input from adapt_competitors.py)",
                          "exit_code": 1, "error": repr(error)[:1500]})
        finally:
            os.chdir(cwd)
            sys.argv = argv
    ok = ok and step(steps, "borer score_c", [py, replay / "score_c.py", "borer/normalized.json", "borer/behavior.json",
                                             "--return-omitted", "borer/return-omitted.json"], work, env)
    borer["ran"] = ok
    behavior = work / "borer/behavior.json"
    if behavior.exists():
        data = json.loads(behavior.read_text())
        borer["behavior"] = {k: v for k, v in data.items() if not isinstance(v, (list, dict)) or len(json.dumps(v)) < 1500}
        (cfg.out / "raw" / "m5-replay").mkdir(parents=True, exist_ok=True)
        shutil.copyfile(behavior, cfg.out / "raw" / "m5-replay" / "borer-behavior.json")
    omitted = work / "borer/return-omitted.json"
    if omitted.exists():
        borer["return_omitted_functions"] = len(json.loads(omitted.read_text()))
    timing = work / "borer/trial-1.timing"
    if timing.exists():
        borer["capture_timing"] = timing.read_text().strip()
    borer["not_run"] = ["validate_competitors.py (byte and instruction evidence check): the script requires Kuna and REA captures alongside Borer's"]
    result["borer"] = borer
    result["status"] = "ran" if cuts["ran"] and borer["ran"] else "partial"
    (cfg.out / "raw" / "m5-replay").mkdir(parents=True, exist_ok=True)
    if observation.exists():
        shutil.copyfile(observation, cfg.out / "raw" / "m5-replay" / "cuts-observation.json")
    write_json(out_path, result)
    print("m5", result["status"], "cuts ran:", cuts["ran"], "borer ran:", borer["ran"])
    for record in steps:
        print("   ", record["step"], "exit", record.get("exit_code"))


if __name__ == "__main__":
    main()
