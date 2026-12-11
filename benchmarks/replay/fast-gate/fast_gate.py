"""cuts-only fast gate: every correctness row of the Borer gate and of the Ghidra
comparison, with only cuts run, in parallel, and the competitors' outputs taken from the
competitor-output cache (../competitor-cache) under its proof rules. See README.md.

Usage (WSL or Linux, from anywhere):
    CUTS_BIN=... CUTS_MCP_BIN=... CUTS_SRC=... BORER_BIN=... FAST_OUT=<results dir> \\
        python3 fast_gate.py [run]
    python3 fast_gate.py compare <fast gate results dir>   # redo only the baseline comparison

Environment (defaults in brackets):
    FAST_CPUS          CPUs the jobs run on, one job per CPU [3-10]
    FAST_WORK          scratch on local ext4 [~/cuts-bench/work/fast-<basename of FAST_OUT>]
    COMPETITOR_CACHE   cache directory [~/cuts-bench/competitor-cache]
    BORER_BASELINE     Borer gate results to compare with [benchmarks/results/borer-compare-batch11]
    GHIDRA_BASELINE    Ghidra comparison to compare with [benchmarks/results/ghidra-compare-3];
                       FAST_GHIDRA=0 leaves the Ghidra rows out (and says so)
    BENCH_CORPUS, QEMU_AARCH64, SWEEP_BUDGET_S, CUTS_PREPARE_ARGS, BENCH_SEED, M5_EXTRA_SEEDS
                       as for run_gate.sh
Exit status: 0 (PASS) when every correctness row equals the baseline's or improves on it and
the gate self-check passed; 4 (PARTIAL PASS) when that holds for a run that covered less than
the baseline (FAST_ONLY, FAST_GHIDRA=0); 3 (FAIL) when a row or cuts check regressed, a
competitor value changed with unchanged inputs, a row is missing or a self-check failed; 1
when a job failed. The driver pins itself to FAST_CPUS too, so its own work (store copies,
merging, the comparison) never runs on other CPUs."""
import json
import os
import queue
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPLAY = HERE.parent
REPO = REPLAY.parents[1]
BC = REPLAY / "borer-compare"
GC = REPLAY / "ghidra-compare"
for _p in (BC, REPLAY / "competitor-cache", HERE):
    sys.path.insert(0, str(_p))

import compare_baseline as CB  # noqa: E402
import competitor_cache as CC  # noqa: E402

PY = sys.executable
TASKS = ["find_function_by_name", "find_by_string", "find_by_address", "decompile", "xrefs_to", "callers"]


def cpu_list(text):
    out = []
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-")
            out += list(range(int(lo), int(hi) + 1))
        else:
            out.append(int(part))
    return out


def need(name):
    value = os.environ.get(name)
    if not value:
        raise SystemExit(f"{name} must be set")
    return str(Path(value).expanduser().resolve())


def read_json(path):
    import gzip
    path = Path(path)
    if path.suffix == ".gz":
        with gzip.open(path, "rt", encoding="utf-8") as f:
            return json.load(f)
    return json.loads(path.read_text())


def write_json(path, data):
    import gzip
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    if path.suffix == ".gz":
        with gzip.open(tmp, "wt", encoding="utf-8") as f:
            json.dump(data, f)
    else:
        tmp.write_text(json.dumps(data, indent=1) + "\n")
    os.replace(tmp, path)


class Run:
    def __init__(self):
        self.out = Path(need("FAST_OUT"))
        self.cuts, self.cuts_mcp, self.borer = need("CUTS_BIN"), need("CUTS_MCP_BIN"), need("BORER_BIN")
        self.src = need("CUTS_SRC")
        self.cpus = cpu_list(os.environ.get("FAST_CPUS", "3-10"))
        self.work = Path(os.path.expanduser(os.environ.get("FAST_WORK", f"~/cuts-bench/work/fast-{self.out.name}")))
        self.cache = Path(os.path.expanduser(os.environ.get("COMPETITOR_CACHE", "~/cuts-bench/competitor-cache")))
        self.corpus = Path(os.path.expanduser(os.environ.get("BENCH_CORPUS", "~/cuts-bench/corpus")))
        self.borer_baseline = Path(os.environ.get("BORER_BASELINE", REPO / "benchmarks/results/borer-compare-batch11"))
        self.ghidra_baseline = Path(os.environ.get("GHIDRA_BASELINE", REPO / "benchmarks/results/ghidra-compare-3"))
        self.ghidra = os.environ.get("FAST_GHIDRA", "1") != "0"
        if not (self.borer_baseline / "summary.json").is_file():
            raise SystemExit("BORER_BASELINE must point to a completed Borer gate containing summary.json")
        if self.ghidra and not (self.ghidra_baseline / "manifest.json").is_file():
            raise SystemExit("GHIDRA_BASELINE must point to a completed Ghidra comparison containing manifest.json")
        self.speed = os.environ.get("FAST_SPEED", "1") != "0"
        self.seed = int(os.environ.get("BENCH_SEED", "20261119"))
        extra = os.environ.get("M5_EXTRA_SEEDS")
        self.seeds = [self.seed] + ([int(s) for s in extra.split(",") if s.strip()] if extra is not None
                                    else [self.seed + 1])
        self.jobs = self.out / "jobs"
        self.logs = self.out / "logs"
        # Every output this run stores in the cache names it (competitor_cache.Cache.run).
        self.run_label = f"fast gate {self.out.name} {time.strftime('%Y-%m-%dT%H:%M:%S%z')}"

    def env(self, cpu, **extra):
        env = dict(os.environ)
        env.update(CUTS_BIN=self.cuts, CUTS_MCP_BIN=self.cuts_mcp, BORER_BIN=self.borer, CUTS_SRC=self.src,
                   BENCH_CORPUS=str(self.corpus), COMPETITOR_CACHE=str(self.cache), COMPETITOR_CACHE_MODE="reuse",
                   BENCH_FAST="1", BENCH_CPU=str(cpu), BENCH_SWEEP_CPUS=str(cpu), CUTS_SWEEP_WORKERS="1",
                   PYTHONDONTWRITEBYTECODE="1", BORER_NO_UPDATE_CHECK="1", BENCH_SEED=str(self.seed),
                   COMPETITOR_CACHE_RUN=self.run_label)
        env.pop("BENCH_ONLY", None)
        if not env.get("QEMU_AARCH64") and (Path.home() / "cuts-bench/tools/qemu-aarch64").exists():
            env["QEMU_AARCH64"] = str(Path.home() / "cuts-bench/tools/qemu-aarch64")
        env.update({k: str(v) for k, v in extra.items()})
        return env


# ------------------------------------------------------------------ jobs

class Job:
    def __init__(self, name, argv, env, deps=(), prepare=None, priority=0, cwd=None):
        self.name, self.argv, self.env, self.deps = name, argv, env, list(deps)
        self.prepare, self.priority, self.cwd = prepare, priority, cwd
        self.status, self.cpu, self.started, self.seconds, self.returncode = "pending", None, None, None, None


def schedule(jobs, cpus, logs):
    """Runs jobs on the CPU list, one job per CPU, each pinned with taskset to its CPU,
    dependencies first and longest work first."""
    logs.mkdir(parents=True, exist_ok=True)
    by_name = {j.name: j for j in jobs}
    free = list(cpus)
    done = queue.Queue()
    running = 0

    def start(job, cpu):
        def body():
            job.started = time.perf_counter()
            try:
                if job.prepare:
                    job.prepare(cpu)
                env = job.env(cpu) if callable(job.env) else job.env
                with open(logs / f"{job.name.replace(':', '_')}.log", "w") as log:
                    proc = subprocess.run(["taskset", "-c", str(cpu), *job.argv], env=env, cwd=job.cwd,
                                          stdout=log, stderr=subprocess.STDOUT)
                job.returncode = proc.returncode
            except Exception as error:  # noqa: BLE001  (a job's own failure, reported below)
                job.returncode = -1
                with open(logs / f"{job.name.replace(':', '_')}.log", "a") as log:
                    log.write(f"\nfast gate: job failed before or while starting: {error!r}\n")
            job.seconds = round(time.perf_counter() - job.started, 2)
            done.put(job)
        job.status, job.cpu = "running", cpu
        threading.Thread(target=body, daemon=True).start()

    while True:
        for job in jobs:
            if job.status == "pending" and any(by_name[d].status in ("failed", "skipped") for d in job.deps):
                job.status = "skipped"
        ready = sorted((j for j in jobs if j.status == "pending" and all(by_name[d].status == "ok" for d in j.deps)),
                       key=lambda j: -j.priority)
        while ready and free:
            start(ready.pop(0), free.pop(0))
            running += 1
        if not running:
            break
        job = done.get()
        running -= 1
        free.append(job.cpu)
        job.status = "ok" if job.returncode == 0 else "failed"
        print(f"fast gate: {job.name:34} {job.status:7} cpu {job.cpu:>2} {job.seconds:8.1f} s", flush=True)
    return {j.name: {"status": j.status, "cpu": j.cpu, "seconds": j.seconds, "returncode": j.returncode}
            for j in jobs}


def copy_store(src, dest):
    shutil.rmtree(dest, ignore_errors=True)
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(src, dest, symlinks=True)


def build_jobs(r, names, weights):
    """One job per step and binary (two replay seeds each), plus the fixture replay."""
    jobs = []
    manifest = r.out / "manifest.json"

    def base(b, task_dir, store_copy=None):
        """manifest, targets, inventory and metric 1 results of binary b, in task_dir; the
        step's work directory (BENCH_WORK/<binary>) is created next to the store copy."""
        task_dir.mkdir(parents=True, exist_ok=True)
        if store_copy is not None:
            (store_copy.parent / b).mkdir(parents=True, exist_ok=True)
        shutil.copyfile(manifest, task_dir / "manifest.json")
        inv = r.jobs / b / "inv"
        if (inv / "targets.json").exists():
            shutil.copyfile(inv / "targets.json", task_dir / "targets.json")
            (task_dir / "raw" / "inventory").mkdir(parents=True, exist_ok=True)
            shutil.copyfile(inv / "raw" / "inventory" / f"{b}.json.gz", task_dir / "raw" / "inventory" / f"{b}.json.gz")
        (task_dir / "raw" / "m1-sweep").mkdir(parents=True, exist_ok=True)
        for tool in ("cuts", "borer"):
            rec = read_json(r.jobs / b / "m1" / "raw" / "m1-sweep" / f"{b}.{tool}.json")
            if tool == "cuts" and store_copy is not None and rec.get("store"):
                copy_store(Path(rec["store"]), store_copy)
                rec["store"] = str(store_copy)
            write_json(task_dir / "raw" / "m1-sweep" / f"{b}.{tool}.json", rec)

    for b in names:
        w = weights.get(b, 1.0)
        out_m1 = r.jobs / b / "m1"

        def prep_m1(cpu, out_m1=out_m1):
            out_m1.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(manifest, out_m1 / "manifest.json")
        jobs.append(Job(f"m1:{b}", [PY, str(BC / "m1_sweep.py")],
                        lambda cpu, b=b: r.env(cpu, BENCH_OUT=r.jobs / b / "m1", BENCH_WORK=r.work / b, BENCH_ONLY=b),
                        prepare=prep_m1, priority=1000 + w))
        if r.speed:
            out_speed = r.jobs / b / "speed"

            def prep_speed(cpu, out_speed=out_speed):
                out_speed.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(manifest, out_speed / "manifest.json")
            # The instruction-count guard (speed_guard.py): metric 1's commands again, under perf stat.
            jobs.append(Job(f"speed:{b}", [PY, str(HERE / "speed_guard.py"), "run"],
                            lambda cpu, b=b, out_speed=out_speed: r.env(cpu, BENCH_OUT=out_speed,
                                                                        BENCH_WORK=r.work / b / "speed", BENCH_ONLY=b),
                            prepare=prep_speed, priority=950 + w))

        def prep_inv(cpu, b=b):
            base(b, r.jobs / b / "inv")
        jobs.append(Job(f"inv:{b}", [PY, str(BC / "inventory.py")],
                        lambda cpu, b=b: r.env(cpu, BENCH_OUT=r.jobs / b / "inv", BENCH_WORK=r.work / b, BENCH_ONLY=b),
                        deps=[f"m1:{b}"], prepare=prep_inv, priority=900 + w))
        deps = [f"inv:{b}"]
        if r.ghidra:
            jobs.append(Job(f"ghidra-cache:{b}", [PY, str(GC / "ghidra_cache.py"), "materialize", "--cache", str(r.cache),
                                                  "--gate", str(r.jobs / b / "inv"), "--out", str(r.jobs / b / "gh"),
                                                  "--binary", b, "--borer", r.borer,
                                                  "--scratch", str(r.work / b / "gh-scratch")],
                            lambda cpu: r.env(cpu), deps=[f"inv:{b}"], priority=850 + w))
            deps_m5 = deps + [f"ghidra-cache:{b}"]
        else:
            deps_m5 = deps
        for seed in r.seeds:
            d = r.jobs / b / f"m5-{seed}"

            def prep_m5(cpu, b=b, d=d, seed=seed):
                base(b, d, r.work / b / f"m5-{seed}" / "cuts-store")
            extra = {"GHIDRA_TEXTS": r.jobs / b / "gh" / "raw" / "ghidra-texts"} if r.ghidra else {}
            jobs.append(Job(f"m5:{b}:{seed}", [PY, str(HERE / "fast_gate.py"), "native"],
                            lambda cpu, b=b, d=d, seed=seed, extra=extra: r.env(
                                cpu, BENCH_OUT=d, BENCH_WORK=r.work / b / f"m5-{seed}", BENCH_ONLY=b,
                                BENCH_SEED=seed, **extra),
                            deps=deps_m5, prepare=prep_m5, priority=500 + 3 * w))
        d4 = r.jobs / b / "m4"
        jobs.append(Job(f"m4:{b}", [PY, str(BC / "m4_quality.py")],
                        lambda cpu, b=b, d4=d4: r.env(cpu, BENCH_OUT=d4, BENCH_WORK=r.work / b / "m4", BENCH_ONLY=b),
                        deps=deps, prepare=lambda cpu, b=b, d4=d4: base(b, d4, r.work / b / "m4" / "cuts-store"),
                        priority=300 + w))
        # Metrics 2 and 3: cuts's routes once each, untimed (BENCH_FAST), for what they answer.
        d2 = r.jobs / b / "m2"
        jobs.append(Job(f"m2:{b}", [PY, str(BC / "m2_first.py")],
                        lambda cpu, b=b, d2=d2: r.env(cpu, BENCH_OUT=d2, BENCH_WORK=r.work / b / "m2", BENCH_ONLY=b),
                        deps=deps, prepare=lambda cpu, b=b, d2=d2: base(b, d2), priority=200 + w))
        d3 = r.jobs / b / "m3"
        jobs.append(Job(f"m3:{b}", [PY, str(BC / "m3_warm.py")],
                        lambda cpu, b=b, d3=d3: r.env(cpu, BENCH_OUT=d3, BENCH_WORK=r.work / b / "m3", BENCH_ONLY=b),
                        deps=deps, prepare=lambda cpu, b=b, d3=d3: base(b, d3, r.work / b / "m3" / "cuts-store"),
                        priority=200 + w))
        d6 = r.jobs / b / "m6"
        jobs.append(Job(f"m6:{b}", [PY, str(BC / "m6_agent.py")],
                        lambda cpu, b=b, d6=d6: r.env(cpu, BENCH_OUT=d6, BENCH_WORK=r.work / b / "m6", BENCH_ONLY=b),
                        deps=deps, prepare=lambda cpu, b=b, d6=d6: base(b, d6, r.work / b / "m6" / "cuts-store"),
                        priority=400 + 2 * w))
    fx = r.jobs / "_fixture"

    def prep_fixture(cpu):
        fx.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(manifest, fx / "manifest.json")
    jobs.append(Job("m5-fixture", [PY, str(BC / "m5_replay.py")],
                    lambda cpu: r.env(cpu, BENCH_OUT=fx, BENCH_WORK=r.work / "_fixture", M5_NATIVE="0"),
                    prepare=prep_fixture, priority=600))
    return jobs


def native_job():
    """Inside one m5 job: the native replay of one binary under one seed."""
    import m5_replay
    from common import Config
    cfg = Config()
    m5_replay.native_replay(cfg, cfg.out / "raw" / "m5-native")


# ------------------------------------------------------------------ merge

def merge(r, names):
    raw = r.out / "raw"
    targets = {}
    proofs = []
    for b in names:
        jb = r.jobs / b

        def take(sub, pattern, dest_sub=None):
            src = jb / sub / "raw" / (dest_sub or "")
            for path in sorted(src.glob(pattern)) if src.exists() else []:
                dest = raw / (dest_sub or "") / path.name
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(path, dest)
        take("m1", f"{b}.*.json", "m1-sweep")
        take("inv", f"{b}.json.gz", "inventory")
        if (jb / "inv" / "targets.json").exists():
            targets.update(read_json(jb / "inv" / "targets.json"))
        take("m4", f"{b}*", "m4-quality")
        if (jb / "m4" / "samples").exists():
            shutil.copytree(jb / "m4" / "samples", r.out / "samples", dirs_exist_ok=True)
        take("m6", f"{b}.json", "m6-agent")
        take("m2", f"{b}.json", "m2-first")
        take("m3", f"{b}.json", "m3-warm")
        if (jb / "speed" / "speed.json").exists():
            (raw / "speed").mkdir(parents=True, exist_ok=True)
            shutil.copyfile(jb / "speed" / "speed.json", raw / "speed" / f"{b}.json")
        for seed in r.seeds:
            src = jb / f"m5-{seed}" / "raw" / "m5-native" / f"{b}.json"
            sub = "m5-native" if seed == r.seed else f"m5-native-seed{seed}"
            if src.exists():
                (raw / sub).mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, raw / sub / f"{b}.json")
        for proof in sorted(jb.glob("*/raw/competitor-cache/*.json")):
            proofs.append(read_json(proof))
    write_json(r.out / "targets.json", targets)
    fx = r.jobs / "_fixture" / "raw" / "m5-replay"
    if fx.exists():
        shutil.copytree(fx, raw / "m5-replay", dirs_exist_ok=True)
    for proof in sorted((r.jobs / "_fixture").glob("raw/competitor-cache/*.json")):
        proofs.append(read_json(proof))
    # The per-seed summaries and seeds.json, as m5_replay.native_replay_seeds writes them.
    import m5_replay
    seeds = {}
    for seed in r.seeds:
        sub = "m5-native" if seed == r.seed else f"m5-native-seed{seed}"
        results = {}
        for b in names:
            path = raw / sub / f"{b}.json"
            if path.exists():
                rec = read_json(path)
                results[b] = {k: v for k, v in rec.items() if k != "functions"}
        seeds[seed] = results
        write_json(raw / sub / "summary.json", {"seed": seed, "sample": int(os.environ.get("REPLAY_SAMPLE", "100")),
                                                "cpu": "fast gate: one job per binary and seed",
                                                "binaries": results})
    m5_replay.write_seeds(r.out, seeds)
    merged = CC.merge_proofs(proofs)
    write_json(raw / "competitor-reuse.json.gz", merged)
    return merged


# ------------------------------------------------------------------ Ghidra comparison rows

def ghidra_rows(r, names):
    """The Ghidra comparison's results directory for this cuts build: cuts from this
    run, Borer and Ghidra from the cache (materialized per binary), then compare.py's
    metric 4 step and summarize.py with GC_FAST=1."""
    gc = r.out / "ghidra-compare"
    raw = gc / "raw"
    base_manifest = read_json(r.ghidra_baseline / "manifest.json")
    ours = read_json(r.out / "manifest.json")
    manifest = dict(base_manifest)
    manifest["cuts"] = {"commit": ours["tools"]["cuts"].get("source_commit"),
                         "sha256": ours["tools"]["cuts"]["sha256"], "mcp_sha256": ours["tools"]["cuts_mcp"]["sha256"]}
    manifest["cpu"] = f"CPUs {','.join(map(str, r.cpus))}"
    manifest["fast_gate"] = True
    write_json(gc / "manifest.json", manifest)
    coverage = {}
    for b in names:
        gh = r.jobs / b / "gh" / "raw"
        for sub in ("ghidra-m1", "ghidra-texts", "ghidra-m6", "peers-m1"):
            if (gh / sub).exists():
                shutil.copytree(gh / sub, raw / sub, dirs_exist_ok=True)
        rep = gh / "ghidra-cache" / f"{b}.json"
        coverage[b] = read_json(rep) if rep.exists() else {"complete": False, "missing": ["materialize did not run"]}
        z = read_json(r.out / "raw" / "m1-sweep" / f"{b}.cuts.json")
        peers_path = raw / "peers-m1" / f"{b}.json"
        peers = read_json(peers_path) if peers_path.exists() else {"binary": b}
        peers["cuts"] = {"summary": {}, "trials": [{"candidate_count": z.get("functions_discovered"),
                                                     **{k: z.get(k) for k in ("complete", "partial", "unsupported",
                                                                              "failed", "pending")}}],
                          "source": "this fast gate's metric 1 sweep (the same import, sweep-prepare and "
                                    "sweep-run --all --workers 1 as compare.py peers_m1)"}
        write_json(peers_path, peers)
        m6 = read_json(r.out / "raw" / "m6-agent" / f"{b}.json")
        tasks = {}
        for task in TASKS:
            pair = (m6.get("tasks") or {}).get(task) or {}
            zo, bo = pair.get("cuts_one_call") or {}, pair.get("borer") or {}
            tasks[task] = {"cuts": {"answer_correct_gate": {m: (zo.get(m) or {}).get("answer_correct")
                                                             for m in ("cli_cold", "cli_warm", "mcp_live")}},
                           "borer": {"answer_correct_gate": {m: (bo.get(m) or {}).get("answer_correct")
                                                             for m in ("cli", "cli_cold", "mcp_live")}}}
        write_json(raw / "peers-m6" / f"{b}.json", {"binary": b, "tasks": tasks})
        for seed in r.seeds:
            sub = "m5-native" if seed == r.seed else f"m5-native-seed{seed}"
            src = r.out / "raw" / sub / f"{b}.json"
            if src.exists():
                (raw / f"m5-native-seed{seed}").mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, raw / f"m5-native-seed{seed}" / f"{b}.json")
    write_json(raw / "ghidra-coverage.json", coverage)
    env = r.env(r.cpus[0], GC_OUT=gc, GC_GATE=r.out, GC_WORK=r.work / "gc-scratch", GC_GATE_LABEL="fast gate",
                GC_CUTS_COMMIT=manifest["cuts"]["commit"] or "?", GC_FAST="1", GC_CPU=r.cpus[0])
    env.pop("GC_ONLY", None)
    steps = {}
    for label, argv in (("quality", [PY, str(GC / "compare.py"), "quality"]), ("summarize", [PY, str(GC / "summarize.py")])):
        with open(r.logs / f"ghidra-{label}.log", "w") as log:
            steps[" ".join(argv[1:])] = subprocess.run(["taskset", "-c", str(r.cpus[0]), *argv], env=env,
                                                       stdout=log, stderr=subprocess.STDOUT).returncode
    return coverage, steps


# ------------------------------------------------------------------ main

def run():
    r = Run()
    # The driver itself (store copies, merging, summaries, the comparison) stays on FAST_CPUS.
    os.sched_setaffinity(0, set(r.cpus))
    # Durations from the monotonic clock: the wall clock can step (it steps backwards on the
    # WSL benchmark host), and a duration must not depend on that.
    started, load_start, clock = time.time(), os.getloadavg(), time.monotonic()
    r.out.mkdir(parents=True, exist_ok=True)
    shutil.rmtree(r.work, ignore_errors=True)  # this run's own scratch: no state from an earlier run
    r.work.mkdir(parents=True, exist_ok=True)
    shutil.rmtree(r.jobs, ignore_errors=True)
    for sub in ("raw", "samples", "ghidra-compare"):
        shutil.rmtree(r.out / sub, ignore_errors=True)
    r.logs.mkdir(parents=True, exist_ok=True)
    # The manifest records the CPU list (its "pinned CPU" field): every job is pinned to one of them.
    cpus = ",".join(map(str, r.cpus))
    env0 = r.env(r.cpus[0], BENCH_OUT=r.out, BENCH_WORK=r.work, BENCH_CPU=cpus, BENCH_SWEEP_CPUS=cpus)
    with open(r.logs / "manifest.log", "w") as log:
        if subprocess.run(["taskset", "-c", str(r.cpus[0]), PY, str(BC / "manifest.py")], env=env0, stdout=log,
                          stderr=subprocess.STDOUT).returncode:
            raise SystemExit("manifest.py failed (logs/manifest.log)")
    names = [row["name"] for row in read_json(r.out / "manifest.json")["corpus"]]
    only = [x for x in os.environ.get("FAST_ONLY", "").split(",") if x]
    names = [n for n in names if not only or n in only]
    weights = {}
    try:
        base = read_json(r.borer_baseline / "summary.json")
        for n, info in base["per_binary"].items():
            weights[n] = float(((info.get("m1") or {}).get("cuts") or {}).get("cpu_s") or 1.0)
    except (OSError, ValueError, KeyError):
        pass
    jobs = build_jobs(r, names, weights)
    t_jobs = time.monotonic()
    job_report = schedule(jobs, r.cpus, r.logs)
    jobs_seconds = round(time.monotonic() - t_jobs, 1)
    merged = merge(r, names)
    env = r.env(r.cpus[0], BENCH_OUT=r.out, BENCH_WORK=r.work, BENCH_PREVIOUS=r.borer_baseline)
    with open(r.logs / "summarize.log", "w") as log:
        summarize_rc = subprocess.run(["taskset", "-c", str(r.cpus[0]), PY, str(BC / "summarize.py")], env=env,
                                      stdout=log, stderr=subprocess.STDOUT).returncode
    coverage, gc_steps = ghidra_rows(r, names) if r.ghidra else ({}, {})
    finished, load_end, wall = time.time(), os.getloadavg(), time.monotonic() - clock
    conditions = {
        "started": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(started)),
        "finished": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(finished)),
        "wall_s": round(wall, 1), "jobs_wall_s": jobs_seconds,
        "cpus": r.cpus, "driver_affinity": sorted(os.sched_getaffinity(0)), "run_label": r.run_label,
        "jobs": len(jobs), "load_average_start": load_start, "load_average_end": load_end,
        "cuts_bin": r.cuts, "cuts_src": r.src, "borer_bin": r.borer, "cache": str(r.cache),
        "borer_baseline": str(r.borer_baseline), "ghidra_baseline": str(r.ghidra_baseline) if r.ghidra else None,
        "seeds": r.seeds, "binaries": names, "summarize_exit": summarize_rc, "ghidra_steps": gc_steps,
        "speed_guard": r.speed,
        "cache_events": merged["counts"],
    }
    write_json(r.out / "fast-gate-run.json", {"conditions": conditions, "jobs": job_report})
    status = CB.write(r.out, r.borer_baseline, r.ghidra_baseline if r.ghidra else None, conditions, job_report,
                      coverage)
    print(f"fast gate: {status['verdict']} in {conditions['wall_s']} s on CPUs {conditions['cpus']}; "
          f"{r.out / 'fast-gate-summary.md'}", flush=True)
    failed_jobs = [n for n, j in job_report.items() if j["status"] != "ok"]
    if failed_jobs:
        print("fast gate: failed or skipped jobs: " + ", ".join(failed_jobs), file=sys.stderr)
        return 1
    return exit_code(status["verdict"])


def exit_code(verdict):
    return {"PASS": 0, "PARTIAL PASS": 4}.get(verdict, 3)


def main():
    command = sys.argv[1] if len(sys.argv) > 1 else "run"
    if command == "native":
        return native_job()
    if command == "compare":
        out = Path(sys.argv[2]).resolve()
        rec = read_json(out / "fast-gate-run.json")
        c = rec["conditions"]
        coverage_path = out / "ghidra-compare" / "raw" / "ghidra-coverage.json"
        status = CB.write(out, Path(c["borer_baseline"]), Path(c["ghidra_baseline"]) if c.get("ghidra_baseline") else None,
                          c, rec["jobs"], read_json(coverage_path) if coverage_path.exists() else {})
        print(status["verdict"])
        return exit_code(status["verdict"])
    return run()


if __name__ == "__main__":
    sys.exit(main())
