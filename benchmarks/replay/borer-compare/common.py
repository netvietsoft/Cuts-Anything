"""Shared helpers for the cuts-versus-Borer gate (Python 3 stdlib only)."""
import gzip
import hashlib
import json
import os
import statistics
import subprocess
import tempfile
import threading
import time
from pathlib import Path

GNU_TIME = "/usr/bin/time"

HERE = Path(__file__).resolve().parent


def env_path(name, default=None):
    value = os.environ.get(name, default)
    if not value:
        raise SystemExit(f"{name} must be set")
    return str(Path(value).expanduser().resolve())


class Config:
    def __init__(self):
        self.cuts = env_path("CUTS_BIN")
        self.cuts_mcp = env_path("CUTS_MCP_BIN")
        self.borer = env_path("BORER_BIN")
        self.corpus = Path(env_path("BENCH_CORPUS", "~/cuts-bench/corpus"))
        self.work = Path(env_path("BENCH_WORK", "~/cuts-bench/work"))
        self.out = Path(env_path("BENCH_OUT"))
        self.cpu = os.environ.get("BENCH_CPU", "12")
        self.sweep_cpus = os.environ.get("BENCH_SWEEP_CPUS", self.cpu)
        self.sweep_workers = int(os.environ.get("CUTS_SWEEP_WORKERS", "1"))
        self.sweep_budget_s = float(os.environ.get("SWEEP_BUDGET_S", "900"))
        self.call_timeout_s = float(os.environ.get("CALL_TIMEOUT_S", "120"))
        self.seed = int(os.environ.get("BENCH_SEED", "20261119"))
        self.sample = int(os.environ.get("BENCH_SAMPLE", "200"))
        self.first_rounds = int(os.environ.get("FIRST_ROUNDS", "11"))
        self.warm_rounds = int(os.environ.get("WARM_ROUNDS", "21"))
        # cuts discovery limits: the build's defaults unless overridden.
        self.prepare_args = os.environ.get("CUTS_PREPARE_ARGS", "").split()
        only = os.environ.get("BENCH_ONLY", "")
        self.only = [x for x in only.split(",") if x]
        self.out.mkdir(parents=True, exist_ok=True)
        self.work.mkdir(parents=True, exist_ok=True)

    def binaries(self):
        manifest = json.loads((self.out / "manifest.json").read_text())
        rows = manifest["corpus"]
        if self.only:
            rows = [r for r in rows if r["name"] in self.only]
        return rows

    def borer_env(self, cache_dir):
        """Borer state is confined to cache_dir; the daily update check is off."""
        cache_dir = Path(cache_dir)
        env = dict(os.environ)
        env.update(
            BORER_NO_UPDATE_CHECK="1",
            XDG_CACHE_HOME=str(cache_dir / "cache"),
            XDG_CONFIG_HOME=str(cache_dir / "config"),
            XDG_DATA_HOME=str(cache_dir / "data"),
            HOME=str(cache_dir / "home"),
            LC_ALL="C",
        )
        for sub in ("cache", "config", "data", "home"):
            (cache_dir / sub).mkdir(parents=True, exist_ok=True)
        return env

    def cuts_env(self):
        env = dict(os.environ)
        env["LC_ALL"] = "C"
        return env


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def warm_file(path):
    with open(path, "rb") as f:
        while f.read(1 << 22):
            pass


def tree_bytes(path):
    """Returns (logical bytes, allocated bytes, file count) for a directory tree."""
    logical = allocated = files = 0
    for root, _dirs, names in os.walk(path):
        for name in names:
            try:
                st = os.lstat(os.path.join(root, name))
            except OSError:
                continue
            logical += st.st_size
            allocated += st.st_blocks * 512
            files += 1
    return {"logical_bytes": logical, "allocated_bytes": allocated, "files": files}


def run_measured(argv, *, cpus, env=None, timeout=120.0, cwd=None, keep_stdout=True,
                 max_stdout=64 << 20):
    """Runs one fresh process pinned with taskset and returns wall time plus the
    kernel's rusage for it and its waited descendants (the GNU time -v numbers:
    user+system CPU and maximum resident set size)."""
    out = tempfile.TemporaryFile()
    err = tempfile.TemporaryFile()
    # Linux carries the forking Python process's RSS high-water mark into the
    # child's ru_maxrss across exec, so a small child reports the driver's
    # size. GNU time forks the measured process from its own small image and
    # reports that process's true peak.
    rss_file = None
    prefix = []
    if os.path.exists(GNU_TIME):
        rss_fd, rss_file = tempfile.mkstemp(prefix="cuts-rss-")
        os.close(rss_fd)
        prefix = [GNU_TIME, "-q", "-f", "%M", "-o", rss_file]
    start = time.perf_counter()
    proc = subprocess.Popen([*prefix, "taskset", "-c", str(cpus), *argv], stdin=subprocess.DEVNULL,
                            stdout=out, stderr=err, env=env, cwd=cwd, start_new_session=True)
    timed_out = threading.Event()

    def kill():
        timed_out.set()
        try:
            os.killpg(proc.pid, 9)
        except ProcessLookupError:
            pass

    timer = threading.Timer(timeout, kill)
    timer.start()
    try:
        _, status, ru = os.wait4(proc.pid, 0)
    finally:
        timer.cancel()
    wall = time.perf_counter() - start
    proc.returncode = os.waitstatus_to_exitcode(status)
    out.seek(0)
    err.seek(0)
    stdout = out.read(max_stdout) if keep_stdout else b""
    out.seek(0, 2)
    stdout_bytes = out.tell()
    stderr = err.read(1 << 20)
    out.close()
    err.close()
    peak_rss_kib = ru.ru_maxrss
    rss_source = "wait4"
    if rss_file is not None:
        try:
            text = Path(rss_file).read_text().strip().splitlines()
            if text and text[-1].strip().isdigit():
                peak_rss_kib = int(text[-1].strip())
                rss_source = "gnu_time"
        finally:
            os.unlink(rss_file)
    return {
        "argv": [str(a) for a in argv],
        "wall_s": wall,
        "user_s": ru.ru_utime,
        "sys_s": ru.ru_stime,
        "cpu_s": ru.ru_utime + ru.ru_stime,
        "peak_rss_kib": peak_rss_kib,
        "peak_rss_source": rss_source,
        "exit_code": proc.returncode,
        "timed_out": timed_out.is_set(),
        "stdout_bytes": stdout_bytes,
        "stdout": stdout.decode("utf-8", "replace"),
        "stderr": stderr.decode("utf-8", "replace"),
    }


def strip(run, keep=400):
    """Drops bulky text from a run record before it is written to a result file."""
    slim = {k: v for k, v in run.items() if k not in ("stdout", "stderr")}
    if run.get("exit_code") != 0 or run.get("timed_out"):
        slim["stdout_head"] = run.get("stdout", "")[:keep]
        slim["stderr_head"] = run.get("stderr", "")[:keep]
    return slim


def combine(runs):
    """Aggregates sequential processes that together form one answer."""
    return {
        "processes": len(runs),
        "wall_s": sum(r["wall_s"] for r in runs),
        "cpu_s": sum(r["cpu_s"] for r in runs),
        "peak_rss_kib": max((r["peak_rss_kib"] for r in runs), default=0),
        "ok": all(r["exit_code"] == 0 and not r["timed_out"] for r in runs),
        "timed_out": any(r["timed_out"] for r in runs),
    }


def median(values):
    values = [v for v in values if v is not None]
    return statistics.median(values) if values else None


def summarize_trials(trials):
    good = [t for t in trials if t.get("ok")]
    return {
        "trials": len(trials),
        "ok_trials": len(good),
        "failed_trials": len(trials) - len(good),
        "median_wall_s": median([t["wall_s"] for t in good]),
        "min_wall_s": min((t["wall_s"] for t in good), default=None),
        "max_wall_s": max((t["wall_s"] for t in good), default=None),
        "median_cpu_s": median([t.get("cpu_s") for t in good]),
        "median_peak_rss_kib": median([t.get("peak_rss_kib") for t in good]),
    }


def write_json(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    if path.suffix == ".gz":
        with gzip.open(tmp, "wt", encoding="utf-8") as f:
            json.dump(data, f)
    else:
        tmp.write_text(json.dumps(data, indent=1) + "\n")
    os.replace(tmp, path)


def read_json(path):
    path = Path(path)
    if path.suffix == ".gz":
        with gzip.open(path, "rt", encoding="utf-8") as f:
            return json.load(f)
    return json.loads(path.read_text())


def hexaddr(value):
    return value if isinstance(value, str) else hex(value)


def stable_sample(addresses, size, seed):
    """A seeded uniform sample of `size` hex addresses that barely moves when the population
    does. Every address is ranked by the SHA-256 of `<seed>:<address>` and the `size` lowest
    ranks are returned in rank order. An address's rank depends on nothing but the seed and
    the address, so an entry that leaves the population takes at most itself out of the
    sample (the next rank comes in), and an entry that joins displaces at most one.

    `random.Random(seed).sample(population, size)` picks by position: one entry more or
    fewer in the listings drew a nearly disjoint sample (4 of 200 shared on BootabilityBrain
    between a95527c and e2ba425, benchmarks/results/macho-batch9), so every sampled row
    moved without either tool's output changing."""
    def rank(address):
        canonical = f"{int(address, 16):#x}"
        return hashlib.sha256(f"{seed}:{canonical}".encode()).digest(), int(address, 16)
    return sorted(set(addresses), key=rank)[:size]


def loadavg():
    return os.getloadavg()[0]


def cuts_build(binary):
    """What build of cuts `binary` is: the build-info.json that scripts/pgo-build.sh writes next to
    the binaries it installs (profile, PGO, features), or a note that none was found, which is
    what a plain `cargo build --release` leaves."""
    path = Path(binary).resolve().parent / "build-info.json"
    try:
        return dict(json.loads(path.read_text()), recorded_from=str(path))
    except (OSError, ValueError):
        return {"profile": "not recorded", "pgo": None, "note": f"no {path.name} beside the binary: "
                "not installed by scripts/pgo-build.sh (a plain cargo build has none)"}
