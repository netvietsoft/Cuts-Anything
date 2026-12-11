"""Adapter for ghidra-rust (https://github.com/mahirriki1/ghidra-rust), the headless
console `ghidra-rust-headless` (API v1, JSON lines on stdin/stdout).

Interface: see README.md in this directory. Standard library only; run inside WSL/Linux
as root (the peer directories are under /root). The file name has a dash, so load it by
path (importlib.util.spec_from_file_location("ghidra_rust", ".../ghidra-rust.py")).

Build (commit 6438e6d, crate version 0.0.3, Apache-2.0): `cargo fetch --locked` in the
network sandbox, then `cargo build --release --offline --locked --bin ghidra-rust-headless`
in the offline sandbox with Rust 1.98.1 (README's toolchain), default features,
CARGO_TARGET_DIR=/out/target, /etc/alternatives bound read-only so `cc` resolves for the
bundled SQLite. The binary is PEER/bin/ghidra-rust-headless.

What ghidra-rust offers headlessly:
- One long-lived console process per image: `ghidra-rust-headless --binary FILE` (or
  `--project P [--binary FILE]`, plus `--output-project P` to allow checkpoints). The
  console starts its analysis worker as a NESTED bubblewrap sandbox (/usr/bin/bwrap
  --unshare-all ...) running the same executable with `--analysis-worker`; this works
  inside our outer bwrap (nested user namespaces are allowed on this host).
- Commands (one JSON request per line, decimal integer addresses): `info` (image metadata
  and the known function list), `function` (CFG/listing + pseudocode + mappings for one
  entry), `discover` (ONE bounded discovery step; repeat until `complete`; the snapshot
  carries direct call references, data references and address-formation references,
  each capped at 16384), `strings`, `crypto`, `bytes`, `linkage`, `save_project`.
- No MCP/HTTP server, no xrefs/callers/search/containing-function commands, no
  whole-binary decompile. The adapter derives xrefs/callers/string users from the
  discovery snapshot's references, so those tasks need a full discovery (1 request per
  step) in the same session.
- Persistence: `save_project` writes a SQLite `.grproj` with the function list, the
  discovery snapshot, annotations and at most 128 function results (graph+pseudocode).
  A reopened project returns its function list via `info`, and saved functions with
  `decompiled_origin: saved`; discovery references are not returned without rerunning
  `discover` ("an explicit run starts fresh from a reopened project"). Projects here are
  saved with `embed_binary: false` (the corpus file is passed again with --binary), so
  `disk` is analysis state only.

Measurements: every session is `taskset -c CPU bwrap ... /usr/bin/time -o ... <console>`
(GNU time INSIDE the outer bwrap; see README.md). GNU time there still sees only the
console: the worker runs in the tool's own nested PID namespace and its rusage never
propagates (measured: 0.00 s CPU, 8.9 MB RSS for a session whose worker had 57 MB). So
`cpu` and `rss` come from TreeSampler, which reads /proc on the host for every process
under the sandbox (every 10 ms, rescan every 100 ms): `cpu` is the summed utime+stime of
the whole tree (console + worker + bwrap helpers), `rss` the largest single VmHWM (the
worker), `rss_sum` the sum; GNU time's console-only figures stay in `console_gnu_time`.
`wall` is GNU time's. `calls_needed` counts requests after the session is open (the
process start with the binary is setup, like an MCP open).

Measured on this host (CPU 11, commit 6438e6d): elf-x64-python3.12 is rejected at open
("Overlapping mapped sections are not supported by this prototype") and
macho-arm64-BootabilityBrain too (arm64e subtype 0x80000002); the other six load.
Worker requests have a fixed 30 s deadline; a `function` that exceeds it stops the
worker (`timeout`, then `session_closed`), and decompile_sweep restarts it by running
`discover` (at most 3 restarts per session).
"""
import json
import os
import select
import shutil
import statistics
import subprocess
import tempfile
import threading
import time
from pathlib import Path

NAME = "ghidra-rust"
VERSION = "6438e6d2f9e5d5233f37d2f4380e0e823a432491"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
PEER = PEER_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "11")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
# Wall-clock budget for one whole discovery (all `discover` steps of one session).
DISCOVER_BUDGET = float(os.environ.get("GR_DISCOVER_BUDGET_S", "1800"))
MAX_STEPS = int(os.environ.get("GR_MAX_DISCOVER_STEPS", "1000000"))
# warm (default): tasks reopen the project analyse() persisted, when it exists.
TASK_MODE = os.environ.get("GR_TASK_MODE", "warm")
MIN_FUNCTIONS = int(os.environ.get("GR_MIN_FUNCTIONS", "10"))
GNU_TIME = "/usr/bin/time"

CLI = "/tool/ghidra-rust-headless"
TIME_FILE = ".gnu-time"

_last_cost = {}
_mem = {}  # binary -> {"functions": [...], "snapshot": {...}} from the last discovery


def last_cost():
    return dict(_last_cost)


# ------------------------------------------------------------------ sandbox

def sandbox(argv, work="/tmp"):
    """Offline bwrap: no network, read-only /usr (which holds /usr/bin/bwrap for the
    tool's own nested worker sandbox), corpus at /corpus, PEER/bin at /tool, only
    PEER/out writable (at /out). HOME and cwd are `work`."""
    return [
        "bwrap",
        "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/lib", "/lib",
        "--symlink", "usr/lib64", "/lib64",
        "--symlink", "usr/bin", "/bin",
        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--ro-bind", str(CORPUS), "/corpus",
        "--ro-bind", str(PEER / "bin"), "/tool",
        "--bind", str(PEER / "out"), "/out",
        "--setenv", "HOME", work,
        "--setenv", "PATH", "/usr/bin",
        "--setenv", "LC_ALL", "C",
        "--unshare-all", "--die-with-parent", "--new-session",
        "--chdir", work,
        *argv,
    ]


def corpus_path(binary):
    name = Path(binary).name
    if not (CORPUS / name).is_file():
        raise FileNotFoundError(f"{name} is not in {CORPUS}")
    return "/corpus/" + name


def _state_dir(binary):
    return PEER / "out" / "state" / Path(binary).name


def _project(binary):
    """Host path of the project analyse() persisted (may not exist)."""
    return _state_dir(binary) / "analysis.grproj"


def _inner(host_path):
    return "/out/" + str(Path(host_path).relative_to(PEER / "out"))


def _tree_bytes(path):
    total = 0
    p = Path(path)
    if p.is_file():
        return p.stat().st_size
    for base, _dirs, names in os.walk(path):
        for n in names:
            try:
                total += os.lstat(os.path.join(base, n)).st_size
            except OSError:
                pass
    return total


def _gnu_time(tfile):
    try:
        lines = Path(tfile).read_text().strip().splitlines()
    except OSError:
        lines = []
    nums = lines[-1].split() if lines else []
    if len(nums) == 4 and all(n.replace(".", "", 1).isdigit() for n in nums):
        e, u, s, m = nums
        return {"wall": float(e), "cpu": float(u) + float(s), "rss": int(m)}
    return None


def _med(vals):
    vals = [v for v in vals if v is not None]
    return statistics.median(vals) if vals else None


# ------------------------------------------------------------------ process-tree sampler

_TICK = os.sysconf("SC_CLK_TCK")
SAMPLE_S = float(os.environ.get("GR_SAMPLE_S", "0.01"))
RESCAN_S = float(os.environ.get("GR_RESCAN_S", "0.1"))


def _stat(pid):
    """(ppid, starttime, cpu_seconds) from /proc/<pid>/stat, or None."""
    try:
        raw = Path(f"/proc/{pid}/stat").read_bytes()
    except OSError:
        return None
    rest = raw[raw.rfind(b")") + 2:].split()
    # rest[0] = state (field 3); ppid field 4 -> rest[1]; utime 14 -> rest[11];
    # stime 15 -> rest[12]; starttime 22 -> rest[19]
    return int(rest[1]), int(rest[19]), (int(rest[11]) + int(rest[12])) / _TICK


def _hwm(pid):
    try:
        for ln in Path(f"/proc/{pid}/status").read_text().splitlines():
            if ln.startswith("VmHWM:"):
                return int(ln.split()[1])
    except OSError:
        pass
    return None


class TreeSampler(threading.Thread):
    """Samples CPU time and peak RSS of every process under `root` from the host's
    /proc. Needed because the tool's worker runs in its own nested bwrap PID namespace,
    whose rusage never reaches GNU time (inside the outer sandbox GNU time only sees the
    console). Known pids are read every SAMPLE_S; /proc is rescanned for new descendants
    every RESCAN_S. A process's CPU is its last sampled utime+stime, so up to SAMPLE_S of
    a process's final CPU (plus processes living shorter than RESCAN_S) can be missed."""

    def __init__(self, root):
        super().__init__(daemon=True)
        self.root = root
        self.procs = {}  # (pid, start) -> {"cpu", "hwm", "pid"}
        self.live = {root}
        self.stop_flag = threading.Event()

    def _rescan(self):
        kids = {}
        for d in os.listdir("/proc"):
            if d.isdigit():
                st = _stat(int(d))
                if st:
                    kids.setdefault(st[0], []).append(int(d))
        todo, seen = [self.root], set()
        while todo:
            p = todo.pop()
            if p in seen:
                continue
            seen.add(p)
            todo.extend(kids.get(p, []))
        self.live = seen

    def _sample(self):
        for pid in list(self.live):
            st = _stat(pid)
            if st is None:
                self.live.discard(pid)
                continue
            rec = self.procs.setdefault((pid, st[1]), {"cpu": 0.0, "hwm": 0, "pid": pid})
            rec["cpu"] = max(rec["cpu"], st[2])
            h = _hwm(pid)
            if h:
                rec["hwm"] = max(rec["hwm"], h)

    def run(self):
        last = 0.0
        while not self.stop_flag.is_set():
            now = time.perf_counter()
            if now - last >= RESCAN_S:
                self._rescan()
                last = now
            self._sample()
            self.stop_flag.wait(SAMPLE_S)
        self._sample()

    def finish(self):
        self.stop_flag.set()
        self.join(timeout=5)
        recs = list(self.procs.values())
        return {"cpu": sum(r["cpu"] for r in recs),
                "rss": max((r["hwm"] for r in recs), default=None),
                "rss_sum": sum(r["hwm"] for r in recs), "processes_seen": len(recs)}


# ------------------------------------------------------------------ session

class ToolError(Exception):
    def __init__(self, code, message):
        super().__init__(f"{code}: {message}")
        self.code, self.message = code, message


class Session:
    """One sandboxed console process. `call(kind, **fields)` sends one request and
    returns its `result` (raises ToolError on an `error` reply). `close()` ends stdin,
    waits, and returns the process figures (wall/cpu/rss from GNU time inside bwrap)."""

    def __init__(self, binary, project=None, output_project=None, external=True):
        root = PEER / "out" / "work"
        root.mkdir(parents=True, exist_ok=True)
        self.work = Path(tempfile.mkdtemp(prefix="run-", dir=root))
        inner = _inner(self.work)
        argv = [CLI]
        if project is not None:
            argv += ["--project", _inner(project)]
            if external:
                argv += ["--binary", corpus_path(binary)]
        else:
            argv += ["--binary", corpus_path(binary)]
        if output_project is not None:
            Path(output_project).parent.mkdir(parents=True, exist_ok=True)
            argv += ["--output-project", _inner(output_project)]
        cmd = ["taskset", "-c", CPU,
               *sandbox([GNU_TIME, "-q", "-f", "%e %U %S %M", "-o", f"{inner}/{TIME_FILE}",
                         *argv], work=inner)]
        self.stderr = open(self.work / ".stderr", "wb+")
        self.start = time.perf_counter()
        self.proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=self.stderr)
        self.sampler = TreeSampler(self.proc.pid)
        self.sampler.start()
        self.next_id = 1
        self.buf = b""
        self.requests = 0
        self.request_walls = []
        self.closed = None

    def _readline(self, deadline):
        fd = self.proc.stdout.fileno()
        while b"\n" not in self.buf:
            left = deadline - time.perf_counter()
            if left <= 0:
                raise ToolError("timeout", "no reply before the adapter deadline")
            r, _, _ = select.select([fd], [], [], min(left, 5.0))
            if not r:
                continue
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                raise ToolError("eof", "console closed stdout: " + self._stderr_tail())
            self.buf += chunk
        line, self.buf = self.buf.split(b"\n", 1)
        return line

    def _stderr_tail(self):
        try:
            self.stderr.flush()
            text = (self.work / ".stderr").read_text(errors="replace").strip()
        except OSError:
            text = ""
        return text.splitlines()[-1][:300] if text else ""

    def call(self, kind, timeout=None, **fields):
        rid = self.next_id
        self.next_id += 1
        req = {"api_version": 1, "id": rid, "command": {"kind": kind, **fields}}
        t0 = time.perf_counter()
        try:
            self.proc.stdin.write((json.dumps(req) + "\n").encode())
            self.proc.stdin.flush()
        except (BrokenPipeError, OSError):
            pass  # a startup error is already waiting on stdout
        self.requests += 1
        line = self._readline(t0 + (timeout or TIMEOUT))
        self.request_walls.append(time.perf_counter() - t0)
        reply = json.loads(line)
        if "error" in reply:
            err = reply["error"] or {}
            raise ToolError(err.get("code"), err.get("message"))
        return reply["result"]

    def close(self):
        if self.closed is not None:
            return self.closed
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        timed_out = False
        try:
            code = self.proc.wait(timeout=60)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            code, timed_out = self.proc.wait(), True
        wall = time.perf_counter() - self.start
        tree = self.sampler.finish()
        figures = _gnu_time(self.work / TIME_FILE)
        res = {"wall_outer": wall, "exit": code, "timed_out": timed_out,
               "requests": self.requests, "stderr": self._stderr_tail()}
        res.update(figures or {"wall": wall, "cpu": None, "rss": None})
        # GNU time (inside the outer bwrap) sees the console only; the worker lives in
        # the tool's nested PID namespace. CPU and RSS come from the tree sampler.
        res["console_gnu_time"] = {"cpu": res["cpu"], "rss": res["rss"]}
        res.update(cpu=tree["cpu"], rss=tree["rss"], rss_sum=tree["rss_sum"],
                   processes_seen=tree["processes_seen"])
        self.stderr.close()
        shutil.rmtree(self.work, ignore_errors=True)
        self.closed = res
        return res

    def kill(self):
        try:
            self.proc.kill()
        except OSError:
            pass
        return self.close()


def _open(binary, warm=None, output_project=None):
    """A session on the persisted project when `warm` (default TASK_MODE) and it exists,
    else on the bare binary."""
    warm = (TASK_MODE == "warm") if warm is None else warm
    p = _project(binary)
    if warm and p.is_file():
        return Session(binary, project=p, output_project=output_project), True
    return Session(binary, output_project=output_project), False


def _set_cost(figs, **extra):
    _last_cost.clear()
    _last_cost.update(wall=figs.get("wall"), cpu=figs.get("cpu"), rss=figs.get("rss"),
                      processes=1, requests=figs.get("requests"), **extra)


def _hex(v):
    return hex(v) if isinstance(v, int) else hex(int(str(v), 16))


def _int(addr):
    return addr if isinstance(addr, int) else int(str(addr), 16)


def _by_addr(addrs):
    return sorted(set(addrs), key=lambda a: int(a, 16))


# ------------------------------------------------------------------ discovery

def _discover(s, budget=None):
    """Repeats `discover` until `complete`, the step cap or the wall budget. Returns
    (snapshot, complete, steps, error)."""
    budget = DISCOVER_BUDGET if budget is None else budget
    t0 = time.perf_counter()
    snapshot, complete, steps, error = None, False, 0, None
    while steps < MAX_STEPS:
        left = budget - (time.perf_counter() - t0)
        if left <= 0:
            error = "discovery budget exhausted"
            break
        try:
            out = s.call("discover", timeout=min(left, TIMEOUT))
        except ToolError as e:
            error = str(e)
            break
        steps += 1
        snapshot, complete = out.get("snapshot"), bool(out.get("complete"))
        if complete:
            break
    return snapshot, complete, steps, error


def _snapshot_stats(snap):
    if not snap:
        return {}
    rep = snap.get("report") or {}
    data = rep.get("data") or {}
    addrs = rep.get("addresses") or {}
    return {
        "done": len(snap.get("done", [])), "limited": len(snap.get("limited", [])),
        "failed": len(snap.get("failed", [])), "pending": len(snap.get("pending", [])),
        "batches": snap.get("batches"), "capped": snap.get("capped"),
        "call_refs": len(rep.get("references", [])),
        "data_refs": len(data.get("references", [])),
        "address_refs": len(addrs.get("references", [])),
        "refs_partial": bool(rep.get("partial") or data.get("partial")
                             or addrs.get("partial")),
        "unresolved_calls": rep.get("unresolved_calls"),
    }


def _functions(info):
    return sorted(((hex(f["address"]), f.get("name")) for f in info.get("functions", [])),
                  key=lambda r: int(r[0], 16))


# ------------------------------------------------------------------ interface

def supports(binary):
    """Open + `info` + `function` on the first known function (or the entry).
    `unsupported` when the open is rejected for format/architecture; `partial` when
    fewer than MIN_FUNCTIONS functions are known before discovery and the probe
    decompile also fails."""
    s = Session(binary)
    try:
        info = s.call("info")["info"]
    except ToolError as e:
        figs = s.kill()
        msg = e.message or str(e)
        low = msg.lower()
        st = "unsupported" if any(w in low for w in ("unsupported", "not supported",
                                                      "unrecognized", "unknown format")) \
            else "failed"
        return {"status": st, "detail": msg[:300], "exit": figs.get("exit")}
    funcs = info.get("functions", [])
    probe = funcs[0]["address"] if funcs else info.get("entry")
    ok, err = False, None
    try:
        out = s.call("function", address=probe)
        ok = bool(out["analysis"].get("text"))
    except ToolError as e:
        err = str(e)
    s.close()
    detail = (f"{info.get('format')} {info.get('architecture')} functions_before_discovery="
              f"{len(funcs)} decompile({_hex(probe)})={'ok' if ok else err}")
    return {"status": "supported" if ok else "partial", "detail": detail,
            "format": info.get("format"), "architecture": info.get("architecture"),
            "functions_before_discovery": len(funcs)}


def _analyse_once(binary):
    state = _state_dir(binary)
    shutil.rmtree(state, ignore_errors=True)
    state.mkdir(parents=True, exist_ok=True)
    proj = _project(binary)
    s = Session(binary, output_project=proj)
    res = {"status": "failed"}
    try:
        info0 = s.call("info")["info"]
        snap, complete, steps, error = _discover(s)
        info = s.call("info")["info"]
        saved = s.call("save_project", embed_binary=False)
        res = {"status": "complete" if complete else "partial", "steps": steps,
               "functions": len(info.get("functions", [])),
               "functions_before_discovery": len(info0.get("functions", [])),
               "functions_truncated": info.get("functions_truncated"),
               "saved_function_results": saved.get("functions"),
               "discovery": _snapshot_stats(snap), "_info": info, "_snap": snap}
        if error:
            res["error"] = error
    except ToolError as e:
        res = {"status": "failed", "error": str(e), "functions": 0}
    figs = s.close() if res["status"] != "failed" else s.kill()
    res.update(wall=figs["wall"], cpu=figs["cpu"], rss=figs["rss"], exit=figs["exit"],
               requests=figs["requests"], disk=_tree_bytes(state))
    return res


def analyse(binary):
    """Whole-binary analysis from an empty state: one session with --output-project,
    `info`, `discover` until complete (budget GR_DISCOVER_BUDGET_S), `info`,
    `save_project` (embed_binary false). REPEAT runs, medians. ghidra-rust has no
    whole-binary decompile, so no pseudocode is produced (`decompiled: False`; see
    decompile_sweep). `functions` is the final known-function count; `disk` the project
    size. The last run's project is kept for warm_read/list_functions/tasks."""
    runs = [_analyse_once(binary) for _ in range(REPEAT)]
    last = runs[-1]
    ok = [r for r in runs if r["status"] != "failed"] or runs
    out = {"wall": _med(r["wall"] for r in ok), "cpu": _med(r["cpu"] for r in ok),
           "rss": _med(r["rss"] for r in ok), "functions": last.get("functions", 0),
           "disk": last.get("disk"), "status": last["status"], "persisted": True,
           "decompiled": False, "mode": "info + discover* + save_project",
           "steps": last.get("steps"), "discovery": last.get("discovery"),
           "functions_before_discovery": last.get("functions_before_discovery"),
           "functions_truncated": last.get("functions_truncated"),
           "samples": [{k: r.get(k) for k in ("wall", "cpu", "rss", "status", "steps",
                                              "functions", "exit")} for r in runs]}
    if last.get("error"):
        out["error"] = last["error"]
    if "_info" in last:
        _mem[Path(binary).name] = {"functions": _functions(last["_info"]),
                                   "snapshot": last["_snap"]}
    return out


def decompile_sweep(binary, budget_s=None, limit=None):
    """Optional: one session that decompiles every known function (after a full
    discovery) with `function`, within `budget_s` (default SWEEP_BUDGET_S or 900).
    Not persisted beyond 128 results. Returns counts and the process figures."""
    budget_s = float(budget_s or os.environ.get("SWEEP_BUDGET_S", "900"))
    s, warm = _open(binary)
    info = s.call("info")["info"]
    if not warm:
        _discover(s)
        info = s.call("info")["info"]
    funcs = [f["address"] for f in info.get("functions", [])][:limit]
    t0 = time.perf_counter()
    ok = failed = 0
    chars = 0
    errors = {}
    for a in funcs:
        if time.perf_counter() - t0 > budget_s:
            break
        try:
            text = s.call("function", address=a)["analysis"].get("text") or ""
            ok += bool(text)
            chars += len(text)
        except ToolError as e:
            failed += 1
            errors[e.code] = errors.get(e.code, 0) + 1
            if e.code in ("session_closed",):
                try:
                    _discover(s, budget=60)  # restarts the worker
                except ToolError:
                    break
    figs = s.close()
    return {"functions": len(funcs), "decompiled": ok, "failed": failed,
            "attempted": ok + failed, "text_bytes": chars, "errors": errors,
            "warm_project": warm, "wall": figs["wall"], "cpu": figs["cpu"],
            "rss": figs["rss"], "complete": ok + failed == len(funcs)}


def _function_session(binary, addr, project=None, output_project=None, save=False):
    s = Session(binary, project=project, output_project=output_project) if project \
        else Session(binary, output_project=output_project)
    text, err, origin = None, None, None
    try:
        a = s.call("function", address=_int(addr))["analysis"]
        text = a.get("text") or None
        origin = {"graph": a.get("graph_origin"), "decompiled": a.get("decompiled_origin"),
                  "cache_hit": a.get("cache_hit")}
        if save:
            s.call("save_project", embed_binary=False)
    except ToolError as e:
        err = str(e)
    figs = s.close() if err is None else s.kill()
    figs.update(text=text, error=err, origin=origin)
    return figs


def _median_runs(runs, **extra):
    ok = [r for r in runs if r.get("text")] or runs
    out = {"wall": _med(r["wall"] for r in ok), "cpu": _med(r["cpu"] for r in ok),
           "rss": _med(r["rss"] for r in ok),
           "samples": [{k: r.get(k) for k in ("wall", "cpu", "rss", "exit", "origin")}
                       for r in runs]}
    out.update(extra)
    return out


def first_answer(binary, addr):
    """Fresh process on the bare binary (no project), one `function` request: open,
    worker start, CFG and pseudocode. No discovery is run first (the agent's first
    question is answered with the symbol-level function list)."""
    runs = [_function_session(binary, addr) for _ in range(REPEAT)]
    text = next((r["text"] for r in runs if r["text"]), None)
    out = _median_runs(runs, text=text, processes=1, requests=1)
    if not text:
        out["error"] = runs[-1]["error"]
    return out


def live_read(binary, addr, k=None):
    """Client-side wall per request on one running session: `function` repeated
    (in-memory cache hit) and `function refresh:true` (recompute graph + pseudocode).
    Medians over k requests."""
    k = k or max(REPEAT, 3)
    s, warm = _open(binary)
    hit, recompute = [], []
    try:
        s.call("function", address=_int(addr))
        # The tree sampler's /proc scans (every SAMPLE_S) would compete with the timed
        # reads for the GIL; this function reports no CPU/RSS, so stop it first.
        s.sampler.stop_flag.set()
        s.sampler.join(timeout=5)
        for _ in range(k):
            s.call("function", address=_int(addr))
            hit.append(s.request_walls[-1])  # write request -> reply line, no JSON decode
        for _ in range(k):
            s.call("function", address=_int(addr), refresh=True)
            recompute.append(s.request_walls[-1])
    except ToolError as e:
        s.kill()
        return {"error": str(e)}
    s.close()
    return {"wall_cache_hit": _med(hit), "wall_recompute": _med(recompute),
            "requests_per_session": 2 * k + 1, "via": "one console session",
            "warm_project": warm}


def warm_read(binary, addr, with_live=True):
    """Persisted-state read in fresh processes. Setup (untimed): reopen analyse()'s
    project, `function ADDR`, `save_project` into a second project (the project keeps
    at most 128 function results). Timed: `--project <that> --binary FILE` + one
    `function ADDR`; `origin.decompiled == 'saved'` confirms the saved pseudocode was
    served. Without analyse()'s project, the setup starts from the bare binary.
    `reopen_compute` is the same reopen on analyse()'s project, where this function is
    not saved and is computed."""
    base = _project(binary)
    warm_proj = _state_dir(binary) / f"warm-{_int(addr):x}.grproj"
    try:
        warm_proj.unlink()
    except OSError:
        pass
    prep = _function_session(binary, addr, project=base if base.is_file() else None,
                             output_project=warm_proj, save=True)
    if prep["error"] or not warm_proj.is_file():
        return {"wall": None, "cpu": None, "rss": None, "text": None,
                "error": "setup failed: " + str(prep["error"]), "persisted": False}
    runs = [_function_session(binary, addr, project=warm_proj) for _ in range(REPEAT)]
    text = next((r["text"] for r in runs if r["text"]), None)
    saved = all((r.get("origin") or {}).get("decompiled") == "saved" for r in runs)
    out = _median_runs(runs, text=text, processes=1, requests=1, persisted=True,
                       warm_cache_used=saved, disk=_tree_bytes(warm_proj))
    if base.is_file():
        rc = [_function_session(binary, addr, project=base) for _ in range(REPEAT)]
        out["reopen_compute"] = _median_runs(rc)
        out["reopen_compute"].pop("samples", None)
    if with_live:
        out["live"] = live_read(binary, addr)
    if not text:
        out["error"] = runs[-1]["error"]
    return out


def list_functions(binary):
    """The known-function list after a full discovery: from analyse() in this module
    instance, else `info` on the persisted project, else a fresh discovery."""
    m = _mem.get(Path(binary).name)
    if m:
        return list(m["functions"])
    s, warm = _open(binary, warm=True)
    try:
        if not warm:
            _discover(s)
        info = s.call("info")["info"]
    except ToolError:
        s.kill()
        return []
    s.close()
    return _functions(info)


def decompile(binary, addr):
    """Pseudocode of one `function` request (on the persisted project when present)."""
    s, _warm = _open(binary)
    try:
        text = s.call("function", address=_int(addr))["analysis"].get("text") or None
    except ToolError:
        s.kill()
        return None
    s.close()
    return text


# ------------------------------------------------------------------ agent tasks
# One console session per task. calls_needed = requests after the session is open.

def _name_matches(fname, name):
    if not fname:
        return False
    bare = name.lstrip("_")
    f = fname.split("@", 1)[0]
    return fname == name or f == name or f.lstrip("_") == bare


def find_by_name(binary, name):
    """`info` (1 request): exact match in the known-function list (on the persisted
    project, which holds discovered functions; on a bare binary only symbol-level
    functions are known). Leading underscores and `@version` suffixes are ignored."""
    s, warm = _open(binary)
    try:
        info = s.call("info")["info"]
    except ToolError:
        _set_cost(s.kill(), warm_project=warm)
        return None, 1
    figs = s.close()
    _set_cost(figs, warm_project=warm)
    hits = [hex(f["address"]) for f in info.get("functions", [])
            if _name_matches(f.get("name"), name)]
    return (_by_addr(hits) or None), 1


def _discovered(s):
    """Run a full discovery in session `s` (required for references even on a reopened
    project). Returns (snapshot, steps, complete)."""
    snap, complete, steps, error = _discover(s)
    return snap, steps, complete, error


def find_by_string(binary, text, min_len=4):
    """`strings` (1 request, ASCII + UTF-16LE, capped at 10000 results), then a full
    discovery (N `discover` requests) and the functions whose data or address-formation
    references target a matching string's address."""
    s, warm = _open(binary)
    try:
        strings = s.call("strings", minimum_length=min_len)
    except ToolError:
        _set_cost(s.kill(), warm_project=warm)
        return None, 1
    rows = [r for r in strings.get("strings", []) if text in (r.get("text") or "")]
    targets = {r["address"] for r in rows}
    snap, steps, complete, error = _discovered(s)
    figs = s.close()
    _set_cost(figs, warm_project=warm, strings_matched=len(rows),
              strings_truncated=strings.get("truncated"), discover_steps=steps,
              discovery_complete=complete, **({"error": error} if error else {}))
    if not snap:
        return None, 1 + steps
    rep = snap.get("report") or {}
    found = set()
    for group in ((rep.get("data") or {}).get("references", []),
                  (rep.get("addresses") or {}).get("references", [])):
        for ref in group:
            if ref.get("target") in targets:
                found.add(hex(ref["function"]))
    return (_by_addr(found) or None), 1 + steps


def find_by_address(binary, addr):
    """`info` (1) for the function list, then `function` (1) on the nearest preceding
    entry; the answer is confirmed when ADDR is one of that function's listed
    instruction addresses (graphs are capped at 128 blocks / 2048 instructions per
    block; ADDR may fall anywhere inside an instruction's bytes). Otherwise it is returned flagged approximate."""
    a = _int(addr)
    s, warm = _open(binary)
    calls = 0
    try:
        info = s.call("info")["info"]
        calls += 1
        entries = sorted(f["address"] for f in info.get("functions", []) if f["address"] <= a)
        if not entries:
            _set_cost(s.close(), warm_project=warm)
            return None, calls
        best = entries[-1]
        name = next((f.get("name") for f in info["functions"] if f["address"] == best), None)
        view = s.call("function", address=best)["analysis"]["view"]
        calls += 1
    except ToolError:
        _set_cost(s.kill(), warm_project=warm)
        return None, max(calls, 1)
    figs = s.close()
    confirmed = any(i["address"] <= a < i["address"] + max(1, len(i.get("bytes") or []))
                    for b in view.get("blocks", []) for i in b.get("instructions", []))
    _set_cost(figs, warm_project=warm, approximate=not confirmed)
    ans = {"address": hex(best), "name": name}
    if not confirmed:
        ans["approximate"] = True
    return ans, calls


def _refs_session(binary):
    s, warm = _open(binary)
    snap, steps, complete, error = _discovered(s)
    figs = s.close() if snap else s.kill()
    _set_cost(figs, warm_project=warm, discover_steps=steps, discovery_complete=complete,
              **({"error": error} if error else {}))
    return snap, steps


def xrefs_to(binary, addr):
    """A full discovery (N `discover` requests): source instruction addresses of every
    direct call reference, data reference and address-formation reference whose target
    is ADDR. Each list is capped at 16384 by the tool (`refs_partial` in last_cost)."""
    a = _int(addr)
    snap, steps = _refs_session(binary)
    if not snap:
        return None, steps
    rep = snap.get("report") or {}
    kinds = {}
    src = set()
    for kind, group in (("call", rep.get("references", [])),
                        ("data", (rep.get("data") or {}).get("references", [])),
                        ("address", (rep.get("addresses") or {}).get("references", []))):
        for ref in group:
            if ref.get("target") == a:
                src.add(hex(ref["address"]))
                kinds[kind] = kinds.get(kind, 0) + 1
    _last_cost.update(by_kind=kinds, refs_partial=_snapshot_stats(snap)["refs_partial"])
    return (_by_addr(src) or None), steps


def callers(binary, addr):
    """A full discovery (N `discover` requests): the `caller` entries of direct call
    references targeting ADDR."""
    a = _int(addr)
    snap, steps = _refs_session(binary)
    if not snap:
        return None, steps
    rep = snap.get("report") or {}
    found = {hex(r["caller"]) for r in rep.get("references", []) if r.get("target") == a}
    _last_cost["refs_partial"] = _snapshot_stats(snap)["refs_partial"]
    return (_by_addr(found) or None), steps
