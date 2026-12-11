"""Adapter for sleuthre (https://github.com/kidoz/sleuthre), headless re-cli and re-mcp.

Interface: see README.md in this directory. Standard library only; run inside WSL/Linux.

What sleuthre offers headlessly (commit f643df1):
- re-cli: analyze/functions/strings/imports/exports/info/disasm/decompile <path>. Every
  command reruns the whole analysis pipeline; the CLI persists nothing.
- re-mcp: newline-delimited JSON-RPC on stdio, one binary per server, single-threaded.
  open_binary(path) runs the whole pipeline in memory; get_decompilation(address),
  get_xrefs(address, direction), get_strings(filter, limit), resources/read
  sleuthre://project/functions. save_project writes a .slre SQLite file, but neither the
  CLI nor the MCP server can load one back, so there is no warm cache to reuse.
Addresses on the MCP side are JSON integers.

Every peer process runs inside the offline bubblewrap sandbox below and, when timed,
under /usr/bin/time and taskset.
"""
import json
import os
import statistics
import subprocess
import tempfile
import threading
import time
from pathlib import Path

NAME = "sleuthre"
VERSION = "0.7.1 (git f643df100e83a201b6b7b145ed4ef8ee901fd6fc)"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
PEER = PEER_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "0")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
GNU_TIME = "/usr/bin/time"

CLI = "/tool/re-cli"
MCP = "/tool/re-mcp"

_last_cost = {}


def last_cost():
    return dict(_last_cost)


# ------------------------------------------------------------------ sandbox

def sandbox(argv, work=None):
    """Offline bwrap: no network, read-only /usr, corpus at /corpus, bin/ at /tool,
    only PEER/out writable (at /out). HOME and cwd are a per-call dir under /out."""
    home = "/out/" + work if work else "/tmp"
    return [
        "bwrap",
        "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/lib", "/lib",
        "--symlink", "usr/lib64", "/lib64",
        "--symlink", "usr/bin", "/bin",
        "--ro-bind", "/etc/alternatives", "/etc/alternatives",
        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--ro-bind", str(CORPUS), "/corpus",
        "--ro-bind", str(PEER / "bin"), "/tool",
        "--bind", str(PEER / "out"), "/out",
        "--setenv", "HOME", home,
        "--setenv", "PATH", "/usr/bin",
        "--setenv", "LC_ALL", "C",
        "--unshare-all", "--die-with-parent",
        "--chdir", home,
        *argv,
    ]


def corpus_path(binary):
    name = Path(binary).name
    if not (CORPUS / name).is_file():
        raise FileNotFoundError(f"{name} is not in {CORPUS}")
    return "/corpus/" + name


def _fresh_work():
    root = PEER / "out" / "work"
    root.mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix="run-", dir=root))


def _tree_bytes(path):
    total = 0
    for base, _dirs, names in os.walk(path):
        for n in names:
            try:
                total += os.lstat(os.path.join(base, n)).st_size
            except OSError:
                pass
    return total


def _rm_tree(path):
    for base, dirs, names in os.walk(path, topdown=False):
        for n in names:
            os.unlink(os.path.join(base, n))
        for d in dirs:
            os.rmdir(os.path.join(base, d))
    os.rmdir(path)


def _time_file():
    """A file under PEER/out/time that GNU time inside the sandbox writes to."""
    root = PEER / "out" / "time"
    root.mkdir(parents=True, exist_ok=True)
    fd, path = tempfile.mkstemp(prefix="t-", dir=root)
    os.close(fd)
    return path, "/out/time/" + Path(path).name


def timed(argv, inner_time_file):
    """GNU time runs INSIDE bwrap, directly around the tool: from outside, the PID
    namespace hides the tool's rusage (time would report bwrap's ~2 MiB and 0 CPU)."""
    return [GNU_TIME, "-q", "-f", "%e %U %S %M", "-o", inner_time_file, *argv]


def mcp_argv(work=None):
    """The sandboxed re-mcp command line (stdio), pinned to CPU, without timing."""
    return ["taskset", "-c", CPU, *sandbox([MCP], work=work)]


def run_measured(argv):
    """One sandboxed process: taskset -c CPU bwrap ... /usr/bin/time <tool>. Returns
    wall, cpu, rss (GNU time's figures for the tool), stdout, stderr, exit code and
    the bytes the tool left in its per-run HOME/cwd."""
    work = _fresh_work()
    tfile, inner = _time_file()
    cmd = ["taskset", "-c", CPU, *sandbox(timed(argv, inner), work=f"work/{work.name}")]
    start = time.perf_counter()
    timed_out = False
    try:
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=TIMEOUT)
        out, err, code = proc.stdout, proc.stderr, proc.returncode
    except subprocess.TimeoutExpired as e:
        out, err, code, timed_out = e.stdout or b"", e.stderr or b"", None, True
    wall = time.perf_counter() - start
    fields = Path(tfile).read_text().split()
    os.unlink(tfile)
    disk = _tree_bytes(work)
    _rm_tree(work)
    res = {"wall_outer": wall, "exit": code, "timed_out": timed_out, "disk": disk,
           "stdout": out.decode("utf-8", "replace"), "stderr": err.decode("utf-8", "replace")}
    nums = [f for f in fields if f.replace(".", "", 1).isdigit()]
    if len(nums) >= 4:
        e, u, s, m = nums[-4:]
        res.update(wall=float(e), cpu=float(u) + float(s), rss=int(m))
    else:
        res.update(wall=wall, cpu=None, rss=None)
    return res


def _median_runs(runs, **extra):
    ok = [r for r in runs if r["exit"] == 0]
    pick = ok or runs
    med = lambda k: statistics.median([r[k] for r in pick if r.get(k) is not None]) \
        if any(r.get(k) is not None for r in pick) else None
    out = {"wall": med("wall"), "cpu": med("cpu"), "rss": med("rss"),
           "runs": [{k: r.get(k) for k in ("wall", "cpu", "rss", "exit", "wall_outer")}
                    for r in runs]}
    out.update(extra)
    return out


# ------------------------------------------------------------------ MCP client

def _task_cpu_ns(pid):
    """On-CPU nanoseconds of every thread of pid (schedstat, finer than clock ticks)."""
    total = 0
    try:
        for tid in os.listdir(f"/proc/{pid}/task"):
            try:
                total += int(Path(f"/proc/{pid}/task/{tid}/schedstat").read_text().split()[0])
            except (OSError, ValueError, IndexError):
                pass
    except OSError:
        pass
    return total


def _proc_tree_cpu(root_pid):
    """CPU seconds of root_pid and its live descendants (bwrap, time, re-mcp). The
    sandbox's PID namespace still shows its processes in the host /proc."""
    total, todo = 0, [root_pid]
    while todo:
        p = todo.pop()
        total += _task_cpu_ns(p)
        try:
            todo += [int(k) for k in Path(f"/proc/{p}/task/{p}/children").read_text().split()]
        except OSError:
            pass
    return total / 1e9


def _proc_tree_hwm(root_pid):
    """Largest VmHWM (KiB) in the live tree (the re-mcp process)."""
    best, todo = 0, [root_pid]
    while todo:
        p = todo.pop()
        try:
            for line in Path(f"/proc/{p}/status").read_text().splitlines():
                if line.startswith("VmHWM:"):
                    best = max(best, int(line.split()[1]))
            kids = Path(f"/proc/{p}/task/{p}/children").read_text().split()
            todo += [int(k) for k in kids]
        except OSError:
            pass
    return best


class Session:
    """One sandboxed re-mcp server pinned with taskset, under /usr/bin/time."""

    def __init__(self):
        self.seq = 0
        self.calls = 0
        self.tfile, inner = _time_file()
        self.work = _fresh_work()
        self.started = time.perf_counter()
        self.proc = subprocess.Popen(
            ["taskset", "-c", CPU, *sandbox(timed([MCP], inner), work=f"work/{self.work.name}")],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self._deadline, self._closed = None, threading.Event()
        threading.Thread(target=self._watch, daemon=True).start()
        self.request("initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                                    "clientInfo": {"name": "peer-compare", "version": "1"}})
        self._write({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def _write(self, obj):
        self.proc.stdin.write((json.dumps(obj) + "\n").encode())
        self.proc.stdin.flush()

    def _watch(self):
        """Per-session watchdog: kills the server once a request outlives its deadline.
        request() only assigns self._deadline, so nothing starts inside the timed window.
        Deadlines only move later, so sleeping until the last one seen never misses one."""
        while self.proc.poll() is None:
            d = self._deadline
            left = TIMEOUT if d is None else d - time.monotonic()
            if left <= 0:
                self.proc.kill()
                return
            if self._closed.wait(left):
                return

    def request(self, method, params):
        self.seq += 1
        self._deadline = time.monotonic() + TIMEOUT
        self._write({"jsonrpc": "2.0", "id": self.seq, "method": method, "params": params})
        try:
            while True:
                line = self.proc.stdout.readline()
                if not line:
                    raise RuntimeError(f"re-mcp closed stdout (exit {self.proc.poll()})")
                try:
                    msg = json.loads(line)
                except ValueError:
                    continue
                if msg.get("id") == self.seq:
                    return msg
        finally:
            self._deadline = None

    def call(self, tool, **args):
        """Returns (text or None, error or None, wall seconds, cpu seconds)."""
        cpu0, t0 = _proc_tree_cpu(self.proc.pid), time.perf_counter()
        msg = self.request("tools/call", {"name": tool, "arguments": args})
        wall, cpu = time.perf_counter() - t0, _proc_tree_cpu(self.proc.pid) - cpu0
        self.calls += 1
        if "error" in msg:
            return None, msg["error"].get("message", str(msg["error"])), wall, cpu
        res = msg.get("result", {})
        text = "".join(c.get("text", "") for c in res.get("content", []) if c.get("type") == "text")
        return text, ("tool error: " + text[:300]) if res.get("isError") else None, wall, cpu

    def resource(self, uri):
        cpu0, t0 = _proc_tree_cpu(self.proc.pid), time.perf_counter()
        msg = self.request("resources/read", {"uri": uri})
        wall, cpu = time.perf_counter() - t0, _proc_tree_cpu(self.proc.pid) - cpu0
        self.calls += 1
        if "error" in msg:
            return None, msg["error"].get("message"), wall, cpu
        contents = msg["result"].get("contents", [])
        return (contents[0].get("text") if contents else None), None, wall, cpu

    def hwm(self):
        return _proc_tree_hwm(self.proc.pid)

    def close(self):
        """Returns GNU time's figures for the whole server lifetime."""
        self._closed.set()
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        nums = [f for f in Path(self.tfile).read_text().split() if f.replace(".", "", 1).isdigit()]
        os.unlink(self.tfile)
        _rm_tree(self.work)
        if len(nums) >= 4:
            e, u, s, m = nums[-4:]
            return {"wall": float(e), "cpu": float(u) + float(s), "rss": int(m)}
        return {"wall": time.perf_counter() - self.started, "cpu": None, "rss": None}


def _open(binary):
    s = Session()
    text, err, wall, cpu = s.call("open_binary", path=corpus_path(binary))
    if err:
        s.close()
        raise RuntimeError(f"open_binary failed: {err}")
    return s


# Long-lived sessions for bulk reads (list_functions, decompile over a sample).
_sessions = {}


def _session(binary):
    s = _sessions.get(binary)
    if s is None or s.proc.poll() is not None:
        s = _sessions[binary] = _open(binary)
    return s


def close_sessions():
    out = {b: s.close() for b, s in _sessions.items()}
    _sessions.clear()
    return out


def _hex(v):
    return hex(v) if isinstance(v, int) else v


def _int(a):
    return int(a, 16) if isinstance(a, str) else int(a)


# ------------------------------------------------------------------ interface

def supports(binary):
    r = run_measured([CLI, "analyze", corpus_path(binary), "--json"])
    if r["timed_out"]:
        return {"status": "failed", "detail": f"timeout after {TIMEOUT}s"}
    if r["exit"] != 0:
        tail = (r["stderr"].strip().splitlines() or ["exit %s" % r["exit"]])[-1]
        return {"status": "unsupported" if "nsupported" in tail else "failed", "detail": tail[:300]}
    try:
        summary = json.loads(r["stdout"])
    except ValueError:
        return {"status": "failed", "detail": "analyze --json printed no JSON"}
    n = summary.get("functions_count", 0)
    return {"status": "supported" if n else "partial",
            "detail": f"{summary.get('arch')} functions={n} strings={summary.get('strings_count')}"}


def analyse(binary):
    """`re-cli analyze --json` from nothing. sleuthre keeps nothing on disk (disk is the
    bytes left in the per-run HOME/cwd), so every later CLI call repeats this work."""
    runs, summary = [], None
    for _ in range(REPEAT):
        r = run_measured([CLI, "analyze", corpus_path(binary), "--json"])
        runs.append(r)
        if r["exit"] == 0 and summary is None:
            try:
                summary = json.loads(r["stdout"])
            except ValueError:
                pass
    if summary is None:
        last = runs[-1]
        err = "timeout" if last["timed_out"] else (last["stderr"].strip().splitlines() or ["?"])[-1]
        return _median_runs(runs, functions=None, disk=None, status="failed", error=err[:300])
    return _median_runs(runs, functions=summary.get("functions_count"),
                        disk=max(r["disk"] for r in runs), status="complete", persisted=False,
                        arch=summary.get("arch"), strings=summary.get("strings_count"))


def _decompile_text(stdout):
    text = stdout.strip("\n")
    if not text or text.startswith("No function found at address"):
        return None
    return text


def first_answer(binary, addr):
    """One `re-cli decompile` process: full analysis then the function's pseudocode.
    sleuthre only decompiles addresses that its own discovery found as function starts."""
    runs = [run_measured([CLI, "decompile", corpus_path(binary), "--address", _hex(addr)])
            for _ in range(REPEAT)]
    text = next((_decompile_text(r["stdout"]) for r in runs if r["exit"] == 0), None)
    err = None if text else ("timeout" if runs[-1]["timed_out"] else
                             (runs[-1]["stdout"].strip() or runs[-1]["stderr"].strip())[-300:])
    out = _median_runs(runs, text=text, processes=1)
    if err:
        out["error"] = err
    return out


def warm_read(binary, addr):
    """sleuthre cannot reload a saved project from the CLI or MCP, so a fresh process
    per read is a full re-analysis, identical to first_answer (reported as
    persisted=False). `live` adds the in-memory repeat on one running re-mcp server,
    open_binary excluded: median wall/cpu of REPEAT get_decompilation calls."""
    out = first_answer(binary, addr)
    out["persisted"] = False
    s = _open(binary)
    try:
        s.call("get_decompilation", address=_int(addr))  # unrecorded warm-up
        samples = [s.call("get_decompilation", address=_int(addr)) for _ in range(REPEAT)]
        hwm = s.hwm()
    finally:
        s.close()
    out["live"] = {"wall": statistics.median(x[2] for x in samples),
                   "cpu": statistics.median(x[3] for x in samples),
                   "rss": hwm, "error": samples[-1][1],
                   "lines": len(samples[-1][0].splitlines()) if samples[-1][0] else None,
                   # The CLI decompiles with an empty TypeManager, the MCP server with
                   # the project's types, so the two texts can differ.
                   "same_text_as_cli": (samples[-1][0] or "").strip("\n") == (out.get("text") or "")}
    return out


def list_functions(binary):
    s = _session(binary)
    text, err, _w, _c = s.resource("sleuthre://project/functions")
    if err or text is None:
        raise RuntimeError(f"functions resource failed: {err}")
    return sorted(((_hex(f["start_address"]), f["name"]) for f in json.loads(text)),
                  key=lambda r: int(r[0], 16))


def decompile(binary, addr):
    text, err, _w, _c = _session(binary).call("get_decompilation", address=_int(addr))
    return None if err or not text else text


# ------------------------------------------------------------------ agent tasks
# Fresh peer processes per task (cold, like the Borer gate's cli_cold rows).

def _functions_cli(binary):
    r = run_measured([CLI, "functions", corpus_path(binary), "--json"])
    _last_cost.update(wall=r["wall"], cpu=r["cpu"], rss=r["rss"], processes=1,
                      stdout_bytes=len(r["stdout"]), client_filter=True)
    if r["exit"] != 0:
        _last_cost["error"] = (r["stderr"].strip().splitlines() or ["?"])[-1][:300]
        return None
    return json.loads(r["stdout"])


def _plain(name):
    return name.lstrip("_")


def find_by_name(binary, name):
    """One `re-cli functions --json` (whole list, the agent filters it)."""
    _last_cost.clear()
    funcs = _functions_cli(binary)
    if funcs is None:
        return None, 1
    hits, match = [f["address"] for f in funcs if f["name"] == name], "exact"
    if not hits:
        hits, match = [f["address"] for f in funcs if _plain(f["name"]) == _plain(name)], "underscore"
    _last_cost["match"] = match if hits else None
    return (hits or None), 1


def _containing(funcs, addr):
    """funcs: [(start, end or None, name)] sorted; returns (start, name) or None."""
    best = None
    for start, end, name in funcs:
        if start > addr:
            break
        if end is None or addr < end or start == addr:
            best = (start, name)
        elif end is not None and addr >= end:
            best = None
    return best


def find_by_address(binary, addr):
    """One `re-cli functions --json`; the agent picks the range holding addr."""
    _last_cost.clear()
    funcs = _functions_cli(binary)
    if funcs is None:
        return None, 1
    rows = sorted((int(f["address"], 16),
                   int(f["address"], 16) + f["size"] if f.get("size") else None, f["name"])
                  for f in funcs)
    hit = _containing(rows, _int(addr))
    return ({"address": hex(hit[0]), "name": hit[1]} if hit else None), 1


def _task_session(binary, body):
    """Runs body(session) on a fresh server; records summed cost incl. open_binary."""
    _last_cost.clear()
    s = Session()
    try:
        _t, err, _w, _c = s.call("open_binary", path=corpus_path(binary))
        if err:
            _last_cost["error"] = err[:300]
            return None, s.calls
        answer = body(s)
        return answer, s.calls
    finally:
        # The initialize handshake is protocol overhead and not counted as a call.
        calls = s.calls
        _last_cost.update(s.close(), processes=1, mcp_requests=calls)


def _functions_live(s):
    text, err, _w, _c = s.resource("sleuthre://project/functions")
    if err or text is None:
        return None
    return sorted((f["start_address"], f.get("end_address"), f["name"]) for f in json.loads(text))


def xrefs_to(binary, addr):
    """MCP: open_binary + get_xrefs(direction=to) = 2 requests."""
    def body(s):
        text, err, _w, _c = s.call("get_xrefs", address=_int(addr), direction="to")
        if err:
            _last_cost["error"] = err[:300]
            return None
        return sorted({x["from"] for x in json.loads(text)}, key=lambda a: int(a, 16))
    return _task_session(binary, body)


def callers(binary, addr):
    """MCP: open_binary + get_xrefs(to) + functions resource (map each Call site to its
    function) = 3 requests."""
    def body(s):
        text, err, _w, _c = s.call("get_xrefs", address=_int(addr), direction="to")
        if err:
            _last_cost["error"] = err[:300]
            return None
        sites = [int(x["from"], 16) for x in json.loads(text) if x.get("type") == "Call"]
        funcs = _functions_live(s)
        if funcs is None:
            return None
        found = {_containing(funcs, a) for a in sites}
        _last_cost["call_sites"] = len(sites)
        return sorted(hex(f[0]) for f in found if f)
    return _task_session(binary, body)


def find_by_string(binary, text):
    """MCP: open_binary + get_strings(filter) + one get_xrefs(to) per matching string +
    functions resource. Answer: entries of functions holding a reference."""
    def body(s):
        raw, err, _w, _c = s.call("get_strings", filter=text, limit=1000)
        if err:
            _last_cost["error"] = err[:300]
            return None
        strings = json.loads(raw)
        _last_cost["strings_matched"] = len(strings)
        sites = set()
        for st in strings:
            xr, err, _w, _c = s.call("get_xrefs", address=st["address"], direction="to")
            if not err:
                sites |= {int(x["from"], 16) for x in json.loads(xr)}
        _last_cost["ref_sites"] = len(sites)
        if not sites:
            return None
        funcs = _functions_live(s)
        if funcs is None:
            return None
        found = {_containing(funcs, a) for a in sites}
        return sorted(hex(f[0]) for f in found if f) or None
    return _task_session(binary, body)
