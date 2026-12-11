"""Adapter for Paranoia (https://github.com/Altumptic/paranoia), the `paranoia` CLI and
`paranoia mcp`.

Interface: see README.md in this directory. Standard library only; run inside WSL/Linux
as root (the peer directories are under /root).

What Paranoia offers headlessly (commit 76edb48, crate version from `--version`):
- `paranoia <cmd> <file> ...`: info, functions [--json], pseudo <file> <addr|name>,
  xrefs, disasm, cfg, strings, and `query <file> inventory | function SEL | xrefs SEL`,
  which prints one JSON object (format paranoia-query/1). Every process loads and
  analyses the whole file again; the CLI keeps no cache, index or database.
- `paranoia mcp --root DIR`: stdio JSON-RPC, read-only by default. open_binary(path)
  analyses in memory; list_functions, decompile(address), xrefs_to(address), callees,
  search(query), list_strings(filter). Answers are plain text capped at 60 000 chars.
  Nothing is persisted either (the optional --workspace redb only holds user names).
- Pseudocode exists for x86/x64; AArch64 pseudocode is marked experimental upstream.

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

NAME = "paranoia"
VERSION = "76edb486091415e65578db2de4228b72bda45851"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
PEER = PEER_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "11")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
GNU_TIME = "/usr/bin/time"

CLI = "/tool/paranoia"

_last_cost = {}


def last_cost():
    return dict(_last_cost)


# ------------------------------------------------------------------ sandbox

def sandbox(argv, work=None):
    """Offline bwrap: no network, read-only /usr, corpus at /corpus, bin/ at /tool,
    only PEER/out writable (at /out). HOME, XDG_CONFIG_HOME and cwd are a per-call
    dir under /out, so Paranoia's default config/redb locations stay in there."""
    home = "/out/" + work if work else "/tmp"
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
        "--setenv", "HOME", home,
        "--setenv", "XDG_CONFIG_HOME", home + "/config",
        "--setenv", "PATH", "/usr/bin",
        "--setenv", "LC_ALL", "C",
        "--unshare-all", "--die-with-parent", "--new-session",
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


TIME_FILE = ".gnu-time"


def timed_argv(argv, work):
    """`taskset -c CPU bwrap ... /usr/bin/time -o /out/work/<run>/.gnu-time <argv>`.

    GNU time runs inside the sandbox, as the parent of the peer process. Outside it
    (`time taskset bwrap ...`) it sees only bwrap's own rusage: with --unshare-all,
    bwrap's in-namespace init reaps the peer, so the outer wait4 reported 0.00 s CPU and
    bwrap's ~2 MiB RSS for every run (measured: outer `0.00 0.00 2040`, inner
    `0.14 0.00 21956` for the same `functions elf-x64-tar`). The sandbox is unchanged;
    /usr/bin/time comes from the read-only /usr. Its own resident size is about 1 MiB and
    is not added to the peer's."""
    return ["taskset", "-c", CPU,
            *sandbox([GNU_TIME, "-q", "-f", "%e %U %S %M", "-o", f"/out/{work}/{TIME_FILE}", *argv],
                     work=work)]


def _gnu_time(tfile):
    try:
        lines = Path(tfile).read_text().strip().splitlines()
    except OSError:
        lines = []
    finally:
        try:
            os.unlink(tfile)
        except OSError:
            pass
    nums = lines[-1].split() if lines else []
    if len(nums) == 4 and all(n.replace(".", "", 1).isdigit() for n in nums):
        e, u, s, m = nums
        return {"wall": float(e), "cpu": float(u) + float(s), "rss": int(m)}
    return None


def run_measured(argv):
    """One sandboxed process under taskset and /usr/bin/time. Returns wall, cpu, rss
    (GNU time's own figures for the peer process), stdout, stderr, exit code and
    retained disk bytes."""
    work = _fresh_work()
    tfile = work / TIME_FILE
    cmd = timed_argv(argv, f"work/{work.name}")
    start = time.perf_counter()
    timed_out = False
    try:
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=TIMEOUT)
        out, err, code = proc.stdout, proc.stderr, proc.returncode
    except subprocess.TimeoutExpired as e:
        out, err, code, timed_out = e.stdout or b"", e.stderr or b"", None, True
    wall = time.perf_counter() - start
    figures = _gnu_time(tfile)
    disk = _tree_bytes(work)
    _rm_tree(work)
    res = {"wall_outer": wall, "exit": code, "timed_out": timed_out, "disk": disk,
           "stdout": out.decode("utf-8", "replace"), "stderr": err.decode("utf-8", "replace")}
    res.update(figures or {"wall": wall, "cpu": None, "rss": None})
    return res


def _error(r):
    if r["timed_out"]:
        return f"timeout after {TIMEOUT}s"
    tail = (r["stderr"].strip() or r["stdout"].strip()).splitlines()
    return (tail[-1] if tail else f"exit {r['exit']}")[:300]


def _median_runs(runs, **extra):
    ok = [r for r in runs if r["exit"] == 0]
    pick = ok or runs

    def med(k):
        vals = [r[k] for r in pick if r.get(k) is not None]
        return statistics.median(vals) if vals else None

    out = {"wall": med("wall"), "cpu": med("cpu"), "rss": med("rss"),
           "samples": [{k: r.get(k) for k in ("wall", "cpu", "rss", "exit")} for r in runs]}
    out.update(extra)
    return out


def _query(binary, *what):
    """One `paranoia query` process; returns (run, parsed JSON or None)."""
    r = run_measured([CLI, "query", corpus_path(binary), *what])
    doc = None
    if r["exit"] == 0:
        try:
            doc = json.loads(r["stdout"])
        except ValueError:
            pass
    return r, doc


def _cost(runs, **extra):
    _last_cost.clear()
    _last_cost.update(wall=sum(r["wall"] for r in runs),
                      cpu=sum(r["cpu"] or 0.0 for r in runs),
                      rss=max((r["rss"] or 0) for r in runs), processes=len(runs), **extra)
    bad = [r for r in runs if r["exit"] != 0]
    if bad:
        _last_cost["error"] = _error(bad[-1])


# ------------------------------------------------------------------ MCP client

def _proc_tree_cpu(root_pid):
    """utime+stime seconds of root_pid and its live descendants."""
    tick = os.sysconf("SC_CLK_TCK")
    children, stats = {}, {}
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            raw = Path(f"/proc/{d}/stat").read_text()
        except OSError:
            continue
        rest = raw[raw.rfind(")") + 2:].split()
        pid, ppid = int(d), int(rest[1])
        children.setdefault(ppid, []).append(pid)
        stats[pid] = (int(rest[11]) + int(rest[12])) / tick
    total, todo = 0.0, [root_pid]
    while todo:
        p = todo.pop()
        total += stats.get(p, 0.0)
        todo += children.get(p, [])
    return total


def _proc_tree_hwm(root_pid):
    """Largest VmHWM (KiB) in the live tree (the paranoia process)."""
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
    """One sandboxed `paranoia mcp --root /corpus` server pinned with taskset, under
    /usr/bin/time. Read-only (no --allow-writes, --workspace or --memory)."""

    def __init__(self):
        self.seq = 0
        self.calls = 0
        self.work = _fresh_work()
        self.tfile = self.work / TIME_FILE
        self.started = time.perf_counter()
        self.proc = subprocess.Popen(
            timed_argv([CLI, "mcp", "--root", "/corpus"], f"work/{self.work.name}"),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self._deadline, self._closed = None, threading.Event()
        threading.Thread(target=self._watch, daemon=True).start()
        self.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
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
                    raise RuntimeError(f"paranoia mcp closed stdout (exit {self.proc.poll()})")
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
        figures = _gnu_time(self.tfile)
        _rm_tree(self.work)
        return figures or {"wall": time.perf_counter() - self.started, "cpu": None, "rss": None}


def _open(binary):
    s = Session()
    _text, err, _w, _c = s.call("open_binary", path=corpus_path(binary))
    if err:
        s.close()
        raise RuntimeError(f"open_binary failed: {err}")
    return s


# Long-lived sessions for bulk reads (decompile over a sample).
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
    return hex(v) if isinstance(v, int) else hex(int(v, 16))


# ------------------------------------------------------------------ interface

PSEUDOCODE_ARCHES = {"x86": "full", "x86_64": "full", "aarch64": "experimental", "arm64": "experimental"}


def _info(binary):
    r = run_measured([CLI, "info", corpus_path(binary), "--json"])
    if r["exit"] != 0:
        return r, None
    try:
        return r, json.loads(r["stdout"])
    except ValueError:
        return r, None


def supports(binary):
    """Loads the file (`info`) and runs whole-binary analysis once (`functions`).
    `partial` when functions are found but the architecture has no or only
    experimental pseudocode upstream."""
    r, info = _info(binary)
    if r["exit"] != 0 or info is None:
        detail = _error(r)
        return {"status": "unsupported" if "nsupported" in detail or "not a" in detail else "failed",
                "detail": detail}
    arch = str(info.get("arch", "")).lower()
    f = run_measured([CLI, "functions", corpus_path(binary), "--json"])
    if f["exit"] != 0:
        return {"status": "failed", "detail": f"functions: {_error(f)}", "arch": arch}
    try:
        n = len(json.loads(f["stdout"]))
    except ValueError:
        return {"status": "failed", "detail": "functions --json printed no JSON", "arch": arch}
    pseudo = PSEUDOCODE_ARCHES.get(arch, "none")
    status = "supported" if n and pseudo == "full" else ("partial" if n else "failed")
    return {"status": status, "arch": arch, "format": info.get("format"), "functions": n,
            "pseudocode": pseudo,
            "detail": f"{info.get('format')} {arch} functions={n} pseudocode={pseudo}"}


def analyse(binary):
    """`paranoia functions <file> --json` from nothing: load, auto-analysis, function
    list. Paranoia persists nothing (disk = bytes left in the per-run HOME/cwd), so
    every later CLI call repeats this work."""
    runs, funcs = [], None
    for _ in range(REPEAT):
        r = run_measured([CLI, "functions", corpus_path(binary), "--json"])
        runs.append(r)
        if r["exit"] == 0 and funcs is None:
            try:
                funcs = json.loads(r["stdout"])
            except ValueError:
                pass
    if funcs is None:
        return _median_runs(runs, functions=None, disk=None, status="failed", error=_error(runs[-1]))
    return _median_runs(runs, functions=len(funcs), disk=max(r["disk"] for r in runs),
                        status="complete", persisted=False,
                        import_thunks=sum(1 for f in funcs if f.get("is_import_thunk")),
                        library=sum(1 for f in funcs if f.get("library")),
                        instructions=sum(f.get("instructions") or 0 for f in funcs))


def _pseudo_text(r):
    if r["exit"] != 0:
        return None
    text = r["stdout"].strip("\n")
    return text or None


def first_answer(binary, addr):
    """One `paranoia pseudo <file> <addr>` process: whole analysis, then the pseudocode
    of the function at addr (a non-start address resolves to the containing function)."""
    runs = [run_measured([CLI, "pseudo", corpus_path(binary), _hex(addr)]) for _ in range(REPEAT)]
    text = next((_pseudo_text(r) for r in runs if r["exit"] == 0), None)
    out = _median_runs(runs, text=text, processes=1)
    if not text:
        out["error"] = _error(runs[-1])
    return out


def warm_read(binary, addr):
    """Paranoia keeps nothing on disk, so a fresh process per read is a full
    re-analysis, identical to first_answer (reported as persisted=False). `live` adds
    the in-memory repeat on one running `paranoia mcp` server, open_binary excluded:
    median wall/cpu of REPEAT decompile calls after one unrecorded warm-up."""
    out = first_answer(binary, addr)
    out["persisted"] = False
    s = _open(binary)
    try:
        s.call("decompile", address=_hex(addr))
        samples = [s.call("decompile", address=_hex(addr)) for _ in range(REPEAT)]
        hwm = s.hwm()
    finally:
        s.close()
    out["live"] = {"wall": statistics.median(x[2] for x in samples),
                   "cpu": statistics.median(x[3] for x in samples),
                   "rss": hwm, "error": samples[-1][1], "text": samples[-1][0]}
    return out


def list_functions(binary):
    """Every function from `paranoia query <file> inventory`, import thunks and
    recognised library code included (both are flagged there)."""
    r, doc = _query(binary, "inventory")
    if doc is None:
        raise RuntimeError(f"query inventory failed: {_error(r)}")
    return sorted(((_hex(f["address"]), f["name"]) for f in doc["result"]["functions"]),
                  key=lambda row: int(row[0], 16))


def decompile(binary, addr):
    """Pseudocode from the live MCP session (one analysis per binary). Lines exactly as
    `paranoia pseudo` prints them, after the server's `// name at 0x..` header."""
    text, err, _w, _c = _session(binary).call("decompile", address=_hex(addr))
    if err or not text:
        return None
    lines = text.splitlines()
    if lines and lines[0].startswith("// ") and " at 0x" in lines[0]:
        lines = lines[1:]
    return "\n".join(lines) or None


# ------------------------------------------------------------------ agent tasks
# Fresh peer processes per task (cold, like the Borer gate's cli_cold rows).

def find_by_name(binary, name):
    """One `paranoia query <file> function <name>`: exact function, export or import
    name. Falls back to a second call with a leading underscore removed or added
    (Mach-O symbols), which then counts as two calls."""
    r, doc = _query(binary, "function", name)
    runs = [r]
    hit = (doc or {}).get("result")
    if hit is None and r["exit"] == 0:
        alt = name[1:] if name.startswith("_") else "_" + name
        r2, doc2 = _query(binary, "function", alt)
        runs.append(r2)
        hit = (doc2 or {}).get("result")
    _cost(runs, match="exact" if len(runs) == 1 else "underscore")
    if r["exit"] != 0:
        return None, len(runs)
    return ([hit["address"]] if hit else None), len(runs)


def find_by_address(binary, addr):
    """One `paranoia query <file> function <addr>`: the function containing addr."""
    r, doc = _query(binary, "function", _hex(addr))
    _cost([r])
    hit = (doc or {}).get("result")
    return ({"address": hit["address"], "name": hit["name"]} if hit else None), 1


def xrefs_to(binary, addr):
    """One `paranoia query <file> xrefs <addr>`."""
    r, doc = _query(binary, "xrefs", _hex(addr))
    _cost([r])
    res = (doc or {}).get("result")
    if not res:
        return None, 1
    _last_cost["by_kind"] = {k: sum(1 for x in res["references"] if x["kind"] == k)
                             for k in ("call", "jump", "data")}
    return sorted({x["from"] for x in res["references"]}, key=lambda a: int(a, 16)), 1


def callers(binary, addr):
    """The same single `query xrefs` call; references of kind `call` carry the start of
    the calling function."""
    r, doc = _query(binary, "xrefs", _hex(addr))
    _cost([r])
    res = (doc or {}).get("result")
    if not res:
        return None, 1
    calls = [x for x in res["references"] if x["kind"] == "call"]
    _last_cost["call_sites"] = len(calls)
    _last_cost["call_sites_without_function"] = sum(1 for x in calls if not x.get("function"))
    found = sorted({x["function"] for x in calls if x.get("function")}, key=lambda a: int(a, 16))
    return (found or None), 1


def find_by_string(binary, text):
    """No single call answers it. CLI: one `query inventory` (every string with its
    address and code-reference count; the agent keeps those containing `text`), then one
    `query xrefs <string address>` per matching referenced string, whose rows carry the
    start of the referencing function. Calls: 1 + matching referenced strings."""
    r, doc = _query(binary, "inventory")
    runs = [r]
    if doc is None:
        _cost(runs)
        return None, 1
    strings = [s for s in doc["result"]["strings"]
               if text in (s.get("value") or "") and s.get("address") and s.get("xrefs")]
    found, sites = set(), 0
    for st in strings:
        r2, doc2 = _query(binary, "xrefs", st["address"])
        runs.append(r2)
        for x in ((doc2 or {}).get("result") or {}).get("references", []):
            sites += 1
            if x.get("function"):
                found.add(x["function"])
    _cost(runs, strings_matched=len(strings), ref_sites=sites)
    return (sorted(found, key=lambda a: int(a, 16)) or None), len(runs)
