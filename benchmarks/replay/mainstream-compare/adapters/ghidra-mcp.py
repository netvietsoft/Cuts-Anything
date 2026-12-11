"""Peer adapter: LaurieWired GhidraMCP 2.0 in headless mode on Ghidra 12.1.4 PUBLIC.

Interface: benchmarks/replay/peer-compare/adapters/README.md (standard library only, runs as
root in WSL). Load by path: importlib.util.spec_from_file_location("ghidra_mcp", ".../ghidra-mcp.py").

Tool
  GhidraMCP (github.com/LaurieWired/GhidraMCP, tag 2.0, commit 1e98025), the most-starred Ghidra
  MCP bridge. 2.0 ships a Python MCP server (`ghidra-mcp`, FastMCP, stdio) and a Java backend
  (GhidraMCP.jar) that serves one program over HTTP on 127.0.0.1. In `--headless` mode the
  server starts Ghidra in-process through PyGhidra/JPype, imports the binary into a project,
  runs Ghidra's default auto-analysis, then serves it; no GUI. Installed by
  ../install/ghidra-mcp.sh into /root/cuts-bench/mainstream/ghidra-mcp (bin/ = Ghidra 12.1.4
  from the official release zip, SHA-256 checked against GitHub's digest; the release zip's
  extension jar; a venv with ghidra-mcp 2.0.0 + pyghidra 3.2.0 + JPype1 1.7.1 from PyPI).
  Java is the system OpenJDK 21 (Ghidra 12.1.4's minimum), read-only.

Sandbox
  Every process: `taskset -c $PEER_CPU bwrap` offline (`--unshare-all`, no `--share-net`),
  read-only /usr, /etc/alternatives (java symlink), corpus at /corpus, bin/ at /tool; only
  out/ is writable (/out). HOME is /out/home/<state>, so Ghidra's user settings stay per state.
  The backend's HTTP port is bound inside the sandbox's own network namespace (loopback only);
  the adapter talks MCP over the bwrap process's stdin/stdout.

Configuration (the documented headless invocation)
  ghidra-mcp --headless --binary /corpus/F --project /out/state/F/proj
             --ghidra-install-dir /tool/ghidra_12.1.4_PUBLIC
             --extension-jar /tool/extension/GhidraMCP/lib/GhidraMCP.jar --ready-timeout T
  Default Ghidra auto-analysis (pyghidra.analyze), default backend limits (decompile timeout
  60 s per function, a timeout is an explicit failure; pages of at most 2000 rows). The only
  non-default flag is --ready-timeout (default 30 s): with the default, a tool call made while
  analysis runs fails with NOT_READY and an agent retries. The adapter raises it so the first
  call blocks until ready; `ready_s` is the time that call took, and `not_ready_retries_at_default`
  is how many 30 s NOT_READY failures an agent using the default would have seen.

Measurement
  GNU time runs inside bwrap around `ghidra-mcp`. Ghidra's native `decompile` helper processes
  are children of the JVM and are not always reaped before the server's os._exit, so GNU time
  can miss their CPU. A host-side /proc sampler (20 ms) over the bwrap process tree is therefore
  the primary figure: `cpu` = summed user+system of every process seen in the tree, `rss` = the
  largest single process (the JVM+Python), `rss_sum` = the largest summed tree. GNU time's own
  figures are kept in `gnu_time`.

Functions
  analyse          one server from an empty project: initialize, get_program_info (blocks until
                   import + auto-analysis are done), list_functions pages, then stdin EOF, which
                   saves the project. `disk` = project bytes. No whole-binary decompilation
                   exists in GhidraMCP (`decompiled: False`); decompile_sweep() decompiles every
                   function through one server within SWEEP_BUDGET_S.
  first_answer     fresh server, empty project: decompile_function_by_address (import + analysis
                   + decompile), medians of REPEAT.
  warm_read        fresh server on the persisted project (opened, no re-analysis) and one
                   decompile_function_by_address; `live` = repeat calls on one server.
  list_functions   list_functions pages of 2000.
  decompile        decompile_function_by_address on the persisted project.
  tasks            one fresh server per task on the persisted project (`--discard`); the server
                   start and MCP initialize are setup, not counted; `calls_needed` counts
                   tools/call requests:
                   find_by_name     search_functions_by_name pages; exact name kept, or the
                                    name with Mach-O's leading underscore (1 per page)
                   find_by_string   list_strings(filter) pages + get_xrefs_to per matching string
                                    (1+N); answer = entries of the referencing functions
                   find_by_address  get_function_by_address (at or containing; 1)
                   xrefs_to         get_xrefs_to pages (1 per 2000 refs)
                   callers          get_function_calls direction=callers pages; caller entries
  last_cost        wall/cpu/rss of the task's server, setup_s, per-call latencies and response
                   bytes (JSON-RPC reply lines).

Install pitfalls found (see ../install/ghidra-mcp.sh)
  - The JDK's conf/security files are symlinks into /etc/java-21-openjdk; without that bind the
    JVM starts but every Ghidra class import fails ("Error loading java.security file"), which
    pyghidra reports as ImportError ghidra.app.script.ScriptControls.
  - pyghidra is pinned to 3.1.0 / JPype1 1.5.2, as GhidraMCP's own uv.lock and Ghidra 12.1.4 do.

Addresses
  Ghidra loads ET_DYN ELF images at image base 0x100000 (minus the lowest PT_LOAD vaddr); PE and
  Mach-O at their file addresses. The adapter takes and returns file virtual addresses and maps
  with the program's own image_base (from get_program_info).
"""
import json
import os
import shutil
import statistics
import subprocess
import threading
import time
import uuid
from pathlib import Path

NAME = "ghidra-mcp"
VERSION = "GhidraMCP 2.0 (1e980252087b2479a21b9ca6d82d5829538651a7) on Ghidra 12.1.4 PUBLIC"

MAIN_ROOT = Path(os.environ.get("MAINSTREAM_ROOT", "/root/cuts-bench/mainstream"))
PEER = MAIN_ROOT / "ghidra-mcp"
PEER_ROOT = MAIN_ROOT
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "30")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
ANALYSIS_TIMEOUT = float(os.environ.get("GMCP_ANALYSIS_TIMEOUT_S", "7200"))
SWEEP_BUDGET_S = float(os.environ.get("SWEEP_BUDGET_S", "900"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
LIVE_REPEAT = int(os.environ.get("GMCP_LIVE_REPEAT", "5"))
GNU_TIME = "/usr/bin/time"
PAGE = 2000  # backend Page.MAX_LIMIT
DEFAULT_READY_TIMEOUT = 30.0
GHIDRA = "/tool/ghidra_12.1.4_PUBLIC"
EXT_JAR = "/tool/extension/GhidraMCP/lib/GhidraMCP.jar"
SERVER = "/tool/venv/bin/ghidra-mcp"
JAVA_HOME = os.environ.get("GMCP_JAVA_HOME", "/usr/lib/jvm/java-21-openjdk-amd64")

_last_cost = {}


def last_cost():
    return dict(_last_cost)


# ------------------------------------------------------------------ sandbox

def sandbox(argv, state):
    home = "/out/home/" + state.replace("/", "_")
    (PEER / "out" / "home" / state.replace("/", "_")).mkdir(parents=True, exist_ok=True)
    return [
        "bwrap",
        "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/lib", "/lib",
        "--symlink", "usr/lib64", "/lib64",
        "--symlink", "usr/bin", "/bin",
        "--ro-bind", "/etc/alternatives", "/etc/alternatives",
        # the JDK's conf/security/java.security and friends are symlinks into /etc
        "--ro-bind", "/etc/java-21-openjdk", "/etc/java-21-openjdk",
        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--ro-bind", str(CORPUS), "/corpus",
        "--ro-bind", str(PEER / "bin"), "/tool",
        "--bind", str(PEER / "out"), "/out",
        "--unshare-all", "--die-with-parent", "--new-session", "--clearenv",
        "--setenv", "HOME", home,
        "--setenv", "PATH", "/tool/venv/bin:/usr/bin",
        "--setenv", "JAVA_HOME", JAVA_HOME,
        "--setenv", "GHIDRA_INSTALL_DIR", GHIDRA,
        "--setenv", "LC_ALL", "C.UTF-8",
        "--setenv", "USER", "bench",
        "--setenv", "JAVA_TOOL_OPTIONS", "-Duser.name=bench",
        "--chdir", "/tmp",
        *argv,
    ]


def server_argv(binary, state, discard=False, ready_timeout=None):
    args = [SERVER, "--headless", "--binary", corpus_path(binary),
            "--project", "/out/" + state + "/proj",
            "--ghidra-install-dir", GHIDRA, "--extension-jar", EXT_JAR,
            "--ready-timeout", str(int(ready_timeout or ANALYSIS_TIMEOUT))]
    if discard:
        args.append("--discard")
    return args


def mcp_argv(binary="pe-x64-notepad.exe", state=None):
    """Sandboxed command line of the stdio MCP server over the persisted project."""
    state = state or _state_name(binary)
    return ["taskset", "-c", CPU, *sandbox(server_argv(binary, state, discard=True), state)]


def corpus_path(binary):
    name = Path(binary).name
    if not (CORPUS / name).is_file():
        raise FileNotFoundError(f"{name} is not in {CORPUS}")
    return "/corpus/" + name


def _state_name(binary):
    return "state/" + Path(binary).name


def _cold_name():
    return "cold/" + uuid.uuid4().hex[:12]


def _tree_bytes(path):
    total = 0
    for base, _dirs, names in os.walk(path):
        for n in names:
            try:
                total += os.lstat(os.path.join(base, n)).st_size
            except OSError:
                pass
    return total


def _reset(state):
    path = PEER / "out" / state
    shutil.rmtree(path, ignore_errors=True)
    shutil.rmtree(PEER / "out" / "home" / state.replace("/", "_"), ignore_errors=True)
    path.mkdir(parents=True, exist_ok=True)
    return path


def _gnu_time(text):
    lines = text.strip().splitlines()
    nums = lines[-1].split() if lines else []
    if len(nums) == 4 and all(n.replace(".", "", 1).isdigit() for n in nums):
        e, u, s, m = nums
        return {"wall": float(e), "cpu": float(u) + float(s), "rss": int(m)}
    return None


def _read_time(tname):
    tfile = PEER / "out" / tname
    try:
        figures = _gnu_time(tfile.read_text())
        tfile.unlink()
        return figures
    except OSError:
        return None


# ------------------------------------------------------------------ /proc sampler

_TICK = os.sysconf("SC_CLK_TCK")
_PAGE_KB = os.sysconf("SC_PAGE_SIZE") // 1024


def _children(pid):
    out = []
    try:
        for tid in os.listdir(f"/proc/{pid}/task"):
            try:
                with open(f"/proc/{pid}/task/{tid}/children") as f:
                    out.extend(int(x) for x in f.read().split())
            except OSError:
                pass
    except OSError:
        pass
    return out


def _stat(pid):
    try:
        with open(f"/proc/{pid}/stat") as f:
            fields = f.read().rsplit(")", 1)[1].split()
        cpu = (int(fields[11]) + int(fields[12])) / _TICK  # utime, stime
        with open(f"/proc/{pid}/statm") as f:
            rss = int(f.read().split()[1]) * _PAGE_KB
        return cpu, rss
    except (OSError, IndexError, ValueError):
        return None


class TreeSampler:
    """Polls /proc for the process tree under `root` (the bwrap pid) until stop()."""

    def __init__(self, root, interval=0.02):
        self.root, self.interval = root, interval
        self.cpu = {}
        self.rss_max = 0
        self.rss_sum_max = 0
        self._stop = threading.Event()
        self._t = threading.Thread(target=self._run, daemon=True)
        self._t.start()

    def _run(self):
        while not self._stop.is_set():
            self.sample()
            self._stop.wait(self.interval)

    def sample(self):
        todo, seen, total = [self.root], set(), 0
        while todo:
            pid = todo.pop()
            if pid in seen:
                continue
            seen.add(pid)
            st = _stat(pid)
            if st:
                key = (pid, self._start(pid))
                self.cpu[key] = max(self.cpu.get(key, 0.0), st[0])
                self.rss_max = max(self.rss_max, st[1])
                total += st[1]
            todo.extend(_children(pid))
        self.rss_sum_max = max(self.rss_sum_max, total)

    @staticmethod
    def _start(pid):
        try:
            with open(f"/proc/{pid}/stat") as f:
                return int(f.read().rsplit(")", 1)[1].split()[19])
        except (OSError, IndexError, ValueError):
            return 0

    def stop(self):
        self._stop.set()
        self._t.join(5)
        return {"cpu": round(sum(self.cpu.values()), 2), "rss": self.rss_max,
                "rss_sum": self.rss_sum_max, "processes_seen": len(self.cpu)}


# ------------------------------------------------------------------ MCP session

class McpError(Exception):
    pass


class Session:
    """One sandboxed headless `ghidra-mcp` server (stdio, newline-delimited JSON-RPC) with GNU
    time inside the sandbox and the /proc sampler outside. close() sends stdin EOF; the server
    then saves (or discards) the project and exits."""

    def __init__(self, binary, state, discard=False, ready_timeout=None):
        self.binary, self.state = binary, state
        (PEER / "out" / state).mkdir(parents=True, exist_ok=True)
        self.tname = f".time-{uuid.uuid4().hex[:12]}"
        inner = [GNU_TIME, "-q", "-f", "%e %U %S %M", "-o", "/out/" + self.tname,
                 *server_argv(binary, state, discard, ready_timeout)]
        cmd = ["taskset", "-c", CPU, *sandbox(inner, state)]
        self.started = time.perf_counter()
        self.proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, text=True, bufsize=1)
        self.sampler = TreeSampler(self.proc.pid)
        self.stderr = []
        threading.Thread(target=self._drain, daemon=True).start()
        self._deadline, self._timed_out, self._closed = None, False, threading.Event()
        threading.Thread(target=self._watch, daemon=True).start()
        self.next_id = 0
        self.calls = 0
        self.latencies = []
        self.reply_bytes = []
        self.image_base = None
        self.info = None
        self.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                    "clientInfo": {"name": "bench", "version": "0"}})
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        self.init_s = time.perf_counter() - self.started

    def _drain(self):
        for line in self.proc.stderr:
            self.stderr.append(line)
            if len(self.stderr) > 400:
                del self.stderr[:200]

    def _send(self, msg):
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()

    def _watch(self):
        """Per-session watchdog: kills the server once a request outlives its deadline.
        request() only assigns self._deadline, so no thread starts inside the timed window.
        Wakes at least once a second: wait_ready's deadline is later than the TIMEOUT
        deadlines that follow it."""
        while self.proc.poll() is None:
            d = self._deadline
            left = 1.0 if d is None else d - time.monotonic()
            if left <= 0:
                self._timed_out = True
                self.proc.kill()
                return
            if self._closed.wait(min(left, 1.0)):
                return

    def request(self, method, params, timeout=TIMEOUT):
        self.next_id += 1
        rid = self.next_id
        self._deadline = time.monotonic() + timeout
        self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        try:
            while True:
                line = self.proc.stdout.readline()
                if self._timed_out:
                    raise McpError(f"no reply to {method} within {timeout}s")
                if not line:
                    raise McpError(f"server closed: {''.join(self.stderr)[-400:]}")
                try:
                    reply = json.loads(line)
                except ValueError:
                    continue
                if reply.get("id") == rid:
                    break  # notifications / logs are skipped
        finally:
            self._deadline = None
        self._last_line = line
        if "error" in reply:
            raise McpError(str(reply["error"])[:300])
        return reply["result"]

    def tool(self, name, args, count=True, timeout=TIMEOUT):
        """One tools/call; returns the parsed result, raises McpError on isError."""
        t = time.perf_counter()
        res = self.request("tools/call", {"name": name, "arguments": args}, timeout=timeout)
        if count:
            self.latencies.append(time.perf_counter() - t)
            self.calls += 1
            self.reply_bytes.append(len(self._last_line.encode()))
        if res.get("isError"):
            raise McpError((res.get("content") or [{}])[0].get("text", "error")[:300])
        sc = res.get("structuredContent")
        if sc is not None:
            return sc["result"] if set(sc) == {"result"} else sc
        return json.loads(res["content"][0]["text"])

    def wait_ready(self, count=False):
        """get_program_info, blocking until import + analysis finished. Returns seconds."""
        t = time.perf_counter()
        self.info = self.tool("get_program_info", {}, count=count, timeout=ANALYSIS_TIMEOUT + 60)
        self.image_base = int(str(self.info.get("image_base")).split(":")[-1], 16)
        return time.perf_counter() - t

    def close(self, timeout=900):
        self._closed.set()
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        wall_outer = time.perf_counter() - self.started
        tree = self.sampler.stop()
        gnu = _read_time(self.tname)
        res = {"wall_outer": wall_outer, "exit": self.proc.returncode, "wall": wall_outer,
               "cpu": tree["cpu"], "rss": tree["rss"], "rss_sum": tree["rss_sum"],
               "processes_seen": tree["processes_seen"], "gnu_time": gnu}
        if gnu:
            res["wall"] = gnu["wall"]
            res["cpu"] = max(tree["cpu"], gnu["cpu"])
            res["rss"] = max(tree["rss"], gnu["rss"])
        return res


# ------------------------------------------------------------------ addresses

_BIAS = {}
_ELF_LOW = {}


def _elf_low(binary):
    """(is ET_DYN ELF, lowest PT_LOAD vaddr) from the file header."""
    name = Path(binary).name
    if name not in _ELF_LOW:
        dyn, low = False, 0
        with open(CORPUS / name, "rb") as f:
            head = f.read(64)
            if head[:4] == b"\x7fELF" and head[4] == 2 and head[5] == 1:
                dyn = int.from_bytes(head[16:18], "little") == 3
                phoff = int.from_bytes(head[32:40], "little")
                phentsize, phnum = int.from_bytes(head[54:56], "little"), int.from_bytes(head[56:58], "little")
                f.seek(phoff)
                ph = f.read(phentsize * phnum)
                loads = [int.from_bytes(ph[i * phentsize + 16:i * phentsize + 24], "little")
                         for i in range(phnum)
                         if int.from_bytes(ph[i * phentsize:i * phentsize + 4], "little") == 1]
                low = min(loads) if loads else 0
        _ELF_LOW[name] = (dyn, low)
    return _ELF_LOW[name]


def _set_bias(binary, s):
    dyn, low = _elf_low(binary)
    if dyn and s.image_base is not None:
        _BIAS[Path(binary).name] = s.image_base - low
    else:
        _BIAS.setdefault(Path(binary).name, 0)


def bias(binary):
    name = Path(binary).name
    if name not in _BIAS:
        dyn, low = _elf_low(binary)
        _BIAS[name] = (0x100000 - low) if dyn else 0  # Ghidra's ELF default; replaced by _set_bias
    return _BIAS[name]


def _parse(addr):
    if addr is None:
        return None
    text = str(addr)
    if ":" in text:
        space, text = text.split(":", 1)
        if space.upper() in ("EXTERNAL", "STACK", "REGISTER", "CONST", "UNIQUE", "OTHER"):
            return None
    try:
        return int(text, 16)
    except ValueError:
        return None


def _to_tool(binary, addr):
    return "0x%x" % (int(str(addr), 16) + bias(binary))


def _from_tool(binary, addr):
    v = _parse(addr)
    return None if v is None else "0x%x" % (v - bias(binary))


# ------------------------------------------------------------------ helpers

def _error_text(e, s=None):
    text = str(e)[:300]
    if s is not None and "server closed" not in text:
        tail = "".join(s.stderr[-6:]).strip().replace("\n", " | ")
        if tail and ("Error" in tail or "Exception" in tail):
            text += " :: " + tail[-300:]
    return text


def _median(vals):
    vals = [v for v in vals if v is not None]
    return statistics.median(vals) if vals else None


def _median_runs(runs, **extra):
    ok = [r for r in runs if r.get("exit") == 0 and not r.get("error")]
    pick = ok or runs
    out = {k: _median([r.get(k) for r in pick]) for k in
           ("wall", "wall_outer", "cpu", "rss", "rss_sum", "ready_s", "init_s", "answer_s")}
    out = {k: v for k, v in out.items() if v is not None}
    out.update(runs=len(runs), ok_runs=len(ok),
               samples=[{k: r.get(k) for k in ("wall", "wall_outer", "init_s", "ready_s", "answer_s",
                                                "cpu", "rss", "rss_sum", "exit", "error")}
                        for r in runs])
    out.update(extra)
    return out


def _pages(s, tool, args, key="items"):
    items, off = [], 0
    while True:
        page = s.tool(tool, {**args, "offset": off, "limit": PAGE})
        got = page.get(key) or []
        items.extend(got)
        if not page.get("has_more") or not got:
            return items, page
        off += len(got)


def _all_functions(s, binary):
    rows, _ = _pages(s, "list_functions", {})
    out = []
    for r in rows:
        a = _from_tool(binary, r.get("address"))
        if a is not None:
            out.append((a, r.get("name")))
    return out


# ------------------------------------------------------------------ whole binary

def supports(binary):
    """Whether the persisted project exists and analysis produced functions (after analyse());
    otherwise a fresh import + analysis (one server)."""
    state = _state_name(binary)
    if not (PEER / "out" / state / "proj").exists():
        a = analyse(binary, repeat=1)
        if a.get("status") == "failed":
            return {"status": "failed", "detail": a.get("error")}
    info = _STATE_INFO.get(Path(binary).name)
    if info is None:
        s = Session(binary, state, discard=True)
        try:
            s.wait_ready()
            info = s.info
        except McpError as e:
            s.close()
            return {"status": "failed", "detail": _error_text(e, s)}
        s.close()
    detail = {k: info.get(k) for k in ("executable_format", "language_id", "compiler_spec",
                                        "image_base", "function_count", "external_function_count")}
    status = "supported" if (info.get("function_count") or 0) > 1 else "partial"
    return {"status": status, "detail": detail}


_STATE_INFO = {}


def analyse(binary, repeat=None):
    """Import + Ghidra auto-analysis + function listing + project save, from an empty project,
    in one MCP server. `ready_s` is the blocking get_program_info call (import + analysis);
    `functions` counts list_functions rows (EXTERNAL thunks excluded; `functions_listed` all)."""
    state = _state_name(binary)
    runs, disk, funcs, info, err = [], None, None, None, None
    for _ in range(repeat or REPEAT):
        _reset(state)
        s, err = None, None
        r = {}
        try:
            s = Session(binary, state)
            r["init_s"] = s.init_s
            r["ready_s"] = s.wait_ready()
            _set_bias(binary, s)
            info = s.info
            t = time.perf_counter()
            rows, _ = _pages(s, "list_functions", {})
            r["list_s"] = time.perf_counter() - t
            funcs = rows
        except (McpError, OSError, ValueError, KeyError) as e:
            err = _error_text(e, s)
        if s is not None:
            r.update(s.close())
        if err:
            r["error"] = err
            r["exit"] = r.get("exit") or 1
        runs.append(r)
        disk = _tree_bytes(PEER / "out" / state)
    listed = len(funcs) if funcs is not None else None
    internal = None
    if funcs is not None:
        internal = sum(1 for f in funcs if _parse(f.get("address")) is not None)
    if info:
        _STATE_INFO[Path(binary).name] = info
    extra = {"functions": internal, "functions_listed": listed, "disk": disk,
             "status": "complete" if funcs is not None and not err else "failed",
             "decompiled": False, "program_info": info,
             "not_ready_retries_at_default": (int(_median([r.get("ready_s") for r in runs]) // DEFAULT_READY_TIMEOUT)
                                              if any(r.get("ready_s") for r in runs) else None),
             "processes": "ghidra-mcp (Python + in-process JVM) + decompile helpers",
             "config": "default auto-analysis; --ready-timeout raised"}
    if err:
        extra["error"] = err
    return _median_runs(runs, **extra)


def decompile_sweep(binary, budget=None):
    """Every listed function through decompile_function_by_address on one server over the
    persisted project, within `budget` seconds (default SWEEP_BUDGET_S). Each backend timeout
    (60 s) or error counts as a failure."""
    state = _ensure_state(binary)
    budget = budget or SWEEP_BUDGET_S
    s = Session(binary, state, discard=True)
    ok = failed = 0
    errors = {}
    stopped = False
    total = None
    try:
        s.wait_ready()
        _set_bias(binary, s)
        funcs = [f for f in _all_functions(s, binary)]
        total = len(funcs)
        t0 = time.perf_counter()
        for addr, _name in funcs:
            if time.perf_counter() - t0 > budget:
                stopped = True
                break
            try:
                d = s.tool("decompile_function_by_address", {"address": _to_tool(binary, addr)})
                if d.get("code"):
                    ok += 1
                else:
                    failed += 1
            except McpError as e:
                failed += 1
                key = str(e)[:80]
                errors[key] = errors.get(key, 0) + 1
    except McpError as e:
        errors[_error_text(e, s)] = 1
    r = s.close()
    r.update(functions=total, decompiled=ok, failed=failed, budget_stopped=stopped,
             errors=dict(sorted(errors.items(), key=lambda kv: -kv[1])[:10]),
             mean_call_s=(statistics.mean(s.latencies) if s.latencies else None))
    return r


def _ensure_state(binary):
    state = _state_name(binary)
    if not (PEER / "out" / state / "proj").exists():
        analyse(binary, repeat=1)
    return state


def _decompile_one(s, binary, addr):
    d = s.tool("decompile_function_by_address", {"address": _to_tool(binary, addr)})
    fn = d.get("function") or {}
    return d.get("code"), {"function": _from_tool(binary, fn.get("address")), "name": fn.get("name"),
                           "truncated": d.get("truncated")}


def first_answer(binary, addr):
    """Fresh server, empty project, one decompile_function_by_address (the call waits for
    import + auto-analysis). `answer_s` is that call's latency; `wall` the whole process."""
    runs, text, meta = [], None, {}
    for _ in range(REPEAT):
        state = _cold_name()
        _reset(state)
        s, r, err = None, {}, None
        try:
            s = Session(binary, state, discard=True)
            r["init_s"] = s.init_s
            t = time.perf_counter()
            # The bias needs the image base; get_program_info is answered only when the
            # program is ready, so it is part of the same wait (not counted as a call).
            s.wait_ready()
            _set_bias(binary, s)
            text, meta = _decompile_one(s, binary, addr)
            r["answer_s"] = time.perf_counter() - t
            r["reply_bytes"] = s.reply_bytes[-1]
        except (McpError, OSError, ValueError) as e:
            err = _error_text(e, s)
        if s is not None:
            r.update(s.close())
        if err:
            r["error"] = err
            r["exit"] = r.get("exit") or 1
        runs.append(r)
        shutil.rmtree(PEER / "out" / state, ignore_errors=True)
        shutil.rmtree(PEER / "out" / "home" / state.replace("/", "_"), ignore_errors=True)
    out = _median_runs(runs, text=text, persisted=False, **meta)
    if text is None:
        out["error"] = next((r.get("error") for r in runs if r.get("error")), "no pseudocode")
    return out


def warm_read(binary, addr):
    """Fresh server on the persisted (analysed, saved) project, one decompile call; `live` is
    the median latency of LIVE_REPEAT more calls on the same server."""
    state = _ensure_state(binary)
    runs, text, meta, live = [], None, {}, []
    for i in range(REPEAT):
        s, r, err = None, {}, None
        try:
            s = Session(binary, state, discard=True)
            r["init_s"] = s.init_s
            t = time.perf_counter()
            r["open_s"] = s.wait_ready()
            _set_bias(binary, s)
            t1 = time.perf_counter()
            text, meta = _decompile_one(s, binary, addr)
            r["answer_s"] = time.perf_counter() - t1
            r["ready_plus_answer_s"] = time.perf_counter() - t
            if i == 0:
                for _ in range(LIVE_REPEAT):
                    _decompile_one(s, binary, addr)
                    live.append(s.latencies[-1])  # round trip only, no result decoding
        except (McpError, OSError, ValueError) as e:
            err = _error_text(e, s)
        if s is not None:
            r.update(s.close())
        if err:
            r["error"] = err
            r["exit"] = r.get("exit") or 1
        runs.append(r)
    out = _median_runs(runs, text=text, persisted=True, warm_cache_used=True,
                       open_s=_median([r.get("open_s") for r in runs]),
                       live=_median(live), live_samples=[round(x, 4) for x in live], **meta)
    if text is None:
        out["error"] = next((r.get("error") for r in runs if r.get("error")), "no pseudocode")
    return out


def _task(binary, fn):
    """fn(session) on a fresh server over the persisted project; setup not counted."""
    state = _ensure_state(binary)
    s, answer, err = None, None, None
    setup = None
    try:
        s = Session(binary, state, discard=True)
        setup = s.init_s + s.wait_ready()
        _set_bias(binary, s)
        answer = fn(s)
    except (McpError, OSError, ValueError, KeyError) as e:
        err = _error_text(e, s)
    r = s.close() if s is not None else {}
    _last_cost.clear()
    _last_cost.update(wall=r.get("wall"), cpu=r.get("cpu"), rss=r.get("rss"), processes=1,
                      setup_s=setup, mcp_calls=s.calls if s else 0, setup_calls=2,
                      call_latencies=[round(x, 4) for x in (s.latencies if s else [])],
                      call_s=round(sum(s.latencies), 4) if s else None,
                      reply_bytes=list(s.reply_bytes) if s else [],
                      reply_bytes_total=sum(s.reply_bytes) if s else 0)
    if err:
        _last_cost["error"] = err
        return None, (s.calls if s else 0)
    return answer, s.calls


def list_functions(binary):
    out, _ = _task(binary, lambda s: _all_functions(s, binary))
    return out or []


def decompile(binary, addr):
    out, _ = _task(binary, lambda s: _decompile_one(s, binary, addr)[0])
    return out


def find_by_name(binary, name):
    def run(s):
        rows, _ = _pages(s, "search_functions_by_name", {"query": name})
        # Mach-O C symbols keep their leading underscore in Ghidra (_foo for foo).
        want = {name, "_" + name}
        hits = sorted({_from_tool(binary, r["address"]) for r in rows if r.get("name") in want} - {None})
        _last_extra["rows_returned"] = len(rows)
        _last_extra["names_returned"] = [r.get("name") for r in rows[:8]]
        return hits or None
    _last_extra.clear()
    out = _task(binary, run)
    _last_cost.update(_last_extra)
    return out


def find_by_string(binary, text):
    def run(s):
        strings, _ = _pages(s, "list_strings", {"filter": text})
        funcs, sites = set(), 0
        for st in strings:
            if text not in (st.get("value") or ""):
                continue  # the backend filter is case-insensitive; the task is not
            refs, _ = _pages(s, "get_xrefs_to", {"address": st["address"]})
            for x in refs:
                sites += 1
                f = (x.get("from_function") or {}).get("address")
                a = _from_tool(binary, f)
                if a is not None:
                    funcs.add(a)
        _last_extra["strings_matched"] = len(strings)
        _last_extra["reference_sites"] = sites
        return sorted(funcs, key=lambda a: int(a, 16)) or None
    _last_extra.clear()
    out = _task(binary, run)
    _last_cost.update(_last_extra)
    return out


_last_extra = {}


def find_by_address(binary, addr):
    def run(s):
        f = s.tool("get_function_by_address", {"address": _to_tool(binary, addr)})
        return _from_tool(binary, f.get("address"))
    return _task(binary, run)


def xrefs_to(binary, addr):
    def run(s):
        rows, _ = _pages(s, "get_xrefs_to", {"address": _to_tool(binary, addr)})
        return sorted({a for a in (_from_tool(binary, r.get("from")) for r in rows) if a},
                      key=lambda a: int(a, 16))
    return _task(binary, run)


def callers(binary, addr):
    def run(s):
        out, off = set(), 0
        while True:
            page = s.tool("get_function_calls", {"address": _to_tool(binary, addr),
                                                 "direction": "callers", "offset": off, "limit": PAGE})
            c = page.get("callers") or {}
            items = c.get("items") or []
            for it in items:
                a = _from_tool(binary, (it.get("caller") or {}).get("address"))
                if a:
                    out.add(a)
            if not c.get("has_more") or not items:
                break
            off += len(items)
        return sorted(out, key=lambda a: int(a, 16))
    return _task(binary, run)
