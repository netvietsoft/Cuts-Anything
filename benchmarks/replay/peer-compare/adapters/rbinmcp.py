"""Adapter for rbinmcp ("Rogue Binary MCP", https://github.com/oakkaya/rbinmcp), the
`rbm-server` stdio MCP server.

Interface: see README.md in this directory. Standard library only; run inside WSL/Linux
as root (the peer directories are under /root).

Build (commit 641ef39, MIT): `cargo fetch` in the network sandbox, then
`cargo build --release --offline --bin rbm-server` in the offline sandbox (Rust 1.100.0
stable, default features). rbm-server is the only binary; it speaks MCP over stdio only
(`--transport stdio`), there is no CLI analysis mode and no HTTP transport.

What rbinmcp is: an MCP front end over external engines. Its own Rust code does static
header parsing (goblin), entropy/compiler/crypto heuristics and a binwalk scan. Every
function-level answer (functions, decompilation, xrefs, strings, callers) comes from
either radare2 (`r2_*` tools, through r2pipe) or Ghidra `analyzeHeadless` (`ghidra_*`
tools, with rbinmcp's own Java postScripts). radare2 is not installed on the benchmark
host, so the `r2_*` tools are unsupported here. Ghidra 12.1.4 PUBLIC (the copy already
used for the fathom peer, hard-linked into this peer's bin/) and the system OpenJDK 21
are provided read-only, so the numbers below are rbinmcp's Ghidra path: rbinmcp plus
Ghidra 12.1.4 on one CPU.

Ghidra path, as rbinmcp implements it:
- `ghidra_import {binary_path}` hashes the file, then starts `analyzeHeadless -import`
  (full auto-analysis plus the extract_functions postScript) in the background and
  returns `analyzing`. Repeating the call returns `ready` once
  `<cache>/ghidra/<sha256>/functions.json` exists. A failed import leaves no file, so the
  next call starts a new import (`started: true` again); the adapter treats that as a
  failure. rbinmcp's own import timeout is 900 s (`RBINMCP_GHIDRA_IMPORT_TIMEOUT`),
  kept as shipped unless `RBINMCP_IMPORT_TIMEOUT_S` is set.
- Persistence: the Ghidra project and functions.json per SHA-256 under
  `RBINMCP_CACHE_DIR` (/out/state/<binary>/cache). A later server process answers from it.
- `ghidra_inventory mode=functions` reads functions.json without a JVM (pages of at
  most 1000 rows, case-insensitive substring filter). Every other ghidra_* read
  (decompile, xrefs, strings, disassemble) starts one `analyzeHeadless -process
  -noanalysis` JVM per request, so there is no cheaper "live" path: repeated requests on
  one server cost the same JVM start each time. rbinmcp's per-call timeout is 60 s
  (`RBINMCP_GHIDRA_TIMEOUT`), kept as shipped unless `RBINMCP_CALL_TIMEOUT_S` is set.
- There is no whole-binary decompile tool (the decompile_all_functions script is only
  reachable from an unexposed code-index builder), so `analyse` is import plus Ghidra
  auto-analysis and function listing; `decompiled` is 0.

Addresses: Ghidra places a zero-based 64-bit ELF PIE at 0x100000; the adapter converts
to and from file virtual addresses. Ghidra prints addresses without 0x; `EXTERNAL:`
functions (import placeholders) are left out of listings and counts.

Timing: `taskset -c CPU bwrap ... /usr/bin/time -o /out/... rbm-server`. GNU time runs
INSIDE the sandbox (outside, the PID namespace hides the rusage), so CPU and RSS include
the analyzeHeadless JVMs the server reaped (RSS is the largest single process). All
JVMs are pinned to the same CPU as the server.

Corpus coverage (CPU 11, measured 2026-11-20, rbinmcp's 900 s import timeout): 7 of 8
load and decompile. Function counts (non-external): notepad 519, ntdll 4656, shell32
32455 (ready at 894 s, just inside the timeout), tar 1045, elf-a64-gofmt 2192
(stripped Go; Ghidra recovers fewer than the 3179 pclntab functions), macho-arm64-gofmt
3321, BootabilityBrain 14199. elf-x64-python3.12 fails: the Ghidra import times out at
900 s, and also at 3600 s (RBINMCP_IMPORT_TIMEOUT_S=3600). On a timeout rbinmcp kills the
analyzeHeadless launcher, the JVM is not reaped by the server, so CPU/RSS of failed runs
are not meaningful.

Agent tasks: one fresh server over the state `analyse` persisted (it is created untimed
if missing); `calls_needed` counts tools/call requests. No `ghidra_import` is needed
first, because ghidra_* tools look the binary up by `sha256:<hex>` in the cache.
- find_by_name: inventory functions query=name (1 call, more when >1000 rows match).
- find_by_string: inventory strings with the escaped text as a case-insensitive regex
  (defined strings only, up to 1000 per page), one ghidra_xrefs per matching string,
  plus one inventory-functions page to map referencing function names to entries.
- find_by_address: ghidra_disassemble, which resolves getFunctionAt then
  getFunctionContaining (1 call).
- xrefs_to: ghidra_xrefs direction=to, 1000 per page.
- callers: ghidra_decompile on the entry; `caller_details` (Function.getCallingFunctions)
  carry the entries (1 call, it also decompiles).
"""
import hashlib
import json
import os
import re
import shutil
import statistics
import subprocess
import threading
import time
import uuid
from pathlib import Path

NAME = "rbinmcp"
VERSION = "641ef39eb73df82e3c3819baf7c8480033213906"
GHIDRA_VERSION = "12.1.4 PUBLIC"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
PEER = PEER_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "11")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
POLL_S = float(os.environ.get("RBINMCP_POLL_S", "1.0"))
IMPORT_TIMEOUT = os.environ.get("RBINMCP_IMPORT_TIMEOUT_S", "900")  # rbinmcp default
GHIDRA_CALL_TIMEOUT = os.environ.get("RBINMCP_CALL_TIMEOUT_S", "60")  # rbinmcp default
ANALYSE_TIMEOUT = float(IMPORT_TIMEOUT) + 120
GNU_TIME = "/usr/bin/time"

TOOL = "/tool/rbm-server"
GHIDRA = "/tool/ghidra_12.1.4_PUBLIC"
PAGE = 1000  # MAX_LIMIT of ghidra_inventory functions / strings and ghidra_xrefs

_last_cost = {}


def last_cost():
    return dict(_last_cost)


# ------------------------------------------------------------------ sandbox

def sandbox(argv, state):
    """Offline bwrap: no network, read-only /usr (+ JDK config symlink targets), corpus at
    /corpus, bin/ (rbm-server, ghidra_scripts, Ghidra) read-only at /tool, only PEER/out
    writable at /out. `state` (relative to PEER/out) holds rbinmcp's cache and HOME."""
    return [
        "bwrap",
        "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/lib", "/lib",
        "--symlink", "usr/lib64", "/lib64",
        "--symlink", "usr/bin", "/bin",
        "--ro-bind", "/etc/alternatives", "/etc/alternatives",
        "--ro-bind-try", "/etc/java-21-openjdk", "/etc/java-21-openjdk",
        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--ro-bind", str(CORPUS), "/corpus",
        "--ro-bind", str(PEER / "bin"), "/tool",
        "--bind", str(PEER / "out"), "/out",
        "--setenv", "HOME", "/out/" + state + "/home",
        "--setenv", "PATH", "/usr/bin",
        "--setenv", "LC_ALL", "C",
        "--setenv", "JAVA_HOME", "/usr/lib/jvm/java-21-openjdk-amd64",
        "--setenv", "GHIDRA_INSTALL_DIR", GHIDRA,
        "--setenv", "RBINMCP_GHIDRA_SCRIPTS_DIR", "/tool/ghidra_scripts",
        "--setenv", "RBINMCP_CACHE_DIR", "/out/" + state + "/cache",
        "--setenv", "RBINMCP_GHIDRA_IMPORT_TIMEOUT", IMPORT_TIMEOUT,
        "--setenv", "RBINMCP_GHIDRA_TIMEOUT", GHIDRA_CALL_TIMEOUT,
        "--setenv", "RUST_LOG", "warn",
        "--unshare-all", "--die-with-parent", "--new-session",
        "--chdir", "/tmp",
        *argv,
    ]


def mcp_argv(state=None):
    """Sandboxed command line of rbinmcp's stdio MCP server."""
    return ["taskset", "-c", CPU, *sandbox([TOOL, "--transport", "stdio", "--log-level", "warn"],
                                           state or "mcp")]


def corpus_path(binary):
    name = Path(binary).name
    if not (CORPUS / name).is_file():
        raise FileNotFoundError(f"{name} is not in {CORPUS}")
    return "/corpus/" + name


_SHA = {}


def cache_key(binary):
    name = Path(binary).name
    if name not in _SHA:
        h = hashlib.sha256()
        with open(CORPUS / name, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        _SHA[name] = h.hexdigest()
    return "sha256:" + _SHA[name]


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
    (path / "home").mkdir(parents=True, exist_ok=True)
    (path / "cache").mkdir(parents=True, exist_ok=True)
    return path


def _gnu_time(text):
    lines = text.strip().splitlines()
    nums = lines[-1].split() if lines else []
    if len(nums) == 4 and all(n.replace(".", "", 1).isdigit() for n in nums):
        e, u, s, m = nums
        return {"wall": float(e), "cpu": float(u) + float(s), "user": float(u),
                "sys": float(s), "rss": int(m)}
    return None


def _read_time(tname):
    tfile = PEER / "out" / tname
    try:
        figures = _gnu_time(tfile.read_text())
        tfile.unlink()
        return figures
    except OSError:
        return None


# ------------------------------------------------------------------ addresses

_OFFSETS = {}


def offset(binary):
    """Ghidra address minus file virtual address: 0x100000 for a zero-based 64-bit ELF
    PIE (Ghidra's default image base), else 0."""
    name = Path(binary).name
    if name in _OFFSETS:
        return _OFFSETS[name]
    off = 0
    try:
        with open(CORPUS / name, "rb") as f:
            head = f.read(64)
            if head[:4] == b"\x7fELF" and head[4] == 2:
                order = "little" if head[5] == 1 else "big"
                if int.from_bytes(head[16:18], order) == 3:
                    phoff = int.from_bytes(head[32:40], order)
                    phentsize = int.from_bytes(head[54:56], order)
                    phnum = int.from_bytes(head[56:58], order)
                    f.seek(phoff)
                    table = f.read(phentsize * phnum)
                    loads = [int.from_bytes(table[i * phentsize + 16:i * phentsize + 24], order)
                             for i in range(phnum)
                             if int.from_bytes(table[i * phentsize:i * phentsize + 4], order) == 1]
                    if loads and min(loads) == 0:
                        off = 0x100000
    except OSError:
        pass
    _OFFSETS[name] = off
    return off


def _gaddr(text):
    """Ghidra address text ('140001000', 'ram:00401000', 'EXTERNAL:00000010') -> int or
    None for non-memory spaces."""
    if text is None:
        return None
    s = str(text).strip()
    if ":" in s:
        space, _, rest = s.partition(":")
        if space.lower() not in ("ram", "code"):
            return None
        s = rest
    if s.lower().startswith("0x"):
        s = s[2:]
    try:
        return int(s, 16)
    except ValueError:
        return None


def _to_tool(binary, addr):
    return "0x%x" % (int(str(addr), 16) + offset(binary))


def _from_tool(binary, text):
    v = _gaddr(text)
    return None if v is None else "0x%x" % (v - offset(binary))


def _sorted(addrs):
    return sorted({a for a in addrs if a}, key=lambda a: int(a, 16))


# ------------------------------------------------------------------ MCP session

class McpError(Exception):
    pass


class Session:
    """One sandboxed `rbm-server` process with GNU time inside the sandbox. rmcp's stdio
    transport is newline-delimited JSON-RPC. `close()` ends the server (stdin EOF) and
    returns its own wall/CPU/RSS, analyzeHeadless children included."""

    def __init__(self, state):
        self.state = state
        root = PEER / "out" / state
        (root / "home").mkdir(parents=True, exist_ok=True)
        (root / "cache").mkdir(parents=True, exist_ok=True)
        self.tname = f".time-{uuid.uuid4().hex[:12]}"
        inner = [GNU_TIME, "-q", "-f", "%e %U %S %M", "-o", "/out/" + self.tname,
                 TOOL, "--transport", "stdio", "--log-level", "warn"]
        cmd = ["taskset", "-c", CPU, *sandbox(inner, state)]
        self.started = time.perf_counter()
        self.proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, text=True, bufsize=1)
        self.stderr = []
        threading.Thread(target=self._drain, daemon=True).start()
        self._deadline, self._timed_out, self._closed = None, False, threading.Event()
        threading.Thread(target=self._watch, daemon=True).start()
        self.next_id = 0
        self.calls = 0
        self.latencies = []
        self.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                    "clientInfo": {"name": "bench", "version": "0"}})
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def _drain(self):
        for line in self.proc.stderr:
            if len(self.stderr) < 200:
                self.stderr.append(line)

    def _send(self, msg):
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()

    def _watch(self):
        """Per-session watchdog: kills the server once a request outlives its deadline.
        request() only assigns self._deadline, so no thread starts inside the timed window.
        Deadlines only move later, so sleeping until the last one seen never misses one."""
        while self.proc.poll() is None:
            d = self._deadline
            left = TIMEOUT if d is None else d - time.monotonic()
            if left <= 0:
                self._timed_out = True
                self.proc.kill()
                return
            if self._closed.wait(left):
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
                    raise McpError(f"server closed: {''.join(self.stderr)[-300:]}")
                reply = json.loads(line)
                if reply.get("id") != rid:
                    continue  # notification or unrelated message
                if "error" in reply:
                    raise McpError(str(reply["error"])[:400])
                return reply["result"]
        finally:
            self._deadline = None

    def tool(self, name, args, count=True):
        """One tools/call. rbinmcp returns one text item holding JSON; Ghidra reads are
        wrapped by its OutputGuard (an inline JSON string, or an overflow summary whose
        file_path is under /out). Returns the decoded document."""
        t = time.perf_counter()
        res = self.request("tools/call", {"name": name, "arguments": args})
        if count:
            self.calls += 1
            self.latencies.append(time.perf_counter() - t)
        text = "".join(c.get("text", "") for c in res.get("content") or [])
        if res.get("isError"):
            raise McpError(text[:400] or "error")
        if "structuredContent" in res and res["structuredContent"] is not None:
            doc = res["structuredContent"]
        else:
            try:
                doc = json.loads(text)
            except ValueError:
                return text
        if isinstance(doc, str):
            try:
                doc = json.loads(doc)
            except ValueError:
                return doc
        if isinstance(doc, dict) and doc.get("overflow") and doc.get("file_path"):
            path = str(doc["file_path"])
            host = PEER / "out" / path[len("/out/"):] if path.startswith("/out/") else Path(path)
            doc = json.loads(host.read_text())
            if isinstance(doc, str):
                doc = json.loads(doc)
        return doc

    def close(self):
        self._closed.set()
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=120)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        wall_outer = time.perf_counter() - self.started
        res = {"wall_outer": wall_outer, "exit": self.proc.returncode}
        res.update(_read_time(self.tname) or {"wall": wall_outer, "cpu": None, "rss": None})
        return res


def _import(s, binary):
    """ghidra_import, then poll it until `ready`. Not counted as agent calls. Returns
    (seconds to ready, polls). Raises McpError when an import fails (the cache file never
    appears and a repeated call starts a new import) or the time limit passes."""
    t = time.perf_counter()
    doc = s.tool("ghidra_import", {"binary_path": corpus_path(binary)}, count=False)
    polls = 0
    while doc.get("status") != "ready":
        if polls and doc.get("started"):
            raise McpError("ghidra import failed (analyzeHeadless exited without functions.json): "
                           + "".join(s.stderr)[-300:])
        if time.perf_counter() - t > ANALYSE_TIMEOUT:
            raise McpError(f"ghidra import not ready after {ANALYSE_TIMEOUT}s")
        time.sleep(POLL_S)
        polls += 1
        doc = s.tool("ghidra_import", {"binary_path": corpus_path(binary)}, count=False)
    # `ready` means the postScript wrote functions.json; the import JVM is still saving
    # the project. Wait until the server has no child process left, so the save is in
    # the measured time and the server reaps the JVM (its CPU/RSS then count).
    while _children(s.proc.pid):
        if time.perf_counter() - t > ANALYSE_TIMEOUT:
            raise McpError(f"ghidra import JVM still running after {ANALYSE_TIMEOUT}s")
        time.sleep(0.2)
    return time.perf_counter() - t, polls


def _children(root):
    """Host PIDs of processes below the server other than the sandbox chain
    (taskset -> bwrap -> bwrap -> time -> rbm-server), i.e. analyzeHeadless and java."""
    parent = {}
    names = {}
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            with open(f"/proc/{d}/stat") as f:
                stat = f.read()
        except OSError:
            continue
        rp = stat.rfind(")")
        names[int(d)] = stat[stat.find("(") + 1:rp]
        parent[int(d)] = int(stat[rp + 2:].split()[1])
    kids = {}
    for p, pp in parent.items():
        kids.setdefault(pp, []).append(p)
    out, stack = [], [root]
    while stack:
        p = stack.pop()
        for c in kids.get(p, []):
            stack.append(c)
            if names.get(c) not in ("bwrap", "time", "rbm-server", "taskset"):
                out.append(c)
    return out


def _median_runs(runs, **extra):
    ok = [r for r in runs if r.get("exit") == 0 and not r.get("error")]
    pick = ok or runs

    def med(k):
        vals = [r[k] for r in pick if r.get(k) is not None]
        return statistics.median(vals) if vals else None

    out = {"wall": med("wall"), "wall_outer": med("wall_outer"), "cpu": med("cpu"),
           "rss": med("rss"), "runs": len(runs), "ok_runs": len(ok),
           "samples": [{k: r.get(k) for k in ("wall", "wall_outer", "ready_s", "cpu", "rss", "exit", "error")}
                       for r in runs]}
    if any(r.get("ready_s") is not None for r in pick):
        out["ready_s"] = med("ready_s")
    out.update(extra)
    return out


def _functions_json(binary, state):
    """rbinmcp's persisted function list (functions.json), read directly from disk."""
    sha = cache_key(binary).split(":", 1)[1]
    path = PEER / "out" / state / "cache" / "ghidra" / sha / "functions.json"
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


def _ensure_state(binary):
    """The persisted analysis `analyse` leaves; made with one untimed session if missing."""
    state = _state_name(binary)
    if _functions_json(binary, state) is None:
        _reset(state)
        s = Session(state)
        try:
            _import(s, binary)
        finally:
            s.close()
    return state


def _task(binary, fn):
    """Runs fn(session) on a fresh server over the persisted state. Records last_cost."""
    state = _ensure_state(binary)
    s = Session(state)
    answer, err = None, None
    try:
        answer = fn(s)
    except (McpError, OSError, ValueError, KeyError) as e:
        err = str(e)[:300]
    finally:
        r = s.close()
    _last_cost.clear()
    _last_cost.update(wall=r["wall"], wall_outer=r["wall_outer"], cpu=r["cpu"], rss=r["rss"],
                      processes="1 server + 1 analyzeHeadless JVM per Ghidra read",
                      mcp_calls=s.calls, setup_calls=0,
                      call_latencies=[round(x, 3) for x in s.latencies])
    _last_cost.update(_extra)
    _extra.clear()
    if err:
        _last_cost["error"] = err
    return answer, s.calls


_extra = {}


# ------------------------------------------------------------------ whole binary

def _real_functions(doc):
    return [f for f in (doc or {}).get("functions") or []
            if not f.get("is_external") and _gaddr(f.get("entry")) is not None]


def supports(binary):
    """static_view mode=info (goblin, no JVM) plus ghidra_check, in one server. When
    `analyse` already ran, the persisted function count decides supported/partial."""
    state = _cold_name()
    _reset(state)
    s = Session(state)
    detail = {}
    try:
        info = s.tool("static_view", {"binary_path": corpus_path(binary), "mode": "info"})
        detail["static"] = (info or {}).get("result")
        detail["ghidra"] = s.tool("ghidra_check", {})
    except McpError as e:
        detail["error"] = str(e)[:300]
    finally:
        s.close()
        shutil.rmtree(PEER / "out" / "cold", ignore_errors=True)
    ghidra_ok = isinstance(detail.get("ghidra"), dict) and not detail["ghidra"].get("error")
    detail["r2"] = "radare2 not installed: r2_* tools unsupported"
    doc = _functions_json(binary, _state_name(binary))
    if doc is not None:
        n = len(_real_functions(doc))
        detail["functions"] = n
        return {"status": "supported" if n else "partial", "detail": detail}
    if "error" in detail and "static" not in detail:
        return {"status": "failed", "detail": detail}
    return {"status": "supported" if ghidra_ok else "partial", "detail": detail}


def analyse(binary):
    """Whole-binary analysis from an empty cache: one server, `ghidra_import` polled until
    ready (Ghidra import + full auto-analysis + function export). `functions` counts
    non-external functions in rbinmcp's persisted functions.json; `disk` is the cache
    (Ghidra project + JSON). No whole-binary decompile exists, so `decompiled` is 0."""
    state = _state_name(binary)
    runs, disks, err = [], [], None
    for _ in range(REPEAT):
        _reset(state)
        s = Session(state)
        ready, polls = None, None
        try:
            ready, polls = _import(s, binary)
            err = None
        except (McpError, OSError, ValueError) as e:
            err = str(e)[:300]
        r = s.close()
        r["ready_s"], r["polls"] = ready, polls
        if err:
            r["error"] = err
        runs.append(r)
        disks.append(_tree_bytes(PEER / "out" / state / "cache"))
    doc = _functions_json(binary, state)
    funcs = _real_functions(doc)
    extra = {"functions": len(funcs) if doc else None, "disk": disks[-1],
             "functions_listed_total": len((doc or {}).get("functions") or []) if doc else None,
             "status": "complete" if doc and funcs else ("partial" if doc else "failed"),
             "decompiled": 0, "whole_binary_decompile": False,
             "engine": "Ghidra " + GHIDRA_VERSION + " analyzeHeadless (auto-analysis)",
             "processes": "rbm-server + analyzeHeadless JVM"}
    if err:
        extra["error"] = err
    return _median_runs(runs, **extra)


def _decompile_doc(s, binary, addr):
    return s.tool("ghidra_decompile", {"binary_name": cache_key(binary),
                                       "name_or_address": _to_tool(binary, addr)})


def _pseudocode(doc):
    if not isinstance(doc, dict) or doc.get("resolution_error"):
        return None
    text = doc.get("pseudocode") or ""
    return text if text.strip() else None


def first_answer(binary, addr):
    """Empty cache, one fresh server: ghidra_import (poll to ready; no lazy path exists,
    the first decompile needs the full import) then ghidra_decompile. Medians of REPEAT."""
    runs, text, err = [], None, None
    for _ in range(REPEAT):
        state = _cold_name()
        _reset(state)
        s = Session(state)
        try:
            _import(s, binary)
            doc = _decompile_doc(s, binary, addr)
            t = _pseudocode(doc)
            text = text or t
            if t is None:
                err = (doc or {}).get("resolution_error") or (doc or {}).get("decompile_error") or "no pseudocode"
        except (McpError, OSError, ValueError) as e:
            err = str(e)[:300]
        r = s.close()
        r["mcp_calls"] = s.calls
        runs.append(r)
        shutil.rmtree(PEER / "out" / state, ignore_errors=True)
    shutil.rmtree(PEER / "out" / "cold", ignore_errors=True)
    extra = {"text": text, "processes": "rbm-server + import JVM + decompile JVM"}
    if text is None:
        extra["error"] = err or "no pseudocode"
    return _median_runs(runs, **extra)


def warm_read(binary, addr):
    """A fresh server over the persisted Ghidra project: one ghidra_decompile (one
    `analyzeHeadless -process -noanalysis` JVM). `live` repeats the request on one
    server; every repeat starts a new JVM, rbinmcp keeps none resident."""
    state = _ensure_state(binary)
    runs, text, err = [], None, None
    for _ in range(REPEAT):
        s = Session(state)
        try:
            t = _pseudocode(_decompile_doc(s, binary, addr))
            text = text or t
        except (McpError, OSError, ValueError) as e:
            err = str(e)[:300]
        r = s.close()
        r["mcp_calls"] = s.calls
        runs.append(r)
    extra = {"text": text, "processes": "rbm-server + decompile JVM", "persisted": True,
             "warm_cache_used": True,
             "persisted_what": "Ghidra project (analysed program) + functions.json; no pseudocode"}
    if text is None:
        extra["error"] = err or "no pseudocode"
    try:
        s = Session(state)
        try:
            lat = []
            for _ in range(max(REPEAT, 3) + 1):
                _decompile_doc(s, binary, addr)
                # Session.tool's round trip only: no payload decode or overflow-file read.
                lat.append(s.latencies[-1])
            extra["live"] = {"first_call": lat[0], "median_repeat": statistics.median(lat[1:]),
                             "repeats": len(lat) - 1}
        finally:
            s.close()
    except (McpError, OSError, ValueError) as e:
        extra["live"] = {"error": str(e)[:300]}
    return _median_runs(runs, **extra)


def _inventory(s, binary, mode, query=""):
    rows, offset_, total = [], 0, None
    key = "functions" if mode == "functions" else "strings"
    while total is None or offset_ < total:
        doc = s.tool("ghidra_inventory", {"binary_name": cache_key(binary), "mode": mode,
                                          "query": query, "offset": offset_, "limit": PAGE})
        res = (doc or {}).get("result") or {}
        total = res.get("total_matched", 0)
        page = res.get(key) or []
        if not page:
            break
        rows.extend(page)
        offset_ += len(page)
    return rows


def list_functions(binary):
    """Every non-external function in rbinmcp's index, paged through ghidra_inventory
    mode=functions (1000 per call; the call count is in last_cost)."""
    rows, _calls = _task(binary, lambda s: _inventory(s, binary, "functions"))
    if rows is None:
        return None
    return [(_from_tool(binary, r.get("entry")), r.get("name")) for r in rows
            if not r.get("is_external") and _from_tool(binary, r.get("entry"))]


def decompile(binary, addr):
    text, _calls = _task(binary, lambda s: _pseudocode(_decompile_doc(s, binary, addr)))
    return text


# ------------------------------------------------------------------ agent tasks

def find_by_name(binary, name):
    """ghidra_inventory functions query=name (case-insensitive substring); answer is the
    sorted entries whose name equals `name`."""
    def run(s):
        hits = [_from_tool(binary, r.get("entry")) for r in _inventory(s, binary, "functions", name)
                if r.get("name") == name and not r.get("is_external")]
        return _sorted(hits) or None
    return _task(binary, run)


def _short(name):
    return (name or "").rsplit("::", 1)[-1]


def find_by_string(binary, text):
    """inventory strings (escaped regex) -> ghidra_xrefs to each matching string ->
    one inventory functions page per distinct referencing name (to get entries)."""
    def run(s):
        strings = _inventory(s, binary, "strings", re.escape(text))
        names = set()
        for row in strings:
            if text.lower() not in str(row.get("value", "")).lower():
                continue
            doc = s.tool("ghidra_xrefs", {"binary_name": cache_key(binary),
                                          "name_or_address": "0x" + str(row.get("address", "")).split(":")[-1],
                                          "direction": "to", "limit": PAGE})
            for x in (doc or {}).get("xrefs") or []:
                if x.get("function_name"):
                    names.add(_short(x["function_name"]))
        entries = []
        for n in sorted(names):
            for r in _inventory(s, binary, "functions", n):
                if r.get("name") == n and not r.get("is_external"):
                    entries.append(_from_tool(binary, r.get("entry")))
        _extra.update(strings_matched=len(strings), referencing_names=len(names))
        return _sorted(entries) or None
    _extra.clear()
    return _task(binary, run)


def find_by_address(binary, addr):
    """ghidra_disassemble on the address: Ghidra's getFunctionAt, else
    getFunctionContaining. Answer {"entry", "name"}."""
    def run(s):
        doc = s.tool("ghidra_disassemble", {"binary_name": cache_key(binary),
                                            "name_or_address": _to_tool(binary, addr)})
        if not isinstance(doc, dict) or doc.get("resolution_error") or not doc.get("address"):
            return None
        return {"entry": _from_tool(binary, doc["address"]), "name": doc.get("function_name")}
    return _task(binary, run)


def xrefs_to(binary, addr):
    """ghidra_xrefs direction=to (ReferenceManager.getReferencesTo), paged; answer is the
    sorted from_address values."""
    def run(s):
        out, off, total = [], 0, None
        while total is None or off < total:
            doc = s.tool("ghidra_xrefs", {"binary_name": cache_key(binary),
                                          "name_or_address": _to_tool(binary, addr),
                                          "direction": "to", "offset": off, "limit": PAGE})
            if (doc or {}).get("resolution_error"):
                return None
            total = doc.get("total_matched", 0)
            page = doc.get("xrefs") or []
            if not page:
                break
            out.extend(_from_tool(binary, x.get("from_address")) for x in page)
            off += len(page)
        return _sorted(out) or None
    return _task(binary, run)


def callers(binary, addr):
    """ghidra_decompile on the entry; answer is the sorted caller_details addresses
    (Function.getCallingFunctions). One call; it also decompiles the function."""
    def run(s):
        doc = _decompile_doc(s, binary, addr)
        if not isinstance(doc, dict) or doc.get("resolution_error"):
            return None
        return _sorted(_from_tool(binary, c.get("address")) for c in doc.get("caller_details") or []
                       if not c.get("is_external")) or None
    return _task(binary, run)
