"""Adapter for binfera (https://github.com/Karib0u/binfera), the `binfera` CLI with its
embedded Ghidra C++ decompiler and its stdio MCP server.

Interface: see README.md in this directory. Standard library only; run inside WSL/Linux
as root (the peer directories are under /root).

Build (commit e3df032, crate version 1.0.1): `cargo build --release --offline -p binfera-cli
--features decompiler` in the offline sandbox, toolchain 1.99.1 (rust-toolchain.toml).
The capa-rules submodule was not cloned, so the embedded rule pack is empty: capability
matching has no rules. Decompilation, function recovery and the MCP navigation tools do
not need rules.

What binfera offers headlessly:
- `binfera <file> --decompile-function ADDR --json`: one process, recovers the image and
  decompiles one function. Nothing is persisted.
- `binfera <file> --decompile-all --json`: whole-binary decompile, NDJSON (start record
  with the recovered function list, one record per function with C text, asm, calls and
  data refs, then settled/done). Nothing is persisted by the CLI itself.
- `binfera mcp`: stdio MCP server. `open_binary` registers a project (SQLite under the
  data dir, keyed by SHA-256) and starts `binfera --decompile-all --json` (and a capa
  run) as child processes in the background; their output is cached under
  `<data dir>/cache/<sha>-<version>.decomp.jsonl`. Every navigation tool (list_functions,
  get_function, search_symbols, get_references) reads that cache, so a later server
  process answers without re-analysing. Tools return `structuredContent`.

State: BINFERA_DATA_DIR is set to /out/state/<binary>/data (PEER/out/state/<binary>/data
on the host). `analyse` resets it, so its runs are cold; the last run's state stays for
`warm_read`, `list_functions`, `decompile` and the agent tasks.

Timing: `taskset -c CPU bwrap ... /usr/bin/time -o /out/... binfera ...`. GNU time sits
INSIDE the sandbox (outside it the PID namespace hides the tool's rusage). For the MCP
server, CPU and RSS include the analysis children the server reaped (RUSAGE_CHILDREN; RSS
is the largest single process). `wall_outer` includes bwrap setup.

Caveat: binfera's decompiler limits are WALL-CLOCK deadlines (10 s per phase, one retry at
60 s; docs/decompiler.md "Limits"). On a CPU shared with other load, functions that would
finish on an idle core fail with "native decompilation deadline exceeded";
`deadline_failures` in analyse counts them. Compare function coverage only from runs on
an uncontended CPU.

Agent tasks are MCP requests on a server whose binary is already open and analysed (the
state `analyse` left); `calls_needed` counts requests after `open_binary`, which is
listed in `last_cost()["setup_calls"]`. binfera exposes no instruction-level
cross-references and no "function containing address" tool:
- `xrefs_to` returns function-level sources (entries of the functions that call the
  target, from get_references), flagged `approximate`; non-entry targets return None.
- `find_by_address` binary-searches `list_functions` pages (sorted by address, 200 rows
  per page) for the nearest entry at or below the address, then confirms it with
  `get_function include_assembly` (the address must be one of its instructions).
- `find_by_string` reads `search_symbols` string rows; each row lists at most 10
  referencing functions (`truncated` in last_cost when a row hit that cap).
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

NAME = "binfera"
VERSION = "e3df03228896e245c55f36bc79aa74da430ff9bb"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
PEER = PEER_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "1")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
ANALYSIS_TIMEOUT = float(os.environ.get("BINFERA_ANALYSIS_TIMEOUT_S", "3600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
POLL_S = float(os.environ.get("BINFERA_POLL_S", "0.05"))
GNU_TIME = "/usr/bin/time"

TOOL = "/tool/binfera"
PAGE = 200  # list_functions / search_symbols maximum page size

_last_cost = {}


def last_cost():
    return dict(_last_cost)


# ------------------------------------------------------------------ sandbox

def sandbox(argv, state):
    """Offline bwrap: no network, read-only /usr, corpus at /corpus, bin/ at /tool, only
    PEER/out writable (at /out). `state` (relative to PEER/out) holds binfera's data dir
    (project database and analysis cache)."""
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
        "--setenv", "HOME", "/tmp",
        "--setenv", "PATH", "/tool:/usr/bin",
        "--setenv", "XDG_DATA_HOME", "/out/xdg",
        "--setenv", "BINFERA_DATA_DIR", "/out/" + state + "/data",
        "--setenv", "LC_ALL", "C",
        "--unsetenv", "BINFERA_RULES_DIR", "--unsetenv", "CAPA_RULES_DIR",
        "--unshare-all", "--die-with-parent", "--new-session",
        "--chdir", "/tmp",
        *argv,
    ]


def mcp_argv(state=None):
    """Sandboxed command line of binfera's stdio MCP server."""
    return ["taskset", "-c", CPU, *sandbox([TOOL, "mcp"], state or "mcp")]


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
    (path / "data").mkdir(parents=True, exist_ok=True)
    return path


def _gnu_time(text):
    lines = text.strip().splitlines()
    nums = lines[-1].split() if lines else []
    if len(nums) == 4 and all(n.replace(".", "", 1).isdigit() for n in nums):
        e, u, s, m = nums
        return {"wall": float(e), "cpu": float(u) + float(s), "user": float(u),
                "sys": float(s), "rss": int(m)}
    return None


def _hex(value):
    return "0x%x" % int(str(value), 16)


_BIAS = {}


def bias(binary):
    """binfera's load bias: ET_DYN ELF images are placed at 0x2000000 (Vivisect's base;
    0x100000 for AArch64, Ghidra's), minus the lowest PT_LOAD vaddr; everything else is
    loaded at its file addresses (binfera/src/extract/loader/image/elf.rs elf_load_bias).
    The adapter takes and returns file virtual addresses, like the other adapters."""
    name = Path(binary).name
    if name in _BIAS:
        return _BIAS[name]
    b = 0
    with open(CORPUS / name, "rb") as f:
        head = f.read(64)
        if head[:4] == b"\x7fELF" and head[4] == 2 and head[5] == 1:
            e_type, e_machine = int.from_bytes(head[16:18], "little"), int.from_bytes(head[18:20], "little")
            phoff = int.from_bytes(head[32:40], "little")
            phentsize, phnum = int.from_bytes(head[54:56], "little"), int.from_bytes(head[56:58], "little")
            if e_type == 3:  # ET_DYN
                f.seek(phoff)
                ph = f.read(phentsize * phnum)
                loads = [int.from_bytes(ph[i * phentsize + 16:i * phentsize + 24], "little")
                         for i in range(phnum)
                         if int.from_bytes(ph[i * phentsize:i * phentsize + 4], "little") == 1]
                base = 0x100000 if e_machine == 183 else 0x2000000
                b = max(0, base - (min(loads) if loads else 0))
    _BIAS[name] = b
    return b


def _to_tool(binary, addr):
    return "0x%x" % (int(str(addr), 16) + bias(binary))


def _from_tool(binary, addr):
    v = int(str(addr), 16) if isinstance(addr, str) else int(addr)
    return "0x%x" % (v - bias(binary))


def _read_time(tname):
    tfile = PEER / "out" / tname
    try:
        figures = _gnu_time(tfile.read_text())
        tfile.unlink()
        return figures
    except OSError:
        return None


# ------------------------------------------------------------------ CLI processes

def run_measured(args, state, stdout_file=None):
    """One sandboxed `binfera <args>` process, timed by GNU time inside the sandbox.
    With `stdout_file` (a path relative to PEER/out) stdout goes to that file through
    a sandboxed shell redirection instead of a pipe."""
    (PEER / "out" / state / "data").mkdir(parents=True, exist_ok=True)
    tname = f".time-{uuid.uuid4().hex[:12]}"
    inner = [GNU_TIME, "-q", "-f", "%e %U %S %M", "-o", "/out/" + tname, TOOL, *args]
    if stdout_file:
        inner = ["/usr/bin/sh", "-c", 'f="$1"; shift; exec "$@" > "$f"', "sh",
                 "/out/" + stdout_file, *inner]
    cmd = ["taskset", "-c", CPU, *sandbox(inner, state)]
    start = time.perf_counter()
    timed_out = False
    try:
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=TIMEOUT)
        out, err, code = proc.stdout, proc.stderr, proc.returncode
    except subprocess.TimeoutExpired as e:
        out, err, code, timed_out = e.stdout or b"", e.stderr or b"", None, True
    wall_outer = time.perf_counter() - start
    res = {"wall_outer": wall_outer, "exit": code, "timed_out": timed_out,
           "stdout": out.decode("utf-8", "replace"), "stderr": err.decode("utf-8", "replace")}
    res.update(_read_time(tname) or {"wall": wall_outer, "cpu": None, "rss": None})
    return res


def _error(r):
    if r.get("timed_out"):
        return f"timeout after {TIMEOUT}s"
    if r.get("error"):
        return str(r["error"])[:300]
    text = (r.get("stderr", "").strip() or r.get("stdout", "").strip())
    return (text.replace("\n", " ") if text else f"exit {r.get('exit')}")[:300]


def _median_runs(runs, **extra):
    ok = [r for r in runs if r.get("exit") == 0]
    pick = ok or runs

    def med(k):
        vals = [r[k] for r in pick if r.get(k) is not None]
        return statistics.median(vals) if vals else None

    out = {"wall": med("wall"), "wall_outer": med("wall_outer"), "cpu": med("cpu"),
           "rss": med("rss"), "runs": len(runs), "ok_runs": len(ok),
           "samples": [{k: r.get(k) for k in ("wall", "wall_outer", "ready_s", "cpu", "rss", "exit")}
                       for r in runs]}
    if any(r.get("ready_s") is not None for r in pick):
        out["ready_s"] = med("ready_s")
    out.update(extra)
    return out


# ------------------------------------------------------------------ MCP session

class McpError(Exception):
    pass


class Session:
    """One sandboxed `binfera mcp` process with GNU time inside the sandbox. Requests are
    newline-delimited JSON-RPC. `close()` ends the server (stdin EOF) and returns its
    own wall/CPU/RSS, children it reaped included."""

    def __init__(self, state):
        self.state = state
        self.tname = f".time-{uuid.uuid4().hex[:12]}"
        inner = [GNU_TIME, "-q", "-f", "%e %U %S %M", "-o", "/out/" + self.tname, TOOL, "mcp"]
        cmd = ["taskset", "-c", CPU, *sandbox(inner, state)]
        (PEER / "out" / state / "data").mkdir(parents=True, exist_ok=True)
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
        self.project = None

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
        self._deadline = time.monotonic() + timeout
        self._send({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params})
        line = self.proc.stdout.readline()
        self._deadline = None
        if self._timed_out:
            raise McpError(f"no reply to {method} within {timeout}s")
        if not line:
            raise McpError(f"server closed: {''.join(self.stderr)[-300:]}")
        reply = json.loads(line)
        if "error" in reply:
            raise McpError(str(reply["error"])[:300])
        return reply["result"]

    def tool(self, name, args, count=True):
        """One tools/call; returns structuredContent, raises McpError on isError."""
        t = time.perf_counter()
        res = self.request("tools/call", {"name": name, "arguments": args})
        if count:
            self.calls += 1
            self.latencies.append(time.perf_counter() - t)
        if res.get("isError"):
            raise McpError((res.get("content") or [{}])[0].get("text", "error")[:300])
        if "structuredContent" in res:
            return res["structuredContent"]
        return json.loads(res["content"][0]["text"])

    def open(self, path, wait=True):
        """open_binary (not counted as an agent call); with `wait`, poll get_project until
        decompilation is ready and the capa job is no longer running. Returns the
        project document and the seconds until ready."""
        t = time.perf_counter()
        doc = self.tool("open_binary", {"path": path}, count=False)
        self.project = doc["project_id"]
        deadline = t + ANALYSIS_TIMEOUT
        while wait:
            a = str(doc.get("analysis_status", ""))
            c = str(doc.get("capability_status", ""))
            if a.startswith("failed"):
                raise McpError("analysis " + a)
            if a == "ready" and not c.startswith("running"):
                break
            if time.perf_counter() > deadline:
                raise McpError(f"analysis not ready after {ANALYSIS_TIMEOUT}s ({a})")
            time.sleep(POLL_S)
            doc = self.tool("get_project", {"project_id": self.project}, count=False)
        return doc, time.perf_counter() - t

    def close(self):
        self._closed.set()
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=60)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        wall_outer = time.perf_counter() - self.started
        res = {"wall_outer": wall_outer, "exit": self.proc.returncode}
        res.update(_read_time(self.tname) or {"wall": wall_outer, "cpu": None, "rss": None})
        return res


def _ensure_state(binary):
    """The persisted analysis `analyse` leaves; made with one untimed session if missing."""
    state = _state_name(binary)
    cache = PEER / "out" / state / "data" / "cache"
    if not any(cache.glob("*.decomp.jsonl")):
        s = Session(state)
        try:
            s.open(corpus_path(binary))
        finally:
            s.close()
    return state


def _task(binary, fn):
    """Runs fn(session) on a fresh server over the persisted state. Records last_cost."""
    state = _ensure_state(binary)
    s = Session(state)
    answer, err = None, None
    try:
        s.open(corpus_path(binary), wait=True)
        answer = fn(s)
    except (McpError, OSError, ValueError, KeyError) as e:
        err = str(e)[:300]
    finally:
        r = s.close()
    _last_cost.clear()
    _last_cost.update(wall=r["wall"], wall_outer=r["wall_outer"], cpu=r["cpu"], rss=r["rss"],
                      processes=1, mcp_calls=s.calls, setup_calls=1,
                      call_latencies=[round(x, 4) for x in s.latencies])
    if err:
        _last_cost["error"] = err
    return answer, s.calls


# ------------------------------------------------------------------ whole binary

def supports(binary):
    """`binfera <file> --image-info --json` (headers only) plus, when `analyse` already ran,
    whether the persisted decompilation holds functions."""
    r = run_measured(["--image-info", "--json", corpus_path(binary)], _cold_name())
    shutil.rmtree(PEER / "out" / "cold", ignore_errors=True)
    if r["timed_out"] or r["exit"] is None:
        return {"status": "failed", "detail": _error(r)}
    if r["exit"] != 0:
        return {"status": "unsupported" if r["exit"] in (13, 16) else "failed",
                "detail": _error(r)}
    try:
        info = json.loads(r["stdout"])
    except ValueError:
        return {"status": "failed", "detail": r["stdout"][:300]}
    detail = {k: info.get(k) for k in ("format", "arch", "os", "bits", "entry") if k in info}
    cache = PEER / "out" / _state_name(binary) / "data" / "cache"
    files = list(cache.glob("*.decomp.jsonl"))
    if files:
        stats = _cache_stats(files[0])
        detail.update(stats)
        n = stats["function_records"] - stats["records_without_text"]
        return {"status": "supported" if n else "partial", "detail": detail}
    return {"status": "supported", "detail": detail}


def analyse(binary):
    """Whole-binary analysis from an empty data dir through the MCP server: `open_binary`
    then `get_project` polls until `analysis_status` is ready, i.e. binfera's own
    `--decompile-all --json` child has decompiled every recovered function and the cache
    file is published (plus the capa child, which has no rules in this build). `wall`,
    `cpu`, `rss` are the server process's own (children included); `ready_s` is client
    time from open_binary to ready. `functions` is get_project's functions_discovered.
    `disk` is the bytes under the data dir (project DB, cache, sample snapshot)."""
    state = _state_name(binary)
    runs, disks, doc, err = [], [], None, None
    for _ in range(REPEAT):
        _reset(state)
        s = Session(state)
        try:
            doc, ready = s.open(corpus_path(binary), wait=True)
            err = None
        except (McpError, OSError, ValueError) as e:
            doc, ready, err = None, None, str(e)[:300]
        r = s.close()
        r["ready_s"] = ready
        if err:
            r["exit"] = r["exit"] or 1
            r["error"] = err
        runs.append(r)
        disks.append(_tree_bytes(PEER / "out" / state))
    cov = (doc or {}).get("coverage") or {}
    cache = list((PEER / "out" / state / "data" / "cache").glob("*.decomp.jsonl"))
    extra = {"functions": cov.get("functions_discovered"), "disk": disks[-1],
             "cache_bytes": sum(f.stat().st_size for f in cache),
             "status": "complete" if doc and cov else "failed",
             "coverage": cov or None, "processes": "mcp server + decompile-all child + capa child"}
    if cache:
        extra.update(_cache_stats(cache[0]))
        # `flagged_incomplete` is binfera's own per-function flag (any warning, e.g. an
        # unknown callee prototype), reported but not a failure; a function without C is.
        if extra.get("records_without_text") and extra["status"] == "complete":
            extra["status"] = "partial"
    if err:
        extra["error"] = err
    return _median_runs(runs, **extra)


def _cache_stats(path):
    """Counts from binfera's own decompile cache: listed functions in the start record,
    function records, records without C text, records flagged incomplete or retry_pending."""
    listed, records, empty, incomplete = None, {}, 0, 0
    with path.open(errors="replace") as f:
        for line in f:
            if '"type":"start"' in line:
                try:
                    listed = len(json.loads(line).get("functions") or [])
                except ValueError:
                    pass
            elif '"type":"function"' in line:
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                records[rec.get("address")] = rec
    deadline = 0
    for rec in records.values():  # the last record per address (retries replace earlier ones)
        if not (rec.get("text") or "").strip():
            empty += 1
            deadline += "deadline" in str(rec.get("error") or "")
        if rec.get("incomplete") or rec.get("retry_pending"):
            incomplete += 1
    return {"listed_functions": listed, "function_records": len(records),
            "records_without_text": empty, "deadline_failures": deadline,
            "flagged_incomplete": incomplete}


def analyse_cli(binary):
    """Optional: the engine alone, one `binfera <file> --decompile-all --json` process
    (no server, no persistence), stdout written to /out. Medians of REPEAT."""
    runs, stats = [], None
    for _ in range(REPEAT):
        state = _cold_name()
        _reset(state)
        out = state + "/all.jsonl"
        r = run_measured(["--decompile-all", "--json", corpus_path(binary)], state, stdout_file=out)
        runs.append(r)
        if r["exit"] == 0:
            stats = _cache_stats(PEER / "out" / out)
        shutil.rmtree(PEER / "out" / state, ignore_errors=True)
    extra = dict(stats or {})
    extra["status"] = "complete" if stats else "failed"
    if not stats:
        extra["error"] = _error(runs[-1])
    return _median_runs(runs, **extra)


def _decompile_text(r):
    if r["exit"] != 0 or not r["stdout"].strip():
        return None
    try:
        doc = json.loads(r["stdout"])
    except ValueError:
        return None
    if isinstance(doc, list):
        doc = doc[0] if doc else {}
    text = doc.get("text") or doc.get("c")
    return text if text and "{" in text else None


def first_answer(binary, addr):
    """One `binfera <file> --decompile-function ADDR --json` process, nothing cached
    (the CLI persists nothing): recovery plus one function's C. The MCP route has no
    lazy per-function path: its first answer needs the whole `analyse` first."""
    runs, text = [], None
    for _ in range(REPEAT):
        state = _cold_name()
        _reset(state)
        r = run_measured(["--decompile-function", _to_tool(binary, addr), "--json", corpus_path(binary)], state)
        shutil.rmtree(PEER / "out" / state, ignore_errors=True)
        runs.append(r)
        text = _decompile_text(r) if text is None else text
    extra = {"text": text, "processes": 1}
    if text is None:
        extra["error"] = _error(runs[-1])
    return _median_runs(runs, **extra)


def _get_c(s, addr):
    """Full pseudocode via get_function, paged with offset/max_chars. Returns (text, calls)."""
    parts, offset = [], 0
    while True:
        doc = s.tool("get_function", {"project_id": s.project, "address": _hex(addr),
                                      "offset": offset, "max_chars": 100000})
        parts.append(doc.get("pseudocode") or "")
        rng = doc.get("pseudocode_range") or {}
        if not rng.get("truncated"):
            break
        offset = rng["end"]
    text = "".join(parts)
    return (text if text.strip() else None)


def warm_read(binary, addr):
    """A fresh `binfera mcp` process over the state `analyse` persisted: initialize,
    open_binary (cache hit, no re-analysis), get_function. `live` adds repeated
    get_function latencies on one running server."""
    state = _ensure_state(binary)
    runs, text, err = [], None, None
    for _ in range(REPEAT):
        s = Session(state)
        try:
            s.open(corpus_path(binary), wait=True)
            t = _get_c(s, _to_tool(binary, addr))
            text = text or t
        except (McpError, OSError, ValueError) as e:
            err = str(e)[:300]
        r = s.close()
        r["mcp_calls"] = s.calls
        runs.append(r)
    extra = {"text": text, "processes": 1, "persisted": True, "warm_cache_used": True,
             "persisted_what": "whole-binary decompile cache (C, asm, calls, data refs) + project DB"}
    if text is None:
        extra["error"] = err or "no pseudocode"
    try:
        s = Session(state)
        try:
            s.open(corpus_path(binary), wait=True)
            lat = []
            for _ in range(max(REPEAT, 3) + 1):
                n0 = len(s.latencies)
                _get_c(s, _to_tool(binary, addr))
                lat.append(sum(s.latencies[n0:]))  # round trips only (every page)
            extra["live"] = {"first_call": lat[0], "median_repeat": statistics.median(lat[1:]),
                             "repeats": len(lat) - 1}
        finally:
            s.close()
    except (McpError, OSError, ValueError) as e:
        extra["live"] = {"error": str(e)[:300]}
    return _median_runs(runs, **extra)


def _all_functions(s):
    rows, offset, total = [], 0, None
    while total is None or offset < total:
        doc = s.tool("list_functions", {"project_id": s.project, "sort": "address",
                                        "offset": offset, "limit": PAGE})
        total = doc.get("total", 0)
        page = doc.get("functions") or doc.get("results") or []
        if not page:
            break
        rows.extend(page)
        offset += len(page)
    return rows


def list_functions(binary):
    """Every function in binfera's index (functions with a decompile record), paged
    through MCP list_functions (200 per call; the call count is in last_cost)."""
    rows, _calls = _task(binary, _all_functions)
    if rows is None:
        return None
    return [(_from_tool(binary, r["address"]), r.get("name")) for r in rows]


def decompile(binary, addr):
    text, _calls = _task(binary, lambda s: _get_c(s, _to_tool(binary, addr)))
    return text


# ------------------------------------------------------------------ agent tasks

def _search(s, query, kinds):
    rows, offset, total = [], 0, None
    while total is None or offset < total:
        doc = s.tool("search_symbols", {"project_id": s.project, "query": query,
                                        "kinds": kinds, "offset": offset, "limit": PAGE})
        total = doc.get("total", 0)
        page = doc.get("results") or []
        if not page:
            break
        rows.extend(page)
        offset += len(page)
    return rows


def find_by_name(binary, name):
    """search_symbols kinds=[function] (case-insensitive substring); answer is the sorted
    entries whose current or original name equals `name`."""
    def run(s):
        hits = {_from_tool(binary, r["address"]) for r in _search(s, name, ["function"])
                if name in (r.get("name"), r.get("original_name"))}
        return sorted(hits, key=lambda a: int(a, 16)) or None
    return _task(binary, run)


def find_by_string(binary, text):
    """search_symbols kinds=[string]; answer is the sorted functions listed as
    referencing any matching string (at most 10 per string row)."""
    def run(s):
        users, truncated, strings = set(), 0, 0
        for r in _search(s, text, ["string"]):
            if text.lower() not in (r.get("value") or "").lower():
                continue
            strings += 1
            refs = r.get("referenced_by") or []
            truncated += len(refs) >= 10
            users.update(_from_tool(binary, u["address"]) for u in refs)
        _last_extra.update(strings_matched=strings, rows_at_cap=truncated)
        return sorted(users, key=lambda a: int(a, 16)) or None
    _last_extra.clear()
    answer = _task(binary, run)
    _last_cost.update(_last_extra)
    return answer


_last_extra = {}


def find_by_address(binary, addr):
    """No containing-function tool: binary search over list_functions pages sorted by
    address for the nearest entry <= addr, then get_function include_assembly to check
    that addr is one of its instructions. Answer {"entry", "name", "confirmed"}."""
    target = int(_to_tool(binary, addr), 16)

    def page(s, i):
        doc = s.tool("list_functions", {"project_id": s.project, "sort": "address",
                                        "offset": i * PAGE, "limit": PAGE})
        return doc.get("total", 0), doc.get("functions") or doc.get("results") or []

    def run(s):
        total, first = page(s, 0)
        if not first or int(first[0]["address"], 16) > target:
            return None
        lo, hi, best = 0, max(0, (total - 1) // PAGE), first
        pages = {0: first}
        # find the last page whose first entry <= target
        while lo < hi:
            mid = (lo + hi + 1) // 2
            rows = pages.get(mid) or page(s, mid)[1]
            pages[mid] = rows
            if rows and int(rows[0]["address"], 16) <= target:
                lo = mid
            else:
                hi = mid - 1
        best = pages.get(lo) or page(s, lo)[1]
        cand = [r for r in best if int(r["address"], 16) <= target]
        if not cand:
            return None
        hit = cand[-1]
        doc = s.tool("get_function", {"project_id": s.project, "address": hit["address"],
                                      "max_chars": 500, "include_assembly": True,
                                      "assembly_limit": 1000})
        asm = (doc.get("assembly") or {}).get("instructions") or []
        starts = sorted(int(i["address"], 16) for i in asm)
        # MCP rows carry no instruction length: accept the target when it is an instruction
        # start, or lies less than 15 bytes (the x86 maximum) past a start that is not the
        # function's last instruction, or 4 bytes for AArch64-sized gaps.
        below = [a for a in starts if a <= target]
        confirmed = bool(below) and (below[-1] == target or (
            below[-1] != starts[-1] and target - below[-1] < 15))
        return {"entry": _from_tool(binary, hit["address"]), "name": hit.get("name"), "confirmed": confirmed,
                "approximate": not confirmed}
    return _task(binary, run)


def _refs(s, addr):
    return s.tool("get_references", {"project_id": s.project, "address": _hex(addr)})


def xrefs_to(binary, addr):
    """Function-level only: get_references callers of the function at `addr`, as entry
    addresses (binfera exposes no instruction-level reference sites). Approximate."""
    def run(s):
        doc = _refs(s, _to_tool(binary, addr))
        out = sorted({_from_tool(binary, c["address"]) for c in doc.get("callers") or []},
                     key=lambda a: int(a, 16))
        return out or None
    answer = _task(binary, run)
    _last_cost.update(approximate=True, granularity="caller function entries, not sites")
    return answer


def callers(binary, addr):
    """get_references on the entry; answer is the sorted caller entry addresses."""
    def run(s):
        doc = _refs(s, _to_tool(binary, addr))
        return sorted({_from_tool(binary, c["address"]) for c in doc.get("callers") or []},
                      key=lambda a: int(a, 16)) or None
    return _task(binary, run)
