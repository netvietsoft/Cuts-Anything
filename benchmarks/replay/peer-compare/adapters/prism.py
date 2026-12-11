"""Adapter for Prism (https://github.com/nanashili/prism), a desktop reverse engineering
workbench with a headless MCP mode.

Interface: see README.md in this directory. Standard library only; run inside WSL/Linux
as root (the peer directories are under /root).

Build (commit adfcb80, crate version 0.1.0, toolchain 1.93.1 from rust-toolchain.toml):
`cargo build --release --offline --locked --bins` with default features (`desktop`,
`rea-rust-ghidra`) in the offline sandbox, with CC=gcc and the gcc linker set by env var.
`bin/` holds `prism` (17.7 MB) and `prism-mcp` (0.7 MB).

What Prism is: a UI, project store and request coordinator. It has NO disassembler,
function discovery or decompiler of its own. Every executable analysis is delegated to
the native `rea` executable from nanashili/rea-rust (`rea mcp`, a stdio child process)
and its `rea-ghidra-rust-worker`. Rizin and jadx routes also go through `rea`. Without
`rea`, opening an executable fails: `Worker::open` runs `index()`, which needs the engine
("Cannot find the native REA executable"). So every answer below depends on a separately
built rea-rust peer. The adapter mounts that peer's `bin/` READ-ONLY at `/rea` (env
`PRISM_REA_BIN`, default `/root/cuts-bench/peers/rea-rust/bin`, expected to contain
`rea` and `rea-ghidra-rust-worker`) and sets `PRISM_RUST_REA` and
`PRISM_RUST_GHIDRA_WORKER`. When those files are missing, every function returns an
explicit `unsupported` / failed state naming the missing engine; nothing is faked.

Headless surface used: `prism --headless <file>`. It opens the file (inventory and
SQLite store under `PRISM_SUPPORT`), indexes the functions through `rea` when the store
has no inventory yet, otherwise prepares a `rea` session, and then serves Prism's MCP
tools on stdio (newline-delimited JSON-RPC). The MCP `initialize` reply arrives only
after the open/index finished, so `index_s` is the client time to that reply. The
separate `prism-mcp` binary only bridges to a running desktop window, so it is not used.

Tools used (Prism catalog, analysis mode):
- `list_functions {filter, offset}`: 300 rows per page, rows `{address, name, kind}`.
- `decompile_batch`: with the Rust Ghidra provider only the durable form works:
  `action=start` (addresses, or no selection for the whole inventory) returns a job;
  `action=status` until `state` is not `running`; `action=results include_data=true`
  pages the pseudocode. Results persist in the store across processes.
- `analysis_call {name, arguments}` proxies rea provider tools: `search_procedures`,
  `search_strings`, `xrefs`, `procedure_callers`, `resolve_containing_procedure`.
  Argument names are from rea-rust's MCP catalog (mcp-tools.json); they have not been
  exercised end to end here because no rea build was available (see `supports`).

State: `PRISM_SUPPORT` is `/out/state/<binary>/support` (PEER/out/... on the host),
`HOME` and XDG dirs are under it too. `analyse` resets it, so its runs are cold; the last
run's store stays for `warm_read`, `list_functions` and the tasks.

Timing: `taskset -c CPU bwrap ... /usr/bin/time -o /out/... prism --headless FILE`.
GNU time sits INSIDE the sandbox (outside it the PID namespace hides rusage). CPU and
RSS include reaped children (`rea mcp` and its worker; RSS is the largest single
process). Agent `calls_needed` counts MCP tools/call requests after the server is up
(the open itself is the process start, listed as `setup` in last_cost).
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

NAME = "prism"
VERSION = "adfcb80aeffc792499e49cc878097994518dbfa0"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
PEER = PEER_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "1")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
ANALYSIS_TIMEOUT = float(os.environ.get("PRISM_ANALYSIS_TIMEOUT_S", "3600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
POLL_S = float(os.environ.get("PRISM_POLL_S", "0.2"))
REA_BIN = Path(os.environ.get("PRISM_REA_BIN", str(PEER_ROOT / "rea-rust" / "bin")))
GNU_TIME = "/usr/bin/time"
TOOL = "/tool/prism"
PAGE = 300

_last_cost = {}


def last_cost():
    return dict(_last_cost)


# ------------------------------------------------------------------ sandbox

def engine_missing():
    """None when the rea launcher and worker are present, else a description."""
    missing = [n for n in ("rea", "rea-ghidra-rust-worker") if not (REA_BIN / n).is_file()]
    if missing:
        return ("Prism has no analysis engine of its own; it needs nanashili/rea-rust "
                f"({', '.join(missing)} missing in {REA_BIN})")
    return None


def sandbox(argv, state):
    """Offline bwrap: read-only /usr, corpus at /corpus, prism bin/ at /tool, rea-rust bin/
    read-only at /rea (when present), only PEER/out writable (at /out)."""
    sup = "/out/" + state + "/support"
    rea = []
    if REA_BIN.is_dir():
        rea = ["--ro-bind", str(REA_BIN), "/rea",
               "--setenv", "PRISM_RUST_REA", "/rea/rea",
               "--setenv", "PRISM_RUST_GHIDRA_WORKER", "/rea/rea-ghidra-rust-worker"]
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
        *rea,
        "--setenv", "HOME", sup + "/home",
        "--setenv", "XDG_CONFIG_HOME", sup + "/xdg",
        "--setenv", "XDG_DATA_HOME", sup + "/xdg",
        "--setenv", "XDG_CACHE_HOME", sup + "/xdg-cache",
        "--setenv", "PRISM_SUPPORT", sup,
        "--setenv", "PATH", "/tool:/usr/bin",
        "--setenv", "LC_ALL", "C",
        "--unshare-all", "--die-with-parent", "--new-session",
        "--chdir", "/tmp",
        *argv,
    ]


def corpus_path(binary):
    name = Path(binary).name
    if not (CORPUS / name).is_file():
        raise FileNotFoundError(f"{name} is not in {CORPUS}")
    return "/corpus/" + name


def mcp_argv(binary, state=None):
    """Sandboxed command line of Prism's headless MCP server for `binary`."""
    return ["taskset", "-c", CPU,
            *sandbox([TOOL, "--headless", corpus_path(binary)], state or _state_name(binary))]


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
    (path / "support").mkdir(parents=True, exist_ok=True)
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


def _hex(value):
    return "0x%x" % int(str(value), 16)


def _median_runs(runs, **extra):
    ok = [r for r in runs if r.get("exit") == 0 and not r.get("error")]
    pick = ok or runs

    def med(k):
        vals = [r[k] for r in pick if r.get(k) is not None]
        return statistics.median(vals) if vals else None

    out = {"wall": med("wall"), "wall_outer": med("wall_outer"), "cpu": med("cpu"),
           "rss": med("rss"), "runs": len(runs), "ok_runs": len(ok),
           "samples": [{k: r.get(k) for k in ("wall", "wall_outer", "index_s", "ready_s",
                                              "cpu", "rss", "exit", "error")} for r in runs]}
    for k in ("index_s", "ready_s"):
        if any(r.get(k) is not None for r in pick):
            out[k] = med(k)
    out.update(extra)
    return out


# ------------------------------------------------------------------ MCP session

class McpError(Exception):
    pass


class Session:
    """One sandboxed `prism --headless FILE` process with GNU time inside the sandbox.
    The constructor sends `initialize`, whose reply only comes after Prism opened (and,
    with an empty store, indexed) the file; `index_s` is that client time."""

    def __init__(self, binary, state):
        self.state = state
        self.tname = f".time-{uuid.uuid4().hex[:12]}"
        (PEER / "out" / state / "support" / "home").mkdir(parents=True, exist_ok=True)
        inner = [GNU_TIME, "-q", "-f", "%e %U %S %M", "-o", "/out/" + self.tname,
                 TOOL, "--headless", corpus_path(binary)]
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
                                    "clientInfo": {"name": "bench", "version": "0"}},
                     timeout=ANALYSIS_TIMEOUT)
        self.index_s = time.perf_counter() - self.started
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def _drain(self):
        for line in self.proc.stderr:
            if len(self.stderr) < 200:
                self.stderr.append(line)

    def _send(self, msg):
        try:
            self.proc.stdin.write(json.dumps(msg) + "\n")
            self.proc.stdin.flush()
        except OSError as e:
            raise McpError(f"server gone: {''.join(self.stderr)[-300:] or e}")

    def _watch(self):
        """Per-session watchdog: kills the server once a request outlives its deadline.
        request() only assigns self._deadline, so no thread starts inside the timed window.
        Wakes at least once a second: initialize's deadline (ANALYSIS_TIMEOUT) is later
        than the TIMEOUT deadlines that follow it."""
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
        self._deadline = time.monotonic() + timeout
        self._send({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params})
        try:
            while True:
                line = self.proc.stdout.readline()
                if self._timed_out:
                    raise McpError(f"no reply to {method} within {timeout}s")
                if not line:
                    time.sleep(0.05)
                    raise McpError(f"server closed: {''.join(self.stderr).strip()[-300:]}")
                try:
                    reply = json.loads(line)
                except ValueError:
                    continue
                if reply.get("id") != self.next_id:
                    continue  # notifications / progress
                if "error" in reply:
                    raise McpError(str(reply["error"])[:300])
                return reply["result"]
        finally:
            self._deadline = None

    def tool(self, name, args, count=True):
        t = time.perf_counter()
        res = self.request("tools/call", {"name": name, "arguments": args})
        if count:
            self.calls += 1
            self.latencies.append(time.perf_counter() - t)
        text = "".join(c.get("text", "") for c in res.get("content") or []
                       if c.get("type") == "text")
        if res.get("isError"):
            raise McpError(text[:300] or "tool error")
        if isinstance(res.get("structuredContent"), (dict, list)):
            return res["structuredContent"]
        try:
            return json.loads(text)
        except ValueError:
            return {"text": text}

    def call(self, name, arguments):
        """A rea provider tool through Prism's analysis_call; returns the provider reply."""
        doc = self.tool("analysis_call", {"name": name, "arguments": arguments})
        return doc.get("result", doc) if isinstance(doc, dict) else doc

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
        res = {"wall_outer": wall_outer, "exit": self.proc.returncode,
               "stderr": "".join(self.stderr)[-300:]}
        res.update(_read_time(self.tname) or {"wall": wall_outer, "cpu": None, "rss": None})
        return res


def _session_error(e, s=None):
    msg = str(e)
    if s is not None and s.stderr:
        msg = msg + " | " + "".join(s.stderr).strip()[-200:]
    return msg[:300]


def _open(binary, state):
    """Starts a session; on failure returns (None, run-figures-with-error)."""
    try:
        return Session(binary, state), None
    except (McpError, OSError) as e:
        return None, str(e)[:300]


def _fail_run(s_err, state):
    # the process already exited; collect its time file if any
    return {"exit": 1, "error": s_err, "wall": None, "cpu": None, "rss": None}


# ------------------------------------------------------------------ helpers over MCP

def _all_functions(s):
    rows, offset = [], 0
    while True:
        doc = s.tool("list_functions", {"offset": offset})
        page = doc.get("functions") or []
        rows.extend(page)
        if len(page) < (doc.get("page_size") or PAGE):
            break
        offset += len(page)
    return rows


def _job_wait(s, job, deadline):
    while True:
        st = s.tool("decompile_batch", {"action": "status", "job": job}, count=False)
        st = st.get("status", st)
        if st.get("state") not in ("running", "queued", "pending", None):
            return st
        if st.get("state") is None and st.get("completed") is not None \
                and st.get("completed", 0) + st.get("failed", 0) >= st.get("total", 1):
            return st
        if time.perf_counter() > deadline:
            raise McpError(f"decompile job not finished after {ANALYSIS_TIMEOUT}s: {st}")
        time.sleep(POLL_S)


def _start_job(s, addresses=None):
    args = {"action": "start"}
    if addresses:
        args["addresses"] = addresses
    doc = s.tool("decompile_batch", args)
    job = doc.get("job") or (doc.get("status") or {}).get("id")
    if not job:
        raise McpError(f"decompile_batch start returned no job: {str(doc)[:200]}")
    return job, doc


def _pseudo(row):
    for k in ("pseudocode", "text", "code", "output"):
        v = row.get(k)
        if isinstance(v, str) and v.strip():
            return v
    return None


def _results(s, job, include_data=True):
    rows, offset = [], 0
    while True:
        doc = s.tool("decompile_batch", {"action": "results", "job": job, "offset": offset,
                                         "limit": 100, "include_data": include_data})
        rows.extend(doc.get("results") or [])
        nxt = doc.get("next_offset")
        if nxt is None:
            return rows
        offset = nxt


def _decompile_one(s, addr):
    """Durable one-address job (the only route the Rust Ghidra provider accepts)."""
    a = _hex(addr)
    job, _ = _start_job(s, [a])
    _job_wait(s, job, time.perf_counter() + TIMEOUT)
    for r in _results(s, job):
        if _hex(r.get("address", "0")) == a:
            return _pseudo(r)
    return None


def _ensure_state(binary):
    state = _state_name(binary)
    db = PEER / "out" / state / "support" / "prism.db"
    if not db.is_file():
        s, err = _open(binary, state)
        if s:
            s.close()
    return state


def _task(binary, fn):
    """fn(session) on a fresh headless server over the persisted store."""
    _last_cost.clear()
    why = engine_missing()
    if why:
        _last_cost.update(error=why, status="unsupported", processes=0)
        return None, None
    state = _ensure_state(binary)
    s, err = _open(binary, state)
    answer = None
    if s:
        try:
            answer = fn(s)
        except (McpError, OSError, ValueError, KeyError, TypeError) as e:
            err = _session_error(e, s)
        r = s.close()
        _last_cost.update(wall=r["wall"], wall_outer=r["wall_outer"], cpu=r["cpu"],
                          rss=r["rss"], processes=1, mcp_calls=s.calls,
                          setup="process start opens the file (index_s=%.3f)" % s.index_s,
                          call_latencies=[round(x, 4) for x in s.latencies])
    if err:
        _last_cost["error"] = err
    return answer, (s.calls if s else None)


# ------------------------------------------------------------------ whole binary

def supports(binary):
    corpus_path(binary)
    why = engine_missing()
    if why:
        return {"status": "unsupported", "detail": why}
    st = PEER / "out" / _state_name(binary) / "support" / "prism.db"
    s, err = _open(binary, _cold_name())
    if not s:
        shutil.rmtree(PEER / "out" / "cold", ignore_errors=True)
        return {"status": "failed", "detail": err}
    try:
        n = len(_all_functions(s))
    except McpError as e:
        n, err = None, str(e)
    finally:
        s.close()
        shutil.rmtree(PEER / "out" / "cold", ignore_errors=True)
    if not n:
        return {"status": "failed" if err else "partial", "detail": err or "0 functions indexed"}
    return {"status": "supported", "detail": {"functions": n, "persisted_store": st.is_file()}}


def analyse(binary):
    """Whole-binary analysis from an empty support dir: `prism --headless FILE` (open +
    rea index; `index_s` is the time to the initialize reply), then a durable
    `decompile_batch start` over the whole inventory, polled until it settles. `functions`
    is the list_functions count; `decompiled`/`failed` come from the job status. `disk` is
    the bytes under the support dir (SQLite store with inventory and pseudocode)."""
    why = engine_missing()
    if why:
        return {"wall": None, "cpu": None, "rss": None, "functions": None, "disk": None,
                "status": "failed", "error": why, "runs": 0}
    state = _state_name(binary)
    runs, disks, n, st, err = [], [], None, None, None
    for _ in range(REPEAT):
        _reset(state)
        s, err = _open(binary, state)
        if not s:
            runs.append(_fail_run(err, state))
            continue
        try:
            n = len(_all_functions(s))
            job, _ = _start_job(s)
            st = _job_wait(s, job, time.perf_counter() + ANALYSIS_TIMEOUT)
            ready = time.perf_counter() - s.started
            err = None
        except (McpError, OSError, ValueError) as e:
            ready, err = None, _session_error(e, s)
        r = s.close()
        r["index_s"], r["ready_s"] = s.index_s, ready
        if err:
            r["error"] = err
        runs.append(r)
        disks.append(_tree_bytes(PEER / "out" / state))
    st = st or {}
    status = "failed"
    if st and not err:
        # A one-function inventory is not a whole-binary analysis (rea-rust's adapter,
        # whose engine Prism drives, already says `partial` there): fairness review.
        status = "complete" if not st.get("failed") and (n or 0) > 1 else "partial"
    extra = {"functions": n, "disk": disks[-1] if disks else None, "status": status,
             "decompiled": st.get("completed"), "failed_functions": st.get("failed"),
             "job_state": st.get("state"), "artifact_bytes": st.get("artifact_bytes"),
             "processes": "prism --headless + rea mcp child + ghidra worker"}
    if err:
        extra["error"] = err
    return _median_runs(runs, **extra)


def first_answer(binary, addr):
    """Cold: empty support dir, one `prism --headless` process that indexes the file
    through rea and then decompiles one function through a one-address durable job
    (Prism has no lazy per-function route: the inventory is required first)."""
    why = engine_missing()
    if why:
        return {"wall": None, "cpu": None, "rss": None, "text": None, "error": why, "runs": 0}
    runs, text, err = [], None, None
    for _ in range(REPEAT):
        state = _cold_name()
        _reset(state)
        s, err = _open(binary, state)
        if not s:
            runs.append(_fail_run(err, state))
            continue
        try:
            t = _decompile_one(s, addr)
            text = text or t
        except (McpError, OSError, ValueError) as e:
            err = _session_error(e, s)
        r = s.close()
        r["index_s"] = s.index_s
        runs.append(r)
        shutil.rmtree(PEER / "out" / state, ignore_errors=True)
    extra = {"text": text, "processes": 1}
    if text is None:
        extra["error"] = err or "no pseudocode"
    return _median_runs(runs, **extra)


def warm_read(binary, addr):
    """Fresh `prism --headless` over the store `analyse` left (no re-index; Prism prepares
    a rea session), then a one-address durable job, which reuses saved artifacts when the
    configuration matches. `live` adds repeat latencies on one server."""
    why = engine_missing()
    if why:
        return {"wall": None, "cpu": None, "rss": None, "text": None, "error": why,
                "persisted": True, "warm_cache_used": False, "runs": 0}
    state = _ensure_state(binary)
    runs, text, err = [], None, None
    for _ in range(REPEAT):
        s, err = _open(binary, state)
        if not s:
            runs.append(_fail_run(err, state))
            continue
        try:
            text = text or _decompile_one(s, addr)
        except (McpError, OSError, ValueError) as e:
            err = _session_error(e, s)
        r = s.close()
        r["index_s"] = s.index_s
        runs.append(r)
    extra = {"text": text, "processes": 1, "persisted": True, "warm_cache_used": True,
             "persisted_what": "SQLite store: function inventory, durable decompile artifacts"}
    if text is None:
        extra["error"] = err or "no pseudocode"
    s, e2 = _open(binary, state)
    if s:
        try:
            lat = []
            for _ in range(max(REPEAT, 3) + 1):
                t = time.perf_counter()
                _decompile_one(s, addr)
                lat.append(time.perf_counter() - t)
            extra["live"] = {"first_call": lat[0], "median_repeat": statistics.median(lat[1:]),
                             "repeats": len(lat) - 1}
        except (McpError, OSError, ValueError) as e:
            extra["live"] = {"error": str(e)[:300]}
        s.close()
    else:
        extra["live"] = {"error": e2}
    return _median_runs(runs, **extra)


def list_functions(binary):
    rows, _ = _task(binary, _all_functions)
    if rows is None:
        return None
    return [(_hex(r["address"]), r.get("name")) for r in rows]


def decompile(binary, addr):
    text, _ = _task(binary, lambda s: _decompile_one(s, addr))
    return text


# ------------------------------------------------------------------ agent tasks

def _addr_list(reply, key="address"):
    items = reply if isinstance(reply, list) else (
        reply.get("items") or reply.get("results") or reply.get("references")
        or reply.get("callers") or reply.get("xrefs") or [])
    out = set()
    for it in items:
        v = it.get(key) if isinstance(it, dict) else it
        if v is None and isinstance(it, dict):
            v = it.get("from") or it.get("source") or it.get("caller")
        try:
            out.add(_hex(v))
        except (TypeError, ValueError):
            pass
    return sorted(out, key=lambda a: int(a, 16))


def find_by_name(binary, name):
    """Prism's own list_functions filter (1 call per 300 rows); exact-name matches."""
    def run(s):
        hits, offset = set(), 0
        while True:
            doc = s.tool("list_functions", {"filter": name, "offset": offset})
            page = doc.get("functions") or []
            hits.update(_hex(r["address"]) for r in page if r.get("name") == name)
            if len(page) < PAGE:
                break
            offset += len(page)
        return sorted(hits, key=lambda a: int(a, 16)) or None
    return _task(binary, run)


def find_by_string(binary, text):
    """rea `search_strings` (1 call), then rea `xrefs` per matching string and
    `resolve_containing_procedure` per reference site (1 + N + M calls)."""
    def run(s):
        users = set()
        for row in _as_list(s.call("search_strings", {"pattern": text})):
            for site in _addr_list(s.call("xrefs", {"address": _hex(row["address"])})):
                doc = s.call("resolve_containing_procedure", {"address": site})
                entry = _entry_of(doc)
                if entry:
                    users.add(entry)
        return sorted(users, key=lambda a: int(a, 16)) or None
    return _task(binary, run)


def _as_list(reply):
    if isinstance(reply, list):
        return reply
    return reply.get("items") or reply.get("results") or reply.get("matches") or []


def _entry_of(doc):
    if not isinstance(doc, dict):
        return None
    for k in ("procedure_address", "entry", "address", "start"):
        v = doc.get(k)
        if v is None and isinstance(doc.get("procedure"), dict):
            v = doc["procedure"].get(k)
        if v is not None:
            try:
                return _hex(v)
            except (TypeError, ValueError):
                pass
    return None


def find_by_address(binary, addr):
    """rea `resolve_containing_procedure` (1 call)."""
    return _task(binary, lambda s: _entry_of(
        s.call("resolve_containing_procedure", {"address": _hex(addr)})))


def xrefs_to(binary, addr):
    """rea `xrefs {address}` (1 call); sorted source addresses."""
    return _task(binary, lambda s: _addr_list(
        s.call("xrefs", {"address": _hex(addr)}), "from") or None)


def callers(binary, addr):
    """rea `procedure_callers {procedure}` (1 call); sorted caller entries."""
    return _task(binary, lambda s: _addr_list(
        s.call("procedure_callers", {"procedure": _hex(addr)})) or None)


# ------------------------------------------------------------------ engine-free probe

def probe_open(binary):
    """What Prism does with the file and no engine mounted: one sandboxed
    `prism --headless FILE` with stdin closed. Returns figures and the error text.
    Used to document the unsupported state; it never answers analysis questions."""
    state = _cold_name()
    _reset(state)
    tname = f".time-{uuid.uuid4().hex[:12]}"
    inner = [GNU_TIME, "-q", "-f", "%e %U %S %M", "-o", "/out/" + tname,
             TOOL, "--headless", corpus_path(binary)]
    global REA_BIN
    saved, REA_BIN = REA_BIN, Path("/nonexistent")
    try:
        cmd = ["taskset", "-c", CPU, *sandbox(inner, state)]
    finally:
        REA_BIN = saved
    (PEER / "out" / state / "support" / "home").mkdir(parents=True, exist_ok=True)
    t = time.perf_counter()
    p = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=TIMEOUT)
    res = {"wall_outer": time.perf_counter() - t, "exit": p.returncode,
           "stderr": p.stderr.decode("utf-8", "replace").strip()[-300:]}
    res.update(_read_time(tname) or {})
    shutil.rmtree(PEER / "out" / state, ignore_errors=True)
    return res
