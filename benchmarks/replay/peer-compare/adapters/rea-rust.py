"""Adapter for rea-rust (https://github.com/nanashili/rea-rust): `rea` 6.7.0 with its Ghidra
Rust worker (`rea-ghidra-rust-worker`, built on the pure-Rust ghidra-decompiler 2.1.0).

Interface: see README.md in this directory. Standard library only. Run it inside WSL/Linux
as root, because the peer directories are under /root.

Build (commit 0fb566c, in the offline bwrap sandbox, Rust 1.93.1 pinned by the repo, default
features, frida off):
  cargo build --release --offline --locked -p rea               (in src/)
  cargo build --release --offline --locked                      (in src/ghidra-rust-worker/)
Both binaries are copied into bin/. rea finds the worker beside itself (/tool), and checks the
worker's identity and SHA-256 against its committed profile, so the worker cannot be wrapped.

What rea offers headlessly:
- CLI. Every invocation is one-shot: it opens the target, runs one tool, and closes. The
  commands used here are `rea decompile <file> <addr>`, `rea search <file> <pat> --kind
  procedures|strings`, `rea xrefs <file> <addr>`, `rea function <file> <addr>` and
  `rea analyze <file>`. `--format json` prints one Evidence object, and the answer is in
  `normalized_result`. The CLI has no function listing and no containing-function query.
- `rea --mcp` (or `rea mcp`) is a stdio MCP server with 209 tools. It is session based:
  `open_binary` binds the target, then `list_procedures`, `procedure_pseudo_code`,
  `batch_decompile` (at most 1024 selectors per request), `search_procedures`,
  `search_strings`, `xrefs`, `procedure_callers`, `resolve_containing_procedure`,
  `procedure_info`, `trace_feature` and others. Results are Evidence JSON in the text
  content block. Inventories larger than the 10 MiB response budget come back as a
  retained-inventory receipt, which is paged through `inspect_analysis_view`.
- Persistence: the worker keeps one redb file per binary in $REA_GHIDRA_RUST_CACHE_DIR. It
  holds the frozen function inventory, the reference index and every decompiled function's
  pseudocode (`pseudocode-v1`). A fresh process with a populated cache answers from it.
  Here the cache is PEER/out/state/<binary>/cache. Cold runs use a fresh directory under
  PEER/out/cold/, deleted afterwards.

Function discovery. rea does none (its own limitation text: "Functions come from the saved
inventory or initial loader symbols and entry/function-start metadata; no function
discovery is performed"). Stripped images list only the entry point:
pe-x64-notepad.exe, elf-x64-tar, elf-x64-python3.12 and elf-a64-gofmt list 1 function
each. The PE DLLs list their exports, and Mach-O lists symbols and function starts.
`supports()` reports 1-function inventories as `partial`. Selectors outside the inventory,
such as interior addresses or functions that are not exported, fail with "The selector is
outside the frozen function inventory".

Measured surfaces:
- `analyse`: one MCP server from an empty cache. It runs `open_binary` and
  `list_procedures`, then `batch_decompile` over every listed function in chunks of
  REA_BATCH (default 64), within SWEEP_BUDGET_S (default 900 s; past that the status is
  `partial`). `disk` is the cache size afterwards. The last run's cache is kept as the
  persisted state.
- `first_answer`: one `rea decompile` CLI process on an empty cache.
- `warm_read`: one `rea decompile` CLI process on the persisted cache (pseudocode cached).
  `live` gives repeated `procedure_pseudo_code` latencies on one running MCP server.
- Agent tasks: MCP requests on a server started with the persisted cache. `open_binary` is
  setup and is not counted in `calls_needed`; `last_cost()` covers the whole server process.
  - find_by_name: `search_procedures` (1), keeping exact-name rows.
  - find_by_string: `search_strings` (1), then `xrefs` per matching string (N), then
    `resolve_containing_procedure` per distinct reference site (M). References are found by
    the worker's linear p-code pass. A site outside every listed function is left
    unattributed (reported in `last_cost()['unattributed_sites']`).
  - find_by_address: `resolve_containing_procedure` (1).
  - xrefs_to: `xrefs` (1). Hex addresses only.
  - callers: `procedure_callers` (1), direct calls and branches to inventory entries only.

Timing: `taskset -c CPU bwrap ... /usr/bin/time -o /out/... rea ...`. GNU time sits INSIDE
the sandbox, because outside it the PID namespace hides the rusage. rea waits for its worker
child, so CPU and RSS include the worker. This was checked by sampling /proc inside the
sandbox: worker 1.41 s plus rea 0.21 s, against 1.57 s from GNU time. RSS is the larger of
the two processes' peaks, not their sum. The sandbox runs with --clearenv,
REA_GHIDRA_RUST_DECOMPILE_THREADS=1 (REA_THREADS overrides it), and no network.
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

NAME = "rea-rust"
VERSION = "0fb566c88620004af8a4c6f63ccfb56fe7f39962"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
PEER = PEER_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "11")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
SWEEP_BUDGET_S = float(os.environ.get("SWEEP_BUDGET_S", "900"))
BATCH = max(1, min(1024, int(os.environ.get("REA_BATCH", "64"))))
THREADS = os.environ.get("REA_THREADS", "1")
GNU_TIME = "/usr/bin/time"
TOOL = "/tool/rea"

_last_cost = {}


def last_cost():
    return dict(_last_cost)


# ------------------------------------------------------------------ sandbox

def sandbox(argv, state):
    """Offline bwrap: no network, empty environment, read-only /usr, corpus at /corpus, bin/
    at /tool, only PEER/out writable (at /out). `state` is a directory relative to PEER/out
    whose `cache/` is the worker's redb cache."""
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
        "--clearenv",
        "--setenv", "HOME", "/tmp",
        "--setenv", "PATH", "/tool:/usr/bin",
        "--setenv", "LANG", "C.UTF-8",
        "--setenv", "REA_GHIDRA_RUST_CACHE_DIR", "/out/" + state + "/cache",
        "--setenv", "REA_GHIDRA_RUST_DECOMPILE_THREADS", THREADS,
        "--unshare-all", "--die-with-parent", "--new-session",
        "--chdir", "/tmp",
        *argv,
    ]


def mcp_argv(state=None):
    """Sandboxed command line of rea's stdio MCP server."""
    return ["taskset", "-c", CPU, *sandbox([TOOL, "--mcp"], state or "mcp")]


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
    (path / "cache").mkdir(parents=True, exist_ok=True)
    return path


def _gnu_time(text):
    lines = [x for x in text.strip().splitlines() if x.strip()]
    nums = lines[-1].split() if lines else []
    if len(nums) == 4 and all(n.replace(".", "", 1).isdigit() for n in nums):
        e, u, s, m = nums
        return {"wall": float(e), "cpu": float(u) + float(s), "user": float(u),
                "sys": float(s), "rss": int(m)}
    return None


def _timed_inner(args):
    tname = f".time-{uuid.uuid4().hex[:12]}"
    return tname, [GNU_TIME, "-q", "-f", "%e %U %S %M", "-o", "/out/" + tname, TOOL, *args]


def _read_time(tname):
    tfile = PEER / "out" / tname
    try:
        figures = _gnu_time(tfile.read_text())
        tfile.unlink()
        return figures
    except OSError:
        return None


def run_measured(args, state):
    """One sandboxed `rea <args>` process pinned with taskset and timed by GNU time inside
    the sandbox. Returns wall, cpu, rss, wall_outer, exit, stdout, stderr."""
    (PEER / "out" / state / "cache").mkdir(parents=True, exist_ok=True)
    tname, inner = _timed_inner(args)
    cmd = ["taskset", "-c", CPU, *sandbox(inner, state)]
    start = time.perf_counter()
    timed_out = False
    try:
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=TIMEOUT)
        out, err, code = proc.stdout, proc.stderr, proc.returncode
    except subprocess.TimeoutExpired as e:
        out, err, code, timed_out = e.stdout or b"", e.stderr or b"", None, True
    wall_outer = time.perf_counter() - start
    figures = _read_time(tname)
    res = {"wall_outer": wall_outer, "exit": code, "timed_out": timed_out,
           "stdout": out.decode("utf-8", "replace"), "stderr": err.decode("utf-8", "replace")}
    res.update(figures or {"wall": wall_outer, "cpu": None, "rss": None})
    return res


def _evidence(r):
    """The JSON object a `--format json` CLI run printed, or None."""
    try:
        return json.loads(r["stdout"])
    except ValueError:
        return None


def _error(r):
    if r.get("timed_out"):
        return f"timeout after {TIMEOUT}s"
    ev = _evidence(r) if "stdout" in r else None
    if isinstance(ev, dict) and ev.get("error"):
        return f"{ev.get('code')}: {ev.get('message')}"[:300]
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
           "samples": [{k: r.get(k) for k in ("wall", "wall_outer", "cpu", "rss", "exit")}
                       for r in runs]}
    out.update(extra)
    return out


def _hex(value):
    return "0x%x" % int(str(value), 16)


# ------------------------------------------------------------------ MCP session

class McpError(Exception):
    pass


class Session:
    """One sandboxed `rea --mcp` process under GNU time (inside bwrap). Use as a context
    manager; `figures` holds wall/cpu/rss of the whole server process after exit."""

    def __init__(self, state):
        (PEER / "out" / state / "cache").mkdir(parents=True, exist_ok=True)
        self.tname, inner = _timed_inner(["--mcp"])
        self.cmd = ["taskset", "-c", CPU, *sandbox(inner, state)]
        self.proc = None
        self.next_id = 0
        self.requests = 0
        self.latencies = []
        self.figures = None
        self.stderr = b""

    def __enter__(self):
        self.start = time.perf_counter()
        self.proc = subprocess.Popen(self.cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE)
        self._err_thread = threading.Thread(target=self._drain_err, daemon=True)
        self._err_thread.start()
        self.timer = threading.Timer(TIMEOUT, self.proc.kill)
        self.timer.start()
        self._rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                 "clientInfo": {"name": "bench", "version": "0"}})
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return self

    def _drain_err(self):
        data = self.proc.stderr.read()
        self.stderr = data[-4000:] if data else b""

    def _send(self, msg):
        self.proc.stdin.write((json.dumps(msg) + "\n").encode())
        self.proc.stdin.flush()

    def _rpc(self, method, params):
        self.next_id += 1
        rid = self.next_id
        self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        while True:
            line = self.proc.stdout.readline()
            if not line:
                raise McpError("server exited: " + self.stderr.decode("utf-8", "replace")[-300:])
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if msg.get("id") == rid:
                if "error" in msg:
                    raise McpError(json.dumps(msg["error"])[:300])
                return msg.get("result", {})

    def tool(self, name, count=True, **arguments):
        """tools/call; returns (payload, error). payload is the Evidence/result object."""
        t = time.perf_counter()
        res = self._rpc("tools/call", {"name": name, "arguments": arguments})
        if count:
            self.requests += 1
            self.latencies.append(time.perf_counter() - t)
        payload = res.get("structuredContent")
        if payload is None:
            content = res.get("content") or [{}]
            text = content[0].get("text")
            try:
                payload = json.loads(text) if text else None
            except ValueError:
                payload = text
        if res.get("isError"):
            err = payload.get("error", payload) if isinstance(payload, dict) else payload
            if isinstance(err, dict):
                err = f"{err.get('code')}: {err.get('message')}"
            return None, str(err)[:300]
        if isinstance(payload, dict) and payload.get("error") and "normalized_result" not in payload:
            return None, str(payload.get("message") or payload.get("error"))[:300]
        return payload, None

    def result(self, name, count=True, **arguments):
        payload, err = self.tool(name, count=count, **arguments)
        if err is not None:
            return None, err
        if isinstance(payload, dict) and "normalized_result" in payload:
            return payload["normalized_result"], None
        return payload, None

    def open(self, binary):
        payload, err = self.tool("open_binary", count=False, path=corpus_path(binary))
        if err:
            raise McpError("open_binary: " + err)
        return payload

    def __exit__(self, *exc):
        self.timer.cancel()
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=60)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        self._err_thread.join(timeout=5)
        self.wall_outer = time.perf_counter() - self.start
        self.figures = _read_time(self.tname)
        return False

    def cost(self):
        f = self.figures or {}
        return {"wall": f.get("wall", getattr(self, "wall_outer", None)),
                "wall_outer": getattr(self, "wall_outer", None), "cpu": f.get("cpu"),
                "rss": f.get("rss"), "exit": self.proc.returncode if self.proc else None,
                "requests": self.requests}


def _procedures(session):
    """Every (addr, name) of list_procedures, following a retained-inventory receipt."""
    payload, err = session.tool("list_procedures")
    if err:
        return None, err
    if isinstance(payload, dict) and payload.get("delivery") == "retained-inventory":
        cont = payload.get("continuation", {}).get("arguments", {})
        source = cont.get("source")
        view = dict(cont.get("view") or {"kind": "page", "collection": "procedures"})
        rows, offset = [], 0
        while True:
            view.update(offset=offset, limit=view.get("limit", 256))
            page, perr = session.tool("inspect_analysis_view", source=source, view=view)
            if perr:
                return None, "inspect_analysis_view: " + perr
            res = page.get("normalized_result", page) if isinstance(page, dict) else page
            items = None
            if isinstance(res, dict):
                for key in ("items", "rows", "procedures", "page"):
                    if isinstance(res.get(key), list):
                        items = res[key]
                        break
            if items is None:
                return None, "unrecognised inventory page: " + json.dumps(res)[:200]
            rows.extend(items)
            cov = (res.get("coverage") if isinstance(res, dict) else None) or page.get("coverage") or {}
            nxt = cov.get("next_offset")
            if nxt is None or nxt <= offset or not items:
                break
            offset = nxt
    else:
        rows = payload.get("normalized_result") if isinstance(payload, dict) else None
        if not isinstance(rows, list):
            return None, "no procedure rows"
    out = []
    for row in rows:
        if isinstance(row, dict) and row.get("address"):
            out.append((_hex(row["address"]), row.get("value") or row.get("name")))
    return out, None


# ------------------------------------------------------------------ whole binary

def supports(binary):
    """open_binary + list_procedures on an empty cache. A 1-function inventory (entry point
    only: rea does no function discovery) is `partial`."""
    state = _cold_name()
    _reset(state)
    try:
        with Session(state) as s:
            info = s.open(binary)
            rows, err = _procedures(s)
    except McpError as e:
        return {"status": "unsupported" if "open_binary" in str(e) else "failed",
                "detail": str(e)[:300]}
    finally:
        shutil.rmtree(PEER / "out" / state, ignore_errors=True)
    if err:
        return {"status": "failed", "detail": err}
    res = info.get("result", info) if isinstance(info, dict) else {}
    detail = f"{res.get('format')} {res.get('architecture')}: {len(rows)} procedures"
    if len(rows) <= 1:
        return {"status": "partial",
                "detail": detail + " (entry only; no function discovery on stripped images)"}
    return {"status": "supported", "detail": detail}


def _sweep(binary, state):
    """One analyse run on `state` (already reset). Returns (run dict, extra dict)."""
    extra = {"functions": None, "decompiled": 0, "decompile_failed": 0, "requests": 0}
    err = None
    t0 = time.perf_counter()
    try:
        with Session(state) as s:
            s.open(binary)
            rows, err = _procedures(s)
            extra["discovery_s"] = time.perf_counter() - t0
            if rows is not None:
                extra["functions"] = len(rows)
                addrs = [a for a, _n in rows]
                budget_hit = False
                for i in range(0, len(addrs), BATCH):
                    if time.perf_counter() - t0 > SWEEP_BUDGET_S:
                        budget_hit = True
                        break
                    res, berr = s.result("batch_decompile", addresses=addrs[i:i + BATCH])
                    if berr:
                        extra["decompile_failed"] += len(addrs[i:i + BATCH])
                        extra.setdefault("batch_errors", []).append(berr)
                        continue
                    for item in (res or {}).get("items", []):
                        if item.get("status") == "ok" and item.get("pseudocode"):
                            extra["decompiled"] += 1
                        else:
                            extra["decompile_failed"] += 1
                extra["budget_hit"] = budget_hit
                s.result("close_binary", count=False)
        run = s.cost()
        extra["requests"] = s.requests
    except McpError as e:
        err = str(e)
        run = {"wall": time.perf_counter() - t0, "wall_outer": time.perf_counter() - t0,
               "cpu": None, "rss": None, "exit": None}
    run["exit"] = 0 if err is None and run.get("exit") == 0 else (run.get("exit") or 1)
    if err:
        extra["error"] = err[:300]
    if "batch_errors" in extra:
        extra["batch_errors"] = extra["batch_errors"][:5]
    return run, extra


def analyse(binary):
    """Whole-binary analysis from an empty cache through one MCP server: open_binary,
    list_procedures, batch_decompile over every listed function (REA_BATCH per request),
    close_binary. Medians of REPEAT runs; the last run's cache is kept for the other calls."""
    state = _state_name(binary)
    runs, extras, disks = [], [], []
    for _ in range(REPEAT):
        _reset(state)
        run, extra = _sweep(binary, state)
        runs.append(run)
        extras.append(extra)
        disks.append(_tree_bytes(PEER / "out" / state / "cache"))
    last = extras[-1]
    if last.get("functions") is None:
        status = "failed"
    elif last.get("budget_hit") or last["decompile_failed"] or last["functions"] <= 1:
        status = "partial"
    else:
        status = "complete"
    return _median_runs(runs, functions=last.get("functions"), disk=disks[-1], status=status,
                        decompiled=last.get("decompiled"),
                        decompile_failed=last.get("decompile_failed"),
                        budget_hit=last.get("budget_hit"), batch=BATCH,
                        requests=last.get("requests"),
                        discovery_s=statistics.median(
                            [e["discovery_s"] for e in extras if "discovery_s" in e] or [0]),
                        error=last.get("error"), batch_errors=last.get("batch_errors"))


def _decompile_text(r):
    ev = _evidence(r)
    if r.get("exit") != 0 or not isinstance(ev, dict):
        return None
    text = ev.get("normalized_result")
    return text if isinstance(text, str) and "{" in text else None


def first_answer(binary, addr):
    """One `rea decompile <file> <addr> --format json` process on an empty cache."""
    runs, text = [], None
    for _ in range(REPEAT):
        state = _cold_name()
        _reset(state)
        r = run_measured(["decompile", corpus_path(binary), _hex(addr), "--format", "json"], state)
        shutil.rmtree(PEER / "out" / state, ignore_errors=True)
        runs.append(r)
        text = _decompile_text(r) if text is None else text
    extra = {"text": text, "processes": 1}
    if text is None:
        extra["error"] = _error(runs[-1])
    return _median_runs(runs, **extra)


def _ensure_state(binary):
    """The persisted cache `analyse` leaves; made with one untimed open + list_procedures
    when missing (inventory and references only, no pseudocode)."""
    state = _state_name(binary)
    if not any((PEER / "out" / state / "cache").glob("*.redb")):
        _reset(state)
        try:
            with Session(state) as s:
                s.open(binary)
                _procedures(s)
        except McpError:
            pass
    return state


def _live(binary, addr, repeats):
    state = _ensure_state(binary)
    with Session(state) as s:
        s.open(binary)
        lat, ok = [], False
        for _ in range(repeats + 1):
            res, err = s.result("procedure_pseudo_code", procedure=_hex(addr))
            # Session.tool times only the round trip, not the payload's inner JSON decode.
            lat.append(s.latencies[-1])
            ok = ok or (err is None and isinstance(res, str))
    return {"first_call": lat[0], "median_repeat": statistics.median(lat[1:]),
            "repeats": repeats, "ok": ok, "server": s.cost()}


def warm_read(binary, addr):
    """A fresh `rea decompile` process on the persisted cache (inventory, references and
    pseudocode from `analyse`). `live` adds repeated procedure_pseudo_code calls on one MCP
    server."""
    state = _ensure_state(binary)
    persisted_pseudocode = (PEER / "out" / state / "cache").exists()
    runs, text = [], None
    for _ in range(REPEAT):
        r = run_measured(["decompile", corpus_path(binary), _hex(addr), "--format", "json"], state)
        runs.append(r)
        text = _decompile_text(r) if text is None else text
    extra = {"text": text, "processes": 1, "persisted": persisted_pseudocode,
             "warm_cache_used": True,
             "persisted_what": "redb: inventory, references, pseudocode of decompiled functions"}
    if text is None:
        extra["error"] = _error(runs[-1])
    try:
        extra["live"] = _live(binary, addr, max(REPEAT, 3))
    except (OSError, McpError, ValueError) as e:
        extra["live"] = {"error": str(e)[:300]}
    return _median_runs(runs, **extra)


def list_functions(binary):
    """MCP list_procedures on the persisted cache: one row per inventory entry."""
    rows, _err = _task(binary, lambda s: _procedures(s))
    return rows


def decompile(binary, addr):
    """One `rea decompile` process on the persisted cache; pseudocode text or None."""
    r = run_measured(["decompile", corpus_path(binary), _hex(addr), "--format", "json"],
                     _ensure_state(binary))
    _last_cost.clear()
    _last_cost.update({k: r.get(k) for k in ("wall", "wall_outer", "cpu", "rss", "exit")},
                      processes=1)
    return _decompile_text(r)


# ------------------------------------------------------------------ agent tasks

def _task(binary, body):
    """Run body(session) on a server whose target is open on the persisted cache. Returns
    body's return value; records the server's cost and the counted requests."""
    state = _ensure_state(binary)
    out, err = None, None
    s = Session(state)
    try:
        with s:
            s.open(binary)
            out = body(s)
    except McpError as e:
        err = str(e)
    _last_cost.clear()
    _last_cost.update(s.cost())
    _last_cost.update(processes=1, mcp_requests=s.requests,
                      request_latency=sum(s.latencies))
    if err:
        _last_cost["error"] = err[:300]
    return out


def _sorted(addrs):
    return sorted({_hex(a) for a in addrs}, key=lambda a: int(a, 16))


def find_by_name(binary, name):
    """search_procedures (literal, case-sensitive); answer is the sorted entry addresses
    whose name equals `name` exactly."""
    def body(s):
        res, err = s.result("search_procedures", pattern=name, case_sensitive=True)
        if err or not isinstance(res, list):
            return None
        return _sorted(r["address"] for r in res if r.get("value") == name) or None
    return _task(binary, body), 1


def _containing(s, addr):
    res, err = s.result("resolve_containing_procedure", address=_hex(addr))
    if err or not isinstance(res, dict) or not res.get("found"):
        return None
    proc = res.get("procedure") or {}
    return {"entry": _hex(proc["address"]), "name": proc.get("name")} if proc.get("address") else None


def find_by_string(binary, text):
    """search_strings (1) + xrefs per matching string (N) + resolve_containing_procedure per
    distinct reference site (M); answer is the sorted entries of functions that reference a
    string containing `text`."""
    meta = {}

    def body(s):
        res, err = s.result("search_strings", pattern=text, case_sensitive=True)
        if err or not isinstance(res, list):
            return None
        strings = [r["address"] for r in res if text in str(r.get("value", ""))]
        sites = set()
        for a in strings:
            refs, rerr = s.result("xrefs", address=_hex(a))
            if not rerr and isinstance(refs, list):
                sites.update(_hex(x) for x in refs if isinstance(x, str))
        entries, unattributed = set(), 0
        for site in sorted(sites, key=lambda a: int(a, 16)):
            c = _containing(s, site)
            if c:
                entries.add(c["entry"])
            else:
                unattributed += 1
        meta.update(strings_matched=len(strings), reference_sites=len(sites),
                    unattributed_sites=unattributed)
        return _sorted(entries) or None

    answer = _task(binary, body)
    _last_cost.update(meta)
    return answer, _last_cost.get("mcp_requests")


def find_by_address(binary, addr):
    """resolve_containing_procedure; answer is {"entry", "name"} or None."""
    return _task(binary, lambda s: _containing(s, addr)), 1


def xrefs_to(binary, addr):
    """xrefs; answer is the sorted source addresses found by the worker's linear p-code
    reference pass (indirect references and references through memory are absent)."""
    def body(s):
        res, err = s.result("xrefs", address=_hex(addr))
        if err or not isinstance(res, list):
            return None
        return _sorted(x for x in res if isinstance(x, str)) or None
    return _task(binary, body), 1


def callers(binary, addr):
    """procedure_callers; answer is the sorted entry addresses of direct callers."""
    def body(s):
        res, err = s.result("procedure_callers", procedure=_hex(addr))
        if err or not isinstance(res, list):
            return None
        vals = [x if isinstance(x, str) else x.get("address") for x in res]
        return _sorted(v for v in vals if v) or None
    return _task(binary, body), 1


if __name__ == "__main__":
    import sys
    fn, *args = sys.argv[1:]
    print(json.dumps(globals()[fn](*args), indent=1, default=str)[:20000])
