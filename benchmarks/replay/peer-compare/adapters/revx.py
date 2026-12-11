"""Adapter for revx (https://github.com/shiaho777/revx), the `revx-engine` CLI and its
stdio MCP server.

Interface: see README.md in this directory. Standard library only; run inside WSL/Linux
as root (the peer directories are under /root).

Build (commit 5674996, workspace version 0.1.0, MIT per Cargo.toml metadata only): `cargo
fetch` in the network sandbox, then `cargo build -p revx -p revx-engine -p revx-micro
--release --offline` in the offline sandbox (the README's documented build; default
features, Rust 1.100.0; /etc/alternatives bound read-only so `cc` resolves for the bundled
SQLite / blake3 C sources). Release profile as shipped: opt-level "z", fat LTO,
codegen-units 1. Binaries: PEER/bin/{revx,revx-engine,revx-micro}. The ghidra engine
(`--strategy` paths that need a prebuilt `decomp_opt`) is not built and is reported
unsupported.

What revx offers headlessly:
- A workspace (`revx-engine init DIR` creates DIR/.revx: project.toml, state.sqlite,
  content-addressed artifacts/, cache/). Every other command runs with cwd inside the
  workspace and, with no daemon socket, dispatches in-process (one process per question).
  The adapter gives each corpus file its own workspace, PEER/out/ws/<mode>/<binary>
  (mounted under /out/ws/...).
- `analyze /corpus/<bin> [--profile fast|full]`: load, discovery, x64/arm64 SSA lift,
  region-tree structuring and persisted pseudocode for every recovered function, all into
  SQLite + content-addressed artifacts (the whole-binary decompile is durable: a later
  `decompile` is a cache hit). The configuration (budget env + profile) is REVX_BENCH_MODE,
  see below. Discovery also sweeps undiscovered gaps of .text, so padding bytes between
  functions become 1-byte `sub_<hex>` functions (9076 of 9597 on notepad in max mode);
  analyse reports `functions_size_le1` next to the raw count.
- `funcs --limit N --offset K` (JSON FunctionSearchResponse), `func <name|addr>` (profile:
  the function at or containing an address, or exact-then-substring name; includes callers,
  callees, incoming/outgoing data xrefs), `decompile <name|addr>` (pseudocode; reuses the
  persisted snapshot when present), `xrefs <name|addr>` (code_references rows whose from or
  to equals the address, or that touch the function's range when the query names a
  function), `search text PATTERN` (strings table, LIKE %PATTERN%).
- stdio MCP: `mcp serve -C <workspace>` (newline-delimited JSON-RPC, one request at a time;
  tools project_*, analysis_run, function_search, function_profile, decompile_function,
  xrefs_query, callgraph_slice, string_search, ...). Used for warm_read's `live` figure.

Measured surfaces:
- analyse = init + analyze from an empty workspace, REPEAT times (wall/CPU summed, RSS the
  larger). `functions` = summary.function_count; `disk` = workspace bytes.
- first_answer = init + analyze + decompile ADDR in a fresh workspace (3 processes): revx
  cannot decompile anything before a whole-binary analysis exists.
- warm_read = one `decompile ADDR` process on the persisted workspace, plus `live`.
- Agent tasks run on the persisted workspace (1 process each unless stated):
  find_by_name: `func NAME` (exact name wins; a substring hit is rejected);
  find_by_string: `search text TEXT` + one `xrefs STRADDR` per matching string + `funcs`
  (all functions, to map reference sources to containing entries): 2 + N processes;
  find_by_address: `func ADDR` (containing function);
  xrefs_to: `xrefs ADDR`, rows with to == ADDR (sources sorted);
  callers: `func ADDR`, `callers[].caller_address`.

Every peer process runs inside the offline bubblewrap sandbox below and, when timed, under
taskset with /usr/bin/time INSIDE bwrap (outside it the PID namespace hides the tool's
rusage; see README.md).
"""
import json
import os
import re
import shutil
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

NAME = "revx"
VERSION = "5674996ae10b4db5d5a63485b99beaf3539e9da9"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
PEER = PEER_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "2")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
SWEEP_BUDGET = float(os.environ.get("SWEEP_BUDGET_S", "900"))
# revx caps its own work by an RSS "budget" (default 8 MB) and per-run caps, all set by
# documented env knobs. REVX_BENCH_MODE picks one of three configurations:
#   default  no budget env, `--profile fast` (as shipped). On notepad: function recovery
#            stops at 1024, 2 functions get pseudocode stubs, 8 strings, 1024 references.
#   full     the README's "deepest analysis" setting: REVX_RSS_MB=512 + `--profile full`.
#            Function recovery is still capped at executable_bytes/128 (1264 on notepad),
#            and strings (512) and code references (1024) are capped too, so most xrefs
#            and callers are missing.
#   max      (adapter default) `--profile full`, REVX_RSS_MB=4096, plus every documented cap
#            lifted: REVX_MAX_FUNCTION_BUDGET, REVX_MAX_GLOBAL_REFERENCES, REVX_MAX_STRINGS,
#            REVX_MAX_SHARED_STRING_MAP. This is the only mode where whole-binary coverage
#            and the agent tasks are comparable with other tools.
# Every mode sets REVX_NICE=0 (revx renices itself to 5 by default, which only matters on a
# shared CPU) and raises revx's own RLIMIT_CPU / wall guard (180 s) to SWEEP_BUDGET_S. Any
# other REVX_* variable in the caller's environment is passed through and wins.
MODE = os.environ.get("REVX_BENCH_MODE", "max")
PROFILE = os.environ.get("REVX_PROFILE", "fast" if MODE == "default" else "full")
MODE_ENV = {"REVX_NICE": "0"}
if MODE == "full":
    MODE_ENV["REVX_RSS_MB"] = "512"
elif MODE == "max":
    # Large enough for every corpus file, but not absurd: some revx structures are sized
    # from these caps (1e7 functions / 1e9 references / 1e8 strings / 1e6 shared strings
    # gave notepad a 2.1 GB peak RSS instead of ~0.2 GB with the values below).
    MODE_ENV.update(REVX_RSS_MB="4096", REVX_MAX_FUNCTION_BUDGET="1000000",
                    REVX_MAX_GLOBAL_REFERENCES="100000000", REVX_MAX_STRINGS="10000000",
                    REVX_MAX_SHARED_STRING_MAP="100000")
elif MODE != "default":
    raise ValueError(f"REVX_BENCH_MODE={MODE!r}: expected default, full or max")
MODE_ENV.update({k: v for k, v in os.environ.items()
                 if k.startswith("REVX_") and k not in ("REVX_BENCH_MODE", "REVX_PROFILE",
                                                         "REVX_MIN_FUNCTIONS", "REVX_ENGINE")})
MIN_FUNCTIONS = int(os.environ.get("REVX_MIN_FUNCTIONS", "10"))
GNU_TIME = "/usr/bin/time"

CLI = "/tool/revx-engine"
TIME_FILE = ".gnu-time"
LIST_LIMIT = 10_000_000

_last_cost = {}


def last_cost():
    return dict(_last_cost)


# ------------------------------------------------------------------ sandbox

def _ws_dir(binary):
    return PEER / "out" / "ws" / MODE / Path(binary).name


def _inner(path):
    return "/out/" + str(Path(path).relative_to(PEER / "out"))


def sandbox(argv, cwd="/tmp"):
    """Offline bwrap: no network, read-only /usr, corpus at /corpus, PEER/bin at /tool,
    only PEER/out writable (at /out). HOME is /tmp (tmpfs); cwd is `cwd`."""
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
        "--setenv", "LC_ALL", "C",
        "--unsetenv", "RUST_LOG",
        "--setenv", "REVX_WALL_SEC", str(int(SWEEP_BUDGET)),
        "--setenv", "REVX_CPU_SEC", str(int(SWEEP_BUDGET)),
        *[x for k, v in MODE_ENV.items() for x in ("--setenv", k, v)],
        "--unshare-all", "--die-with-parent", "--new-session",
        "--chdir", cwd,
        *argv,
    ]


def corpus_path(binary):
    name = Path(binary).name
    if not (CORPUS / name).is_file():
        raise FileNotFoundError(f"{name} is not in {CORPUS}")
    return "/corpus/" + name


def _tree_bytes(path):
    total = 0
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


def run_measured(argv, ws, timeout=None):
    """One sandboxed process `taskset -c CPU bwrap ... /usr/bin/time -o ... <argv>`, cwd the
    workspace dir `ws` (host path; created if missing)."""
    ws = Path(ws)
    ws.mkdir(parents=True, exist_ok=True)
    tdir = PEER / "out" / "time"
    tdir.mkdir(parents=True, exist_ok=True)
    fd, tpath = tempfile.mkstemp(prefix="t-", dir=tdir)
    os.close(fd)
    cmd = ["taskset", "-c", CPU,
           *sandbox([GNU_TIME, "-q", "-f", "%e %U %S %M", "-o", _inner(tpath), *argv],
                    cwd=_inner(ws))]
    start = time.perf_counter()
    timed_out = False
    try:
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=timeout or TIMEOUT)
        out, err, code = proc.stdout, proc.stderr, proc.returncode
    except subprocess.TimeoutExpired as e:
        out, err, code, timed_out = e.stdout or b"", e.stderr or b"", None, True
    wall = time.perf_counter() - start
    figures = _gnu_time(tpath)
    try:
        os.unlink(tpath)
    except OSError:
        pass
    res = {"wall_outer": wall, "exit": code, "timed_out": timed_out,
           "stdout": out.decode("utf-8", "replace"), "stderr": err.decode("utf-8", "replace")}
    res.update(figures or {"wall": wall, "cpu": None, "rss": None})
    return res


def _revx(ws, *args, **kw):
    return run_measured([CLI, *args], ws, **kw)


def _json(r):
    if r["exit"] != 0:
        return None
    try:
        return json.loads(r["stdout"])
    except ValueError:
        return None


def _payload(doc, capability):
    """Every CLI reply is {"capability": "<snake_case>", "payload": {...}}."""
    if not isinstance(doc, dict):
        return None
    if doc.get("capability") not in (None, capability):
        return None
    p = doc.get("payload")
    return p if isinstance(p, dict) else None


def _error(r):
    if r["timed_out"]:
        return "timeout"
    tail = [ln for ln in (r["stderr"].strip() or r["stdout"].strip()).splitlines()
            if ln.strip()]
    errs = [ln for ln in tail if "error" in ln.lower()]
    return ((errs or tail or [f"exit {r['exit']}"])[-1])[:300]


def _med(vals):
    vals = [v for v in vals if v is not None]
    return statistics.median(vals) if vals else None


def _median_runs(runs, **extra):
    ok = [r for r in runs if r["exit"] == 0]
    pick = ok or runs
    out = {"wall": _med(r["wall"] for r in pick), "cpu": _med(r["cpu"] for r in pick),
           "rss": _med(r["rss"] for r in pick),
           "runs": len(runs),
           "samples": [{k: r.get(k) for k in ("wall", "cpu", "rss", "exit", "timed_out")}
                       for r in runs]}
    out.update(extra)
    return out


def _sum_runs(parts):
    return {"wall": sum(p["wall"] for p in parts),
            "cpu": sum((p["cpu"] or 0.0) for p in parts) if all(p["cpu"] is not None
                                                                 for p in parts) else None,
            "rss": max(p["rss"] for p in parts) if all(p["rss"] is not None
                                                        for p in parts) else None,
            "exit": next((p["exit"] for p in parts if p["exit"] != 0), 0),
            "timed_out": any(p["timed_out"] for p in parts),
            "stdout": parts[-1]["stdout"], "stderr": parts[-1]["stderr"]}


def _cost(runs, **extra):
    _last_cost.clear()
    _last_cost.update(wall=sum(r["wall"] for r in runs),
                      cpu=sum(r["cpu"] or 0.0 for r in runs),
                      rss=max((r["rss"] or 0) for r in runs), processes=len(runs),
                      **extra)
    bad = [r for r in runs if r["exit"] != 0]
    if bad:
        _last_cost["error"] = _error(bad[-1])


def _hex(v):
    return hex(v) if isinstance(v, int) else hex(int(str(v), 16))


def _by_addr(addrs):
    return sorted(set(addrs), key=lambda a: int(a, 16))


def _wipe(path):
    shutil.rmtree(path, ignore_errors=True)
    Path(path).mkdir(parents=True, exist_ok=True)


# ------------------------------------------------------------------ workspace

def _fresh_analysis(binary, ws, timeout=None):
    """init + analyze in an empty workspace dir; returns (init_run, analyze_run)."""
    _wipe(ws)
    i = _revx(ws, "init", ".")
    if i["exit"] != 0:
        return i, None
    a = _revx(ws, "analyze", corpus_path(binary), "--profile", PROFILE,
              timeout=timeout or SWEEP_BUDGET)
    return i, a


_ensure_failed = {}


def _ensure_ws(binary):
    """The persisted workspace of `binary` for MODE, analysed once if it is missing. A failed
    analysis is remembered in _ensure_failed (binary -> error)."""
    ws = _ws_dir(binary)
    if Path(binary).name in _ensure_failed:
        return ws
    if not (ws / ".revx" / "state.sqlite").exists() or _marker(ws) != PROFILE:
        i, a = _fresh_analysis(binary, ws)
        if a is not None and a["exit"] == 0:
            (ws / ".revx" / ".bench-analysed").write_text(PROFILE)
            _ensure_failed.pop(Path(binary).name, None)
        else:
            _ensure_failed[Path(binary).name] = _error(a if a is not None else i)
    return ws


def _marker(ws):
    try:
        return (ws / ".revx" / ".bench-analysed").read_text()
    except OSError:
        return None


def _summary(r):
    doc = _json(r) if r else None
    p = _payload(doc, "analysis_run")
    return (p or {}).get("summary") or {}


# ------------------------------------------------------------------ interface

def supports(binary):
    """analyze in the persisted workspace, then `decompile` of the first listed function."""
    ws = _ensure_ws(binary)
    err = _ensure_failed.get(Path(binary).name)
    if err:
        low = err.lower()
        st = "unsupported" if ("unsupported" in low or "not supported" in low) else "failed"
        return {"status": st, "detail": err}
    res = _list(binary, ws)
    if res is None:
        return {"status": "failed", "detail": "funcs failed after analyze"}
    rows = res[0]
    if not rows:
        return {"status": "failed", "functions": 0, "detail": "no functions discovered"}
    probe = rows[0][0]
    text = decompile(binary, probe)
    n = len(rows)
    status = "supported" if (text and n >= MIN_FUNCTIONS) else "partial"
    return {"status": status, "functions": n,
            "detail": f"functions={n} decompile({probe})={'ok' if text else 'none'}"}


def analyse(binary):
    """init + analyze (MODE env, --profile PROFILE) from an empty workspace, REPEAT
    times. The last run's workspace stays for warm_read, list_functions and the tasks."""
    ws = _ws_dir(binary)
    sums, an_runs, last = [], [], None
    for _ in range(REPEAT):
        marker = ws / ".revx" / ".bench-analysed"
        i, a = _fresh_analysis(binary, ws)
        if a is None:
            sums.append(i)
            last = i
            continue
        an_runs.append(a)
        sums.append(_sum_runs([i, a]))
        last = a
        if a["exit"] == 0:
            marker.write_text(PROFILE)
            _ensure_failed.pop(Path(binary).name, None)
    summ = _summary(an_runs[-1]) if an_runs else {}
    functions = summ.get("function_count") or 0
    disk = _tree_bytes(ws / ".revx")
    tiny = None
    if an_runs and an_runs[-1]["exit"] == 0:
        res = _list(binary, ws)
        if res:
            tiny = sum(1 for _a, _n, sz in res[0] if sz <= 1)
    keep = ("function_count", "import_count", "export_count", "string_count",
            "typed_function_count", "structured_pseudocode_count",
            "lean_stub_pseudocode_count", "deep_function_count", "total_executable_bytes",
            "claimed_executable_bytes", "coverage", "format", "architecture", "warnings")
    out = _median_runs(sums, functions=functions, functions_size_le1=tiny, disk=disk,
                       persisted=True,
                       profile=PROFILE, bench_mode=MODE, mode_env=dict(MODE_ENV), processes=2,
                       summary={k: summ.get(k) for k in keep if k in summ},
                       analyze=_median_runs(an_runs) if an_runs else None,
                       mode=f"init + analyze --profile {PROFILE}")
    if not an_runs or an_runs[-1]["exit"] != 0:
        out.update(status="failed", error=_error(last) if last else "no run")
        _ensure_failed[Path(binary).name] = out["error"]
    elif functions == 0:
        out["status"] = "failed"
    elif any("global limit" in w for w in summ.get("warnings") or []):
        out["status"] = "partial"   # function recovery hit revx's function budget
    else:
        out["status"] = "complete"
    return out


_STUB = re.compile(r"/\* lean size=0x[0-9a-f]+ insts=\d+ \*/")


def _decompile_text(r):
    doc = _json(r)
    p = _payload(doc, "decompile_function")
    if not p:
        return None, {}
    unit = p.get("pseudocode") or {}
    text = unit.get("text")
    meta = {"function_name": p.get("function_name"),
            "address": _hex(p["address"]) if p.get("address") is not None else None,
            "strategy_used": p.get("strategy_used"), "cache_hit": p.get("cache_hit")}
    if text and _STUB.search(text) and text.count("\n") <= 1:
        # lean-mode placeholder `void sub_x() { /* lean size=.. insts=.. */ }`: no pseudocode
        meta["stub"] = text.strip()[:200]
        return None, meta
    return (text if text and text.strip() else None), meta


def _decompile_proc(binary, addr, ws):
    return _revx(ws, "decompile", _hex(addr))


def first_answer(binary, addr):
    """Fresh workspace: init + analyze + `decompile ADDR` (3 processes), REPEAT times.
    revx has no per-function path that skips the whole-binary analysis."""
    runs, text, meta = [], None, {}
    root = PEER / "out" / "first" / MODE
    for _ in range(REPEAT):
        ws = root / Path(binary).name
        i, a = _fresh_analysis(binary, ws)
        if a is None or a["exit"] != 0:
            runs.append(_sum_runs([i] + ([a] if a else [])))
            continue
        d = _decompile_proc(binary, addr, ws)
        runs.append(_sum_runs([i, a, d]))
        t, m = _decompile_text(d)
        if t and text is None:
            text, meta = t, m
    shutil.rmtree(root, ignore_errors=True)
    out = _median_runs(runs, text=text, processes=3, **meta)
    if not text:
        out["error"] = _error(runs[-1])
    return out


def _proc_cpu_tree(root_pid):
    """utime+stime (seconds) of root_pid and its descendants, read from the host /proc."""
    tck = os.sysconf("SC_CLK_TCK")
    kids, stats = {}, {}
    for p in os.listdir("/proc"):
        if not p.isdigit():
            continue
        try:
            raw = Path(f"/proc/{p}/stat").read_text()
        except OSError:
            continue
        rest = raw[raw.rfind(")") + 2:].split()
        kids.setdefault(int(rest[1]), []).append(int(p))
        stats[int(p)] = (int(rest[11]) + int(rest[12])) / tck
    total, todo = 0.0, [root_pid]
    while todo:
        p = todo.pop()
        total += stats.get(p, 0.0)
        todo.extend(kids.get(p, []))
    return total


def mcp_argv(binary):
    """The sandboxed command line of revx's stdio MCP server on `binary`'s persisted
    workspace."""
    ws = _ws_dir(binary)
    return ["taskset", "-c", CPU, *sandbox([CLI, "mcp", "serve", "-C", _inner(ws)],
                                           cwd=_inner(ws))]


class McpSession:
    """`revx-engine mcp serve -C <ws>` in the offline sandbox (pinned), over stdio."""

    def __init__(self, binary):
        t0 = time.perf_counter()
        self.proc = subprocess.Popen(mcp_argv(binary), stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.next_id = 0
        self.request("initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                                    "clientInfo": {"name": "bench", "version": "0"}})
        self.ready_s = time.perf_counter() - t0
        self.proc.stdin.write(b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
        self.proc.stdin.flush()

    def request(self, method, params):
        self.next_id += 1
        msg = {"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params}
        self.proc.stdin.write((json.dumps(msg) + "\n").encode())
        self.proc.stdin.flush()
        while True:
            line = self.proc.stdout.readline()
            if not line:
                raise RuntimeError("revx mcp exited")
            try:
                doc = json.loads(line)
            except ValueError:
                continue
            if doc.get("id") == self.next_id:
                return doc

    def call(self, tool, **args):
        doc = self.request("tools/call", {"name": tool, "arguments": args})
        if "error" in doc:
            return None, doc["error"].get("message")
        res = doc.get("result", {})
        if res.get("isError"):
            return None, "".join(p.get("text", "") for p in res.get("content", []))[:300]
        return res.get("structuredContent"), None

    def close(self):
        try:
            self.proc.stdin.close()
            self.proc.wait(timeout=30)
        except Exception:  # noqa: BLE001
            self.proc.kill()


def live_read(binary, addr, k=None):
    """Latency of `decompile_function` on one running MCP server (persisted workspace),
    first request discarded: medians of k requests; CPU from the host /proc."""
    k = k or max(REPEAT, 5)
    _ensure_ws(binary)
    s = McpSession(binary)
    try:
        s.call("decompile_function", query=_hex(addr))
        walls, cpus, doc, err = [], [], None, None
        for _ in range(k):
            c0 = _proc_cpu_tree(s.proc.pid)
            t0 = time.perf_counter()
            doc, err = s.call("decompile_function", query=_hex(addr))
            walls.append(time.perf_counter() - t0)
            cpus.append(_proc_cpu_tree(s.proc.pid) - c0)
        p = _payload(doc, "decompile_function") or {}
        text = (p.get("pseudocode") or {}).get("text")
        return {"wall": _med(walls), "cpu": _med(cpus), "requests": k,
                "server_ready_s": s.ready_s, "text_ok": bool(text), "error": err,
                "via": "revx-engine mcp serve decompile_function"}
    finally:
        s.close()


def warm_read(binary, addr, with_live=True):
    """A fresh `decompile ADDR` process on the persisted workspace (REPEAT times)."""
    ws = _ensure_ws(binary)
    runs = [_decompile_proc(binary, addr, ws) for _ in range(REPEAT)]
    text, meta = None, {}
    for r in runs:
        t, m = _decompile_text(r)
        if t:
            text, meta = t, m
            break
    out = _median_runs(runs, text=text, processes=1, persisted=True,
                       warm_cache_used=True, **meta)
    if not text:
        out["error"] = _error(runs[-1])
    if with_live:
        try:
            out["live"] = live_read(binary, addr)
        except Exception as e:  # noqa: BLE001
            out["live"] = {"error": str(e)[:300]}
    return out


def _list(binary, ws=None):
    ws = ws or _ensure_ws(binary)
    r = _revx(ws, "funcs", "--limit", str(LIST_LIMIT))
    p = _payload(_json(r), "function_search")
    if p is None:
        return None
    return [(hex(int(f["address"])), f.get("name", ""), int(f.get("size") or 0))
            for f in p.get("functions", [])], r


def list_functions(binary):
    """Every function `funcs --limit 10000000` prints (persisted workspace)."""
    res = _list(binary)
    if not res:
        return []
    rows, _r = res
    return sorted(((a, n) for a, n, _s in rows), key=lambda row: int(row[0], 16))


def decompile(binary, addr):
    """Pseudocode text of `decompile ADDR` on the persisted workspace; None on failure."""
    t, _m = _decompile_text(_decompile_proc(binary, addr, _ensure_ws(binary)))
    return t


# ------------------------------------------------------------------ agent tasks

def _profile(binary, query):
    r = _revx(_ensure_ws(binary), "func", query)
    return r, _payload(_json(r), "function_profile")


def _name_matches(sym, name):
    bare = name.lstrip("_")
    s = sym.split("@", 1)[0]
    return sym == name or s == name or s.lstrip("_") == bare


def find_by_name(binary, name):
    """One `func NAME`: revx resolves an exact name first, then a substring; only an exact
    match (leading underscores and `@...` ignored) is accepted."""
    r, p = _profile(binary, name)
    _cost([r])
    fn = (p or {}).get("function") or {}
    if not fn or not _name_matches(fn.get("name", ""), name):
        return None, 1
    return [_hex(int(fn["address"]))], 1


def _xrefs(binary, addr):
    r = _revx(_ensure_ws(binary), "xrefs", _hex(addr))
    p = _payload(_json(r), "xrefs_query") or {}
    return r, p.get("references", [])


def _containing(ranges, a):
    lo, hi, best = 0, len(ranges) - 1, None
    while lo <= hi:
        mid = (lo + hi) // 2
        if ranges[mid][0] <= a:
            best = mid
            lo = mid + 1
        else:
            hi = mid - 1
    if best is None:
        return None
    s, e = ranges[best]
    return s if s <= a < max(e, s + 1) else None


def find_by_string(binary, text, max_strings=32):
    """`search text TEXT` (strings table, LIKE), one `xrefs STRADDR` per matching string
    (at most max_strings), then `funcs` to map reference sources to containing entries."""
    ws = _ensure_ws(binary)
    r = _revx(ws, "search", "text", text, "--limit", "100000")
    runs = [r]
    p = _payload(_json(r), "string_search")
    if p is None:
        _cost(runs)
        return None, 1
    strs = [int(m["address"]) for m in p.get("matches", [])
            if m.get("address") is not None and text in m.get("value", "")]
    sources = set()
    for a in strs[:max_strings]:
        xr, rows = _xrefs(binary, a)
        runs.append(xr)
        sources.update(int(x["from"]) for x in rows if int(x["to"]) == a)
    if not sources:
        _cost(runs, strings_matched=len(strs))
        return None, len(runs)
    res = _list(binary, ws)
    if res:
        runs.append(res[1])
    ranges = sorted((int(a, 16), int(a, 16) + s) for a, _n, s in (res[0] if res else []))
    found, unattributed = set(), set()
    for s in sources:
        e = _containing(ranges, s)
        (found.add(hex(e)) if e is not None else unattributed.add(hex(s)))
    _cost(runs, strings_matched=len(strs), strings_queried=min(len(strs), max_strings),
          unattributed_sources=_by_addr(unattributed)[:50])
    return (_by_addr(found) or None), len(runs)


def find_by_address(binary, addr):
    """One `func ADDR`: the function starting at ADDR, else the one whose extent holds it."""
    r, p = _profile(binary, _hex(addr))
    _cost([r])
    fn = (p or {}).get("function") or {}
    if not fn:
        return None, 1
    start = int(fn["address"])
    return {"address": hex(start), "start": hex(start),
            "end": hex(start + int(fn.get("size") or 0)), "name": fn.get("name")}, 1


def xrefs_to(binary, addr):
    """One `xrefs ADDR`: distinct sources of rows whose target is ADDR, every kind."""
    a = int(_hex(addr), 16)
    r, rows = _xrefs(binary, a)
    kinds = {}
    srcs = []
    for x in rows:
        if int(x["to"]) == a:
            srcs.append(hex(int(x["from"])))
            k = str(x.get("kind"))
            kinds[k] = kinds.get(k, 0) + 1
    _cost([r], by_kind=kinds)
    if r["exit"] != 0:
        return None, 1
    return (_by_addr(srcs) or None), 1


def callers(binary, addr):
    """One `func ADDR`: callers[].caller_address (call edges into the function's extent)."""
    r, p = _profile(binary, _hex(addr))
    _cost([r])
    if p is None:
        return None, 1
    fn = p.get("function") or {}
    found = {hex(int(e["caller_address"])) for e in p.get("callers", [])}
    _last_cost["resolved_function"] = hex(int(fn["address"])) if fn else None
    return (_by_addr(found) or None), 1
