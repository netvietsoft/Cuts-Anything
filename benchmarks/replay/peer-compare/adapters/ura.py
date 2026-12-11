"""Adapter for URA (https://github.com/entrenchedosx/URA): the `ura-cli` CLI and the
`ura-mcp` stdio MCP server.

Interface: see README.md in this directory. Standard library only; run inside WSL/Linux
as root (the peer directories are under /root).

Build (commit 9d2b83e, workspace version 0.1.0, MIT): `cargo fetch` in the network
sandbox, then `cargo build --release --offline -p ura-cli -p ura-mcp` in the offline
sandbox (Rust 1.100.0, default features; /etc/alternatives bound read-only so `cc`
resolves for rusqlite's bundled SQLite; CARGO_TARGET_DIR under /out). The workspace's
default member is the egui GUI and src-tauri needs webkit2gtk + npm, so neither is built.
Binaries: PEER/bin/ura-cli and PEER/bin/ura-mcp.

What URA offers headlessly:
- x86/x64 only (iced-x86). PE, ELF and Mach-O are parsed with `object`; for AArch64 files
  `info` warns "architecture arm64 is parsed but not yet disassembled by URA", yet
  `analyze` still runs its x86 decoder over the bytes and reports garbage functions
  (macho-arm64-gofmt: 3130). The adapter therefore gates non-x86 files as `unsupported`
  from `info` before analysing.
- No decompiler, IR or pseudocode: `first_answer`/`warm_read`/`decompile` return
  `text: None`. They still time the closest per-function answer URA has, one `cfg
  --function ADDR --json` process (whole-binary analysis + the function's CFG), and attach
  the function's disassembly (`disasm`, untimed) as `disassembly`.
- No analysis persistence. Every CLI process re-runs the whole analysis; `.ura` SQLite
  projects keep only names, comments and manual function starts and are created only by the
  MCP write tools. So `disk` is 0 and `warm_read` equals `first_answer` (`persisted:
  False`). `live` adds per-request latency on one `ura-mcp` server whose handle already
  holds the analysis (`ura_get_cfg`), which is the in-memory cache MCP clients get.
- Analysis limits: URA caps instructions, functions and blocks (defaults 200000 / 8192 /
  150000). `URA_LIMITS=max` (adapter default) passes the documented maxima
  (2000000 / 50000 / 500000); `URA_LIMITS=default` uses URA's own defaults. `analyse`
  reports `truncated` and is `partial` when a limit stopped discovery.
- Function discovery does not use PE .pdata/exception data: notepad.exe yields 200
  functions (entry-reachable call targets). Stripped ELFs have only `sub_<hex>` names.

Agent tasks, CLI mode (default, `URA_TASK_MODE=cli`): one fresh process per call, each
re-analysing the image.
- find_by_name: `functions --query NAME --limit 1000 --json` (case-insensitive substring
  over name/symbol/address; exact name or symbol kept, leading `_` ignored). 1 process
  (more only if >1000 substring matches need paging).
- find_by_string: `strings --json --limit 2000` pages (no text filter in URA: ceil(total /
  2000) processes), then one `xrefs --address S --kind data` per mapped string containing
  TEXT (N processes). Answer: the `fromFunction` entries.
- find_by_address: `cfg --function ADDR --max-cfg-blocks 1 --json` (URA resolves the
  containing function, exact extents). 1 process.
- xrefs_to: `xrefs --address A --limit 2000 --json`, every kind. 1 process.
- callers: `xrefs --address A --kind call --limit 2000 --json`, `fromFunction` of each row.
  1 process.
`URA_TASK_MODE=mcp` answers the same questions through one `ura-mcp` session instead;
`calls_needed` then counts tool calls after `ura_open_binary` + `ura_analyze` (setup, stated
in `last_cost()['setup_calls']`). The MCP string search has no text filter either.

Every peer process runs inside the offline bubblewrap sandbox below and, when timed,
under taskset with /usr/bin/time INSIDE bwrap (outside it the PID namespace hides the
tool's rusage; see README.md).
"""
import json
import os
import shutil
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

NAME = "ura"
VERSION = "9d2b83ef2badca211ea37969c7e06adeb539d3ae"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
PEER = PEER_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "11")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
LIMITS = os.environ.get("URA_LIMITS", "max")
TASK_MODE = os.environ.get("URA_TASK_MODE", "cli")
GNU_TIME = "/usr/bin/time"

CLI = "/tool/ura-cli"
MCP = "/tool/ura-mcp"
TIME_FILE = ".gnu-time"
PAGE_FUNCS = 1000   # ura-cli functions --limit maximum
PAGE_STRINGS = 2000  # ura-cli strings --limit maximum
PAGE_XREFS = 2000   # ura-cli xrefs --limit maximum

_last_cost = {}


def last_cost():
    return dict(_last_cost)


def _limit_args():
    if LIMITS == "max":
        return ["--max-instructions", "2000000", "--max-functions", "50000",
                "--max-blocks", "500000"]
    return []


# ------------------------------------------------------------------ sandbox

def sandbox(argv, work="/tmp"):
    """Offline bwrap: no network, read-only /usr, corpus at /corpus, PEER/bin at /tool,
    only PEER/out writable (at /out). HOME and cwd are `work`."""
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


def mcp_argv(work="/tmp"):
    """Sandboxed command line of URA's stdio MCP server (read-only tools; corpus allowed)."""
    return sandbox([MCP, "--allow", "/corpus", "--log", "warn"], work=work)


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
            if n == TIME_FILE:
                continue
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


def run_measured(argv, timeout=None):
    """One sandboxed process: `taskset -c CPU bwrap ... /usr/bin/time -o ... <argv>`.
    cwd/HOME is a fresh dir under PEER/out/work, removed afterwards; `disk` is the bytes
    the process left there."""
    work = _fresh_work()
    inner = "/out/work/" + work.name
    cmd = ["taskset", "-c", CPU,
           *sandbox([GNU_TIME, "-q", "-f", "%e %U %S %M", "-o", f"{inner}/{TIME_FILE}", *argv],
                    work=inner)]
    start = time.perf_counter()
    timed_out = False
    try:
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=timeout or TIMEOUT)
        out, err, code = proc.stdout, proc.stderr, proc.returncode
    except subprocess.TimeoutExpired as e:
        out, err, code, timed_out = e.stdout or b"", e.stderr or b"", None, True
    wall = time.perf_counter() - start
    figures = _gnu_time(work / TIME_FILE)
    res = {"wall_outer": wall, "exit": code, "timed_out": timed_out,
           "stdout": out.decode("utf-8", "replace"), "stderr": err.decode("utf-8", "replace")}
    res.update(figures or {"wall": wall, "cpu": None, "rss": None})
    res["disk"] = _tree_bytes(work)
    shutil.rmtree(work, ignore_errors=True)
    return res


def _json(r):
    text = r["stdout"].strip()
    try:
        return json.loads(text) if text else None
    except ValueError:
        return None


def _error(r):
    if r["timed_out"]:
        return "timeout"
    doc = _json(r)
    if isinstance(doc, dict) and isinstance(doc.get("error"), dict):
        e = doc["error"]
        return f"{e.get('code')}: {e.get('message')}"[:300]
    tail = [ln for ln in (r["stderr"].strip() or r["stdout"].strip()).splitlines()
            if ln.strip()]
    return ((tail or [f"exit {r['exit']}"])[-1])[:300]


def _ok(r):
    doc = _json(r)
    if r["exit"] != 0 or not isinstance(doc, dict) or "error" in doc:
        return None
    return doc


def _med(vals):
    vals = [v for v in vals if v is not None]
    return statistics.median(vals) if vals else None


def _median_runs(rs, **extra):
    runs = rs
    ok = [r for r in runs if r["exit"] == 0]
    pick = ok or runs
    out = {"wall": _med(r["wall"] for r in pick), "cpu": _med(r["cpu"] for r in pick),
           "rss": _med(r["rss"] for r in pick),
           "samples": [{k: r.get(k) for k in ("wall", "cpu", "rss", "exit", "timed_out")}
                       for r in runs]}
    out.update(extra)
    return out


def _cost(runs, **extra):
    _last_cost.clear()
    _last_cost.update(wall=sum(r["wall"] for r in runs),
                      cpu=sum(r["cpu"] or 0.0 for r in runs),
                      rss=max((r["rss"] or 0) for r in runs), processes=len(runs),
                      mode="cli", **extra)
    bad = [r for r in runs if r["exit"] != 0]
    if bad:
        _last_cost["error"] = _error(bad[-1])


def _ura(cmd, binary, *args, analysis=True, **kw):
    argv = [CLI, "--allow", "/corpus", cmd, corpus_path(binary), "--json", *args]
    if analysis:
        argv += _limit_args()
    return run_measured(argv, **kw)


def _hex(v):
    return hex(v) if isinstance(v, int) else hex(int(str(v), 16))


def _by_addr(addrs):
    return sorted(set(addrs), key=lambda a: int(a, 16))


# ------------------------------------------------------------------ MCP client

class McpSession:
    """One sandboxed `ura-mcp` process on stdio (newline-delimited JSON-RPC), pinned to
    CPU, with /usr/bin/time inside bwrap. `close()` returns its wall/CPU/RSS."""

    def __init__(self):
        self.work = _fresh_work()
        inner = "/out/work/" + self.work.name
        cmd = ["taskset", "-c", CPU,
               *sandbox([GNU_TIME, "-q", "-f", "%e %U %S %M", "-o", f"{inner}/{TIME_FILE}",
                         MCP, "--allow", "/corpus", "--log", "warn"], work=inner)]
        self.proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL)
        self.next_id = 0
        self.calls = 0
        self.timings = []
        self._rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                 "clientInfo": {"name": "bench", "version": "0"}})
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})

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
                raise RuntimeError("ura-mcp closed stdout")
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if msg.get("id") == rid:
                if "error" in msg:
                    raise RuntimeError(f"ura-mcp {method}: {msg['error']}")
                return msg.get("result")

    def call(self, tool, **args):
        """tools/call; returns (structuredContent, wall seconds). Error results come back
        as {'error': {...}} documents."""
        start = time.perf_counter()
        res = self._rpc("tools/call", {"name": tool, "arguments": args})
        wall = time.perf_counter() - start
        self.calls += 1
        self.timings.append((tool, wall))
        doc = (res or {}).get("structuredContent")
        if doc is None:
            for c in (res or {}).get("content", []):
                if c.get("type") == "text":
                    try:
                        doc = json.loads(c["text"])
                    except ValueError:
                        doc = {"error": {"message": c["text"]}}
        if (res or {}).get("isError") and isinstance(doc, dict) and "error" not in doc:
            doc = {"error": doc}
        return doc, wall

    def open_analyse(self, binary):
        doc, _ = self.call("ura_open_binary", binary=corpus_path(binary))
        if not doc or "error" in doc:
            raise RuntimeError(f"ura_open_binary: {doc}")
        handle = doc["handle"]
        kw = {}
        if LIMITS == "max":
            kw = {"max_instructions": 2000000, "max_functions": 50000, "max_blocks": 500000}
        adoc, _ = self.call("ura_analyze", handle=handle, **kw)
        if not adoc or "error" in adoc:
            raise RuntimeError(f"ura_analyze: {adoc}")
        return handle, adoc

    def close(self):
        try:
            self.proc.stdin.close()
            self.proc.wait(timeout=60)
        except Exception:
            self.proc.kill()
            self.proc.wait()
        figures = _gnu_time(self.work / TIME_FILE)
        shutil.rmtree(self.work, ignore_errors=True)
        return figures


# ------------------------------------------------------------------ interface

_arch = {}


def _x86(binary):
    """(is_x86, info document or None, error). One untimed `info` process, cached."""
    if binary not in _arch:
        r = _ura("info", binary, analysis=False)
        doc = _ok(r)
        if doc is None:
            _arch[binary] = (False, None, _error(r))
        else:
            arch = (doc.get("info") or {}).get("architecture", "")
            _arch[binary] = (arch in ("x86", "x86-64"), doc, None)
    return _arch[binary]


def _unsupported_detail(binary):
    ok, doc, err = _x86(binary)
    if doc is None:
        return err
    info = doc["info"]
    warn = "; ".join(info.get("warnings") or [])
    return f"{info.get('format')} {info.get('architecture')}: {warn or 'not x86/x64'}"


def supports(binary):
    """`info` (format/architecture), then one `analyze`. Non-x86 files are `unsupported`;
    `failed` if parsing fails; `partial` when analysis hit a limit; otherwise `supported`
    (no pseudocode at all: URA has no decompiler)."""
    ok, doc, err = _x86(binary)
    if doc is None:
        return {"status": "failed", "detail": err}
    if not ok:
        return {"status": "unsupported", "detail": _unsupported_detail(binary)}
    r = _ura("analyze", binary)
    a = _ok(r)
    if a is None:
        return {"status": "failed", "detail": _error(r)}
    rep = a["report"]
    n = rep.get("functionCount", 0)
    if not n:
        return {"status": "failed", "functions": 0, "detail": "no functions discovered"}
    st = "partial" if rep.get("truncated") or rep.get("cancelled") else "supported"
    return {"status": st, "functions": n,
            "detail": f"{doc['info']['format']} {doc['info']['architecture']}: functions={n} "
                      f"blocks={rep.get('blockCount')} xrefs={rep.get('xrefCount')}; "
                      "no decompiler (disassembly/CFG/xrefs only)"}


def analyse(binary):
    """Whole-binary analysis from nothing: `ura-cli analyze --json` (function discovery,
    basic blocks, call/jump/data xrefs), REPEAT fresh processes, medians. Nothing is
    persisted (`disk` 0) and no pseudocode exists (`decompiled: False`)."""
    ok, doc, err = _x86(binary)
    if not ok:
        st = "failed"
        return {"wall": None, "cpu": None, "rss": None, "functions": 0, "disk": 0,
                "status": st, "unsupported": doc is not None, "runs": 0,
                "error": _unsupported_detail(binary) if doc else err}
    runs = [_ura("analyze", binary) for _ in range(REPEAT)]
    last = next((r for r in reversed(runs) if _ok(r)), runs[-1])
    a = _ok(last)
    if a is None:
        out = _median_runs(runs, functions=0, disk=0, status="failed", runs=len(runs),
                           persisted=False)
        out["error"] = _error(last)
        return out
    rep = a["report"]
    status = "partial" if rep.get("truncated") or rep.get("cancelled") else "complete"
    return _median_runs(runs, functions=rep.get("functionCount"), disk=0, persisted=False,
                        decompiled=False, status=status, runs=len(runs), limits=LIMITS,
                        options=a.get("options"), instructions=rep.get("instructionCount"),
                        blocks=rep.get("blockCount"), xrefs=rep.get("xrefCount"),
                        data_xrefs=rep.get("dataXrefCount"), truncated=rep.get("truncated"),
                        engine_ms=rep.get("elapsedMs"),
                        diagnostics_dropped=rep.get("diagnosticsDropped"))


def _disassembly(binary, entry, count):
    r = _ura("disasm", binary, "--address", entry, "--count", str(max(1, min(count, 2000))),
             analysis=False)
    d = _ok(r)
    if d is None:
        return None
    rows = d.get("instructions") or []
    lines = []
    for ins in rows:
        if isinstance(ins, dict):
            lines.append(f"{ins.get('address')}  {ins.get('text') or ins.get('mnemonic') or ''}")
    return "\n".join(lines) or None


def first_answer(binary, addr):
    """URA has no decompiler, so `text` is None. Timed: one `cfg --function ADDR --json`
    process from nothing (whole-binary analysis, then the function's blocks), REPEAT runs.
    `disassembly` is the function's linear disassembly (untimed `disasm`)."""
    ok, doc, err = _x86(binary)
    if not ok:
        return {"wall": None, "cpu": None, "rss": None, "text": None,
                "error": _unsupported_detail(binary) if doc else err}
    runs = [_ura("cfg", binary, "--function", _hex(addr)) for _ in range(REPEAT)]
    c = next((_ok(r) for r in runs if _ok(r)), None)
    out = _median_runs(runs, text=None, processes=1, measured="cfg --function",
                       error="no decompiler in URA (no pseudocode)")
    if c is None:
        out["cfg_error"] = _error(runs[-1])
        return out
    f = c["function"]
    out.update(function=f.get("address"), blocks=f.get("blockCount"),
               instructions=f.get("instructionCount"),
               disassembly=_disassembly(binary, f["address"], f.get("instructionCount") or 50))
    return out


def live_read(binary, addr, k=None):
    """Per-request wall of `ura_get_cfg` on one `ura-mcp` server whose handle already holds
    the analysis (median of k requests), plus the setup cost (open + analyze)."""
    k = k or max(REPEAT, 5)
    s = McpSession()
    try:
        t0 = time.perf_counter()
        handle, _ = s.open_analyse(binary)
        setup = time.perf_counter() - t0
        walls = []
        for _ in range(k):
            d, w = s.call("ura_get_cfg", handle=handle, function=_hex(addr))
            if d and "error" not in d:
                walls.append(w)
    finally:
        fig = s.close()
    if not walls:
        return None
    return {"wall": _med(walls), "requests": k, "setup_wall": setup,
            "server": fig, "via": "ura-mcp ura_get_cfg on an analysed handle"}


def warm_read(binary, addr, with_live=True):
    """URA persists no analysis, so a warm read from a fresh process is the same
    measurement as first_answer (`persisted: False`, `warm_cache_used: False`). `live`
    is the per-request latency on a running, already-analysed MCP server."""
    out = first_answer(binary, addr)
    out.update(persisted=False, warm_cache_used=False)
    if with_live and _x86(binary)[0]:
        try:
            out["live"] = live_read(binary, addr)
        except Exception as e:  # pragma: no cover - diagnostic only
            out["live"] = {"error": str(e)[:300]}
    return out


def _functions_pages(binary, query=None):
    rows, runs, offset, total = [], [], 0, None
    while total is None or offset < total:
        args = ["--limit", str(PAGE_FUNCS), "--offset", str(offset)]
        if query is not None:
            args += ["--query", query]
        r = _ura("functions", binary, *args)
        runs.append(r)
        d = _ok(r)
        if d is None:
            return None, runs
        total = d.get("total", 0)
        got = d.get("functions") or []
        rows += got
        if not got:
            break
        offset += len(got)
    return rows, runs


def list_functions(binary):
    """Every discovered function, from `functions --json` pages of 1000 (one process each;
    each re-analyses). Empty list for unsupported files."""
    if not _x86(binary)[0]:
        return []
    rows, runs = _functions_pages(binary)
    _cost(runs)
    if rows is None:
        return []
    return sorted(((_hex(f["address"]), f.get("name")) for f in rows),
                  key=lambda row: int(row[0], 16))


def decompile(binary, addr):
    """URA has no decompiler."""
    return None


# ------------------------------------------------------------------ agent tasks

def _name_eq(f, name):
    bare = name.lstrip("_")
    for cand in (f.get("name"), f.get("symbol")):
        if cand and (cand == name or cand.lstrip("_") == bare):
            return True
    return False


def _unsupported_task():
    _last_cost.clear()
    _last_cost.update(wall=0.0, cpu=0.0, rss=0, processes=0, unsupported=True)
    return None, 0


def _mcp_task(binary, fn):
    s = McpSession()
    try:
        handle, _ = s.open_analyse(binary)
        setup = s.calls
        answer, extra = fn(s, handle)
        calls = s.calls - setup
    finally:
        fig = s.close() or {}
    _last_cost.clear()
    _last_cost.update(wall=fig.get("wall"), cpu=fig.get("cpu"), rss=fig.get("rss"),
                      processes=1, mode="mcp", setup_calls=setup, calls=calls,
                      call_walls=[w for _, w in s.timings[setup:]], **extra)
    return answer, calls


def find_by_name(binary, name):
    """`functions --query NAME` (CLI) / `ura_get_functions query` (MCP); exact name or
    symbol, leading underscores ignored. Discovered `sub_<hex>` names match too."""
    if not _x86(binary)[0]:
        return _unsupported_task()
    if TASK_MODE == "mcp":
        def fn(s, h):
            rows, off = [], 0
            while True:
                d, _ = s.call("ura_get_functions", handle=h, query=name, offset=off,
                              limit=PAGE_FUNCS)
                got = (d or {}).get("functions") or []
                rows += got
                off += len(got)
                if not got or off >= (d or {}).get("total", 0):
                    break
            return (_by_addr(_hex(f["address"]) for f in rows if _name_eq(f, name)) or None), {}
        return _mcp_task(binary, fn)
    rows, runs = _functions_pages(binary, query=name)
    _cost(runs)
    if rows is None:
        return None, len(runs)
    return (_by_addr(_hex(f["address"]) for f in rows if _name_eq(f, name)) or None), len(runs)


def _string_hits(rows, text):
    return [s for s in rows if text in (s.get("value") or "")]


def find_by_string(binary, text, max_strings=64):
    """Strings scan pages (no text filter in URA), then one data-xref query per mapped
    string containing TEXT (at most `max_strings`). Answer: the entries of the functions
    holding a data reference (`fromFunction`). References from outside any discovered
    function are counted in last_cost()['unattributed']."""
    if not _x86(binary)[0]:
        return _unsupported_task()
    if TASK_MODE == "mcp":
        def fn(s, h):
            rows, off = [], 0
            while True:
                d, _ = s.call("ura_search_strings", handle=h, offset=off, limit=PAGE_STRINGS)
                got = (d or {}).get("strings") or []
                rows += got
                off += len(got)
                if not got or not (d or {}).get("hasMore"):
                    break
            hits = [x for x in _string_hits(rows, text) if x.get("address")]
            found, unattr = set(), 0
            for x in hits[:max_strings]:
                d, _ = s.call("ura_get_xrefs", handle=h, address=x["address"], kind="data",
                              limit=PAGE_XREFS)
                for ref in (d or {}).get("xrefs") or []:
                    if ref.get("fromFunction"):
                        found.add(_hex(ref["fromFunction"]))
                    else:
                        unattr += 1
            return (_by_addr(found) or None), {"strings_matched": len(hits),
                                               "unattributed": unattr}
        return _mcp_task(binary, fn)
    runs, rows, off = [], [], 0
    scan_truncated = False
    while True:
        r = _ura("strings", binary, "--limit", str(PAGE_STRINGS), "--offset", str(off),
                 analysis=False)
        runs.append(r)
        d = _ok(r)
        if d is None:
            _cost(runs)
            return None, len(runs)
        got = d.get("strings") or []
        rows += got
        off += len(got)
        scan_truncated = scan_truncated or bool(d.get("scanTruncated"))
        if not got or not d.get("hasMore"):
            break
    hits = [x for x in _string_hits(rows, text) if x.get("address")]
    found, unattr = set(), 0
    for x in hits[:max_strings]:
        r = _ura("xrefs", binary, "--address", x["address"], "--kind", "data",
                 "--limit", str(PAGE_XREFS))
        runs.append(r)
        for ref in (_ok(r) or {}).get("xrefs") or []:
            if ref.get("fromFunction"):
                found.add(_hex(ref["fromFunction"]))
            else:
                unattr += 1
    _cost(runs, strings_total=len(rows), strings_matched=len(hits),
          strings_queried=min(len(hits), max_strings), unattributed=unattr,
          scan_truncated=scan_truncated)
    return (_by_addr(found) or None), len(runs)


def _fn_view(f):
    return {"address": _hex(f["address"]), "end": _hex(f["end"]) if f.get("end") else None,
            "name": f.get("name")}


def find_by_address(binary, addr):
    """The function containing ADDR, with URA's own extents: `cfg --function ADDR`
    (CLI) / `ura_get_function` (MCP). None when no discovered function contains it."""
    if not _x86(binary)[0]:
        return _unsupported_task()
    if TASK_MODE == "mcp":
        def fn(s, h):
            d, _ = s.call("ura_get_function", handle=h, address=_hex(addr))
            f = (d or {}).get("function")
            return (_fn_view(f) if f else None), {}
        return _mcp_task(binary, fn)
    r = _ura("cfg", binary, "--function", _hex(addr), "--max-cfg-blocks", "1")
    _cost([r])
    d = _ok(r)
    if d is None:
        if "function_not_found" in _error(r):
            _last_cost.pop("error", None)
            _last_cost["not_found"] = True
        return None, 1
    return _fn_view(d["function"]), 1


def _xrefs(s_or_none, binary, addr, kind=None):
    if s_or_none is not None:
        s, h = s_or_none
        kw = {"kind": kind} if kind else {}
        d, _ = s.call("ura_get_xrefs", handle=h, address=_hex(addr), limit=PAGE_XREFS, **kw)
        return d, None
    args = ["--address", _hex(addr), "--limit", str(PAGE_XREFS)]
    if kind:
        args += ["--kind", kind]
    r = _ura("xrefs", binary, *args)
    return _ok(r), r


def xrefs_to(binary, addr):
    """Every reference to ADDR (call, jump, conditionalJump, data): sorted `from`
    addresses. One `xrefs` process / `ura_get_xrefs` call (at most 2000 rows; `truncated`
    in last_cost)."""
    if not _x86(binary)[0]:
        return _unsupported_task()

    def answer(d):
        refs = (d or {}).get("xrefs") or []
        kinds = {}
        for x in refs:
            kinds[x.get("kind")] = kinds.get(x.get("kind"), 0) + 1
        return (_by_addr(_hex(x["from"]) for x in refs if x.get("from")) or None,
                {"by_kind": kinds, "truncated": bool((d or {}).get("truncated"))})

    if TASK_MODE == "mcp":
        return _mcp_task(binary, lambda s, h: answer(_xrefs((s, h), binary, addr)[0]))
    d, r = _xrefs(None, binary, addr)
    _cost([r])
    if d is None:
        return None, 1
    ans, extra = answer(d)
    _last_cost.update(extra)
    return ans, 1


def callers(binary, addr):
    """Entries of the functions holding a call to ADDR (`fromFunction` of `kind call`
    rows). One `xrefs --kind call` process / `ura_get_xrefs` call."""
    if not _x86(binary)[0]:
        return _unsupported_task()

    def answer(d):
        refs = (d or {}).get("xrefs") or []
        found = {_hex(x["fromFunction"]) for x in refs if x.get("fromFunction")}
        return (_by_addr(found) or None,
                {"call_sites": len(refs), "unattributed": sum(1 for x in refs
                                                             if not x.get("fromFunction")),
                 "truncated": bool((d or {}).get("truncated"))})

    if TASK_MODE == "mcp":
        return _mcp_task(binary, lambda s, h: answer(_xrefs((s, h), binary, addr, "call")[0]))
    d, r = _xrefs(None, binary, addr, "call")
    _cost([r])
    if d is None:
        return None, 1
    ans, extra = answer(d)
    _last_cost.update(extra)
    return ans, 1
