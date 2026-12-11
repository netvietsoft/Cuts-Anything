"""Adapter for AdmiralGrace (https://github.com/CryptoJones/AdmiralGrace), the `ag` CLI
and its stdio MCP server.

Interface: see README.md in this directory. Standard library only; run inside WSL/Linux
as root (the peer directories are under /root).

What AdmiralGrace offers headlessly (commit c01870f, release 0.85.27):
- One Rust binary, `ag`, built with `cargo build --release --offline -p ag-cli --bin ag`
  (CLI only; the iced/wgpu GUI member `ag-ui` is not built). Its loader and SLEIGH tier
  is kuna's (git dependency, rev 28219c9), the lifter and structurer are AdmiralGrace's.
- `ag image FILE <sub>`: `info`, `symbols`, `pseudocode TARGET`, `disasm`, `cfg`,
  `calls [TARGET]`, `data [TARGET]`, `strings`, `export DIR`, ... (`--json` on each).
  Every process loads and analyses the image again: there is no analysis cache. A
  project file (`--project`) holds the analyst's annotations only.
- The durable whole-binary artifact is `ag image FILE export DIR`: `index.json`,
  `symbols.json`, `strings.json`, `data.json`, `calls.json`, `types.h`, and per function
  `functions/<addr>.json` (cfg, calls, data, pseudocode text or the reason it has none)
  plus `functions/<addr>.asm`. `analyse` is that export (single-threaded as measured).
- `ag mcp FILE`: a stdio MCP server (58 tools) over one opened image: `list_functions`,
  `search`, `decompile`, `callers`, `cross_references`, `strings`, ... The image is
  analysed when the server opens it; answers after that take milliseconds (the first
  `cross_references` / `strings` call reads every function, seconds on tar).
- Pseudocode is refused for many functions ("not lifted yet: <reason>", exit 1); those
  give `text: None` with the reason in `error`. `analyse` reports `decompiled` (lifted)
  next to `functions` (exported).

Agent tasks (AG_TASK_MODE):
- `cli` (default): one fresh process per call, from the file only.
  name: `symbols --filter '^_?NAME$' --json` (1).
  string: `strings --filter RE --json` (ASCII), plus `strings --utf16` when no ASCII
  literal matches (1 or 2). The tool attributes users to ASCII literals only on the
  files checked (notepad: 0 of 157 UTF-16 literals have users).
  address: `symbols --json`, containing entry by `address <= a < end` (1); entries with
  no `end` (PLT/import stubs) count as 1 byte.
  xrefs: `calls --json` (whole call graph; 1), call/jump sites whose target is ADDR.
  Data references carry no site in any CLI reply except per-function export files, so
  a data address falls back to `data ADDR --json` users (function entries; 2 processes,
  flagged approximate).
  callers: `calls ADDR --json` (1), the `callers` list.
- `mcp`: one `ag mcp FILE` server per binary, started before the task (setup, not
  counted); `calls_needed` counts tools/call requests: `search`/`list_functions filter`
  (name), `strings filter` (string), `list_functions limit 5000` (address, by `end`),
  `cross_references` (xrefs: caller function entries or data users, function level,
  approximate), `callers`.

Corpus survey (2026-11-20, one `export` each on CPU 11, which three other pinned
processes shared, so wall is about 4x CPU; timeout 1200 s wall):
  file                          listed  exported  lifted  export CPU s / RSS
  pe-x64-notepad.exe               739     424      223      3.9 /  95 MiB  complete
  elf-x64-tar                      820     820      377      6.9 / 117 MiB  complete
  pe-x64-ntdll.dll                4337    4336     1240    158.0 / 737 MiB  complete
  macho-arm64-gofmt               3390    3322      378     47.3 / 397 MiB  complete
  elf-a64-gofmt                      1       1        0      3.7 / 369 MiB  partial (stripped Go: no pclntab, 1 function)
  elf-x64-python3.12             11917    3839     1240    timeout, partial export
  macho-arm64-BootabilityBrain   16812     352       91    timeout, partial export
  pe-x64-shell32.dll             24593       0        0    timeout, nothing written
`listed` is `symbols` (includes import/IAT slots); every file loads. AArch64
pseudocode is produced (gofmt Mach-O: 378 lifted), at a lower rate than x86-64.

Every peer process runs inside the offline bubblewrap sandbox below and, when timed,
under taskset with /usr/bin/time INSIDE bwrap (outside it the PID namespace hides the
tool's rusage; see README.md).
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

NAME = "admiralgrace"
VERSION = "c01870f825fbc0ac807a70f90c53153f71d81503"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
PEER = PEER_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "11")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
ANALYSE_BUDGET = float(os.environ.get("SWEEP_BUDGET_S", "900"))
# decompile(): "export" (the persisted export when it holds the function, else a fresh
# process) or "process" (always a fresh `pseudocode` process).
DECOMPILE_SOURCE = os.environ.get("AG_DECOMPILE_SOURCE", "export")
TASK_MODE = os.environ.get("AG_TASK_MODE", "cli")
LIVE_REPEAT = int(os.environ.get("AG_LIVE_REPEAT", "10"))
GNU_TIME = "/usr/bin/time"

CLI = "/tool/ag"
TIME_FILE = ".gnu-time"

_last_cost = {}


def last_cost():
    return dict(_last_cost)


# ------------------------------------------------------------------ sandbox

def sandbox(argv, work="/tmp"):
    """Offline bwrap: no network, read-only /usr, corpus at /corpus, PEER/bin at /tool,
    only PEER/out writable (at /out). HOME and cwd are `work` (a per-call dir under /out),
    so no plugin manifest (~/.config/ag/plugins) is ever found; AG_PLUGINS is unset."""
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
        "--setenv", "HOME", work,
        "--setenv", "XDG_CONFIG_HOME", work + "/.config",
        "--setenv", "XDG_CACHE_HOME", work + "/.cache",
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


def run_measured(argv, timeout=None, keep=False):
    """One sandboxed process: `taskset -c CPU bwrap ... /usr/bin/time -o ... <argv>`.
    cwd/HOME is a fresh dir under PEER/out/work, removed afterwards unless `keep`."""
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
    if keep:
        res["work"] = work
    else:
        res["disk"] = _tree_bytes(work)
        shutil.rmtree(work, ignore_errors=True)
    return res


def _error(r):
    if r["timed_out"]:
        return "timeout"
    tail = [ln for ln in (r["stderr"].strip() or r["stdout"].strip()).splitlines()
            if ln.strip()]
    errs = [ln for ln in tail if "error" in ln.lower() or "not lifted" in ln]
    return ((errs or tail or [f"exit {r['exit']}"])[-1])[:300]


def _med(vals):
    vals = [v for v in vals if v is not None]
    return statistics.median(vals) if vals else None


def _median_runs(runs, **extra):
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
                      rss=max((r["rss"] or 0) for r in runs), processes=len(runs), **extra)
    bad = [r for r in runs if r["exit"] != 0]
    if bad:
        _last_cost["error"] = _error(bad[-1])


def _json(r):
    if r["exit"] != 0:
        return None
    try:
        return json.loads(r["stdout"])
    except ValueError:
        return None


def _ag_image(binary, *args, **kw):
    return run_measured([CLI, "image", corpus_path(binary), *args], **kw)


def _hex(v):
    return hex(v) if isinstance(v, int) else hex(int(str(v), 16))


def _by_addr(addrs):
    return sorted(set(addrs), key=lambda a: int(a, 16))


def _faddr(f):
    return _hex(f.get("address_hex") or f.get("address"))


# ------------------------------------------------------------------ export

def export_dir(binary):
    """Host path of the persisted export of `binary` (left by analyse())."""
    return PEER / "out" / "proj" / Path(binary).name


def _export_fn_path(binary, addr):
    return export_dir(binary) / "functions" / f"{_hex(addr)}.json"


def _pseudo_from_doc(doc):
    ps = (doc or {}).get("pseudocode") or {}
    if ps.get("lifted") and ps.get("text"):
        return ps["text"].strip("\n"), None
    return None, ps.get("reason") or "no pseudocode"


def _export_text(binary, addr):
    p = _export_fn_path(binary, addr)
    if not p.is_file():
        return None, ("no export" if not export_dir(binary).is_dir() else "function not in export")
    try:
        return _pseudo_from_doc(json.loads(p.read_text()))
    except ValueError as e:
        return None, f"bad export json: {e}"


def _export_stats(dest):
    n = lifted = 0
    reasons = {}
    for p in (dest / "functions").glob("*.json"):
        try:
            ps = json.loads(p.read_text()).get("pseudocode") or {}
        except (ValueError, OSError):
            continue
        n += 1
        if ps.get("lifted"):
            lifted += 1
        else:
            key = re.sub(r"0x[0-9a-f]+", "ADDR", str(ps.get("reason") or "?"))[:60]
            reasons[key] = reasons.get(key, 0) + 1
    top = sorted(reasons.items(), key=lambda kv: -kv[1])[:10]
    return n, lifted, top


# ------------------------------------------------------------------ interface

def supports(binary):
    """`ag image FILE symbols --json` (load + discovery). A file that loads with
    functions is `supported`; pseudocode coverage is reported by analyse()."""
    r = _ag_image(binary, "symbols", "--json")
    doc = _json(r)
    if doc is None:
        detail = _error(r)
        low = detail.lower()
        st = "unsupported" if any(k in low for k in ("unsupported", "not a", "unrecognized",
                                                     "unknown format", "no loader")) else "failed"
        return {"status": st, "detail": detail}
    n = len(doc.get("functions", []))
    info = _json(_ag_image(binary, "info", "--json")) or {}
    return {"status": "supported" if n else "failed", "functions": n,
            "language": info.get("language"), "entry": info.get("entry_hex"),
            "wall": r["wall"], "cpu": r["cpu"], "rss": r["rss"],
            "detail": f"functions={n} language={info.get('language')}"}


def _export_once(binary):
    r = _ag_image(binary, "export", "proj", timeout=ANALYSE_BUDGET, keep=True)
    work = r.pop("work")
    dest = export_dir(binary)
    shutil.rmtree(dest, ignore_errors=True)
    dest.parent.mkdir(parents=True, exist_ok=True)
    src = work / "proj"
    if src.is_dir():
        shutil.move(str(src), str(dest))
    shutil.rmtree(work, ignore_errors=True)
    r["disk"] = _tree_bytes(dest) if dest.is_dir() else 0
    try:
        idx = json.loads((dest / "index.json").read_text())
        r["indexed"] = len(idx.get("functions", []))
    except (OSError, ValueError):
        r["indexed"] = 0
    return r


def analyse(binary):
    """Whole-binary analysis persisted to disk: `ag image FILE export DIR` from an empty
    dir, REPEAT times (medians). The export holds every discovered function's cfg,
    calls, data refs and pseudocode (or the refusal reason). `functions` = functions in
    index.json; `decompiled` = those with pseudocode (`lifted`); `disk` = export bytes.
    The last run's export stays in PEER/out/proj/<binary>."""
    runs = [_export_once(binary) for _ in range(REPEAT)]
    last = runs[-1]
    dest = export_dir(binary)
    n, lifted, reasons = _export_stats(dest) if dest.is_dir() else (0, 0, [])
    if not last["indexed"]:
        status = "failed"
    elif last["timed_out"] or last["exit"] != 0:
        status = "partial"
    else:
        status = "complete"
    ok = [r for r in runs if r["exit"] == 0 and not r["timed_out"]]
    out = _median_runs(ok or runs, functions=last["indexed"], exported_files=n,
                       decompiled=lifted, not_lifted=n - lifted, not_lifted_reasons=reasons,
                       disk=last["disk"], status=status, persisted=True,
                       budget_s=ANALYSE_BUDGET, export=str(dest), mode="image export")
    if status != "complete":
        out["error"] = _error(last)
    return out


def _pseudo_proc(binary, addr):
    return _ag_image(binary, "pseudocode", _hex(addr))


def _pseudo_text(r):
    if r["exit"] != 0:
        return None
    text = r["stdout"].strip("\n")
    if not text or "not lifted yet" in text.splitlines()[0]:
        return None
    return text


def first_answer(binary, addr):
    """One `ag image FILE pseudocode ADDR` process (nothing cached; every process loads
    and analyses the image). A refused function gives text None and the reason."""
    runs = [_pseudo_proc(binary, addr) for _ in range(REPEAT)]
    text = next((_pseudo_text(r) for r in runs if _pseudo_text(r)), None)
    out = _median_runs(runs, text=text, processes=1)
    if not text:
        out["error"] = (runs[-1]["stdout"].strip().splitlines() or [_error(runs[-1])])[0][:300]
    return out


def _read_export_measured(binary, addr):
    """One sandboxed `cat` of functions/<addr>.json (what an agent reading the export
    does); the pseudocode text is pulled out adapter-side. Not an ag process."""
    if not _export_fn_path(binary, addr).is_file():
        return None
    rel = f"/out/proj/{Path(binary).name}/functions/{_hex(addr)}.json"
    r = run_measured(["/bin/cat", rel])
    try:
        r["text"], r["reason"] = _pseudo_from_doc(json.loads(r["stdout"]))
    except ValueError:
        r["text"], r["reason"] = None, "unreadable"
    return r


def warm_read(binary, addr):
    """ag has no analysis cache. Main figures: a fresh `pseudocode` process (as
    first_answer; `via: ag process`). `live` is the median
    latency of LIVE_REPEAT `decompile` requests on one running `ag mcp` server, with
    `live_open_s` the time to the initialize reply (image open + analysis)."""
    # A warm read is a process of the tool itself (the rule for every tool): ag has no
    # analysis cache and no command that reads its export, so the main figures are the
    # fresh `pseudocode` process. The sandboxed `cat` of the export file is recorded as
    # `export_file_read` and never ranks (peer-compare-1 ranked it).
    out = first_answer(binary, addr)
    out.update(persisted=False, warm_cache_used=False, tool_process=True, via="ag process",
               live=mcp_live_read(binary, addr),
               note="ag keeps no analysis cache and has no reader for its export: a fresh process")
    runs = []
    for _ in range(REPEAT):
        r = _read_export_measured(binary, addr)
        if r is None:
            break
        runs.append(r)
    if runs:
        fr = _median_runs(runs, processes=1, via="export-files (cat, not an ag process)")
        fr["text_found"] = any(r["text"] for r in runs)
        out["export_file_read"] = fr
    return out


_sym_cache = {}


def _symbols(binary):
    doc = _sym_cache.get(binary)
    if doc is None:
        r = _ag_image(binary, "symbols", "--json")
        doc = _json(r)
        if doc is None:
            raise RuntimeError(f"symbols --json failed: {_error(r)}")
        _sym_cache[binary] = doc
    return doc


def list_functions(binary):
    """Every function from `ag image FILE symbols --json`."""
    return sorted(((_faddr(f), f.get("name")) for f in _symbols(binary).get("functions", [])),
                  key=lambda row: int(row[0], 16))


def decompile(binary, addr):
    """Pseudocode from the persisted export when it holds the function, else (or with
    AG_DECOMPILE_SOURCE=process) from a fresh `pseudocode` process. None when refused."""
    if DECOMPILE_SOURCE == "export":
        p = _export_fn_path(binary, addr)
        if p.is_file():
            return _export_text(binary, addr)[0]
    return _pseudo_text(_pseudo_proc(binary, addr))


# ------------------------------------------------------------------ MCP

def mcp_argv(binary, work="/tmp"):
    """The sandboxed command line of `ag mcp FILE` (stdio), GNU time inside."""
    return ["taskset", "-c", CPU,
            *sandbox([GNU_TIME, "-q", "-f", "%e %U %S %M", "-o", f"{work}/{TIME_FILE}",
                      CLI, "mcp", corpus_path(binary)], work=work)]


class McpSession:
    """One `ag mcp FILE` server in the sandbox, newline-delimited JSON-RPC on stdio."""

    def __init__(self, binary):
        self.workdir = _fresh_work()
        inner = "/out/work/" + self.workdir.name
        t0 = time.perf_counter()
        self.proc = subprocess.Popen(mcp_argv(binary, inner), stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self._id = 0
        self.rpc("initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                                "clientInfo": {"name": "peer-compare", "version": "1"}})
        self.open_s = time.perf_counter() - t0
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        self.requests = 0

    def _send(self, msg):
        self.proc.stdin.write((json.dumps(msg) + "\n").encode())
        self.proc.stdin.flush()

    def rpc(self, method, params=None):
        self._id += 1
        msg = {"jsonrpc": "2.0", "id": self._id, "method": method}
        if params is not None:
            msg["params"] = params
        self._send(msg)
        while True:
            line = self.proc.stdout.readline()
            if not line:
                raise RuntimeError("ag mcp closed: " + self.proc.stderr.read().decode()[-300:])
            try:
                d = json.loads(line)
            except ValueError:
                continue
            if d.get("id") == self._id:
                return d

    def call(self, tool, **args):
        """(structured result or text, is_error, seconds)."""
        t = time.perf_counter()
        d = self.rpc("tools/call", {"name": tool, "arguments": args})
        dt = time.perf_counter() - t
        self.requests += 1
        res = d.get("result") or {}
        if "error" in d:
            return d["error"], True, dt
        body = res.get("structuredContent")
        if body is None:
            body = "".join(c.get("text", "") for c in res.get("content", []))
        return body, bool(res.get("isError")), dt

    def close(self):
        try:
            self.proc.stdin.close()
            self.proc.wait(timeout=60)
        except Exception:
            self.proc.kill()
        figures = _gnu_time(self.workdir / TIME_FILE)
        shutil.rmtree(self.workdir, ignore_errors=True)
        return figures


def mcp_live_read(binary, addr):
    try:
        s = McpSession(binary)
    except Exception as e:  # noqa: BLE001
        return {"error": str(e)[:300]}
    lat, err = [], None
    try:
        for _ in range(LIVE_REPEAT):
            body, is_err, dt = s.call("decompile", target=_hex(addr))
            lat.append(dt)
            if is_err:
                err = str(body)[:300]
    finally:
        figures = s.close()
    return {"median_s": _med(lat), "requests": len(lat), "live_open_s": s.open_s,
            "server": figures, "error": err}


_sessions = {}


def _session(binary):
    s = _sessions.get(binary)
    if s is None or s.proc.poll() is not None:
        s = _sessions[binary] = McpSession(binary)
    return s


def close_sessions():
    for s in list(_sessions.values()):
        s.close()
    _sessions.clear()


def _mcp_cost(lat, **extra):
    _last_cost.clear()
    _last_cost.update(wall=sum(lat), cpu=None, rss=None, processes=0, mcp_requests=len(lat),
                      mode="mcp", **extra)


# ------------------------------------------------------------------ agent tasks

def find_by_name(binary, name):
    if TASK_MODE == "mcp":
        s = _session(binary)
        bare = name[1:] if name.startswith("_") else name
        body, err, dt = s.call("list_functions", filter="^_?" + re.escape(bare) + "$", limit=5000)
        _mcp_cost([dt])
        if err or not isinstance(body, dict):
            return None, 1
        rows = body.get("functions", [])
        exact = [f for f in rows if f.get("name") in (name, bare, "_" + bare)
                 or f.get("mangled") == name]
        return (_by_addr(_faddr(f) for f in (exact or rows)) or None), 1
    bare = name[1:] if name.startswith("_") else name
    r = _ag_image(binary, "symbols", "--json", "--filter", "^_?" + re.escape(bare) + "$")
    doc = _json(r)
    _cost([r])
    if doc is None:
        return None, 1
    funcs = doc.get("functions", [])
    exact = [f for f in funcs if f.get("name") in (name, bare, "_" + bare)
             or f.get("mangled") == name]
    return (_by_addr(_faddr(f) for f in (exact or funcs)) or None), 1


def find_by_string(binary, text):
    rx = re.escape(text)
    if TASK_MODE == "mcp":
        s = _session(binary)
        body, err, dt = s.call("strings", filter=rx, limit=5000)
        _mcp_cost([dt])
        if err or not isinstance(body, dict):
            return None, 1
        rows = [x for x in body.get("strings", []) if text in (x.get("text") or "")]
        found = {_faddr(f) for x in rows for f in (x.get("functions") or [])}
        _last_cost["strings_matched"] = len(rows)
        return (_by_addr(found) or None), 1
    runs, rows = [], []
    for extra in ([], ["--utf16"]):
        r = _ag_image(binary, "strings", "--json", "--filter", rx, *extra)
        runs.append(r)
        doc = _json(r) or {}
        rows += [x for x in doc.get("strings", []) if text in (x.get("text") or "")]
        if rows:
            break
    found = {_faddr(f) for x in rows for f in (x.get("functions") or [])}
    _cost(runs, strings_matched=len(rows),
          strings_without_users=sum(1 for x in rows if not x.get("functions")))
    if all(r["exit"] != 0 for r in runs):
        return None, len(runs)
    return (_by_addr(found) or None), len(runs)


def _containing(funcs, a):
    best = None
    for f in funcs:
        start = int(_faddr(f), 16)
        end = f.get("end")
        end = int(end) if isinstance(end, int) else (int(str(end), 16) if end else start + 1)
        if start <= a < max(end, start + 1) and (best is None or start > best[0]):
            best = (start, f.get("name"))
    return {"address": hex(best[0]), "name": best[1]} if best else None


def find_by_address(binary, addr):
    a = int(_hex(addr), 16)
    if TASK_MODE == "mcp":
        s = _session(binary)
        body, err, dt = s.call("list_functions", limit=5000)
        rows = body.get("functions", []) if isinstance(body, dict) else []
        _mcp_cost([dt], truncated=len(rows) >= 5000)
        if err:
            return None, 1
        return _containing(rows, a), 1
    r = _ag_image(binary, "symbols", "--json")
    doc = _json(r)
    _cost([r])
    if doc is None:
        return None, 1
    return _containing(doc.get("functions", []), a), 1


def xrefs_to(binary, addr):
    a = int(_hex(addr), 16)
    if TASK_MODE == "mcp":
        s = _session(binary)
        body, err, dt = s.call("cross_references", target=_hex(addr))
        _mcp_cost([dt], approximate=True, level="function")
        if err or not isinstance(body, dict):
            return None, 1
        rows = body.get("callers") or body.get("used_by") or []
        return _by_addr(_faddr(f) for f in rows), 1
    r = _ag_image(binary, "calls", "--json")
    doc = _json(r)
    if doc is None:
        _cost([r])
        return None, 1
    sites = [c for f in doc.get("functions", []) for c in (f.get("calls") or [])
             if c.get("target") == a or c.get("slot") == a]
    if sites:
        _cost([r], tail_sites=sum(1 for c in sites if c.get("tail")))
        return _by_addr(_hex(c["site"]) for c in sites), 1
    # Not a call target: data users (function entries only, no sites).
    r2 = _ag_image(binary, "data", _hex(addr), "--json")
    d2 = _json(r2) or {}
    users = d2.get("functions") or []
    _cost([r, r2], approximate=bool(users), level="function" if users else "site")
    return _by_addr(_faddr(f) for f in users), 2


def callers(binary, addr):
    if TASK_MODE == "mcp":
        s = _session(binary)
        body, err, dt = s.call("callers", target=_hex(addr))
        _mcp_cost([dt])
        if err or not isinstance(body, dict):
            return None, 1
        return (_by_addr(_faddr(f) for f in body.get("callers", [])) or None), 1
    r = _ag_image(binary, "calls", _hex(addr), "--json")
    doc = _json(r)
    _cost([r])
    if doc is None:
        return None, 1
    return (_by_addr(_faddr(f) for f in doc.get("callers", [])) or None), 1
