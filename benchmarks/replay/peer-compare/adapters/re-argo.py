"""Adapter for re-argo (https://github.com/ynaoak/re-argo), the `re-argo` CLI and its
stdio MCP server.

Interface: see README.md in this directory. Standard library only; run inside WSL/Linux
as root (the peer directories are under /root). Load by path (the file name has a dash):
`importlib.util.spec_from_file_location("re_argo", ".../re-argo.py")`.

Build (commit b020f2a, workspace version 0.1.0, Apache-2.0): `cargo fetch` in the network
sandbox, then `cargo build --release --offline -p reargo-cli` in the offline sandbox
(default features, Rust stable; /etc/alternatives bound read-only so `cc` resolves for the
capstone / zstd / mimalloc C sources). Fat LTO, codegen-units 1. Binary: PEER/bin/re-argo.

What re-argo offers headlessly:
- One process per question: `re-argo <command> <file> ...`. Every analysis command runs
  the 68-analyzer pipeline, or reads its results back from the on-disk analysis cache
  (`<REARGO_CACHE_DIR>/<hash of the canonical path>.rac`, zstd sections, keyed on the
  re-argo executable hash + the binary's contents). The adapter gives each corpus file its
  own cache dir, PEER/out/cache/<binary> (mounted at /out/cache/<binary>), with
  REARGO_CACHE_MAX_BYTES=0 (no eviction). The cache holds the analysis (listing,
  functions, symbols, references, comments, tags), not pseudocode: every `decompile`
  re-decompiles its function. The x86-64 `this-index` (classes passed by callers) is
  stored in the same dir.
- `analyse` = `analyze` (always runs the pipeline and writes the cache) followed by
  `decompile-all --skip-errors` (reads the cache, decompiles every function in parallel;
  the C stream is written to PEER/out/decomp/<binary>.c), from an empty cache, REPEAT
  times. Wall/CPU are the per-run sums of the two processes; RSS is the larger. `disk` is
  the cache dir plus the C dump. Figures of each phase are in `pipeline` and
  `decompile_all`.
- `first_answer` = one `decompile <file> -a ADDR` process on an empty cache (full pipeline,
  cache write, then the function). `fast` adds the `decompile --fast` figure (no pipeline:
  one function from its .eh_frame FDE, ELF only; PE/Mach-O fall back to reachability from
  the address, so its text can differ).
- `warm_read` = the same command in a fresh process on the persisted cache, plus `live`:
  repeated `decompile_function` requests to one `re-argo mcp <file>` server (stdio,
  newline-delimited JSON-RPC 2.0; the binary is fixed at startup and analysed once).
- MCP tools: get_program_info, list_functions (max), list_symbols, disassemble,
  decompile_function, find_xrefs, assess_function, propose_corrections, apply_override
  (writes <binary>.gra.json next to the input; /corpus is read-only, so it fails),
  reanalyze. No name/string search, containing-function or callers tool, so the agent
  tasks use the CLI.
- Agent tasks (one process each unless stated), on the binary's persisted cache by default
  (`REARGO_TASK_MODE=cold` gives every call an empty cache, so each call pays the pipeline):
  find_by_name: `find <file> NAME --limit N` ([functions], exact name);
  find_by_string: `strings <file> -m 1` (data sections, ASCII; display truncated at 80
  chars) + one `xrefs <file> STR` per matching string + one `functions <file>` to turn
  the referencing function names that `xrefs` prints into entries (2 + N processes).
  `strings` finds ASCII only, so UTF-16 PE strings (notepad's `ntdll.dll`) are not found,
  and a reference inside code that re-argo did not make a function prints `from ???`
  (kept in last_cost `unattributed_sources`; tar's 0x350c0 is such a case);
  find_by_address: `carve <file> --address ADDR --format raw -o ...` (analysis-based:
  the function at or containing ADDR, its entry printed as `Entry:`; the carved bytes
  land in a scratch dir that is deleted);
  xrefs_to: `xrefs <file> ADDR` (References TO, every kind);
  callers: `backtrace <file> ADDR --depth 1` (call-graph paths of one hop: caller entries).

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

NAME = "re-argo"
VERSION = "b020f2a7be351565045ce9268f7138d2a975e1a2"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
PEER = PEER_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "2")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
SWEEP_BUDGET = float(os.environ.get("SWEEP_BUDGET_S", "900"))
TASK_MODE = os.environ.get("REARGO_TASK_MODE", "warm")
MIN_FUNCTIONS = int(os.environ.get("REARGO_MIN_FUNCTIONS", "10"))
GNU_TIME = "/usr/bin/time"

CLI = "/tool/re-argo"
TIME_FILE = ".gnu-time"

_last_cost = {}


def last_cost():
    return dict(_last_cost)


# ------------------------------------------------------------------ sandbox

def _cache_dir(binary):
    d = PEER / "out" / "cache" / Path(binary).name
    d.mkdir(parents=True, exist_ok=True)
    return d


def _cache_inner(path):
    return "/out/" + str(Path(path).relative_to(PEER / "out"))


def sandbox(argv, work="/tmp", cache="/tmp/cache"):
    """Offline bwrap: no network, read-only /usr, corpus at /corpus, PEER/bin at /tool,
    only PEER/out writable (at /out). HOME and cwd are `work`; REARGO_CACHE_DIR is
    `cache`."""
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
        "--setenv", "REARGO_CACHE_DIR", cache,
        "--setenv", "REARGO_CACHE_MAX_BYTES", "0",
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
    nums = lines[-1].split() if lines else []
    if len(nums) == 4 and all(n.replace(".", "", 1).isdigit() for n in nums):
        e, u, s, m = nums
        return {"wall": float(e), "cpu": float(u) + float(s), "rss": int(m)}
    return None


def run_measured(argv, cache=None, timeout=None, stdin=None):
    """One sandboxed process: `taskset -c CPU bwrap ... /usr/bin/time -o ... <argv>`.
    cwd/HOME is a fresh dir under PEER/out/work, removed afterwards. `cache` is the host
    cache dir (default: a per-call empty one inside the work dir, i.e. a cold cache)."""
    work = _fresh_work()
    inner = "/out/work/" + work.name
    cache_inner = _cache_inner(cache) if cache is not None else inner + "/cache"
    cmd = ["taskset", "-c", CPU,
           *sandbox([GNU_TIME, "-q", "-f", "%e %U %S %M", "-o", f"{inner}/{TIME_FILE}", *argv],
                    work=inner, cache=cache_inner)]
    start = time.perf_counter()
    timed_out = False
    try:
        proc = subprocess.run(cmd, input=stdin if stdin is not None else None,
                              stdin=None if stdin is not None else subprocess.DEVNULL,
                              capture_output=True, timeout=timeout or TIMEOUT)
        out, err, code = proc.stdout, proc.stderr, proc.returncode
    except subprocess.TimeoutExpired as e:
        out, err, code, timed_out = e.stdout or b"", e.stderr or b"", None, True
    wall = time.perf_counter() - start
    figures = _gnu_time(work / TIME_FILE)
    res = {"wall_outer": wall, "exit": code, "timed_out": timed_out,
           "stdout": out.decode("utf-8", "replace"), "stderr": err.decode("utf-8", "replace")}
    res.update(figures or {"wall": wall, "cpu": None, "rss": None})
    shutil.rmtree(work, ignore_errors=True)
    return res


def _error(r):
    if r["timed_out"]:
        return "timeout"
    tail = [ln for ln in (r["stderr"].strip() or r["stdout"].strip()).splitlines()
            if ln.strip() and not ln.startswith("[")]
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
           "samples": [{k: r.get(k) for k in ("wall", "cpu", "rss", "exit", "timed_out")}
                       for r in runs]}
    out.update(extra)
    return out


def _cost(runs, **extra):
    _last_cost.clear()
    _last_cost.update(wall=sum(r["wall"] for r in runs),
                      cpu=sum(r["cpu"] or 0.0 for r in runs),
                      rss=max((r["rss"] or 0) for r in runs), processes=len(runs),
                      task_mode=TASK_MODE, **extra)
    bad = [r for r in runs if r["exit"] != 0]
    if bad:
        _last_cost["error"] = _error(bad[-1])


def _reargo(binary, *args, cache=None, **kw):
    return run_measured([CLI, *args[:1], corpus_path(binary), *args[1:]], cache=cache, **kw)


def _task_cache(binary):
    return None if TASK_MODE == "cold" else _cache_dir(binary)


def _hex(v):
    return hex(v) if isinstance(v, int) else hex(int(str(v), 16))


def _by_addr(addrs):
    return sorted(set(addrs), key=lambda a: int(a, 16))


def _wipe(path):
    shutil.rmtree(path, ignore_errors=True)
    Path(path).mkdir(parents=True, exist_ok=True)


# ------------------------------------------------------------------ parsing

_FUNC_ROW = re.compile(r"^0x([0-9a-f]+) (.*?)\s+(\d+)\s*$")


def _functions_from(r):
    if r["exit"] != 0:
        return None
    rows = []
    for ln in r["stdout"].splitlines():
        m = _FUNC_ROW.match(ln)
        if m:
            rows.append((hex(int(m.group(1), 16)), m.group(2).strip(), int(m.group(3))))
    return rows


def _pseudo_text(r):
    if r["exit"] != 0:
        return None
    text = r["stdout"].strip("\n")
    return text if "{" in text else None


# ------------------------------------------------------------------ interface

def supports(binary):
    """`functions` (load + pipeline, cached) and `decompile` of the first listed function.
    `unsupported` when the loader rejects the file or no lifter exists for the
    architecture (re-argo prints `Decompilation not yet supported` and exits 0)."""
    cache = _cache_dir(binary)
    r = _reargo(binary, "functions", cache=cache)
    rows = _functions_from(r)
    if rows is None:
        detail = _error(r)
        st = "unsupported" if "unsupported" in detail.lower() or "unknown" in detail.lower() \
            else "failed"
        return {"status": st, "detail": detail}
    if not rows:
        return {"status": "failed", "functions": 0, "detail": "no functions discovered"}
    probe = rows[0][0]
    d = _reargo(binary, "decompile", "-a", probe, cache=cache)
    text = _pseudo_text(d)
    n = len(rows)
    if not text and "not yet supported" in d["stderr"]:
        return {"status": "partial", "functions": n,
                "detail": "functions listed; " + d["stderr"].strip().splitlines()[0]}
    status = "supported" if (text and n >= MIN_FUNCTIONS) else "partial"
    return {"status": status, "functions": n,
            "detail": f"functions={n} decompile({probe})={'ok' if text else _error(d)}"}


_HDR = re.compile(r"^// === (.*) @ 0x([0-9a-fA-F]+) ===$", re.M)


def analyse(binary):
    """Whole-binary analysis from an empty cache, REPEAT times: `analyze` (pipeline +
    cache write) then `decompile-all --skip-errors` (stdout to PEER/out/decomp/<bin>.c).
    The cache and dump of the last run stay for warm_read, list_functions and the tasks."""
    cache = _cache_dir(binary)
    dump_dir = PEER / "out" / "decomp"
    dump_dir.mkdir(parents=True, exist_ok=True)
    dump = dump_dir / (Path(binary).name + ".c")
    dump_inner = _cache_inner(dump)
    pipe_runs, all_runs, sums = [], [], []
    for _ in range(REPEAT):
        _wipe(cache)
        try:
            dump.unlink()
        except OSError:
            pass
        a = _reargo(binary, "analyze", cache=cache, timeout=SWEEP_BUDGET)
        pipe_runs.append(a)
        if a["exit"] != 0:
            sums.append(dict(a))
            continue
        d = run_measured(["/bin/sh", "-c",
                          f'exec {CLI} decompile-all "$1" --skip-errors > "$2"', "sh",
                          corpus_path(binary), dump_inner],
                         cache=cache, timeout=max(1.0, SWEEP_BUDGET - a["wall"]))
        all_runs.append(d)
        sums.append({"wall": a["wall"] + d["wall"],
                     "cpu": (a["cpu"] or 0) + (d["cpu"] or 0) if a["cpu"] is not None else None,
                     "rss": max(a["rss"] or 0, d["rss"] or 0),
                     "exit": d["exit"], "timed_out": d["timed_out"],
                     "stderr": d["stderr"], "stdout": ""})
    last = pipe_runs[-1]
    m = re.search(r"Functions:\s+(\d+)", last["stdout"])
    functions = int(m.group(1)) if m else 0
    extra = {}
    for key, pat in (("instructions", r"Instructions:\s+(\d+)"),
                     ("references", r"References:\s+(\d+)"), ("symbols", r"Symbols:\s+(\d+)")):
        mm = re.search(pat, last["stdout"])
        if mm:
            extra[key] = int(mm.group(1))
    decompiled = 0
    try:
        with open(dump, "r", encoding="utf-8", errors="replace") as f:
            decompiled = sum(1 for ln in f if ln.startswith("// === ") and
                             not ln.startswith("// === structs ==="))
    except OSError:
        pass
    errs = re.search(r"(\d+)\s+(?:error|failed)", all_runs[-1]["stderr"]) if all_runs else None
    cache_bytes = _tree_bytes(cache)
    dump_bytes = dump.stat().st_size if dump.exists() else 0
    out = _median_runs(sums, functions=functions, decompiled=decompiled,
                       decompile_errors=int(errs.group(1)) if errs else None,
                       disk=cache_bytes + dump_bytes, cache_bytes=cache_bytes,
                       dump_bytes=dump_bytes, persisted=True,
                       pipeline=_median_runs(pipe_runs),
                       decompile_all=_median_runs(all_runs) if all_runs else None,
                       mode="analyze + decompile-all --skip-errors", **extra)
    if last["exit"] != 0:
        out.update(status="failed", error=_error(last))
    elif not all_runs or all_runs[-1]["exit"] != 0:
        out.update(status="partial", error=_error(all_runs[-1]) if all_runs else None)
    elif functions == 0 or decompiled == 0:
        out.update(status="partial" if functions else "failed")
    else:
        out["status"] = "complete" if decompiled >= functions else "partial"
    return out


def _decompile_proc(binary, addr, cache=None, fast=False):
    args = ["decompile", "-a", _hex(addr)] + (["--fast"] if fast else [])
    return _reargo(binary, *args, cache=cache)


def first_answer(binary, addr, with_fast=True):
    """One `decompile <file> -a ADDR` process on an empty cache (pipeline + cache write +
    the function), REPEAT times. `fast`: the `--fast` variant (no pipeline)."""
    runs = [_decompile_proc(binary, addr) for _ in range(REPEAT)]
    text = next((_pseudo_text(r) for r in runs if _pseudo_text(r)), None)
    out = _median_runs(runs, text=text, processes=1)
    if not text:
        out["error"] = _error(runs[-1])
    if with_fast:
        fr = [_decompile_proc(binary, addr, fast=True) for _ in range(REPEAT)]
        ftext = next((_pseudo_text(r) for r in fr if _pseudo_text(r)), None)
        out["fast"] = _median_runs(fr, text_lines=len(ftext.splitlines()) if ftext else None,
                                   same_text=(ftext == text) if ftext else False)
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


class McpSession:
    """`re-argo mcp <file>` in the offline sandbox (pinned), driven over stdio."""

    def __init__(self, binary, cache=None):
        self.cache = cache if cache is not None else _cache_dir(binary)
        self.work = _fresh_work()
        inner = "/out/work/" + self.work.name
        cmd = ["taskset", "-c", CPU, *sandbox([CLI, "mcp", corpus_path(binary)], work=inner,
                                              cache=_cache_inner(self.cache))]
        t0 = time.perf_counter()
        self.proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL)
        self.next_id = 0
        self.request("initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                                    "clientInfo": {"name": "bench", "version": "0"}})
        self.ready_s = time.perf_counter() - t0
        self.ready_cpu = _proc_cpu_tree(self.proc.pid)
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
                raise RuntimeError("re-argo mcp exited")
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
        parts = doc.get("result", {}).get("content", [])
        return "".join(p.get("text", "") for p in parts), None

    def close(self):
        try:
            self.proc.stdin.close()
            self.proc.wait(timeout=30)
        except Exception:
            self.proc.kill()
        shutil.rmtree(self.work, ignore_errors=True)


def live_read(binary, addr, k=None):
    """Latency of `decompile_function` on one running MCP server (persisted cache), the
    first request discarded: medians of k requests. CPU is read from the host /proc of
    the sandboxed process tree."""
    k = k or max(REPEAT, 5)
    s = McpSession(binary)
    try:
        s.call("decompile_function", address=_hex(addr))
        walls, cpus = [], []
        for _ in range(k):
            c0 = _proc_cpu_tree(s.proc.pid)
            t0 = time.perf_counter()
            text, err = s.call("decompile_function", address=_hex(addr))
            walls.append(time.perf_counter() - t0)
            cpus.append(_proc_cpu_tree(s.proc.pid) - c0)
        return {"wall": _med(walls), "cpu": _med(cpus), "requests": k,
                "server_ready_s": s.ready_s, "server_ready_cpu": s.ready_cpu,
                "text_ok": bool(text and "{" in text), "error": err,
                "via": "re-argo mcp decompile_function"}
    finally:
        s.close()


def warm_read(binary, addr, with_live=True):
    """A fresh `decompile <file> -a ADDR` process on the persisted analysis cache (the
    pipeline is skipped; the function is decompiled again). `live`: MCP repeat requests."""
    cache = _cache_dir(binary)
    if not any(cache.glob("*.rac")):
        _reargo(binary, "analyze", cache=cache, timeout=SWEEP_BUDGET)
    runs = [_decompile_proc(binary, addr, cache=cache) for _ in range(REPEAT)]
    text = next((_pseudo_text(r) for r in runs if _pseudo_text(r)), None)
    hit = all("[cache] analysis results loaded" in r["stderr"] for r in runs)
    out = _median_runs(runs, text=text, processes=1, persisted=True, warm_cache_used=hit)
    if not text:
        out["error"] = _error(runs[-1])
    if with_live:
        try:
            out["live"] = live_read(binary, addr)
        except Exception as e:  # noqa: BLE001
            out["live"] = {"error": str(e)[:300]}
    return out


def list_functions(binary):
    """Every function `functions <file>` prints (persisted cache)."""
    r = _reargo(binary, "functions", cache=_cache_dir(binary))
    rows = _functions_from(r) or []
    return sorted(((a, n) for a, n, _b in rows), key=lambda row: int(row[0], 16))


def decompile(binary, addr):
    """C pseudocode (struct definitions first) from `decompile -a ADDR` on the persisted
    cache; None when the command fails or prints no body."""
    return _pseudo_text(_decompile_proc(binary, addr, cache=_cache_dir(binary)))


# ------------------------------------------------------------------ agent tasks

def _name_matches(sym, name):
    bare = name.lstrip("_")
    s = sym.split("@", 1)[0]
    return sym == name or s == name or s.lstrip("_") == bare


_FIND_ROW = re.compile(r"^\s+0x([0-9a-f]+)\s+(.*?)\s*$")


def find_by_name(binary, name):
    """One `find <file> NAME --limit 100000`: exact matches in the [functions] section
    (leading underscores and `@...` suffixes ignored); falls back to Function symbols."""
    r = _reargo(binary, "find", name, "--limit", "100000", cache=_task_cache(binary))
    _cost([r])
    if r["exit"] != 0:
        return None, 1
    section, funcs, syms = None, [], []
    for ln in r["stdout"].splitlines():
        if ln.startswith("[") and ln.rstrip().endswith("]"):
            section = ln.strip()[1:-1]
            continue
        m = _FIND_ROW.match(ln)
        if not m:
            continue
        addr = int(m.group(1), 16)
        if section == "functions" and _name_matches(m.group(2), name):
            funcs.append(hex(addr))
        elif section == "symbols":
            parts = m.group(2).split(None, 1)
            if len(parts) == 2 and parts[0] == "Function" and addr and \
                    _name_matches(parts[1], name):
                syms.append(hex(addr))
    hits = funcs or syms
    return (_by_addr(hits) or None), 1


_STR_ROW = re.compile(r"^0x([0-9a-f]+)\s+(\d+) (.*)$")
_XREF_TO = re.compile(r"^\s+0x([0-9a-f]+) \[(\w+)\] from (.*)$")


def _xrefs(binary, addr, cache):
    r = _reargo(binary, "xrefs", _hex(addr), cache=cache)
    rows, section = [], None
    if r["exit"] == 0:
        for ln in r["stdout"].splitlines():
            s = ln.strip()
            if s.startswith("References TO"):
                section = "to"
            elif s.startswith("References FROM"):
                section = "from"
            elif section == "to":
                m = _XREF_TO.match(ln)
                if m:
                    rows.append((hex(int(m.group(1), 16)), m.group(2), m.group(3).strip()))
    return r, rows


def find_by_string(binary, text, max_strings=32):
    """`strings <file> -m 1`, then `xrefs STR` for each string containing TEXT (at most
    max_strings), then `functions` to map the referencing function names to entries.
    Strings longer than 80 chars are displayed truncated, so a match past char 77 is
    missed."""
    cache = _task_cache(binary)
    r = _reargo(binary, "strings", "-m", "1", cache=cache)
    runs = [r]
    if r["exit"] != 0:
        _cost(runs)
        return None, 1
    strs = []
    for ln in r["stdout"].splitlines():
        m = _STR_ROW.match(ln)
        if m and text in m.group(3):
            strs.append(int(m.group(1), 16))
    names, unattributed = set(), set()
    for a in strs[:max_strings]:
        xr, rows = _xrefs(binary, a, cache)
        runs.append(xr)
        names.update(n for _f, _k, n in rows if n != "???")
        # `???`: re-argo has no discovered function containing the reference
        unattributed.update(f for f, _k, n in rows if n == "???")
    if not names:
        _cost(runs, strings_matched=len(strs),
              unattributed_sources=_by_addr(unattributed)[:50])
        return None, len(runs)
    fr = _reargo(binary, "functions", cache=cache)
    runs.append(fr)
    by_name = {}
    for a, n, _b in _functions_from(fr) or []:
        by_name.setdefault(n, []).append(a)
    found = [a for n in names for a in by_name.get(n, [])]
    _cost(runs, strings_matched=len(strs), strings_queried=min(len(strs), max_strings),
          unmapped_names=sorted(n for n in names if n not in by_name)[:20],
          unattributed_sources=_by_addr(unattributed)[:50])
    return (_by_addr(found) or None), len(runs)


def find_by_address(binary, addr):
    """One `carve <file> --address ADDR --format raw`: re-argo's analysed function at or
    containing ADDR (its extent is the carved range). The carved file goes to a scratch
    dir that is removed."""
    r = run_measured(["/bin/sh", "-c",
                      f'exec {CLI} carve "$1" --address "$2" --format raw -o carved.bin',
                      "sh", corpus_path(binary), _hex(addr)], cache=_task_cache(binary))
    _cost([r])
    m = re.search(r"Entry:\s+0x([0-9a-fA-F]+)", r["stdout"])
    if r["exit"] != 0 or not m:
        return None, 1
    rng = re.search(r"Carved 0x([0-9a-f]+)\.\.0x([0-9a-f]+)", r["stdout"])
    ans = {"address": hex(int(m.group(1), 16))}
    if rng:
        ans.update(start=hex(int(rng.group(1), 16)), end=hex(int(rng.group(2), 16)))
    return ans, 1


def xrefs_to(binary, addr):
    """One `xrefs <file> ADDR`: sorted distinct sources of every reference kind."""
    r, rows = _xrefs(binary, addr, _task_cache(binary))
    kinds = {}
    for _f, k, _n in rows:
        kinds[k] = kinds.get(k, 0) + 1
    _cost([r], by_kind=kinds)
    if r["exit"] != 0:
        return None, 1
    return (_by_addr(f for f, _k, _n in rows) or None), 1


_PATH = re.compile(r"\(0x([0-9a-f]+)\)")


def callers(binary, addr):
    """One `backtrace <file> ADDR --depth 1 --max-paths 1000000`: each one-hop call-graph
    path `caller (0x..) -> target (0x..)` gives a caller entry."""
    r = _reargo(binary, "backtrace", _hex(addr), "--depth", "1", "--max-paths", "1000000",
                cache=_task_cache(binary))
    _cost([r])
    if r["exit"] != 0:
        return None, 1
    target = int(_hex(addr), 16)
    found = set()
    for ln in r["stdout"].splitlines():
        if not re.match(r"^\s+\[\d+\]", ln):
            continue
        addrs = [int(x, 16) for x in _PATH.findall(ln)]
        if len(addrs) >= 2 and addrs[-1] == target:
            found.add(hex(addrs[-2]))
    return (_by_addr(found) or None), 1


def mcp_argv(binary):
    """The sandboxed command line of re-argo's stdio MCP server for `binary` (persisted
    cache dir of that binary)."""
    work = "/out/work"
    return ["taskset", "-c", CPU, *sandbox([CLI, "mcp", corpus_path(binary)], work=work,
                                           cache=_cache_inner(_cache_dir(binary)))]
