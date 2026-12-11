"""Adapter for hexray (https://github.com/zoratu/hexray), the `hexray` CLI.

Interface: see README.md in this directory. Standard library only; run inside WSL/Linux
as root (the peer directories are under /root).

Build (commit b114d2f, workspace version 1.3.20, GPL-3.0-or-later): `cargo fetch` in the
network sandbox, then `cargo build --release --offline -p hexray` in the offline sandbox
(default features; /etc/alternatives is bound read-only so /usr/bin/cc resolves to gcc for
the bundled SQLite of rusqlite). The binary is PEER/bin/hexray.

What hexray offers headlessly:
- One process per question: `hexray <file> <subcommand> ...`. Every process parses the
  image and rebuilds whatever the subcommand needs; there is no MCP or other server.
- No analysis persistence that the CLI uses. `SharedAnalysisCache` with a disk path exists
  in hexray-analysis and the `session` REPL constructs one, but no command reads or writes
  it (main.rs never touches it), so `disk` is 0 and `warm_read` equals `first_answer`.
  The `session new` REPL (SQLite history file; commands read from stdin) is the only
  long-lived process, so `warm_read` adds a `live` figure: the marginal cost of one more
  `decompile` inside one REPL process.
- Whole-binary analysis is function discovery plus call graph, `callgraph all --json`:
  defined function symbols, ENDBR64 seeds (x86 CET), init/fini arrays and the entry point,
  then three rounds of following direct calls. PE .pdata is not used, so a PE without
  exports (notepad.exe) yields only the entry and what it calls. There is no whole-binary
  decompile command; pseudocode is produced one function per process (`decompile ADDR`).
- Queries for the agent tasks: `symbols` (name), `strings --json --search` +
  `xrefs ADDR --json` per matched string (string users), `callgraph all --json` (the
  containing function, nearest preceding discovered entry; hexray has no point query and
  no function extents, so this is flagged approximate), `xrefs ADDR --json` (xrefs),
  `xrefs ADDR --json --calls-only` (callers; caller entry = `from - from_offset`).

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

NAME = "hexray"
VERSION = "b114d2f907728f0d01ebff5e7c85240bd76e36ba"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
PEER = PEER_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "0")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
# Below this many discovered internal functions a loaded image counts as `partial`.
MIN_FUNCTIONS = int(os.environ.get("HEXRAY_MIN_FUNCTIONS", "10"))
GNU_TIME = "/usr/bin/time"

CLI = "/tool/hexray"
TIME_FILE = ".gnu-time"

_last_cost = {}


def last_cost():
    return dict(_last_cost)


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


def run_measured(argv, timeout=None, stdin=None):
    """One sandboxed process: `taskset -c CPU bwrap ... /usr/bin/time -o ... <argv>`.
    cwd/HOME is a fresh dir under PEER/out/work, removed afterwards; `disk` is the bytes
    the process left there. `stdin` (bytes) is piped to the process when given."""
    work = _fresh_work()
    inner = "/out/work/" + work.name
    cmd = ["taskset", "-c", CPU,
           *sandbox([GNU_TIME, "-q", "-f", "%e %U %S %M", "-o", f"{inner}/{TIME_FILE}", *argv],
                    work=inner)]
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
    res["disk"] = _tree_bytes(work)
    shutil.rmtree(work, ignore_errors=True)
    return res


def _error(r):
    if r["timed_out"]:
        return "timeout"
    tail = [ln for ln in (r["stderr"].strip() or r["stdout"].strip()).splitlines()
            if ln.strip()]
    errs = [ln for ln in tail if ln.lower().startswith("error")]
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
    """hexray prints pure JSON on stdout for --json; tolerate trailing text."""
    if r["exit"] != 0:
        return None
    text = r["stdout"].strip()
    try:
        return json.loads(text)
    except ValueError:
        end = text.rfind("}")
        try:
            return json.loads(text[:end + 1]) if end >= 0 else None
        except ValueError:
            return None


def _hexray(binary, *args, **kw):
    return run_measured([CLI, corpus_path(binary), *args], **kw)


def _hex(v):
    return hex(v) if isinstance(v, int) else hex(int(str(v), 16))


def _by_addr(addrs):
    return sorted(set(addrs), key=lambda a: int(a, 16))


# ------------------------------------------------------------------ call graph

_graph = {}


def _graph_from(r):
    doc = _json(r)
    if doc is None or "nodes" not in doc:
        return None
    return doc


def _callgraph(binary):
    """The `callgraph all --json` document (cached in memory per module instance; the
    tool itself keeps nothing)."""
    doc = _graph.get(binary)
    if doc is None:
        r = _hexray(binary, "callgraph", "all", "--json")
        doc = _graph_from(r)
        if doc is None:
            raise RuntimeError(f"callgraph all failed: {_error(r)}")
        _graph[binary] = doc
    return doc


def _internal(doc):
    return [n for n in doc.get("nodes", []) if not n.get("is_external") and n.get("address")]


# ------------------------------------------------------------------ interface

def supports(binary):
    """`callgraph all --json` (load + discovery) and `decompile` of the first discovered
    function. `partial` when fewer than MIN_FUNCTIONS internal functions are discovered
    (hexray seeds only from symbols, ENDBR64, init/fini arrays and the entry point)."""
    r = _hexray(binary, "callgraph", "all", "--json")
    doc = _graph_from(r)
    if doc is None:
        detail = _error(r)
        st = "unsupported" if "unknown binary format" in detail.lower() else "failed"
        return {"status": st, "detail": detail}
    _graph[binary] = doc
    funcs = _internal(doc)
    if not funcs:
        return {"status": "failed", "functions": 0, "detail": "no functions discovered"}
    probe = hex(funcs[0]["address"])
    text = decompile(binary, probe)
    n = len(funcs)
    status = "supported" if (text and n >= MIN_FUNCTIONS) else "partial"
    detail = f"functions={n} externals={doc.get('node_count', 0) - n} decompile({probe})=" \
             f"{'ok' if text else 'failed'}"
    if n < MIN_FUNCTIONS:
        detail += "; discovery found only entry-reachable code (no .pdata / symbols)"
    return {"status": status, "functions": n, "detail": detail}


def analyse(binary):
    """Whole-binary analysis from nothing: `hexray <file> callgraph all --json` (function
    discovery + direct/indirect call edges), REPEAT fresh processes, medians. No
    pseudocode is produced (hexray has no whole-binary decompile) and nothing is
    persisted (`disk` 0). `functions` counts internal (non-import) nodes; `externals`
    the import/PLT nodes."""
    runs = [_hexray(binary, "callgraph", "all", "--json") for _ in range(REPEAT)]
    last = next((r for r in reversed(runs) if r["exit"] == 0), runs[-1])
    doc = _graph_from(last)
    if doc is None:
        out = _median_runs(runs, functions=0, disk=0, status="failed", persisted=False)
        out["error"] = _error(last)
        return out
    _graph[binary] = doc
    n = len(_internal(doc))
    status = "complete" if n >= MIN_FUNCTIONS else "partial"
    return _median_runs(runs, functions=n, externals=doc.get("node_count", 0) - n,
                        edges=doc.get("edge_count"), disk=0, persisted=False,
                        decompiled=False, status=status, mode="callgraph all --json",
                        output_bytes=len(last["stdout"]))


_HEADER = re.compile(r"^(Decompiling .* at 0x[0-9a-fA-F]+|\(auto-selected .*\))\s*$")


def _pseudo_text(r):
    if r["exit"] != 0:
        return None
    lines = r["stdout"].splitlines()
    while lines and (not lines[0].strip() or _HEADER.match(lines[0].strip())):
        lines = lines[1:]
    text = "\n".join(lines).strip("\n")
    return text if "{" in text else None


def _decompile_proc(binary, addr):
    return _hexray(binary, "decompile", _hex(addr))


def first_answer(binary, addr):
    """One `hexray <file> decompile ADDR` process (nothing is cached, so every process
    starts empty): parse, symbol/relocation tables, CFG, then the function's C."""
    runs = [_decompile_proc(binary, addr) for _ in range(REPEAT)]
    text = next((_pseudo_text(r) for r in runs if _pseudo_text(r)), None)
    out = _median_runs(runs, text=text, processes=1)
    if not text:
        out["error"] = _error(runs[-1])
    return out


def _session(binary, commands):
    script = ("\n".join(commands + ["quit"]) + "\n").encode()
    return run_measured([CLI, corpus_path(binary), "session", "new", "-o", "s.hrp"],
                        stdin=script)


def live_read(binary, addr, k=None):
    """Marginal cost of one more `decompile ADDR` in a running `session new` REPL:
    (session with k decompiles - session with none) / k, CPU and wall, medians of
    REPEAT pairs. The REPL holds the parsed image but no analysis cache."""
    k = k or max(REPEAT, 3)
    walls, cpus = [], []
    for _ in range(REPEAT):
        base = _session(binary, [])
        many = _session(binary, [f"decompile {_hex(addr)}"] * k)
        if base["exit"] != 0 or many["exit"] != 0 or base["cpu"] is None or many["cpu"] is None:
            continue
        walls.append((many["wall"] - base["wall"]) / k)
        cpus.append((many["cpu"] - base["cpu"]) / k)
    if not walls:
        return None
    return {"wall": _med(walls), "cpu": _med(cpus), "requests_per_session": k,
            "via": "session new REPL on stdin"}


def warm_read(binary, addr, with_live=True):
    """hexray persists no analysis, so a warm read is another fresh process: the same
    measurement as first_answer (`persisted: False`, `warm_cache_used: False`). `live`
    is the in-REPL marginal decompile cost (live_read)."""
    out = first_answer(binary, addr)
    out.update(persisted=False, warm_cache_used=False)
    if with_live:
        out["live"] = live_read(binary, addr)
    return out


def list_functions(binary):
    """Every internal (non-import) node of `callgraph all --json`."""
    doc = _callgraph(binary)
    return sorted(((hex(n["address"]), n.get("name")) for n in _internal(doc)),
                  key=lambda row: int(row[0], 16))


def decompile(binary, addr):
    """Pseudocode from a fresh `decompile ADDR` process, header lines removed."""
    return _pseudo_text(_decompile_proc(binary, addr))


# ------------------------------------------------------------------ agent tasks
# Each is cold: a fresh hexray process re-parses the image.

_SYM = re.compile(r"^0x([0-9a-fA-F]+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(.+?)\s*$")


def _name_matches(sym, name):
    bare = name.lstrip("_")
    s = sym.split("@", 1)[0]
    return sym == name or s == name or s.lstrip("_") == bare


def find_by_name(binary, name):
    """One `hexray <file> symbols` process; exact match on the name, ignoring leading
    underscores (Mach-O) and `@version` suffixes (ELF imports). Undefined (address 0)
    symbols are dropped. Discovered `sub_*` names are not symbols, so they are not found
    this way."""
    r = _hexray(binary, "symbols")
    _cost([r])
    if r["exit"] != 0:
        return None, 1
    hits = []
    for ln in r["stdout"].splitlines():
        m = _SYM.match(ln.strip())
        if m and int(m.group(1), 16) and _name_matches(m.group(5), name):
            hits.append(_hex(int(m.group(1), 16)))
    return (_by_addr(hits) or None), 1


def _xref_doc(binary, addr, calls_only=False):
    args = ["xrefs", _hex(addr), "--json"] + (["--calls-only"] if calls_only else [])
    r = _hexray(binary, *args)
    return r, _json(r)


def _entry_of(ref):
    try:
        return _hex(int(ref["from"], 16) - int(ref.get("from_offset") or "0x0", 16))
    except (KeyError, ValueError):
        return None


def find_by_string(binary, text, max_strings=32):
    """`strings --json --search TEXT` (1 process), then one `xrefs STRADDR --json` per
    string whose content contains TEXT (N processes, at most `max_strings`). Answer: the
    entries (from - from_offset) of the functions with a reference."""
    r = _hexray(binary, "strings", "--json", "--search", text)
    doc = _json(r)
    runs = [r]
    if doc is None:
        _cost(runs)
        return None, 1
    rows = [s for s in doc.get("strings", []) if text in (s.get("content") or "")]
    found = set()
    for s in rows[:max_strings]:
        xr, xd = _xref_doc(binary, s["address"])
        runs.append(xr)
        for ref in (xd or {}).get("references", []):
            e = _entry_of(ref)
            if e:
                found.add(e)
    _cost(runs, strings_matched=len(rows), strings_queried=min(len(rows), max_strings))
    return (_by_addr(found) or None), len(runs)


def find_by_address(binary, addr):
    """One `callgraph all --json` process; the nearest discovered internal entry <= addr.
    hexray reports no function extents and has no containing-function query, so the
    answer is approximate (an address past the end of the last function still maps to
    it)."""
    r = _hexray(binary, "callgraph", "all", "--json")
    doc = _graph_from(r)
    _cost([r])
    if doc is None:
        return None, 1
    a = int(_hex(addr), 16)
    best = None
    for n in _internal(doc):
        if n["address"] <= a and (best is None or n["address"] > best["address"]):
            best = n
    _last_cost["approximate"] = True
    return ({"address": hex(best["address"]), "name": best.get("name"),
             "approximate": True} if best else None), 1


def xrefs_to(binary, addr):
    """One `xrefs ADDR --json`: sorted distinct source addresses of every reference kind
    (Call, Jump, DataAddress, DataRead, ...). Kinds are counted in last_cost."""
    r, doc = _xref_doc(binary, addr)
    _cost([r])
    if doc is None:
        return None, 1
    refs = doc.get("references", [])
    kinds = {}
    for x in refs:
        kinds[x.get("type")] = kinds.get(x.get("type"), 0) + 1
    _last_cost["by_kind"] = kinds
    return _by_addr(x["from"] for x in refs if x.get("from")), 1


def callers(binary, addr):
    """One `xrefs ADDR --json --calls-only`; each caller is the entry of the function
    holding the call site (from - from_offset, hexray's own attribution)."""
    r, doc = _xref_doc(binary, addr, calls_only=True)
    _cost([r])
    if doc is None:
        return None, 1
    calls = [x for x in doc.get("references", []) if x.get("type") == "Call"]
    found = {e for e in (_entry_of(x) for x in calls) if e}
    _last_cost["call_sites"] = len(calls)
    return (_by_addr(found) or None), 1
