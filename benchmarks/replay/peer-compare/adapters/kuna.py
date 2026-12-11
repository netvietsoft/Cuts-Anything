"""Adapter for kuna (https://github.com/Noelo-Lab/kuna), the `kuna` CLI.

Interface: see README.md in this directory. Standard library only; run inside WSL/Linux
as root (the peer directories are under /root).

What kuna offers headlessly (commit 00a2bc1, workspace version from `kuna --version`):
- One Rust binary, `kuna <subcommand> <file> ...`, built from `decompiler/` with
  `cargo build --release --offline -p kuna-cli` (no `embed-specs`). The SLEIGH specs are
  compiled offline by kuna itself (`kuna specs -a /src/specs`) and copied with the binary
  to PEER/bin/specs; every run gets `KUNA_SPECS=/tool/specs`.
- No MCP server and no analysis cache: upstream's agent skill says so explicitly ("a CLI
  on PATH, not an MCP server ... saves no analysis state between invocations"). Every
  process loads and analyses the image again.
- The only durable artifact is a project export, `kuna decompile-project <file> --stream
  -o DIR`: `<name>.c` (every function's C), `.h`, `.asm`, README.md and `index.jsonl`
  (one JSON record per finished function: name, addr, size, error, c_offset, c_len into
  the `.c`). Agents are told to export once and then read those files with rg / byte
  offsets. `analyse` is that export (whole-binary decompilation, persisted), with
  `--jobs 1` because one CPU is measured; `warm_read` and `decompile` read the export.
- Queries used for the agent tasks, all one process: `functions --json [--filter RE]`,
  `strings --json --filter RE --encoding all`, `xrefs --to ADDR --json`,
  `decompile FILE ADDR --addr`.

Every peer process runs inside the offline bubblewrap sandbox below and, when timed,
under taskset with /usr/bin/time INSIDE bwrap (outside it the PID namespace hides the
tool's rusage; see README.md). kuna re-executes itself for single-function decompiles
(`kuna decomp_dbg`); GNU time waits for kuna, which waits for that child, so CPU and RSS
include it (RSS is the larger of the two processes, as wait4 reports).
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

NAME = "kuna"
VERSION = "00a2bc1c66812ea319e33df76f8ee03340e1bd26"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
PEER = PEER_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "1")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
# Whole-binary export budget (the Borer gate's SWEEP_BUDGET_S is 900 s).
ANALYSE_BUDGET = float(os.environ.get("SWEEP_BUDGET_S", "900"))
# Where decompile() reads pseudocode: "export" (the persisted project export when one
# exists, else a fresh `kuna decompile`) or "process" (always a fresh process).
DECOMPILE_SOURCE = os.environ.get("KUNA_DECOMPILE_SOURCE", "export")
GNU_TIME = "/usr/bin/time"

CLI = "/tool/kuna"
TIME_FILE = ".gnu-time"

_last_cost = {}


def last_cost():
    return dict(_last_cost)


# ------------------------------------------------------------------ sandbox

def sandbox(argv, work="/tmp"):
    """Offline bwrap: no network, read-only /usr, corpus at /corpus, PEER/bin at /tool
    (kuna and its compiled specs), only PEER/out writable (at /out). HOME, the XDG cache
    and cwd are `work` (a per-call dir under /out, or the tmpfs /tmp)."""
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
        "--setenv", "XDG_CACHE_HOME", work + "/.cache",
        "--setenv", "KUNA_SPECS", "/tool/specs",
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
    cwd/HOME is a fresh dir under PEER/out/work, removed afterwards unless `keep`.
    Returns wall, cpu, rss (GNU time's figures for the peer process and its waited
    children), wall_outer, stdout, stderr, exit code, retained disk bytes."""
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
    if r["exit"] != 0:
        return None
    try:
        return json.loads(r["stdout"])
    except ValueError:
        return None


def _kuna(*args, **kw):
    return run_measured([CLI, *args], **kw)


def _hex(v):
    return hex(v) if isinstance(v, int) else hex(int(str(v), 16))


def _by_addr(addrs):
    return sorted(set(addrs), key=lambda a: int(a, 16))


# ------------------------------------------------------------------ project export

def export_dir(binary):
    """Host path of the persisted export of `binary` (left by analyse())."""
    return PEER / "out" / "proj" / Path(binary).name


def _index(binary):
    """index.jsonl records of the export, {int addr: record}; None when absent."""
    path = export_dir(binary) / "index.jsonl"
    if not path.is_file():
        return None
    out = {}
    with open(path, "rb") as fh:
        for raw in fh:
            if not raw.endswith(b"\n"):
                break  # an unfinished record (upstream: defer it)
            try:
                rec = json.loads(raw)
            except ValueError:
                continue
            try:
                out[int(str(rec["addr"]), 16) if isinstance(rec["addr"], str) else int(rec["addr"])] = rec
            except (KeyError, ValueError):
                continue
    return out


def _c_file(binary):
    cs = sorted(export_dir(binary).glob("*.c"))
    return cs[0] if cs else None


def _export_text(binary, addr):
    idx = _index(binary)
    if not idx:
        return None, "no export"
    rec = idx.get(int(_hex(addr), 16))
    if rec is None:
        return None, "function not in export"
    if rec.get("error"):
        return None, str(rec["error"])[:300]
    c = _c_file(binary)
    if c is None or rec.get("c_offset") is None:
        return None, "no C block"
    with open(c, "rb") as fh:
        fh.seek(int(rec["c_offset"]))
        text = fh.read(int(rec["c_len"])).decode("utf-8", "replace")
    return _strip_header(text) or None, None


def _strip_header(text):
    """Drop the export's `// Function: <name> @ <addr>` header line."""
    lines = text.strip("\n").splitlines()
    while lines and lines[0].startswith("// Function:"):
        lines = lines[1:]
    return "\n".join(lines).strip("\n")


# ------------------------------------------------------------------ interface

def supports(binary):
    """`kuna functions <file> --summary --json`: loads and analyses the image.
    kuna decompiles every SLEIGH architecture it loads, so a loaded image with
    functions is `supported`."""
    r = _kuna("functions", corpus_path(binary), "--summary", "--json")
    doc = _json(r)
    if doc is None:
        detail = _error(r)
        low = detail.lower()
        st = "unsupported" if ("unrecognized" in low or "not in recognized" in low
                               or "unsupported" in low) else "failed"
        return {"status": st, "detail": detail}
    summ = doc.get("summary") or {}
    n = doc.get("count")
    if doc.get("error"):
        return {"status": "failed", "functions": n, "detail": str(doc["error"])[:300]}
    return {"status": "supported" if n else "failed", "functions": n,
            "code_bytes": summ.get("code_bytes"), "entry": (summ.get("entry") or {}).get("address_hex"),
            "runtime": summ.get("runtime"), "warnings": doc.get("warnings"),
            "wall": r["wall"], "cpu": r["cpu"], "rss": r["rss"],
            "detail": f"functions={n} code_bytes={summ.get('code_bytes')}"}


def _export_once(binary):
    """One timed `decompile-project --stream --jobs 1` into a fresh dir, moved to
    export_dir(binary) afterwards. Stops at ANALYSE_BUDGET; whatever index.jsonl
    announced by then is kept (`status: partial`)."""
    r = _kuna("decompile-project", corpus_path(binary), "--stream", "--jobs", "1",
              "-o", "proj", timeout=ANALYSE_BUDGET, keep=True)
    work = r.pop("work")
    dest = export_dir(binary)
    shutil.rmtree(dest, ignore_errors=True)
    dest.parent.mkdir(parents=True, exist_ok=True)
    src = work / "proj"
    if src.is_dir():
        shutil.move(str(src), str(dest))
    shutil.rmtree(work, ignore_errors=True)
    idx = _index(binary) or {}
    r["disk"] = _tree_bytes(dest) if dest.is_dir() else 0
    r["records"] = len(idx)
    r["ok"] = sum(1 for x in idx.values() if not x.get("error"))
    r["streaming_left"] = (dest / ".streaming").exists()
    return r


def discovery(binary):
    """`kuna functions <file> --json`: load + function discovery only (no
    decompilation); medians of REPEAT runs."""
    runs, n = [], None
    for _ in range(REPEAT):
        r = _kuna("functions", corpus_path(binary), "--json")
        runs.append(r)
        doc = _json(r)
        if doc is not None and n is None:
            n = len(doc.get("functions", []))
    return _median_runs(runs, functions=n)


def analyse(binary, with_discovery=True):
    """Whole-binary decompilation persisted to disk: `kuna decompile-project <file>
    --stream --jobs 1 -o DIR` from an empty dir, REPEAT times (medians). `functions` is
    the number of functions with C in the export (`records` counts failures too); `disk`
    is the export's bytes. The last run's export stays in PEER/out/proj/<binary> for
    warm_read, decompile and the tasks. `discovery` adds the cost of
    `functions --json` alone (load + discovery, no decompilation)."""
    runs = [_export_once(binary) for _ in range(REPEAT)]
    last = runs[-1]
    complete = [r for r in runs if r["exit"] == 0 and not r["timed_out"]]
    pick = complete or runs
    if not last["records"]:
        status = "failed"
    elif last["timed_out"] or last["exit"] != 0 or last["streaming_left"]:
        status = "partial"
    else:
        status = "complete"
    out = _median_runs(pick, functions=last["ok"], records=last["records"],
                       failed_functions=last["records"] - last["ok"],
                       disk=last["disk"], status=status, persisted=True,
                       budget_s=ANALYSE_BUDGET, export=str(export_dir(binary)),
                       mode="decompile-project --stream --jobs 1")
    if status != "complete":
        out["error"] = _error(last)
    if with_discovery:
        out["discovery"] = discovery(binary)
    return out


def _decompile_proc(binary, addr):
    return _kuna("decompile", corpus_path(binary), _hex(addr), "--addr")


def _pseudo_text(r):
    if r["exit"] != 0:
        return None
    return r["stdout"].strip("\n") or None


def first_answer(binary, addr):
    """One `kuna decompile <file> <addr> --addr` process (nothing is cached, so every
    process starts empty): load, analysis, then the function's C."""
    runs = [_decompile_proc(binary, addr) for _ in range(REPEAT)]
    text = next((_pseudo_text(r) for r in runs if r["exit"] == 0), None)
    out = _median_runs(runs, text=text, processes=1)
    if not text:
        out["error"] = _error(runs[-1])
    return out


def _read_export_measured(binary, addr):
    """What an agent does with the export: find the index record and read the C span.
    One sandboxed /bin/sh process (grep the index, dd the span) under the same timing
    wrapper; it is not a kuna process."""
    idx = _index(binary) or {}
    rec = idx.get(int(_hex(addr), 16))
    c = _c_file(binary)
    if rec is None or c is None or rec.get("c_offset") is None:
        return None
    rel = "/out/proj/" + Path(binary).name
    script = (f"grep -m1 -F '\"addr\":\"{_hex(addr)}\"' {rel}/index.jsonl >/dev/null; "
              f"dd if={rel}/{c.name} iflag=skip_bytes,count_bytes skip={int(rec['c_offset'])} "
              f"count={int(rec['c_len'])} status=none")
    r = run_measured(["/bin/sh", "-c", script])
    r["text"] = _strip_header(r["stdout"]) if r["exit"] == 0 else None
    return r


def warm_read(binary, addr):
    """A warm read is a process of the tool itself (the rule for every tool). kuna has no
    analysis cache and no command that reads its project export, so its read path after
    analyse() is the same fresh `kuna decompile --addr` process as first_answer, which
    re-analyses the image: those are the main figures (`via: kuna process`,
    `warm_cache_used` False). The sandboxed `sh`/`dd` read of the export that agents are
    told to do is recorded as `export_file_read`; it is not a kuna process and never
    ranks (peer-compare-1 ranked it). No live server exists."""
    out = first_answer(binary, addr)
    out.update(persisted=False, warm_cache_used=False, tool_process=True, via="kuna process", live=None,
               note="kuna keeps no analysis cache and has no reader for its export: a fresh process")
    runs = []
    for _ in range(REPEAT):
        r = _read_export_measured(binary, addr)
        if r is None:
            break
        runs.append(r)
    if runs:
        fr = _median_runs(runs, processes=1, via="export-files (sh + dd, not a kuna process)")
        fr["text_found"] = any(r["text"] for r in runs)
        out["export_file_read"] = fr
    return out


_func_cache = {}


def _functions_doc(binary):
    doc = _func_cache.get(binary)
    if doc is None:
        r = _kuna("functions", corpus_path(binary), "--json")
        doc = _json(r)
        if doc is None:
            raise RuntimeError(f"functions --json failed: {_error(r)}")
        _func_cache[binary] = doc
    return doc


def _faddr(f):
    return _hex(f.get("address_hex") or f.get("address"))


def list_functions(binary):
    """Every function from `kuna functions <file> --json` (the callable-symbol
    inventory: discovered entries, imports and thunks)."""
    doc = _functions_doc(binary)
    return sorted(((_faddr(f), f.get("name")) for f in doc.get("functions", [])),
                  key=lambda row: int(row[0], 16))


def decompile(binary, addr):
    """C from the persisted export when it holds the function (KUNA_DECOMPILE_SOURCE
    `export`, the default), else from a fresh `kuna decompile --addr` process."""
    if DECOMPILE_SOURCE == "export":
        text, _err = _export_text(binary, addr)
        if text:
            return text
    return _pseudo_text(_decompile_proc(binary, addr))


# ------------------------------------------------------------------ agent tasks
# Each is cold (a fresh kuna process re-analyses the image; kuna keeps no cache).

def find_by_name(binary, name):
    """One `kuna functions <file> --json --filter '^(_?)name$'` (the regex matches the
    name or any alias; the optional underscore covers Mach-O symbols)."""
    bare = name[1:] if name.startswith("_") else name
    r = _kuna("functions", corpus_path(binary), "--json", "--filter",
              "^_?" + re.escape(bare) + "$")
    doc = _json(r)
    _cost([r])
    if doc is None:
        return None, 1
    funcs = doc.get("functions", [])
    exact = [f for f in funcs if f.get("name") == name or name in (f.get("aliases") or [])]
    hits = exact or funcs
    return (_by_addr(_faddr(f) for f in hits) or None), 1


def find_by_string(binary, text):
    """One `kuna strings <file> --json --encoding all --filter RE`: every literal that
    contains `text`, each with the functions referencing it."""
    r = _kuna("strings", corpus_path(binary), "--json", "--encoding", "all",
              "--filter", re.escape(text))
    doc = _json(r)
    if doc is None:
        _cost([r])
        return None, 1
    rows = [s for s in doc.get("strings", []) if text in (s.get("text") or "")]
    found = {_faddr(f) for s in rows for f in (s.get("functions") or [])}
    _cost([r], strings_matched=len(rows))
    return (_by_addr(found) or None), 1


def find_by_address(binary, addr):
    """One `kuna functions <file> --json`; the containing function is the entry with
    address <= addr < address + size (`size` is kuna's upper-bound extent, entry to next
    entry). kuna has no point query, so the agent picks it from the listing."""
    r = _kuna("functions", corpus_path(binary), "--json")
    doc = _json(r)
    _cost([r])
    if doc is None:
        return None, 1
    a = int(_hex(addr), 16)
    best = None
    for f in doc.get("functions", []):
        start, size = int(_faddr(f), 16), int(f.get("size") or 0)
        if start <= a < start + max(size, 1) and (best is None or start > best[0]):
            best = (start, f.get("name"))
    return ({"address": hex(best[0]), "name": best[1]} if best else None), 1


def _xrefs(binary, addr):
    r = _kuna("xrefs", corpus_path(binary), "--to", _hex(addr), "--json")
    _cost([r])
    return _json(r)


def xrefs_to(binary, addr):
    """One `kuna xrefs <file> --to ADDR --json`: code references (call, jump, data,
    read, write). Stored-pointer rows (`data_refs`) are counted in last_cost only."""
    doc = _xrefs(binary, addr)
    if doc is None:
        return None, 1
    rows = doc.get("xrefs", [])
    _last_cost["by_kind"] = {}
    for x in rows:
        _last_cost["by_kind"][x.get("kind")] = _last_cost["by_kind"].get(x.get("kind"), 0) + 1
    _last_cost["data_refs"] = doc.get("data_refs_count")
    return _by_addr(_hex(x.get("from_address_hex") or x.get("address_hex")) for x in rows), 1


def callers(binary, addr):
    """The same single `xrefs --to` call; rows of kind `call` carry `from_function`."""
    doc = _xrefs(binary, addr)
    if doc is None:
        return None, 1
    calls = [x for x in doc.get("xrefs", []) if x.get("kind") == "call"]
    found = {_faddr(x["from_function"]) for x in calls if x.get("from_function")}
    _last_cost["call_sites"] = len(calls)
    _last_cost["call_sites_without_function"] = sum(1 for x in calls if not x.get("from_function"))
    return (_by_addr(found) or None), 1
