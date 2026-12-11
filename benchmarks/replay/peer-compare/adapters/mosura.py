"""Adapter for mosura (https://github.com/jdmichaud/mosura), the `mosura` CLI.

Interface: see README.md in this directory. Standard library only; run inside WSL/Linux
as root (the peer directories are under /root).

What mosura offers headlessly (commit 658c360, `mosura --version` = 0.1.0):
- One Rust binary built with `cargo build --release --offline -p mosura-cli` (the CLI
  crate only, so mosura-core's `dev` tier, which spawns gcc, is not compiled in). The
  Ghidra 12.0.3 processor tables, compiler specs and FID databases are embedded.
- A session is a directory (`-S DIR`) holding content-addressed tables. The flow is
  `mosura -S DIR add <file>`, then `analyze` (auto-analysis, cached in the session by
  content + options), then queries: `functions`, `refs`, `symbols`, `table bodies`,
  `table blocks`, `read ADDR LEN` (bytes as hex), `decompile 0x<va>|name|--all`.
  `function.decompile` is cached per function in the session (`pure:decompile:functions`),
  so a later process reads the C back from the session.
- No MCP server, no HTTP server, no string table or string search, no xrefs/callers
  query: references are one whole-program table (`refs`), function extents are the
  `bodies` table. The adapter filters those tables as an agent would.
- Loaders: ELF, PE, MZ, LE/LX, raw and others. No Mach-O loader (Mach-O files are
  reported `unsupported`; only a raw-image load would be possible).

Sessions persisted for warm reads and the agent tasks: PEER/out/sess/<binary>, written by
analyse(). Cold measurements use a fresh session under PEER/out/work/.

Every peer process runs inside the offline bubblewrap sandbox below and, when timed,
under taskset with /usr/bin/time INSIDE bwrap (outside it the PID namespace hides the
tool's rusage; see README.md). A route that needs several processes sums wall and CPU
and takes the largest RSS.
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

NAME = "mosura"
VERSION = "658c3604523a73fb9e75fd1a8d809807a7d8b0b9"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
PEER = PEER_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "1")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
# Budget of the whole-binary `decompile --all` step (the Borer gate's SWEEP_BUDGET_S).
ANALYSE_BUDGET = float(os.environ.get("SWEEP_BUDGET_S", "900"))
# Repetitions of analyse() (each is a full `decompile --all`); defaults to REPEAT.
ANALYSE_REPEAT = int(os.environ.get("MOSURA_ANALYSE_REPEAT", str(REPEAT)))
# Agent tasks: "cold" (default; a fresh session per task, so add + analyze are counted,
# as the agent is given only the binary) or "warm" (the session analyse() left).
TASK_MODE = os.environ.get("MOSURA_TASK_MODE", "cold")
GNU_TIME = "/usr/bin/time"

CLI = "/tool/mosura"
TIME_FILE = ".gnu-time"
SETUP_CALLS = 2  # `add` + `analyze`

# RefType as numbered in the `references` table (mosura-core analysis/program/reference.rs)
REF_TYPES = ["DATA", "READ", "WRITE", "UNCONDITIONAL_JUMP", "CONDITIONAL_JUMP",
             "COMPUTED_JUMP", "CONDITIONAL_COMPUTED_JUMP", "UNCONDITIONAL_CALL",
             "CONDITIONAL_CALL", "COMPUTED_CALL", "CONDITIONAL_COMPUTED_CALL",
             "CALL_TERMINATOR", "COMPUTED_CALL_TERMINATOR", "INDIRECTION", "PARAM"]
CALL_TYPES = {7, 8, 9, 10, 11, 12}

_last_cost = {}


def last_cost():
    return dict(_last_cost)


# ------------------------------------------------------------------ sandbox

def sandbox(argv, work="/tmp"):
    """Offline bwrap: no network, read-only /usr, corpus at /corpus, PEER/bin at /tool,
    only PEER/out writable (at /out). HOME and cwd are `work` (mosura reads HOME only to
    find its optional machine config)."""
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


def _inner(host_path):
    """Sandbox path of a host path under PEER/out."""
    return "/out/" + str(Path(host_path).relative_to(PEER / "out"))


def _fresh_dir(kind="work"):
    root = PEER / "out" / kind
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


def run_measured(argv, timeout=None, stdout_to=None, budget=None):
    """One sandboxed process: `taskset -c CPU bwrap ... /usr/bin/time -o ... <argv>`,
    cwd/HOME a fresh dir under PEER/out/work (removed afterwards). With `stdout_to` (a
    sandbox path) stdout goes to that file through `sh -c 'exec ... >FILE'` (exec, so
    GNU time still measures mosura itself). With `budget` (seconds) coreutils `timeout`
    runs inside GNU time, so a budget stop still reports the CPU and RSS spent."""
    work = _fresh_dir()
    inner = _inner(work)
    if stdout_to:
        argv = ["/bin/sh", "-c", 'f="$1"; shift; exec "$@" >"$f"', "sh", stdout_to, *argv]
    if budget:
        argv = ["/usr/bin/timeout", "-k", "10", str(int(budget)), *argv]
        timeout = budget + 120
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
    shutil.rmtree(work, ignore_errors=True)
    res = {"wall_outer": wall, "exit": code, "timed_out": timed_out,
           "stdout": out.decode("utf-8", "replace"), "stderr": err.decode("utf-8", "replace")}
    res.update(figures or {"wall": wall, "cpu": None, "rss": None})
    if budget and code == 124:  # coreutils timeout: the budget ran out
        res["timed_out"] = True
    return res


def _error(r):
    if r["timed_out"]:
        return "timeout"
    tail = [ln for ln in (r["stderr"].strip() or r["stdout"].strip()).splitlines() if ln.strip()]
    errs = [ln for ln in tail if "MOSURA_ERR" in ln or ln.lower().startswith("error")]
    return ((errs or tail or [f"exit {r['exit']}"])[-1])[:300]


def _med(vals):
    vals = [v for v in vals if v is not None]
    return statistics.median(vals) if vals else None


def _sum_runs(runs):
    """Several processes of one route: wall and CPU summed, RSS the largest."""
    return {"wall": sum(r["wall"] or 0.0 for r in runs),
            "cpu": sum(r["cpu"] or 0.0 for r in runs) if all(r["cpu"] is not None for r in runs) else None,
            "rss": max((r["rss"] or 0) for r in runs) or None,
            "exit": next((r["exit"] for r in runs if r["exit"] != 0), 0),
            "timed_out": any(r["timed_out"] for r in runs),
            "processes": len(runs),
            "stdout": runs[-1]["stdout"] if runs else "",
            "stderr": "".join(r["stderr"] for r in runs)}


def _median_runs(rs, **extra):
    ok = [r for r in rs if r["exit"] == 0]
    pick = ok or rs
    out = {"wall": _med(r["wall"] for r in pick), "cpu": _med(r["cpu"] for r in pick),
           "rss": _med(r["rss"] for r in pick),
           "samples": [{k: r.get(k) for k in ("wall", "cpu", "rss", "exit", "timed_out", "processes")}
                       for r in rs]}
    out.update(extra)
    return out


def _cost(runs, **extra):
    _last_cost.clear()
    _last_cost.update(wall=sum(r["wall"] or 0.0 for r in runs),
                      cpu=sum(r["cpu"] or 0.0 for r in runs),
                      rss=max((r["rss"] or 0) for r in runs) if runs else None,
                      processes=len(runs), **extra)
    bad = [r for r in runs if r["exit"] != 0]
    if bad:
        _last_cost["error"] = _error(bad[-1])


def _hex(v):
    return hex(v) if isinstance(v, int) else hex(int(str(v), 16))


def _by_addr(addrs):
    return sorted(set(addrs), key=lambda a: int(a, 16))


# ------------------------------------------------------------------ sessions

def session_dir(binary):
    """Host path of the persisted session of `binary` (left by analyse())."""
    return PEER / "out" / "sess" / Path(binary).name


def _mosura(sess, *args, **kw):
    """`mosura -S <session> ...`; `sess` is a host path under PEER/out."""
    return run_measured([CLI, "-S", _inner(sess), *args], **kw)


def _setup(binary, sess, timeout=None):
    """`add` + `analyze` into `sess`. Returns the two runs and the analyze summary row."""
    add = _mosura(sess, "add", corpus_path(binary), timeout=timeout)
    if add["exit"] != 0:
        return [add], None
    an = _mosura(sess, "--format", "json", "analyze", timeout=timeout)
    summary = None
    if an["exit"] == 0:
        try:
            doc = json.loads(an["stdout"])
            summary = doc[0] if isinstance(doc, list) and doc else doc
        except ValueError:
            summary = None
    return [add, an], summary


def _fresh_session(binary, timeout=None):
    sess = _fresh_dir("cold")
    runs, summary = _setup(binary, sess, timeout=timeout)
    return sess, runs, summary


def _table(sess, name):
    """One `mosura -S sess --format json table <name>` process; (run, rows or None)."""
    r = _mosura(sess, "--format", "json", "table", name)
    rows = None
    if r["exit"] == 0:
        try:
            rows = json.loads(r["stdout"])
        except ValueError:
            rows = None
    return r, rows


def _task_session(binary):
    """The session a task runs on, its setup runs (counted in cost) and a cleanup flag."""
    if TASK_MODE == "warm" and (session_dir(binary) / "program").is_dir():
        return session_dir(binary), [], False
    sess, runs, summary = _fresh_session(binary)
    return sess, runs, summary is not None


def _drop(sess, fresh):
    if fresh or (sess and str(sess).startswith(str(PEER / "out" / "cold"))):
        shutil.rmtree(sess, ignore_errors=True)


# ------------------------------------------------------------------ interface

def supports(binary):
    """`mosura identify <file>` (no analysis), then add + analyze in a fresh session.
    `supported` when analysis finds functions; Mach-O has no loader (`unsupported`).
    `setup` is the add + analyze cost (a timeout is CALL_TIMEOUT_S of wall time)."""
    ident = run_measured([CLI, "--format", "json", "identify", corpus_path(binary)])
    detail = None
    if ident["exit"] == 0:
        try:
            detail = json.loads(ident["stdout"])
        except ValueError:
            detail = None
    sess, runs, summary = _fresh_session(binary)
    shutil.rmtree(sess, ignore_errors=True)
    setup = {k: v for k, v in _sum_runs(runs).items() if k in ("wall", "cpu", "rss", "timed_out")}
    if summary is None:
        err = _error(runs[-1])
        low = err.lower()
        st = "unsupported" if any(k in low for k in ("unsupported", "no loader", "not recognized",
                                                     "unrecognized", "unknown format",
                                                     "no claiming")) else "failed"
        return {"status": st, "detail": err, "identify": detail, "setup": setup}
    n = summary.get("functions")
    return {"status": "supported" if n else "failed", "functions": n, "setup": setup,
            "language": summary.get("language"), "compiler": summary.get("compiler"),
            "detail": f"{summary.get('language')} {summary.get('compiler')} functions={n}"}


_DECOMP_HDR = re.compile(r"^/\* ===== (0x[0-9a-fA-F]+) ===== \*/$", re.M)


def _split_all(text):
    """`decompile --all` output -> {addr: text or None (failed)}."""
    out = {}
    parts = _DECOMP_HDR.split(text)
    for i in range(1, len(parts) - 1, 2):
        body = parts[i + 1].strip("\n")
        out[_hex(parts[i])] = None if body.startswith("/* decompile failed") else body
    return out


def _analyse_once(binary):
    """add + analyze + `decompile --all` (stdout to a file in the session) in a fresh
    session, which becomes session_dir(binary)."""
    dest = session_dir(binary)
    shutil.rmtree(dest, ignore_errors=True)
    dest.parent.mkdir(parents=True, exist_ok=True)
    setup, summary = _setup(binary, dest)
    res = {"analysis": _sum_runs(setup), "summary": summary}
    if summary is None:
        res.update(_sum_runs(setup))
        res["decompiled"] = res["failed_functions"] = res["external_functions"] = 0
        res["pending_functions"] = 0
        return res
    dec = _mosura(dest, "decompile", "--all", budget=ANALYSE_BUDGET,
                  stdout_to=_inner(dest) + "/all.c")
    total = _sum_runs(setup + [dec])
    res.update(total)
    try:
        texts = _split_all((dest / "all.c").read_text("utf-8", "replace"))
    except OSError:
        texts = {}
    # Import entries live in the EXTERNAL block (Ghidra-style fake addresses, no body);
    # their decompile always fails, so they are counted apart (untimed `table blocks`).
    _r, blocks = _table(dest, "blocks")
    ext = [(int(b["start"]), int(b["end"])) for b in blocks or [] if b.get("name") == "EXTERNAL"]

    def is_ext(a):
        a = int(a, 16)
        return any(lo <= a <= hi for lo, hi in ext)
    res["decompiled"] = sum(1 for t in texts.values() if t)
    res["external_functions"] = sum(1 for a, t in texts.items() if not t and is_ext(a))
    res["failed_functions"] = sum(1 for a, t in texts.items() if not t and not is_ext(a))
    res["pending_functions"] = max(0, int(summary.get("functions") or 0) - len(texts))
    res["decompile_step"] = {k: dec.get(k) for k in ("wall", "cpu", "rss", "exit", "timed_out")}
    if dec["exit"] != 0 and not dec["timed_out"]:
        res["decompile_error"] = _error(dec)
    res["disk"] = _tree_bytes(dest)
    res["disk_without_c_dump"] = res["disk"] - (dest / "all.c").stat().st_size \
        if (dest / "all.c").exists() else res["disk"]
    return res


def analyse(binary):
    """Whole-binary analysis and decompilation persisted in a session, from nothing:
    `add`, `analyze`, `decompile --all` (three processes, summed; budget ANALYSE_BUDGET on
    the last), REPEAT times (medians). `functions` is the analyze summary's function
    count (import entries in the EXTERNAL block included); `decompiled`,
    `failed_functions` (non-external), `external_functions` (EXTERNAL-block entries, which
    have no body and always fail) and `pending_functions` (not reached within the budget)
    count the `--all` output. `status` is `partial` on a budget stop or a non-external
    failure. `analysis` gives
    the add + analyze figures alone. `disk` is the session's bytes (its per-function
    decompile cache and tables) including the `all.c` dump; `disk_without_c_dump`
    excludes it. The last session stays for warm_read and the tasks."""
    runs = [_analyse_once(binary) for _ in range(ANALYSE_REPEAT)]
    last = runs[-1]
    if last["summary"] is None:
        return {"wall": last["wall"], "cpu": last["cpu"], "rss": last["rss"], "functions": 0,
                "disk": 0, "status": "failed", "error": _error(last), "runs": len(runs)}
    timed = last.get("decompile_step", {}).get("timed_out")
    status = "complete" if last["exit"] == 0 and not timed and not last["failed_functions"] else "partial"
    out = _median_runs(runs, functions=last["summary"].get("functions"),
                       decompiled=last["decompiled"], failed_functions=last["failed_functions"],
                       external_functions=last["external_functions"],
                       pending_functions=last["pending_functions"],
                       disk=last["disk"], disk_without_c_dump=last["disk_without_c_dump"],
                       status=status, persisted=True, runs=len(runs), budget_s=ANALYSE_BUDGET,
                       session=str(session_dir(binary)),
                       analysis=_median_runs([r["analysis"] for r in runs]),
                       summary=last["summary"], mode="add + analyze + decompile --all")
    if timed:
        out["error"] = "decompile --all exceeded the budget"
    elif last.get("decompile_error"):
        out["error"] = last["decompile_error"]
    return out


def _decompile_text(r):
    if r["exit"] != 0:
        return None
    return r["stdout"].strip("\n") or None


def first_answer(binary, addr):
    """From nothing: a fresh session, `add` + `analyze` + `decompile 0x<addr>` (three
    processes, summed); REPEAT times, medians."""
    runs, text, err = [], None, None
    for _ in range(REPEAT):
        sess, setup, summary = _fresh_session(binary)
        seq = list(setup)
        if summary is not None:
            d = _mosura(sess, "decompile", _hex(addr))
            seq.append(d)
            t = _decompile_text(d)
            if t and text is None:
                text = t
            if not t:
                err = _error(d)
        else:
            err = _error(setup[-1])
        shutil.rmtree(sess, ignore_errors=True)
        runs.append(_sum_runs(seq))
    out = _median_runs(runs, text=text, processes=3)
    if not text:
        out["error"] = err
    return out


def warm_read(binary, addr):
    """A fresh `mosura -S <session> decompile 0x<addr>` process on the session analyse()
    left (its per-function decompile cache holds the C when `decompile --all` reached
    the function). When `decompile --all` stopped before the function (budget), the
    first process that asks decompiles and caches it; `not_in_decompile_all` flags that
    case (samples[0] is then a cache miss unless an earlier call already cached it). No server exists, so there is no `live`
    figure."""
    sess = session_dir(binary)
    cached = None
    try:
        cached = _hex(addr) in _split_all((sess / "all.c").read_text("utf-8", "replace"))
    except OSError:
        pass
    if not (sess / "program").is_dir():
        out = first_answer(binary, addr)
        out.update(persisted=False, warm_cache_used=False, note="no analysed session; cold route")
        return out
    runs = [_mosura(sess, "decompile", _hex(addr)) for _ in range(REPEAT)]
    text = next((_decompile_text(r) for r in runs if r["exit"] == 0), None)
    out = _median_runs(runs, text=text, processes=1, persisted=True, warm_cache_used=True,
                       live=None, not_in_decompile_all=(cached is False))
    if not text:
        out["error"] = _error(runs[-1])
    return out


def _functions_rows(sess):
    r, rows = _table(sess, "functions")
    return r, rows


def list_functions(binary):
    """Every row of the `functions` table (entry, name), from the persisted session when
    it exists, else a fresh one."""
    sess, setup, fresh = (session_dir(binary), [], False) if (session_dir(binary) / "program").is_dir() \
        else _task_session(binary)
    r, rows = _functions_rows(sess)
    _drop(sess, fresh)
    if rows is None:
        raise RuntimeError(f"functions table failed: {_error(r)}")
    return sorted(((_hex(x["entry"]), x.get("name")) for x in rows), key=lambda t: int(t[0], 16))


def decompile(binary, addr):
    """C for one function from the persisted session (cached when analyse() decompiled
    it), else from a fresh session."""
    sess = session_dir(binary)
    if (sess / "program").is_dir():
        return _decompile_text(_mosura(sess, "decompile", _hex(addr)))
    sess, setup, summary = _fresh_session(binary)
    try:
        if summary is None:
            return None
        return _decompile_text(_mosura(sess, "decompile", _hex(addr)))
    finally:
        shutil.rmtree(sess, ignore_errors=True)


# ------------------------------------------------------------------ agent tasks
# calls_needed counts the setup processes (`add`, `analyze`) when TASK_MODE is cold.

def _task(binary, fn):
    sess, setup, fresh = _task_session(binary)
    try:
        if TASK_MODE != "warm" and not fresh:
            _cost(setup, mode=TASK_MODE)
            return None, len(setup)
        answer, runs, extra = fn(sess)
        _cost(setup + runs, mode=TASK_MODE, setup_calls=len(setup), **extra)
        return answer, len(setup) + len(runs)
    finally:
        _drop(sess, fresh)


def find_by_name(binary, name):
    """`functions` table (one process); exact name match (a leading underscore is
    tolerated for Mach-O-style symbols)."""
    def fn(sess):
        r, rows = _functions_rows(sess)
        if rows is None:
            return None, [r], {}
        bare = name.lstrip("_")
        hits = [x for x in rows if x.get("name") == name or (x.get("name") or "").lstrip("_") == bare]
        return (_by_addr(_hex(x["entry"]) for x in hits) or None), [r], {}
    return _task(binary, fn)


def _containing(bodies, a):
    """The function whose body range [min, max] holds `a` (bodies may have several
    ranges per function)."""
    best = None
    for b in bodies:
        lo, hi = int(b["min"]), int(b["max"])
        if lo <= a <= hi:
            e = int(b["fn_entry"])
            if best is None or e > best:
                best = e
    return best


def find_by_address(binary, addr):
    """`table bodies` (one process): the function whose body range holds `addr`; the
    name comes from a second `functions` process."""
    a = int(_hex(addr), 16)

    def fn(sess):
        r, bodies = _table(sess, "bodies")
        if bodies is None:
            return None, [r], {}
        e = _containing(bodies, a)
        if e is None:
            return None, [r], {}
        r2, rows = _functions_rows(sess)
        name = next((x.get("name") for x in rows or [] if int(x["entry"]) == e), None)
        return {"address": hex(e), "name": name}, [r, r2], {}
    return _task(binary, fn)


def _refs(sess):
    r = _mosura(sess, "--format", "json", "refs")
    rows = None
    if r["exit"] == 0:
        try:
            rows = json.loads(r["stdout"])
        except ValueError:
            rows = None
    return r, rows


def xrefs_to(binary, addr):
    """`refs` (the whole reference table, one process) filtered on `to == addr`."""
    a = int(_hex(addr), 16)

    def fn(sess):
        r, rows = _refs(sess)
        if rows is None:
            return None, [r], {}
        hits = [x for x in rows if int(x["to"]) == a]
        kinds = {}
        for x in hits:
            k = REF_TYPES[x["type"]] if 0 <= x["type"] < len(REF_TYPES) else str(x["type"])
            kinds[k] = kinds.get(k, 0) + 1
        return _by_addr(_hex(x["from"]) for x in hits), [r], {"by_kind": kinds}
    return _task(binary, fn)


def callers(binary, addr):
    """`refs` filtered on call-type references to `addr`, then `table bodies` to map each
    call site to its function (two processes)."""
    a = int(_hex(addr), 16)

    def fn(sess):
        r, rows = _refs(sess)
        if rows is None:
            return None, [r], {}
        sites = [int(x["from"]) for x in rows if int(x["to"]) == a and x["type"] in CALL_TYPES]
        if not sites:
            return [], [r], {"call_sites": 0}
        r2, bodies = _table(sess, "bodies")
        if bodies is None:
            return None, [r, r2], {}
        found, orphan = set(), 0
        for s in sites:
            e = _containing(bodies, s)
            if e is None:
                orphan += 1
            else:
                found.add(hex(e))
        return _by_addr(found), [r, r2], {"call_sites": len(sites),
                                           "call_sites_without_function": orphan}
    return _task(binary, fn)


def _string_starts(data, base, text):
    """Start addresses of NUL-delimited ASCII and UTF-16LE strings in `data` that
    contain `text`."""
    starts = set()
    for needle, width in ((text.encode("utf-8"), 1), (text.encode("utf-16-le"), 2)):
        i = data.find(needle)
        while i >= 0:
            s = i
            while s - width >= 0 and data[s - width:s] != b"\0" * width:
                s -= width
            starts.add(base + s)
            i = data.find(needle, i + 1)
    return starts


def find_by_string(binary, text):
    """mosura has no string table or search. An agent can: `table blocks` (one process),
    `read START LEN` of every initialized non-executable block (one process each, hex
    bytes), scan the bytes itself for `text` (ASCII and UTF-16LE, extended back to the
    previous NUL), then `refs` for references to those string starts and `table bodies`
    to map them to functions. Flagged `agent_side_scan` in last_cost."""
    def fn(sess):
        runs = []
        r, blocks = _table(sess, "blocks")
        runs.append(r)
        if blocks is None:
            return None, runs, {}
        starts = set()
        for b in blocks:
            if b.get("execute") or not b.get("initialized"):
                continue
            lo, hi = int(b["start"]), int(b["end"])
            rr = _mosura(sess, "read", hex(lo), str(hi - lo + 1))
            runs.append(rr)
            if rr["exit"] != 0:
                continue
            try:
                data = bytes.fromhex(rr["stdout"].strip())
            except ValueError:
                continue
            starts |= _string_starts(data, lo, text)
        if not starts:
            return None, runs, {"strings_matched": 0, "agent_side_scan": True}
        r2, refs = _refs(sess)
        runs.append(r2)
        if refs is None:
            return None, runs, {}
        sites = [int(x["from"]) for x in refs if int(x["to"]) in starts]
        r3, bodies = _table(sess, "bodies")
        runs.append(r3)
        found = {hex(e) for e in (_containing(bodies or [], s) for s in sites) if e is not None}
        return (_by_addr(found) or None), runs, {"strings_matched": len(starts),
                                                 "ref_sites": len(sites),
                                                 "agent_side_scan": True}
    return _task(binary, fn)
