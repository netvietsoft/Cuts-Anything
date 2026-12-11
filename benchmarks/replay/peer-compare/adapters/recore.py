"""Adapter for recore (https://github.com/Dominik-O22/recore), the `recore-mcp` binary.

Interface: see README.md in this directory. Standard library only; run inside WSL/Linux
as root (the peer directories are under /root).

What recore offers headlessly (commit 8b094d9, crate version 0.2.0):
- `recore-mcp <tool> <binary> [args]` runs one MCP tool as a CLI process and prints its
  text answer. Tools used here: summary, functions, function, strings, xrefs, decompile.
  Errors go to stderr with exit status 1 (`Error: ...`).
- `recore-mcp` with no arguments is a stdio JSON-RPC MCP server (one request at a time;
  every binary it touched stays loaded). Tools take `path` plus the same options.
- Persistence: every process loads the whole-binary analysis from a disk cache
  ($RECORE_CACHE_DIR, one file per binary, keyed on the binary's and the program's size
  and mtime) or analyses and writes it. Names/comments/types go to $RECORE_EDITS_DIR.
  Decompiled C is NOT cached: every decompile runs Ghidra's decompiler (compiled in) in a
  child process (`recore-mcp decompile-worker ...`) that loads the cached analysis.
- `recore summary|analyze` (the core crate's dev CLI) is built too, but not used here.

State per binary lives under PEER/out/state/<binary>/ (cache/ and edits/). Cold runs use a
fresh directory under PEER/out/cold/ that is deleted afterwards.

Timing: `taskset -c CPU bwrap ... /usr/bin/time -o /out/... recore-mcp ...`. GNU time sits
INSIDE the sandbox, because outside it the PID namespace hides the tool's rusage (it reads
0.00 CPU and bwrap's 3 MiB RSS; checked on shell32: outside 0.00/3316 KiB, inside
0.59 s/95056 KiB). `wall` is the tool's own wall time from the inner GNU time,
`wall_outer` includes bwrap setup and is measured by this module around the whole command.
CPU and RSS include the decompiler worker child, which recore-mcp waits for.
"""
import json
import os
import re
import shutil
import statistics
import subprocess
import tempfile
import threading
import time
import uuid
from pathlib import Path

NAME = "recore"
VERSION = "8b094d913f927a81afdecfa794de5a2992507ac2"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
PEER = PEER_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "11")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
GNU_TIME = "/usr/bin/time"

TOOL = "/tool/recore-mcp"
BIG = "100000000"  # `--limit` that shows every row

_last_cost = {}
HEX = re.compile(r"0x[0-9a-fA-F]+")


def last_cost():
    return dict(_last_cost)


# ------------------------------------------------------------------ sandbox

def sandbox(argv, state):
    """Offline bwrap: no network, read-only /usr, corpus at /corpus, bin/ at /tool, only
    PEER/out writable (at /out). `state` is a directory name relative to PEER/out that
    holds recore's analysis cache and edits for this call."""
    st = "/out/" + state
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
        "--setenv", "RECORE_CACHE_DIR", st + "/cache",
        "--setenv", "RECORE_EDITS_DIR", st + "/edits",
        "--setenv", "LC_ALL", "C",
        "--unsetenv", "XDG_CACHE_HOME", "--unsetenv", "XDG_DATA_HOME",
        "--unshare-all", "--die-with-parent", "--new-session",
        "--chdir", "/tmp",
        *argv,
    ]


def mcp_argv(state=None):
    """Sandboxed command line of recore's stdio MCP server."""
    return ["taskset", "-c", CPU, *sandbox([TOOL], state or "mcp")]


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
    path.mkdir(parents=True, exist_ok=True)
    return path


def _gnu_time(text):
    lines = text.strip().splitlines()
    nums = lines[-1].split() if lines else []
    if len(nums) == 4 and all(n.replace(".", "", 1).isdigit() for n in nums):
        e, u, s, m = nums
        return {"wall": float(e), "cpu": float(u) + float(s), "user": float(u),
                "sys": float(s), "rss": int(m)}
    return None


def run_measured(args, state):
    """One sandboxed `recore-mcp <args>` process pinned with taskset, timed by GNU time
    inside the sandbox. Returns wall, cpu, rss, wall_outer, exit, stdout, stderr."""
    (PEER / "out" / state).mkdir(parents=True, exist_ok=True)
    tname = f".time-{uuid.uuid4().hex[:12]}"
    tfile = PEER / "out" / tname
    inner = [GNU_TIME, "-q", "-f", "%e %U %S %M", "-o", "/out/" + tname, TOOL, *args]
    cmd = ["taskset", "-c", CPU, *sandbox(inner, state)]
    start = time.perf_counter()
    timed_out = False
    try:
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=TIMEOUT)
        out, err, code = proc.stdout, proc.stderr, proc.returncode
    except subprocess.TimeoutExpired as e:
        out, err, code, timed_out = e.stdout or b"", e.stderr or b"", None, True
    wall_outer = time.perf_counter() - start
    figures = None
    try:
        figures = _gnu_time(tfile.read_text())
        tfile.unlink()
    except OSError:
        pass
    res = {"wall_outer": wall_outer, "exit": code, "timed_out": timed_out,
           "stdout": out.decode("utf-8", "replace"), "stderr": err.decode("utf-8", "replace")}
    res.update(figures or {"wall": wall_outer, "cpu": None, "rss": None})
    return res


def _error(r):
    if r["timed_out"]:
        return f"timeout after {TIMEOUT}s"
    text = (r["stderr"].strip() or r["stdout"].strip())
    return (text.replace("\n", " ") if text else f"exit {r['exit']}")[:300]


def _median_runs(runs, **extra):
    ok = [r for r in runs if r["exit"] == 0]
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


def _cost(runs, **extra):
    _last_cost.clear()
    _last_cost.update(wall=sum(r["wall"] for r in runs),
                      wall_outer=sum(r["wall_outer"] for r in runs),
                      cpu=sum(r["cpu"] or 0.0 for r in runs),
                      rss=max((r["rss"] or 0) for r in runs), processes=len(runs), **extra)
    bad = [r for r in runs if r["exit"] != 0]
    if bad:
        _last_cost["error"] = _error(bad[-1])


def _hex(value):
    return "0x%x" % int(str(value), 16)


def _ensure_state(binary):
    """The persisted analysis `analyse` leaves; made with one untimed summary if missing."""
    state = _state_name(binary)
    if not any((PEER / "out" / state / "cache").glob("*")):
        run_measured(["summary", corpus_path(binary)], state)
    return state


def _call(binary, *args):
    """One agent CLI call on the persisted state; cost recorded."""
    r = run_measured([args[0], corpus_path(binary), *args[1:]], _ensure_state(binary))
    _cost([r])
    return r


# ------------------------------------------------------------------ whole binary

SUMMARY_FUNCS = re.compile(r"^(\d+) functions \((\d+) never return\), (\d+) instructions", re.M)


def _parse_summary(text):
    m = SUMMARY_FUNCS.search(text)
    if not m:
        return None
    return {"functions": int(m.group(1)), "noreturn": int(m.group(2)),
            "instructions": int(m.group(3))}


def supports(binary):
    r = run_measured(["summary", corpus_path(binary)], _cold_name())
    shutil.rmtree(PEER / "out" / "cold", ignore_errors=True)
    if r["timed_out"]:
        return {"status": "failed", "detail": _error(r)}
    if r["exit"] != 0:
        return {"status": "unsupported" if "cannot load" in r["stderr"] else "failed",
                "detail": _error(r)}
    s = _parse_summary(r["stdout"])
    if not s or s["functions"] == 0:
        return {"status": "partial", "detail": r["stdout"][:300]}
    return {"status": "supported", "detail": r["stdout"].splitlines()[0][:300]}


def analyse(binary):
    """`recore-mcp summary <file>` from an empty cache: loads, analyses the whole binary
    (functions, calls, refs, strings, jump tables, classes) and persists the analysis.
    Decompilation is lazy in recore and not part of this number. `disk` is the bytes in
    the cache and edits directories afterwards. The last run's state is kept."""
    state = _state_name(binary)
    runs, disks = [], []
    for _ in range(REPEAT):
        _reset(state)
        r = run_measured(["summary", corpus_path(binary)], state)
        runs.append(r)
        disks.append(_tree_bytes(PEER / "out" / state))
    last = runs[-1]
    s = _parse_summary(last["stdout"]) if last["exit"] == 0 else None
    extra = {"functions": s["functions"] if s else None, "disk": disks[-1],
             "status": "complete" if s else "failed"}
    if s:
        extra.update(noreturn=s["noreturn"], instructions=s["instructions"])
        m = re.search(r"analyzed in (\d+) ms", last["stdout"])
        extra["self_reported_ms"] = int(m.group(1)) if m else None
        extra["summary_head"] = "\n".join(last["stdout"].splitlines()[:2])
    else:
        extra["error"] = _error(last)
    return _median_runs(runs, **extra)


def _decompile_text(r):
    """C text of a decompile run, or None. recore prints `// <addr> (<ms> ms)` first."""
    if r["exit"] != 0 or not r["stdout"].strip():
        return None
    text = r["stdout"]
    if "{" not in text:
        return None
    return text


def first_answer(binary, addr):
    """One `recore-mcp decompile <file> <addr>` process on an empty cache: analysis,
    decompiler worker start and the function's C in a single process."""
    runs, text = [], None
    for _ in range(REPEAT):
        state = _cold_name()
        _reset(state)
        r = run_measured(["decompile", corpus_path(binary), _hex(addr)], state)
        shutil.rmtree(PEER / "out" / state, ignore_errors=True)
        runs.append(r)
        text = _decompile_text(r) if text is None else text
    extra = {"text": text, "processes": 1}
    if text is None:
        extra["error"] = _error(runs[-1])
    return _median_runs(runs, **extra)


def _mcp_session(binary, addr, repeats):
    """Repeated `decompile` calls on one live stdio server. Returns latencies (s)."""
    state = _ensure_state(binary)
    proc = subprocess.Popen(mcp_argv(state), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, text=True, bufsize=1)
    timer = threading.Timer(TIMEOUT, proc.kill)
    timer.start()
    try:
        def req(i, method, params):
            proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": i, "method": method,
                                         "params": params}) + "\n")
            proc.stdin.flush()
            return json.loads(proc.stdout.readline())

        req(0, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                              "clientInfo": {"name": "bench", "version": "0"}})
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
        lat, text = [], None
        path, fn = corpus_path(binary), _hex(addr)  # outside the timed window (stat)
        for i in range(repeats + 1):
            t = time.perf_counter()
            rep = req(i + 1, "tools/call", {"name": "decompile", "arguments": {
                "path": path, "functions": [fn]}})
            lat.append(time.perf_counter() - t)
            res = rep.get("result", {})
            if not res.get("isError"):
                text = res.get("content", [{}])[0].get("text")
        return {"first_call": lat[0], "median_repeat": statistics.median(lat[1:]),
                "repeats": repeats, "ok": text is not None}
    finally:
        timer.cancel()
        try:
            proc.stdin.close()
        except OSError:
            pass
        proc.kill()
        proc.wait()


def warm_read(binary, addr):
    """A fresh `recore-mcp decompile` process after `analyse` persisted the analysis. recore
    caches the analysis only, so the decompiler worker still starts and decompiles.
    `live` adds repeated calls on one running MCP server (first call starts its worker)."""
    state = _ensure_state(binary)
    runs, text = [], None
    for _ in range(REPEAT):
        r = run_measured(["decompile", corpus_path(binary), _hex(addr)], state)
        runs.append(r)
        text = _decompile_text(r) if text is None else text
    extra = {"text": text, "processes": 1, "persisted": True, "warm_cache_used": True,
             "persisted_what": "analysis only (no decompiled C)"}
    if text is None:
        extra["error"] = _error(runs[-1])
    try:
        extra["live"] = _mcp_session(binary, addr, max(REPEAT, 3))
    except (OSError, ValueError) as e:
        extra["live"] = {"error": str(e)[:300]}
    return _median_runs(runs, **extra)


FUNC_ROW = re.compile(r"^(0x[0-9a-f]+) (\d+) (\d+) (.*)$")


def _function_rows(text):
    rows = []
    for line in text.splitlines():
        m = FUNC_ROW.match(line)
        if m:
            rows.append((m.group(1), None if m.group(4) == "-" else m.group(4),
                         int(m.group(2)), int(m.group(3))))
    return rows


def list_functions(binary):
    """`recore-mcp functions <file> --limit <all>`: every non-fragment function. Unnamed
    functions get name None (recore prints `-`)."""
    r = _call(binary, "functions", "--limit", BIG)
    if r["exit"] != 0:
        return None
    return [(a, n) for a, n, _size, _callers in _function_rows(r["stdout"])]


def decompile(binary, addr):
    r = _call(binary, "decompile", _hex(addr))
    return _decompile_text(r)


# ------------------------------------------------------------------ agent tasks

_REGEX_META = set("\\.+*?()|[]{}^$#&-~")


def _regex_escape(text):
    return "".join("\\" + c if c in _REGEX_META else c for c in text)


def find_by_name(binary, name):
    """One `functions --pattern ^name$` call; answer is the sorted entry addresses whose
    name equals `name` exactly (recore matches case-insensitively)."""
    r = _call(binary, "functions", "--pattern", "^" + _regex_escape(name) + "$", "--limit", BIG)
    if r["exit"] != 0:
        return None, 1
    hits = sorted({a for a, n, _s, _c in _function_rows(r["stdout"]) if n == name},
                  key=lambda a: int(a, 16))
    return (hits or None), 1


# `0x14002aa18 "ntdll.dll" (UTF-16) used by: 0x140005230 0x140009798(name) ...`
STRING_ROW = re.compile(r'^(0x[0-9a-f]+) ("(?:[^"\\]|\\.)*")((?: \([^)]*\))*) used by: (.*)$')
# entry labels `0x1400` or `0x1400(name)`; the name is consumed so hex inside it is skipped
USER = re.compile(r"(0x[0-9a-f]+)(?:\((?:[^()]|\([^()]*\))*\))?")


def find_by_string(binary, text):
    """One `strings --pattern <text>` call; answer is the sorted functions that use any
    string containing `text` (recore's `used by` column)."""
    r = _call(binary, "strings", "--pattern", _regex_escape(text), "--limit", BIG, "--full")
    if r["exit"] != 0:
        return None, 1
    users = set()
    strings = 0
    for line in r["stdout"].splitlines():
        m = STRING_ROW.match(line)
        if not m:
            continue
        try:
            value = json.loads(m.group(2))
        except ValueError:
            value = m.group(2)[1:-1]
        if text not in value and text.lower() not in value.lower():
            continue
        strings += 1
        users.update(USER.findall(m.group(4)))
    _last_cost["strings_matched"] = strings
    if not users:
        return None, 1
    return sorted(users, key=lambda a: int(a, 16)), 1


FUNC_HEAD = re.compile(r"^function (0x[0-9a-f]+)(?:\((.*)\))?: ", re.M)


def find_by_address(binary, addr):
    """One `function <file> <addr>` call; answer is {"entry", "name"}."""
    r = _call(binary, "function", _hex(addr))
    if r["exit"] != 0:
        return None, 1
    m = FUNC_HEAD.search(r["stdout"])
    if not m:
        return None, 1
    return {"entry": m.group(1), "name": m.group(2)}, 1


def _xref_lines(binary, addr):
    r = _call(binary, "xrefs", _hex(addr), "--limit", BIG)
    if r["exit"] != 0:
        return None
    lines = []
    for line in r["stdout"].splitlines()[1:]:
        if line.startswith("it holds"):
            break  # what the address itself points to, not references to it
        if line.startswith("0x"):
            lines.append(line)
    return lines


def xrefs_to(binary, addr):
    """One `xrefs <file> <addr>` call; answer is the sorted source addresses: call sites,
    instructions that read/write/take the address, and data slots holding a pointer."""
    lines = _xref_lines(binary, addr)
    if lines is None:
        return None, 1
    sites = sorted({line.split()[0] for line in lines}, key=lambda a: int(a, 16))
    return (sites or None), 1


CALL_LINE = re.compile(r"^(0x[0-9a-f]+) in (0x[0-9a-f]+)(?:\(.*\))? (?:tail-)?calls it$")


def callers(binary, addr):
    """One `xrefs <file> <entry>` call; answer is the sorted entry addresses of functions
    containing a direct call or tail call to `addr`."""
    lines = _xref_lines(binary, addr)
    if lines is None:
        return None, 1
    found = set()
    for line in lines:
        m = CALL_LINE.match(line)
        if m:
            found.add(m.group(2))
    return (sorted(found, key=lambda a: int(a, 16)) or None), 1
