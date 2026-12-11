"""binscout adapter (https://github.com/mimi1vx/binscout, commit e0d8925).

Interface: see README.md in this directory. Every binscout process runs
inside the offline bubblewrap sandbox with the corpus read-only at /corpus,
the built binaries read-only at /tool and only the peer's out/ writable at
/out. binscout's analysis snapshot lives in a redb sidecar, which is always
redirected with --db into /out (the default sits next to the binary).

binscout has no decompiler in the usual sense: `pseudo` prints "approximate
pseudo-C of one function: one lossy C-like line per IR row". That text is what
decompile/first_answer/warm_read return, flagged with approximate=True.

Agent tasks are one CLI process each (`functions --query`, `strings --pattern
--with-xrefs`, `func`, `xrefs --to`, `callers --depth 1`); they reuse the
sidecar `analyse` left, or analyse in-process when it is missing.
warm_read also reports `live`: repeat `pseudo` calls on one sandboxed
binscout-mcp (stdio, 43 tools, each taking `binary` and `db`).

Corpus support at e0d8925 (measured 2026-11-20):
- pe-x64-notepad.exe, pe-x64-ntdll.dll, elf-x64-tar, elf-x64-python3.12,
  macho-arm64-BootabilityBrain: load and pseudo work.
- elf-a64-gofmt: loads, but only 827 functions; the Go pclntab is listed by
  `go-funcs` and does not seed analysis, so most Go functions (e.g. 0x113e80)
  are "not found" (partial).
- pe-x64-shell32.dll: fails, "limit exceeded: more than 1000000
  instructions" (hard-coded MAX_TOTAL_INSNS, no flag).
- macho-arm64-gofmt: fails, "bad export: Invalid exports trie terminal size".

Python 3 standard library only (plus ../../borer-compare/mcpclient.py for the
live figure). Run inside WSL/Linux as root (the peer dirs are under /root).
"""
import json
import os
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

NAME = "binscout"
VERSION = "e0d8925044cb537608b2c02cdd93e3240357a137"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
PEER = PEER_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "1")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
PAGE = 1024  # binscout caps paged lists at 1024 rows

TOOL = "/tool/binscout"
TOOL_MCP = "/tool/binscout-mcp"

_last_cost = {}


def bwrap_argv(argv):
    """The offline sandbox: no network, read-only system, corpus and tool."""
    return [
        "bwrap",
        "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/lib", "/lib",
        "--symlink", "usr/lib64", "/lib64",
        "--symlink", "usr/bin", "/bin",
        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--ro-bind", str(PEER / "bin"), "/tool",
        "--ro-bind", str(CORPUS), "/corpus",
        "--bind", str(PEER / "out"), "/out",
        "--setenv", "HOME", "/tmp", "--setenv", "LC_ALL", "C",
        "--setenv", "PATH", "/usr/bin",
        "--unshare-all", "--die-with-parent", "--new-session",
        "--chdir", "/out",
        *argv,
    ]


def run(argv, timeout=None):
    """One sandboxed process under GNU time and taskset. Returns a dict with
    wall/cpu (user+sys) seconds, rss KiB, exit code, stdout, stderr."""
    # GNU time runs inside the sandbox around the tool: outside bwrap's PID
    # namespace it only sees bwrap's own rusage (see README.md).
    tdir = PEER / "out" / "time"
    tdir.mkdir(parents=True, exist_ok=True)
    fd, tfile = tempfile.mkstemp(prefix="t-", dir=tdir)
    os.close(fd)
    inner = f"/out/time/{Path(tfile).name}"
    full = ["taskset", "-c", CPU,
            *bwrap_argv(["/usr/bin/time", "-q", "-f", "%e %U %S %M", "-o", inner, *argv])]
    start = time.perf_counter()
    try:
        proc = subprocess.run(full, stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=timeout or TIMEOUT)
        code, out, err, timed_out = proc.returncode, proc.stdout, proc.stderr, False
    except subprocess.TimeoutExpired as e:
        code, out, err, timed_out = None, e.stdout or b"", e.stderr or b"", True
    wall = time.perf_counter() - start
    rec = {"wall": wall, "wall_outside": wall, "cpu": None, "rss": None, "exit": code,
           "timed_out": timed_out}
    try:
        fields = Path(tfile).read_text().strip().splitlines()[-1].split()
        rec.update(wall=float(fields[0]), cpu=float(fields[1]) + float(fields[2]),
                   rss=int(fields[3]))
    except (IndexError, ValueError, OSError):
        pass
    finally:
        os.unlink(tfile)
    rec["stdout"] = out.decode("utf-8", "replace")
    rec["stderr"] = err.decode("utf-8", "replace")
    return rec


def _db(binary, tag):
    return f"/out/db/{tag}/{binary}.redb"


def _host(path):
    return PEER / "out" / path[len("/out/"):]


def _fresh_db(binary, tag):
    path = _db(binary, tag)
    host = _host(path)
    host.parent.mkdir(parents=True, exist_ok=True)
    if host.exists():
        host.unlink()
    return path


def cli(binary, *args, db=None, tag="main"):
    """`binscout --db <db> <command> /corpus/<binary> args...`."""
    command, rest = args[0], args[1:]
    rec = run([TOOL, "--db", db or _db(binary, tag), command, f"/corpus/{binary}", *rest])
    rec["json"] = None
    if rec["exit"] is not None and rec["stdout"].strip():
        try:
            rec["json"] = json.loads(rec["stdout"])
        except ValueError:
            pass
    return rec


def _ok(rec):
    return (rec["exit"] == 0 and not rec["timed_out"] and isinstance(rec["json"], dict)
            and "error" not in rec["json"])


def _err(rec):
    if rec["timed_out"]:
        return "timeout"
    j = rec.get("json")
    if isinstance(j, dict) and "error" in j:
        return str(j["error"])[:300]
    return (rec["stderr"] or rec["stdout"])[:300] or f"exit {rec['exit']}"


def _median(recs, key):
    vals = [r[key] for r in recs if r.get(key) is not None]
    return statistics.median(vals) if vals else None


def _summary(recs):
    return {"wall": _median(recs, "wall"), "cpu": _median(recs, "cpu"),
            "rss": _median(recs, "rss"), "runs": len(recs),
            "ok_runs": sum(1 for r in recs if _ok(r))}


def _cost(recs):
    global _last_cost
    _last_cost = {"wall": sum(r["wall"] for r in recs),
                  "cpu": sum(r["cpu"] or 0 for r in recs),
                  "rss": max((r["rss"] or 0 for r in recs), default=0),
                  "processes": len(recs)}


def last_cost():
    return dict(_last_cost)


def _hex(v):
    return v if isinstance(v, str) else hex(v)


def _norm(addr):
    return hex(int(addr, 16)) if isinstance(addr, str) else hex(addr)


# ------------------------------------------------------------ whole binary

def supports(binary):
    rec = cli(binary, "load", db=_fresh_db(binary, "probe"))
    _host(_db(binary, "probe")).unlink(missing_ok=True)
    if not _ok(rec):
        return {"status": "failed" if rec["timed_out"] or rec["exit"] not in (0, 1) else "unsupported",
                "detail": _err(rec)}
    info = rec["json"]
    return {"status": "supported", "detail": json.dumps(
        {k: info.get(k) for k in ("mode", "arch", "format", "base") if k in info})}


def analyse(binary):
    """`load` from an empty sidecar, REPEAT times; the last sidecar stays in
    /out/db/main for warm reads and listing."""
    recs = []
    for _ in range(REPEAT):
        rec = cli(binary, "load", db=_fresh_db(binary, "main"))
        recs.append(rec)
        if not _ok(rec):
            break
    res = _summary(recs)
    last = recs[-1]
    if not _ok(last):
        res.update(status="failed", error=_err(last), functions=None, disk=None)
        return res
    res["status"] = "complete"
    res["load_info"] = last["json"]
    disk = _host(_db(binary, "main"))
    res["disk"] = disk.stat().st_size if disk.exists() else None
    res["functions"] = last["json"].get("functions")
    stats = cli(binary, "stats")
    res["stats"] = stats["json"] if _ok(stats) else None
    return res


def list_functions(binary):
    """Every row of `functions`, paged 1024 at a time against the sidecar
    `analyse` left (a cache-hit replay per page)."""
    rows, offset = [], 0
    while True:
        rec = cli(binary, "functions", "--offset", str(offset), "--limit", str(PAGE))
        if not _ok(rec):
            raise RuntimeError(_err(rec))
        items = rec["json"].get("items", [])
        for it in items:
            rows.append((_norm(it.get("entry_hex") or it.get("entry")), it.get("name")))
        offset += len(items)
        if not items or offset >= rec["json"].get("total", 0):
            return rows


# ------------------------------------------------------------ one function

def _pseudo_text(j):
    """binscout's pseudo document: header comment, approximation warning,
    then the lines."""
    if not isinstance(j, dict):
        return None
    if isinstance(j.get("pseudo"), dict):
        j = j["pseudo"]
    lines = j.get("lines")
    if isinstance(lines, list):
        out = []
        for line in lines:
            out.append(line if isinstance(line, str) else
                       line.get("text") or line.get("c") or json.dumps(line))
        return "\n".join(out)
    for key in ("text", "pseudo", "code"):
        if isinstance(j.get(key), str):
            return j[key]
    return None


def first_answer(binary, addr):
    """One `pseudo` process on an empty sidecar: binscout analyses the whole
    binary in that process (it does not persist on a miss)."""
    recs = [cli(binary, "pseudo", addr, db=_fresh_db(binary, "cold")) for _ in range(REPEAT)]
    res = _summary(recs)
    res["text"] = _pseudo_text(recs[-1]["json"]) if _ok(recs[-1]) else None
    res["approximate"] = True
    if res["text"] is None:
        res["error"] = _err(recs[-1])
    return res


def warm_read(binary, addr):
    """Fresh `pseudo` process against the sidecar `analyse` persisted."""
    if not _host(_db(binary, "main")).exists():
        raise RuntimeError("run analyse(binary) first")
    recs = [cli(binary, "pseudo", addr) for _ in range(REPEAT)]
    res = _summary(recs)
    res["text"] = _pseudo_text(recs[-1]["json"]) if _ok(recs[-1]) else None
    res["approximate"] = True
    res["persisted"] = True
    if res["text"] is None:
        res["error"] = _err(recs[-1])
    try:
        res["live"] = live_read(binary, addr)
    except Exception as error:  # the live figure is optional
        res["live"] = {"error": str(error)[:300]}
    return res


def live_read(binary, addr, rounds=None):
    """Repeat `pseudo` calls on one running sandboxed binscout-mcp. The first
    call opens the project from the sidecar; the median covers the rest."""
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "borer-compare"))
    from mcpclient import Mcp
    mcp = Mcp(mcp_argv())
    deadline, done = [None], threading.Event()

    def watch():
        """Per-session watchdog instead of Mcp's per-request threading.Timer: a call only
        assigns deadline[0], so nothing starts inside the timed window. Deadlines only
        move later, so sleeping until the last one seen never misses one."""
        while mcp.proc.poll() is None:
            d = deadline[0]
            left = TIMEOUT if d is None else d - time.monotonic()
            if left <= 0:
                mcp._expire()
                return
            if done.wait(left):
                return

    threading.Thread(target=watch, daemon=True).start()
    try:
        took = []
        for _ in range((rounds or REPEAT) + 1):
            deadline[0] = time.monotonic() + TIMEOUT
            # Mcp.call's own figure: request write -> matching reply, nothing else.
            _payload, is_error, rt = mcp.call("pseudo", binary=f"/corpus/{binary}",
                                              db=_db(binary, "main"), addr=addr)
            deadline[0] = None
            if is_error:
                return {"error": str(_payload)[:300]}
            took.append(rt)
        return {"open_and_first_s": took[0], "median_s": statistics.median(took[1:]),
                "rounds": len(took) - 1}
    finally:
        done.set()
        mcp.close()


def decompile(binary, addr):
    rec = cli(binary, "pseudo", addr)
    return _pseudo_text(rec["json"]) if _ok(rec) else None


# ------------------------------------------------------------ agent tasks
# Each is one CLI process given only the path and the query (the sidecar is
# used when present, else the process analyses from scratch).

def _task(binary, args, pick):
    rec = cli(binary, *args)
    _cost([rec])
    if not _ok(rec):
        return None, 1
    return pick(rec["json"]), 1


def find_by_name(binary, name):
    """`functions --query` is a case-insensitive substring filter; exact
    name matches are listed first."""
    def pick(j):
        rows = [(_norm(r.get("entry_hex") or r.get("entry")), r.get("name"))
                for r in j.get("items", [])]
        return sorted(rows, key=lambda r: r[1] != name)
    return _task(binary, ["functions", "--query", name, "--limit", str(PAGE)], pick)


def find_by_string(binary, text):
    """`strings --pattern` rows carry their referring instructions with the
    containing function entry, so one call answers."""
    def pick(j):
        funcs = []
        for s in j.get("items", []):
            for x in s.get("xrefs") or []:
                f = x.get("from_func_hex") or (x.get("from_func") is not None and hex(x["from_func"]))
                if f and (_norm(f), x.get("from_func_name")) not in funcs:
                    funcs.append((_norm(f), x.get("from_func_name")))
        return funcs
    return _task(binary, ["strings", "--pattern", text, "--with-xrefs", "--limit", str(PAGE)], pick)


def find_by_address(binary, addr):
    def pick(j):
        e = j.get("entry_hex") or j.get("entry")
        return (_norm(e), j.get("name")) if e is not None else None
    return _task(binary, ["func", addr], pick)


def xrefs_to(binary, addr):
    return _task(binary, ["xrefs", "--to", addr, "--limit", str(PAGE)],
                 lambda j: sorted({_norm(r.get("from_hex") or r["from"]) for r in j.get("items", [])},
                                  key=lambda a: int(a, 16)))


def callers(binary, addr):
    return _task(binary, ["callers", addr, "--depth", "1", "--limit", str(PAGE)],
                 lambda j: sorted({_norm(r.get("entry_hex") or r.get("entry") or r.get("addr"))
                                   for r in j.get("items", [])}, key=lambda a: int(a, 16)))


# ------------------------------------------------------------ MCP (optional)

def mcp_argv():
    """Sandboxed stdio MCP server command; tools take `binary` and `db`."""
    return ["taskset", "-c", CPU, *bwrap_argv([TOOL_MCP])]


if __name__ == "__main__":
    # python3 binscout.py <binary> [addr]: quick manual check.
    b = sys.argv[1]
    print(json.dumps(supports(b)))
