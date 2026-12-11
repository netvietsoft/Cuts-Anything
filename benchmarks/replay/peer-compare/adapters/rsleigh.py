"""rsleigh adapter (https://github.com/ShaneBreazeale/rsleigh, commit 583fee7).

Implements the contract in README.md. Every rsleigh process runs inside the
offline bubblewrap sandbox built by `_sandbox()`: no network, read-only /usr,
the peer's bin/ read-only at /tool, the corpus read-only at /corpus, and only
/root/cuts-bench/peers/rsleigh/out writable (at /out).

How each question maps onto rsleigh 0.7.0 (one CLI process per answer unless noted):

  analyse         `FILE --all --jobs 1`: decompiles every discovered function
                  (rsleigh's default 10 s per-function deadline applies). rsleigh
                  persists nothing for this mode, so disk is 0; `analyse_index`
                  separately measures the persisted `--index DIR` navigation map.
  first_answer    `FILE ADDR`: full pseudocode, no cache.
  warm_read       `FILE ADDR --card --decompile --json --analysis-cache /out/cache/<bin>`
                  after one priming call. Card pseudocode is capped at 4,096 bytes by rsleigh.
  list_functions  `FILE` (text address/name listing).
  decompile       `FILE ADDR`.
  find_by_name    `FILE --xrefs NAME --json`: the function block holds its address.
  find_by_string  `FILE --search TEXT --json` (scans the first 4,096 bytes of each function).
  find_by_address emulated: the listing, then the greatest entry <= addr. rsleigh has no
                  containing-function query and no function extents in the listing.
  xrefs_to        `FILE --xrefs ADDR --json`: rsleigh reports referencing *functions*
                  (direct calls and tail jumps), not instruction sites, so the answer is
                  caller entry addresses.
  callers         same call as xrefs_to.

Addresses are returned as lowercase 0x hex strings. `--xrefs`/`--search` decode at most
4,096 bytes per function (status `partial` when any function is longer); `--search` matches
the text of each function's pseudocode, so a string the decompiler does not render is missed.
`--all` skips names starting with `_` or `dyld`. `--index` caps at 10,000 functions.
`mcp_argv()` starts `rsleigh --mcp`: stateless, it re-reads and re-analyses the file on every
call (about 0.5 s per repeated `xrefs` on tar), so it has no warm advantage over the CLI.
"""
import json
import os
import re
import signal
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

NAME = "rsleigh"
VERSION = "583fee77a2a2a7aeff485fb79e350b10bf37f12f (v0.7.0 workspace, default features)"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
PEER = PEER_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "2")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
GNU_TIME = "/usr/bin/time"

# Recorded by the smoke test (2026-11-20, CPU 2 shared with two other peers'
# runs, so wall times are inflated; CPU time is the comparable figure).
SUPPORTED = [
    "pe-x64-notepad.exe", "pe-x64-ntdll.dll", "pe-x64-shell32.dll", "elf-x64-tar",
    "elf-x64-python3.12", "elf-a64-gofmt", "macho-arm64-BootabilityBrain", "macho-arm64-gofmt",
]
SUPPORT_NOTES = {
    "pe-x64-notepad.exe": "526 listed; --all 493 bodies (491 ok, 2 partial), 50.6 s CPU, 112 MB RSS",
    "elf-x64-tar": "988 listed; --all 948 bodies (945 ok, 3 partial), 71 s CPU, 84 MB RSS",
    "pe-x64-ntdll.dll": "7571 listed; decompile/xrefs ok; string search 81 s CPU, no match",
    "pe-x64-shell32.dll": "32163 listed; decompile ok; card cache missed on warm read; string search hit the 1800 s cap; xrefs found no caller",
    "elf-x64-python3.12": "16754 listed; decompile/name/xrefs ok; string search found no match",
    "elf-a64-gofmt": "5651 listed; decompile ok (1.8 s CPU); Go name lookup failed",
    "macho-arm64-BootabilityBrain": "20493 listed; decompile/name/xrefs ok; string search hit the 1800 s cap",
    "macho-arm64-gofmt": "7225 listed; decompile/name/xrefs ok; string search found no match",
}

_last_cost = {}
_listing = {}


def capabilities():
    return {
        "analyse": "native (--all decompiles every function; nothing persisted)",
        "analyse_index": "native (--index DIR persists a ranked function map, capped)",
        "first_answer": "native (FILE ADDR)",
        "warm_read": "native via --card --decompile --analysis-cache (pseudocode capped at 4096 bytes)",
        "list_functions": "native (FILE)",
        "decompile": "native (FILE ADDR)",
        "find_by_name": "native (--xrefs NAME --json)",
        "find_by_string": "native (--search TEXT --json)",
        "find_by_address": "emulated (listing + nearest preceding entry)",
        "xrefs_to": "native at function granularity (--xrefs ADDR --json callers)",
        "callers": "native (--xrefs ADDR --json callers)",
        "mcp": "rsleigh --mcp: stdio JSON-RPC, tools capabilities/agent-brief/card/xrefs/search/ssa-slice/verify-bundle, one call at a time",
    }


# ---------------------------------------------------------------- sandbox

def _sandbox():
    return [
        "bwrap",
        "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/lib", "/lib",
        "--symlink", "usr/lib64", "/lib64",
        "--symlink", "usr/bin", "/bin",
        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--ro-bind", str(PEER / "bin"), "/tool",
        "--bind", str(PEER / "out"), "/out",
        "--ro-bind", str(CORPUS), "/corpus",
        "--unshare-all", "--die-with-parent", "--new-session",
        "--clearenv",
        "--setenv", "PATH", "/usr/bin",
        "--setenv", "HOME", "/tmp",
        "--setenv", "LC_ALL", "C",
        "--chdir", "/out",
    ]


def _run(args, timeout=None, cpu=None):
    """One measured rsleigh process: taskset + bwrap + /usr/bin/time + rsleigh.

    GNU time runs *inside* the sandbox as rsleigh's direct parent. Outside it,
    time reports only bwrap's own CPU and RSS (0.00 s and about 2 MiB):
    bwrap's pid-namespace monitor does not pass the sandboxed child's rusage
    up. The wall time is measured both inside (`wall`) and around the whole
    wrapper (`wall_outer`)."""
    tdir = PEER / "out" / ".time"
    tdir.mkdir(parents=True, exist_ok=True)
    fd, tfile = tempfile.mkstemp(prefix="t-", dir=tdir)
    os.close(fd)
    inner = f"/out/.time/{os.path.basename(tfile)}"
    argv = ["taskset", "-c", str(cpu or CPU), *_sandbox(),
            GNU_TIME, "-q", "-f", "%e %U %S %M", "-o", inner,
            "/tool/rsleigh", *[str(a) for a in args]]
    out = tempfile.TemporaryFile()
    err = tempfile.TemporaryFile()
    start = time.perf_counter()
    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                            start_new_session=True)
    timed_out = False
    try:
        proc.wait(timeout=timeout or TIMEOUT)
    except subprocess.TimeoutExpired:
        timed_out = True
        os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()
    outer_wall = time.perf_counter() - start
    out.seek(0)
    err.seek(0)
    stdout = out.read().decode("utf-8", "replace")
    stderr = err.read(1 << 20).decode("utf-8", "replace")
    out.close()
    err.close()
    wall = cpu_s = rss = None
    try:
        lines = Path(tfile).read_text().strip().splitlines()
        fields = lines[-1].split() if lines else []
        if len(fields) == 4:
            wall = float(fields[0])
            cpu_s = float(fields[1]) + float(fields[2])
            rss = int(fields[3])
    except (OSError, ValueError):
        pass
    finally:
        os.unlink(tfile)
    return {
        "argv": ["rsleigh", *[str(a) for a in args]],
        "wall": wall if wall is not None else outer_wall, "wall_outer": outer_wall,
        "cpu": cpu_s, "rss": rss, "exit": proc.returncode, "timed_out": timed_out,
        "stdout": stdout, "stderr": stderr,
    }


def _status(run):
    if run["timed_out"]:
        return "timeout"
    return {0: "complete", 2: "partial"}.get(run["exit"], "failed")


def _cost(runs):
    global _last_cost
    _last_cost = {
        "wall": sum(r["wall"] or 0 for r in runs),
        "cpu": sum(r["cpu"] or 0 for r in runs),
        "rss": max((r["rss"] or 0 for r in runs), default=0),
        "processes": len(runs),
        # A killed process leaves no rusage: cpu/rss then undercount.
        "timed_out": any(r["timed_out"] for r in runs),
    }
    return _last_cost


def mcp_argv():
    """rsleigh's stdio MCP server (`rsleigh --mcp`, newline-delimited JSON-RPC,
    one call at a time; every tool call names `file`, e.g. /corpus/<binary>)."""
    return ["taskset", "-c", str(CPU), *_sandbox(), "/tool/rsleigh", "--mcp"]


def last_cost():
    return dict(_last_cost)


def _median(values):
    values = [v for v in values if v is not None]
    return statistics.median(values) if values else None


def _summ(runs, **extra):
    """Median wall/CPU/RSS over repeated runs, plus a slim record of each."""
    res = {
        "wall": _median([r["wall"] for r in runs]),
        "cpu": _median([r["cpu"] for r in runs]),
        "rss": _median([r["rss"] for r in runs]),
        "wall_outer": _median([r["wall_outer"] for r in runs]),
        "runs": [{k: r[k] for k in ("wall", "wall_outer", "cpu", "rss", "exit", "timed_out")}
                 for r in runs],
        "command": runs[-1]["argv"] if runs else None,
    }
    res.update(extra)
    if runs and runs[-1]["exit"] not in (0, 2):
        res["stderr_head"] = runs[-1]["stderr"][:400]
    return res


def _file(binary):
    return f"/corpus/{binary}"


def _hex(addr):
    return f"0x{_int(addr):x}"


def _hexes(values):
    return [f"0x{v:x}" for v in sorted({_int(v) for v in values})]


def _int(addr):
    return int(addr, 16) if isinstance(addr, str) else int(addr)


def _json(text):
    text = text.strip()
    try:
        return json.loads(text)
    except ValueError:
        # Some modes print a JSON document followed by other lines.
        start = text.find("{")
        if start < 0:
            return None
        try:
            return json.JSONDecoder().raw_decode(text[start:])[0]
        except ValueError:
            return None


# ---------------------------------------------------------------- listing

LIST_ROW = re.compile(r"^\s*0x([0-9a-fA-F]+)\s+(\S.*?)\s*$")


def _parse_listing(text):
    rows = []
    for line in text.splitlines():
        m = LIST_ROW.match(line)
        if m:
            rows.append((int(m.group(1), 16), m.group(2)))
    return rows


def list_functions(binary):
    if binary not in _listing:
        run = _run([_file(binary)])
        _cost([run])
        rows = _parse_listing(run["stdout"]) if run["exit"] in (0, 2) else []
        _listing[binary] = (rows, run)
    return [(f"0x{a:x}", n) for a, n in _listing[binary][0]]


def supports(binary):
    run = _run([_file(binary)])
    rows = _parse_listing(run["stdout"])
    if run["timed_out"]:
        return {"status": "failed", "detail": "listing timed out"}
    if run["exit"] not in (0, 2) or not rows:
        detail = (run["stderr"] or run["stdout"]).strip().splitlines()
        return {"status": "unsupported" if not rows else "failed",
                "detail": (detail[-1] if detail else f"exit {run['exit']}")[:300]}
    return {"status": "supported" if run["exit"] == 0 else "partial",
            "detail": f"{len(rows)} functions listed"}


# ---------------------------------------------------------------- decompilation

def _has_body(text):
    return any(line.strip() and not line.lstrip().startswith(("//", "#", "Error", "error"))
               for line in text.splitlines())


def decompile(binary, addr):
    run = _run([_file(binary), _hex(addr)])
    _cost([run])
    if run["exit"] not in (0, 2) or not _has_body(run["stdout"]):
        return None
    return run["stdout"]


def analyse(binary, repeat=None):
    """Whole-binary decompilation of every discovered function (`--all --json`)."""
    runs = []
    for _ in range(repeat or REPEAT):
        run = _run([_file(binary), "--all", "--json", "--jobs", "1"],
                   timeout=float(os.environ.get("ANALYSE_TIMEOUT_S", TIMEOUT)))
        runs.append(run)
        if run["timed_out"]:
            break
    last = runs[-1]
    stats = _all_stats(last["stdout"])
    _cost(runs[-1:])
    return _summ(runs, functions=stats["functions"], function_status=stats["by_status"],
                 disk=0, persisted=False, status=_status(last),
                 stdout_bytes=len(last["stdout"].encode()))


def _all_stats(text):
    """Counts the function records `--all --json` printed, by status."""
    doc = _json(text) if text.lstrip().startswith(("{", "[")) else None
    records = None
    if isinstance(doc, list):
        records = doc
    elif isinstance(doc, dict):
        for key in ("functions", "results"):
            if isinstance(doc.get(key), list):
                records = doc[key]
                break
    if records is None:
        records = []
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("{"):
                try:
                    records.append(json.loads(line))
                except ValueError:
                    pass
    by_status = {}
    for rec in records:
        status = rec.get("status", "unknown") if isinstance(rec, dict) else "unknown"
        by_status[status] = by_status.get(status, 0) + 1
    return {"functions": len(records), "by_status": by_status}


def analyse_index(binary, repeat=None):
    """The persisted navigation map: `--index /out/index/<binary>` from empty."""
    runs, disk = [], 0
    root = PEER / "out" / "index" / binary
    for _ in range(repeat or REPEAT):
        _rmtree(root)
        run = _run([_file(binary), "--index", f"/out/index/{binary}", "--limit", "100000"])
        runs.append(run)
        disk = _tree_bytes(root)
    last = runs[-1]
    doc = _json(last["stdout"]) or {}
    limits = doc.get("limits", {}) if isinstance(doc, dict) else {}
    _cost(runs[-1:])
    return _summ(runs, functions=limits.get("functions_returned"),
                 functions_total=limits.get("functions_total"),
                 functions_cap=limits.get("functions_cap"), disk=disk, persisted=True,
                 status=_status(last))


def first_answer(binary, addr, repeat=None):
    runs = [_run([_file(binary), _hex(addr)]) for _ in range(repeat or REPEAT)]
    text = runs[-1]["stdout"] if _has_body(runs[-1]["stdout"]) else None
    _cost(runs[-1:])
    extra = {} if text else {"error": (runs[-1]["stderr"] or "no pseudocode").strip()[-300:]}
    return _summ(runs, text=text, status=_status(runs[-1]), persisted=False, **extra)


def _card_text(run):
    doc = _json(run["stdout"])
    if not isinstance(doc, dict):
        return None, doc
    for key in ("decompilation", "pseudocode", "decompile"):
        value = doc.get(key)
        if isinstance(value, dict):
            value = value.get("text") or value.get("pseudocode") or value.get("lines")
        if isinstance(value, list):
            value = "\n".join(v if isinstance(v, str) else v.get("text", "") for v in value)
        if isinstance(value, str) and value.strip():
            return value, doc
    return None, doc


def warm_read(binary, addr, repeat=None):
    """Card pseudocode from rsleigh's analysis cache, primed by one unmeasured call."""
    cache = f"/out/cache/{binary}"
    argv = [_file(binary), _hex(addr), "--card", "--decompile", "--json",
            "--analysis-cache", cache]
    prime = _run(argv)
    runs = [_run(argv) for _ in range(repeat or REPEAT)]
    text, doc = _card_text(runs[-1])
    cache_state = None
    if isinstance(doc, dict):
        cache_state = (doc.get("metrics") or {}).get("cache")
    _cost(runs[-1:])
    extra = {} if text else {"error": (runs[-1]["stderr"] or "no pseudocode").strip()[-300:]}
    return _summ(runs, text=text, status=_status(runs[-1]), cache=cache_state,
                 warm_cache_used=cache_state == "hit", persisted=True,
                 prime_status=_status(prime), note="card pseudocode capped at 4096 bytes",
                 **extra,
                 disk=_tree_bytes(PEER / "out" / "cache" / binary))


# ---------------------------------------------------------------- agent tasks

def find_by_name(binary, name):
    run = _run([_file(binary), "--xrefs", name, "--json"])
    _cost([run])
    doc = _json(run["stdout"])
    if isinstance(doc, dict) and isinstance(doc.get("function"), dict) and run["exit"] in (0, 2):
        return _hex(doc["function"]["address"]), 1
    return None, 1


def find_by_string(binary, text):
    run = _run([_file(binary), "--search", text, "--json"])
    _cost([run])
    doc = _json(run["stdout"])
    if not isinstance(doc, dict) or run["exit"] not in (0, 2):
        return None, 1
    return _hexes(r["address"] for r in doc.get("results", [])), 1


def find_by_address(binary, addr):
    """Emulated: the listing, then the nearest entry at or below addr. rsleigh
    reports no function extents, so a gap or data address still maps to the
    preceding function."""
    _listing.pop(binary, None)
    list_functions(binary)
    target = _int(addr)
    best = None
    for start, name in _listing[binary][0]:
        if start <= target and (best is None or start > best[0]):
            best = (start, name)
    return ((f"0x{best[0]:x}", best[1]) if best else None), 1


def _xrefs(binary, addr):
    run = _run([_file(binary), "--xrefs", _hex(addr), "--json"])
    _cost([run])
    doc = _json(run["stdout"])
    if not isinstance(doc, dict) or run["exit"] not in (0, 2) or "callers" not in doc:
        return None
    return _hexes(c["address"] for c in doc["callers"])


def xrefs_to(binary, addr):
    """Caller *function* entries: rsleigh does not report reference sites."""
    return _xrefs(binary, addr), 1


def callers(binary, addr):
    return _xrefs(binary, addr), 1


# ---------------------------------------------------------------- helpers

def _tree_bytes(path):
    total = 0
    for root, _dirs, names in os.walk(path):
        for name in names:
            try:
                total += os.lstat(os.path.join(root, name)).st_size
            except OSError:
                pass
    return total


def _rmtree(path):
    import shutil
    path = Path(path)
    if path.exists() and str(path).startswith(str(PEER / "out")):
        shutil.rmtree(path)
