"""ghidra-decompiler adapter (https://github.com/koute/ghidra-decompiler, commit 268c3a4, crate v2.1.0).

ghidra-decompiler is a pure-Rust port of Ghidra 12.2's C++ decompiler, shipped as a *library*. It has
no CLI of its own (only three examples: `inspect`, which prints the function list, `main`'s C and the
call graph; `raw_decompile`; and `decomp`, the decomp_dbg console port), no MCP server, no persistence,
no string search and no xref index. So that every question can be asked headless, this adapter drives
`gd-driver`, a small program written for this benchmark (source and build script in
`ghidra-decompiler-driver/`). It calls only the crate's public `Program` API (`open`,
`discover_functions`, `functions`, `decompile`, `call_graph`) and contains no peer code. Each driver
command is one fresh process that loads the binary again. `calls_needed` counts driver processes.

Every process runs in the offline bubblewrap sandbox from `_sandbox()`: no network, read-only /usr, the
peer's bin/ read-only at /tool, the corpus read-only at /corpus, and only the peer's out/ writable
(at /out). `/usr/bin/time` runs *inside* the sandbox, around the driver, so CPU and RSS are the
tool's own (see the warning in README.md).

How the questions map:

  analyse         `gd-driver all FILE`: load, `discover_functions` (control-flow discovery from the
                  entry point, used only when the image has no function symbols), then `decompile`
                  for every listed function. Nothing is persisted, so disk is 0.
  first_answer    `gd-driver decompile FILE ADDR` (load + discovery + one decompile).
  warm_read       the same command: the tool persists nothing (`persisted: False`).
  list_functions  `gd-driver list FILE`.
  decompile       `gd-driver decompile FILE ADDR`. `decompile` creates a function at ADDR when the
                  listing has none, so it also works on ntdll, where the listing is empty.
  find_by_name    `gd-driver find-name FILE NAME` (exact name or mangled symbol).
  find_by_string  emulated: `gd-driver grep FILE TEXT` decompiles every function and keeps those
                  whose C text contains TEXT (the decompiler prints string literals it resolves
                  in read-only data). One process, but the cost is a whole-binary decompile.
                  Flagged `approximate`.
  find_by_address emulated: the listing, then the greatest entry <= addr. The library exposes no
                  function extents or containing-function query, so an address inside an
                  unlisted function gets the wrong (preceding listed) function.
  xrefs_to        `gd-driver callers FILE ADDR`: direct *call* sites from `call_graph()` only;
                  data and jump references are not reported. Flagged `calls_only`.
  callers         the same call, caller entry addresses.

Corpus support (smoke test on CPU 11, see SUPPORT_NOTES).
"""
import json
import os
import signal
import statistics
import subprocess
import tempfile
import time
import uuid
from pathlib import Path

NAME = "ghidra-decompiler"
VERSION = "268c3a406d8d964bc00ae2ead4d3e1e1373aaa27 (crate 2.1.0, default features, Rust 1.98.1) + gd-driver"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
PEER = PEER_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "11")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
ANALYSE_TIMEOUT = float(os.environ.get("ANALYSE_TIMEOUT_S", TIMEOUT))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
GNU_TIME = "/usr/bin/time"

SUPPORT_NOTES = {
    # Listing coverage (all 8 load and decompile; partial = the listing misses most functions).
    "pe-x64-notepad.exe": "partial: 275 functions, all from entry-point discovery (no PE symbols, "
                          "no .pdata use; cuts lists 518 candidates, Borer 481)",
    "pe-x64-ntdll.dll": "partial: listing is empty (exports are not loaded as functions and discovery "
                        "found nothing from the entry point); decompile at a given address still works",
    "pe-x64-shell32.dll": "partial: only 159 functions, from entry-point discovery (exports not loaded)",
    "elf-x64-tar": "partial: 226 = 214 import stubs + 12 dynsym; discovery is skipped once any "
                   "function symbol exists, so tar's internal functions are not listed "
                   "(cuts 1034 candidates, Borer 606)",
    "elf-x64-python3.12": "partial: 2046 = 1544 dynsym exports + 502 import stubs; internal "
                          "functions are not discovered (same rule)",
    "elf-a64-gofmt": "supported: 1073 functions by discovery (stripped static Go)",
    "macho-arm64-BootabilityBrain": "supported: 13111 symtab functions (Mach-O stubs not named)",
    "macho-arm64-gofmt": "supported: 3189 symtab functions",
}
SUPPORTED = list(SUPPORT_NOTES)  # every corpus binary loads; see the notes for listing coverage

_last_cost = {}
_listing = {}


def capabilities():
    return {
        "analyse": "driver over library: decompile every listed function; nothing persisted",
        "first_answer": "driver: open + decompile",
        "warm_read": "no persistence; same as first_answer",
        "list_functions": "driver: Program::functions after discover_functions",
        "decompile": "driver: Program::decompile",
        "find_by_name": "driver: exact name/symbol match on the listing",
        "find_by_string": "emulated: substring search over the C of every function (approximate)",
        "find_by_address": "emulated: listing + nearest preceding entry",
        "xrefs_to": "driver: direct call sites from Program::call_graph (calls only)",
        "callers": "driver: Program::call_graph",
        "mcp": None,
        "persistence": None,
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


def _run(args, timeout=None):
    """One measured gd-driver process: taskset + bwrap + /usr/bin/time (inside) + driver."""
    tdir = PEER / "out" / "time"
    tdir.mkdir(parents=True, exist_ok=True)
    tname = f"{uuid.uuid4().hex}.time"
    argv = ["taskset", "-c", str(CPU), *_sandbox(),
            GNU_TIME, "-q", "-f", "%e %U %S %M", "-o", f"/out/time/{tname}",
            "/tool/gd-driver", *[str(a) for a in args]]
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
    tfile = tdir / tname
    try:
        lines = tfile.read_text().strip().splitlines()
        fields = lines[-1].split() if lines else []
        if len(fields) == 4:
            wall = float(fields[0])
            cpu_s = float(fields[1]) + float(fields[2])
            rss = int(fields[3])
    except (OSError, ValueError):
        pass
    finally:
        try:
            tfile.unlink()
        except OSError:
            pass
    # GNU time reports the child's exit status as its own; "Command exited with non-zero status"
    # lines go to the -o file, not stderr.
    return {
        "argv": ["gd-driver", *[str(a) for a in args]],
        "wall": wall if wall is not None else outer_wall,
        "outer_wall": outer_wall,
        "cpu": cpu_s, "rss": rss, "exit": proc.returncode, "timed_out": timed_out,
        "stdout": stdout, "stderr": stderr,
    }


def _status(run):
    if run["timed_out"]:
        return "timeout"
    return "ok" if run["exit"] == 0 else "failed"


def _cost(runs):
    global _last_cost
    _last_cost = {
        "wall": sum(r["wall"] or 0 for r in runs),
        "cpu": sum(r["cpu"] or 0 for r in runs),
        "rss": max((r["rss"] or 0 for r in runs), default=0),
        "processes": len(runs),
    }
    return _last_cost


def last_cost():
    return dict(_last_cost)


def _median(values):
    values = [v for v in values if v is not None]
    return statistics.median(values) if values else None


def _summ(runs, **extra):
    res = {
        "wall": _median([r["wall"] for r in runs]),
        "cpu": _median([r["cpu"] for r in runs]),
        "rss": _median([r["rss"] for r in runs]),
        "runs": [{k: r[k] for k in ("wall", "cpu", "rss", "exit", "timed_out")} for r in runs],
        "command": runs[-1]["argv"] if runs else None,
    }
    res.update(extra)
    if runs and runs[-1]["exit"] != 0:
        res["stderr_head"] = runs[-1]["stderr"][:400]
    return res


def _file(binary):
    return f"/corpus/{binary}"


def _hex(addr):
    return addr.lower() if isinstance(addr, str) else hex(addr)


def _int(addr):
    return int(addr, 16) if isinstance(addr, str) else int(addr)


def _rows(text):
    """(header, [records]) from the driver's JSON-lines output."""
    header, rows = None, []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            doc = json.loads(line)
        except ValueError:
            continue
        if doc.get("header"):
            header = doc
        else:
            rows.append(doc)
    return header, rows


# ---------------------------------------------------------------- listing

def _list_run(binary):
    if binary not in _listing:
        run = _run(["list", _file(binary)])
        header, rows = _rows(run["stdout"])
        funcs = [(r["address"], r["name"]) for r in rows if "address" in r] if run["exit"] == 0 else []
        _listing[binary] = (funcs, header, run)
    return _listing[binary]


def list_functions(binary):
    funcs, _header, run = _list_run(binary)
    _cost([run])
    return list(funcs)


def supports(binary):
    _listing.pop(binary, None)
    funcs, header, run = _list_run(binary)
    if run["timed_out"]:
        return {"status": "failed", "detail": "listing timed out"}
    if run["exit"] != 0 or not header or header.get("status") != "ok":
        detail = (header or {}).get("error") or run["stderr"].strip()[-300:] or f"exit {run['exit']}"
        return {"status": "unsupported", "detail": detail}
    if not funcs:
        return {"status": "partial", "detail": f"{header.get('language')}: loads, but lists no functions"}
    return {"status": "supported", "detail": f"{header.get('language')}: {len(funcs)} functions listed"}


# ---------------------------------------------------------------- decompilation

def decompile(binary, addr):
    run = _run(["decompile", _file(binary), _hex(addr)])
    _cost([run])
    text = _c_text(run)
    return text


def _c_text(run):
    if run["exit"] != 0:
        return None
    lines = run["stdout"].splitlines()
    body = "\n".join(lines[1:]) if lines and lines[0].startswith('{"header"') else run["stdout"]
    return body if body.strip() else None


def analyse(binary, repeat=None):
    """Whole-binary decompilation of every listed function (`gd-driver all`)."""
    runs = []
    for _ in range(repeat or REPEAT):
        run = _run(["all", _file(binary)], timeout=ANALYSE_TIMEOUT)
        runs.append(run)
        if run["timed_out"]:
            break
    last = runs[-1]
    header, rows = _rows(last["stdout"])
    done = next((r for r in rows if r.get("done")), None)
    recs = [r for r in rows if "address" in r]
    ok = sum(1 for r in recs if r.get("status") == "ok")
    listed = (header or {}).get("functions")
    if last["timed_out"]:
        status = "partial"
    elif last["exit"] != 0 or not header or done is None:
        status = "failed"
    else:
        status = "complete"
    slowest = sorted(recs, key=lambda r: -r.get("secs", 0))[:3]
    _cost(runs[-1:])
    res = _summ(runs, functions=listed, functions_decompiled=ok,
                functions_failed=len(recs) - ok, functions_attempted=len(recs),
                load_s=(header or {}).get("load_s"), discover_s=(header or {}).get("discover_s"),
                language=(header or {}).get("language"),
                pseudocode_bytes=sum(r.get("bytes", 0) for r in recs),
                slowest=[(r["address"], r.get("secs")) for r in slowest],
                disk=0, persisted=False, status=status)
    if status == "failed":
        res["error"] = (header or {}).get("error") or last["stderr"][-300:] or f"exit {last['exit']}"
    if last["timed_out"]:
        res["error"] = f"timed out after {ANALYSE_TIMEOUT:.0f} s (CPU/RSS of that run unavailable)"
    return res


def first_answer(binary, addr, repeat=None):
    runs = [_run(["decompile", _file(binary), _hex(addr)]) for _ in range(repeat or REPEAT)]
    text = _c_text(runs[-1])
    _cost(runs[-1:])
    res = _summ(runs, text=text, status=_status(runs[-1]))
    if text is None:
        res["error"] = runs[-1]["stderr"].strip()[-300:] or f"exit {runs[-1]['exit']}"
    return res


def warm_read(binary, addr, repeat=None):
    """No persistence: a fresh process does exactly the cold work again."""
    res = first_answer(binary, addr, repeat)
    res.update(persisted=False, warm_cache_used=False)
    return res


# ---------------------------------------------------------------- agent tasks

def find_by_name(binary, name):
    run = _run(["find-name", _file(binary), name])
    _cost([run])
    if run["exit"] != 0:
        return None, 1
    _header, rows = _rows(run["stdout"])
    addrs = sorted({r["address"] for r in rows if "address" in r}, key=_int)
    return (addrs or None), 1


def find_by_string(binary, text):
    """Approximate: functions whose decompiled C contains `text` (whole-binary decompile)."""
    run = _run(["grep", _file(binary), text], timeout=ANALYSE_TIMEOUT)
    _cost([run])
    if run["exit"] != 0 or run["timed_out"]:
        return None, 1
    _header, rows = _rows(run["stdout"])
    return sorted({r["address"] for r in rows if "address" in r}, key=_int), 1


def find_by_address(binary, addr):
    funcs, _header, run = _list_run(binary)
    _cost([run])
    target = _int(addr)
    best = None
    for start, name in funcs:
        s = _int(start)
        if s <= target and (best is None or s > _int(best[0])):
            best = (start, name)
    return best, 1


def _edges(binary, addr):
    run = _run(["callers", _file(binary), _hex(addr)], timeout=ANALYSE_TIMEOUT)
    _cost([run])
    if run["exit"] != 0 or run["timed_out"]:
        return None
    _header, rows = _rows(run["stdout"])
    return [r for r in rows if "caller" in r]


def xrefs_to(binary, addr):
    """Direct call sites only (calls_only): call_graph() reports no data or jump references."""
    edges = _edges(binary, addr)
    if edges is None:
        return None, 1
    return sorted({e["site"] for e in edges}, key=_int), 1


def callers(binary, addr):
    edges = _edges(binary, addr)
    if edges is None:
        return None, 1
    return sorted({e["caller"] for e in edges}, key=_int), 1

