"""Fission adapter (https://github.com/fission-systems/Fission, commit 6f9e021, fission_cli 0.3.0).

Implements the contract in README.md. Every Fission process runs inside the offline
bubblewrap sandbox built by `_sandbox()`: no network, read-only /usr, the peer's bin/
read-only at /tool, the repository's resource bundle (`src/utils`: Sleigh specs, FID
signatures, type info) read-only at /share/fission (where fission_cli looks for it as
`<exe>/../share/fission`), the corpus read-only at /corpus, and only
/root/cuts-bench/peers/fission/out writable (at /out). GNU time runs *inside* bwrap,
around fission_cli, because a time outside `--unshare-all` sees no CPU or RSS.

Fission has no MCP server and no persistent analysis store. Every process loads the
binary and repeats whole-binary function discovery (on elf-x64-tar it decodes about
73,000 instructions before answering anything), so `warm_read` equals `first_answer`
apart from the warm page cache. The analysis database (`<binary>.fission.json`) holds
only analyst decisions; the adapter passes `--no-db` so nothing is read or written
beside the read-only corpus.

The one thing Fission caches is its compiled Sleigh frontend (about 28 MB for x86-64),
under FISSION_SLEIGH_CACHE_DIR. It is per processor, not per binary: a one-time
install cost. By default (`FISSION_SPEC_CACHE=warm`) it lives in /out/spec-cache, is
primed once per binary by an untimed `list`, and is reused by every timed run. With
`FISSION_SPEC_CACHE=cold` every timed process gets a fresh empty cache directory and
pays the compilation (about 4 CPU seconds for x86-64).

How each question maps onto fission_cli (one process per answer):

  analyse         `decomp FILE --all --json --output /out/analysis/<bin>/decomp-all.json`:
                  decompiles every discovered user function (imports and runtime
                  wrappers are left out by Fission's default). Items with an `error`
                  (for example `preview_timeout`) count as failed. Nothing reusable is
                  persisted, so disk is 0; the output file size is `output_bytes`.
                  `--contract v1` is not used here: with `--output` it reports
                  `output_not_json` although the file is written.
  first_answer    `--contract v1 decomp FILE --addr ADDR --timeout-ms 0 --json`, the
                  item's `code` (see DECOMP_TIMEOUT_MS for why there is no deadline).
  warm_read       the same command again (persisted: False).
  list_functions  `--contract v1 list FILE --json`.
  decompile       as first_answer.
  find_by_name    `list --json`, exact name match (also without a leading underscore).
  find_by_string  `strings FILE --contains TEXT --context --json`: the functions that
                  indexed references attribute to each matching string.
  find_by_address `disasm FILE --addr ADDR --function --json`: Fission resolves the
                  function whose extent contains ADDR.
  xrefs_to        `xrefs FILE --to ADDR --json`: source addresses of all reference rows.
  callers         `callgraph FILE --function ADDR --json`: the node's direct callers.
                  ADDR must be a discovered entry; anything else is an error.
"""
import json
import os
import shutil
import signal
import statistics
import subprocess
import time
import uuid
from pathlib import Path

NAME = "fission"
VERSION = "6f9e021cd018f4cb00da3f0fa03b2b54e8006919 (fission_cli 0.3.0, default features, release)"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
PEER = PEER_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "0")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
ANALYSE_TIMEOUT = float(os.environ.get("ANALYSE_TIMEOUT_S", "7200"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
SPEC_CACHE = os.environ.get("FISSION_SPEC_CACHE", "warm")
# Fission's per-function render deadline is wall clock (30,000 ms by default). On a
# contended host (wall 3-5x CPU on CPUs 0-2 during the smoke test) it failed even
# 12-byte functions in BootabilityBrain and shell32 that decompile with no deadline.
# Single-function calls therefore pass `--timeout-ms 0` unless FISSION_TIMEOUT_MS says
# otherwise; whole-binary runs keep Fission's default unless FISSION_ANALYSE_TIMEOUT_MS
# is set (deadline hits are counted as failed items, kind `preview_timeout`).
DECOMP_TIMEOUT_MS = os.environ.get("FISSION_TIMEOUT_MS", "0")
ANALYSE_TIMEOUT_MS = os.environ.get("FISSION_ANALYSE_TIMEOUT_MS", "")
GNU_TIME = "/usr/bin/time"
OUT = PEER / "out"

# Smoke test 2026-11-20 on this host, CPU 0 (shared: a pure-Python loop ran at wall
# 5x CPU there). CPU seconds are single runs unless noted; they varied up to 3x between
# identical runs, so treat them as rough. Every file loads and lists; decompilation of
# three listed functions per file (at 1/4, 1/2, 3/4 of the listing) is recorded below.
SUPPORT_NOTES = {
    "pe-x64-notepad.exe": {"status": "supported", "detail":
        "444 functions listed; analyse 443/444 decompiled (1 preview_timeout), median 91 CPU-s, 0.87 GB RSS"},
    "pe-x64-ntdll.dll": {"status": "supported", "detail":
        "4630 functions listed (19 CPU-s); 3/3 sampled functions decompiled, 10-12 CPU-s each"},
    "pe-x64-shell32.dll": {"status": "supported", "detail":
        "26391 functions listed (64 CPU-s); 0/3 sampled decompiled with the default 30 s wall deadline, "
        "the one retried with --timeout-ms 0 decompiled in 52 CPU-s"},
    "elf-x64-tar": {"status": "supported", "detail":
        "610 functions listed; analyse 607/609 decompiled (2 preview_timeout), median 97 CPU-s, 0.59 GB RSS"},
    "elf-x64-python3.12": {"status": "supported", "detail":
        "11421 functions listed (30 CPU-s); 3/3 sampled decompiled, 40-48 CPU-s each"},
    "elf-a64-gofmt": {"status": "partial", "detail":
        "5617 functions listed; 3/3 sampled decompiled (9-14 CPU-s); AArch64 is 'best effort' in Fission's own support matrix"},
    "macho-arm64-gofmt": {"status": "partial", "detail":
        "6375 functions listed; 2/3 sampled decompiled; a size-0 trampoline entry failed "
        "('unable to read bytes'); Mach-O arm64 is 'best effort' upstream"},
    "macho-arm64-BootabilityBrain": {"status": "partial", "detail":
        "13357 functions listed (18 CPU-s); 0/3 sampled decompiled with the default 30 s wall deadline, "
        "the one retried with --timeout-ms 0 decompiled in 31 CPU-s; Mach-O arm64 is 'best effort' upstream"},
}

_last_cost = {}
_listing = {}
_primed = set()


def capabilities():
    return {
        "analyse": "native (decomp --all --json; nothing reusable persisted)",
        "first_answer": "native (decomp --addr, one process)",
        "warm_read": "same as first_answer: no analysis store, only the Sleigh spec cache",
        "list_functions": "native (list --json)",
        "decompile": "native (decomp --addr --json)",
        "find_by_name": "native listing + exact match (list --json)",
        "find_by_string": "native (strings --contains --context --json)",
        "find_by_address": "native (disasm --addr --function --json resolves the containing function)",
        "xrefs_to": "native (xrefs --to --json)",
        "callers": "native (callgraph --function --json)",
        "mcp": None,
    }


# ---------------------------------------------------------------- sandbox

def _sandbox(cache_dir):
    return [
        "bwrap",
        "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/lib", "/lib",
        "--symlink", "usr/lib64", "/lib64",
        "--symlink", "usr/bin", "/bin",
        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--ro-bind", str(PEER / "bin"), "/tool",
        "--ro-bind", str(PEER / "src" / "utils"), "/share/fission",
        "--bind", str(OUT), "/out",
        "--ro-bind", str(CORPUS), "/corpus",
        "--unshare-all", "--die-with-parent", "--new-session",
        "--clearenv",
        "--setenv", "PATH", "/tool:/usr/bin",
        "--setenv", "HOME", "/tmp",
        "--setenv", "LC_ALL", "C",
        "--setenv", "NO_COLOR", "1",
        "--setenv", "FISSION_SLEIGH_CACHE_DIR", cache_dir,
        "--chdir", "/out",
    ]


def _run(args, timeout=None, cpu=None, cache=None):
    """One measured fission_cli process: taskset + bwrap + GNU time inside the sandbox.

    `cache` is the in-sandbox Sleigh cache directory; None picks the configured policy."""
    tag = uuid.uuid4().hex
    (OUT / "time").mkdir(parents=True, exist_ok=True)
    cold_dir = None
    if cache is None:
        if SPEC_CACHE == "cold":
            cold_dir = OUT / "spec-cold" / tag
            cold_dir.mkdir(parents=True)
            cache = f"/out/spec-cold/{tag}"
        else:
            (OUT / "spec-cache").mkdir(parents=True, exist_ok=True)
            cache = "/out/spec-cache"
    tfile = OUT / "time" / tag
    argv = ["taskset", "-c", str(cpu or CPU), *_sandbox(cache),
            GNU_TIME, "-q", "-f", "%e %U %S %M", "-o", f"/out/time/{tag}",
            "/tool/fission_cli", *[str(a) for a in args]]
    out_path = OUT / "time" / (tag + ".stdout")
    err_path = OUT / "time" / (tag + ".stderr")
    with open(out_path, "wb") as out, open(err_path, "wb") as err:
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
    stdout = out_path.read_bytes().decode("utf-8", "replace")
    with open(err_path, "rb") as f:
        stderr = f.read(1 << 20).decode("utf-8", "replace")
    for p in (out_path, err_path):
        p.unlink(missing_ok=True)
    wall = cpu_s = rss = None
    try:
        lines = [l for l in tfile.read_text().splitlines() if l.strip()]
        fields = lines[-1].split() if lines else []
        if len(fields) == 4:
            wall = float(fields[0])
            cpu_s = float(fields[1]) + float(fields[2])
            rss = int(fields[3])
    except (OSError, ValueError):
        pass
    finally:
        tfile.unlink(missing_ok=True)
    if cold_dir is not None:
        shutil.rmtree(cold_dir, ignore_errors=True)
    return {
        "argv": ["fission_cli", *[str(a) for a in args]],
        "wall": wall if wall is not None else outer_wall,
        "outer_wall": outer_wall,
        "cpu": cpu_s, "rss": rss, "exit": proc.returncode, "timed_out": timed_out,
        "stdout": stdout, "stderr": stderr,
    }


def _prime(binary):
    """Fills the shared Sleigh cache for this binary's processor (untimed)."""
    if SPEC_CACHE == "cold" or binary in _primed:
        return
    _run(["--no-db", "list", _file(binary), "--json"], timeout=ANALYSE_TIMEOUT)
    _primed.add(binary)


def _contract(args, timeout=None):
    """`--contract v1 <command> ... --json`: returns (run, envelope or None)."""
    run = _run(["--no-db", "--contract", "v1", *args, "--json"], timeout=timeout)
    try:
        env = json.loads(run["stdout"])
    except ValueError:
        env = None
    return run, env if isinstance(env, dict) else None


def _data(env):
    return env.get("data") if env and env.get("ok") else None


def _error(run, env):
    if run["timed_out"]:
        return "timeout"
    if env and env.get("error"):
        e = env["error"]
        return f"{e.get('code')}: {e.get('message')}"[:300]
    return (run["stderr"].strip().splitlines() or [f"exit {run['exit']}"])[-1][:300]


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
        "runs": [{k: r[k] for k in ("wall", "outer_wall", "cpu", "rss", "exit", "timed_out")}
                 for r in runs],
        "command": runs[-1]["argv"] if runs else None,
        "spec_cache": SPEC_CACHE,
        "decomp_timeout_ms": DECOMP_TIMEOUT_MS or "tool default (30000)",
        "analyse_timeout_ms": ANALYSE_TIMEOUT_MS or "tool default (30000)",
    }
    res.update(extra)
    return res


def _file(binary):
    return f"/corpus/{binary}"


def _hex(addr):
    return (addr if isinstance(addr, str) else hex(addr)).lower()


def _norm(addr):
    """Lowercase 0x hex from an int or a hex string."""
    if isinstance(addr, int):
        return hex(addr)
    return hex(int(str(addr), 16))


# ---------------------------------------------------------------- listing / support

def list_functions(binary):
    if binary not in _listing:
        _prime(binary)
        run, env = _contract(["list", _file(binary)])
        _cost([run])
        rows = _data(env)
        _listing[binary] = ([(_norm(f["address"]), f.get("name") or "") for f in rows]
                            if isinstance(rows, list) else None, run, env)
    rows = _listing[binary][0]
    return list(rows) if rows is not None else []


def supports(binary):
    _listing.pop(binary, None)
    _prime(binary)
    run, env = _contract(["list", _file(binary)])
    rows = _data(env)
    if run["timed_out"]:
        return {"status": "failed", "detail": "list timed out"}
    if not isinstance(rows, list):
        code = ((env or {}).get("error") or {}).get("code")
        status = "unsupported" if code in ("input_unsupported_format",) else "failed"
        return {"status": status, "detail": _error(run, env)}
    if not rows:
        return {"status": "partial", "detail": "loaded, 0 functions listed"}
    _listing[binary] = ([(_norm(f["address"]), f.get("name") or "") for f in rows], run, env)
    note = SUPPORT_NOTES.get(binary, {}).get("detail")
    return {"status": SUPPORT_NOTES.get(binary, {}).get("status", "supported"),
            "detail": f"{len(rows)} functions listed" + (f"; {note}" if note else "")}


# ---------------------------------------------------------------- decompilation

def _decomp_item(env):
    # A failed batch (`all_items_failed`, ok: false) still lists the item and its error.
    data = env.get("data") if env else None
    if isinstance(data, list) and data:
        return data[0]
    if isinstance(data, dict):
        return data
    return None


def _code(item):
    if not isinstance(item, dict) or item.get("error"):
        return None
    code = item.get("code")
    if not isinstance(code, str) or not code.strip():
        return None
    # A timed-out render returns a disassembly listing headed "// Assembly fallback".
    if code.lstrip().startswith("// Assembly fallback"):
        return None
    return code


def _decomp_once(binary, addr):
    args = ["decomp", _file(binary), "--addr", _hex(addr)]
    if DECOMP_TIMEOUT_MS != "":
        args += ["--timeout-ms", DECOMP_TIMEOUT_MS]
    run, env = _contract(args)
    item = _decomp_item(env)
    return run, env, item


def decompile(binary, addr):
    _prime(binary)
    run, env, item = _decomp_once(binary, addr)
    _cost([run])
    return _code(item)


def _answer(binary, addr, repeat):
    _prime(binary)
    runs, item, env = [], None, None
    for _ in range(repeat or REPEAT):
        run, env, item = _decomp_once(binary, addr)
        runs.append(run)
    _cost(runs[-1:])
    text = _code(item)
    extra = {"text": text, "status": "ok" if text else "failed"}
    if isinstance(item, dict):
        extra.update(engine=item.get("engine_used"), fell_back=item.get("fell_back"),
                     fallback_reason=item.get("fallback_reason"), name=item.get("name"))
    if text is None:
        extra["error"] = (item or {}).get("error") or _error(runs[-1], env)
    return runs, extra


def first_answer(binary, addr, repeat=None):
    """Full pseudocode of one function in one fresh process (no analysis state exists)."""
    runs, extra = _answer(binary, addr, repeat)
    return _summ(runs, **extra)


def warm_read(binary, addr, repeat=None):
    """Fission keeps no analysis between processes: a warm read is the same process
    as the first answer, with the page cache and the Sleigh spec cache warm."""
    runs, extra = _answer(binary, addr, repeat)
    return _summ(runs, persisted=False, warm_cache_used=False,
                 note="no persistent analysis store; only the Sleigh spec cache is reused",
                 **extra)


def analyse(binary, repeat=None):
    """Whole-binary decompilation (`decomp --all --json --output`), REPEAT times from
    an empty state. The last run's output stays at out/analysis/<binary>/decomp-all.json."""
    _prime(binary)
    target_dir = OUT / "analysis" / binary
    runs, stats, out_bytes = [], {}, None
    for _ in range(repeat or REPEAT):
        shutil.rmtree(target_dir, ignore_errors=True)
        target_dir.mkdir(parents=True)
        args = ["--no-db", "decomp", _file(binary), "--all", "--json",
                "--output", f"/out/analysis/{binary}/decomp-all.json"]
        if ANALYSE_TIMEOUT_MS != "":
            args += ["--timeout-ms", ANALYSE_TIMEOUT_MS]
        run = _run(args, timeout=ANALYSE_TIMEOUT)
        runs.append(run)
        out = target_dir / "decomp-all.json"
        out_bytes = out.stat().st_size if out.exists() else None
        stats = _all_stats(out) if run["exit"] == 0 and not run["timed_out"] else {}
        if run["timed_out"] or run["exit"] != 0:
            break
    last = runs[-1]
    _cost(runs[-1:])
    functions = stats.get("complete")
    if last["timed_out"] or last["exit"] != 0 or not stats.get("items"):
        status = "failed"
    elif stats.get("failed"):
        status = "partial"
    else:
        status = "complete"
    extra = dict(functions=functions, functions_attempted=stats.get("items"),
                 functions_failed=stats.get("failed"), failure_kinds=stats.get("failure_kinds"),
                 disk=0, persisted=False, output_bytes=out_bytes, status=status)
    if status == "failed":
        extra["error"] = "timeout" if last["timed_out"] else _error(last, None)
    return _summ(runs, **extra)


def _all_stats(path):
    try:
        items = json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return {}
    if not isinstance(items, list):
        return {}
    failed, kinds = 0, {}
    for item in items:
        if _code(item) is None:
            failed += 1
            kind = str(item.get("error") or "no code").split(":")[0][:60]
            kinds[kind] = kinds.get(kind, 0) + 1
    return {"items": len(items), "complete": len(items) - failed, "failed": failed,
            "failure_kinds": kinds}


# ---------------------------------------------------------------- agent tasks

def find_by_name(binary, name):
    """One `list --json`; exact name match, also ignoring a Mach-O leading underscore."""
    _prime(binary)
    _listing.pop(binary, None)
    rows = list_functions(binary)
    if _listing[binary][0] is None:
        return None, 1
    want = {name, name.lstrip("_")}
    hits = sorted({a for a, n in rows if n and (n in want or n.lstrip("_") in want)},
                  key=lambda a: int(a, 16))
    return hits, 1


def find_by_string(binary, text):
    _prime(binary)
    run, env = _contract(["strings", _file(binary), "--contains", text, "--context"])
    _cost([run])
    data = _data(env)
    if not isinstance(data, dict):
        return None, 1
    found = set()
    for s in data.get("strings") or []:
        for f in ((s.get("context") or {}).get("functions") or []):
            if f.get("address") is not None:
                found.add(_norm(f["address"]))
    return sorted(found, key=lambda a: int(a, 16)), 1


def find_by_address(binary, addr):
    _prime(binary)
    run, env = _run_disasm(binary, addr)
    _cost([run])
    data = _data(env)
    fn = (data or {}).get("function") if isinstance(data, dict) else None
    if not isinstance(fn, dict) or fn.get("address") is None:
        return None, 1
    return (_norm(fn["address"]), fn.get("name") or ""), 1


def _run_disasm(binary, addr):
    return _contract(["disasm", _file(binary), "--addr", _hex(addr), "--function"])


def xrefs_to(binary, addr):
    _prime(binary)
    run, env = _contract(["xrefs", _file(binary), "--to", _hex(addr)])
    _cost([run])
    data = _data(env)
    if not isinstance(data, dict) or not isinstance(data.get("refs"), list):
        return None, 1
    sources = {_norm(r["source"]["address"]) for r in data["refs"]
               if isinstance(r.get("source"), dict) and r["source"].get("address") is not None}
    return sorted(sources, key=lambda a: int(a, 16)), 1


def callers(binary, addr):
    _prime(binary)
    run, env = _contract(["callgraph", _file(binary), "--function", _hex(addr)])
    _cost([run])
    data = _data(env)
    if not isinstance(data, dict):
        return None, 1
    want = int(_hex(addr), 16)
    for node in data.get("nodes") or []:
        if int(str(node.get("address")), 16) == want:
            return sorted({_norm(c["addr"]) for c in node.get("callers") or []},
                          key=lambda a: int(a, 16)), 1
    return None, 1


SUPPORTED = [b for b, v in SUPPORT_NOTES.items() if v.get("status") in ("supported", "partial")]
