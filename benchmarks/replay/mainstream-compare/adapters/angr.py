"""angr adapter (https://angr.io, PyPI `angr` 10.0.7, installed by ../install/angr.sh).

Implements the peer adapter contract in ../../peer-compare/adapters/README.md.
Load this file by path (importlib.util.spec_from_file_location("angr_adapter", ...)):
its module name must not shadow the real `angr` package, which only exists inside
the sandbox's venv anyway. This module itself uses only the standard library.

Install: /root/cuts-bench/mainstream/angr/venv, a venv over the system Python 3.12.3,
populated offline from wheels fetched from PyPI (every file's SHA-256 checked against
PyPI's JSON digests; manifest in /root/cuts-bench/mainstream/angr/meta/manifest.tsv).
unicorn is not installed (optional since angr 10; only symbolic execution uses it).

Sandbox: every process is `taskset -c $PEER_CPU bwrap ... /usr/bin/time ... /tool/bin/python
-I /driver/angr_driver.py ...`, offline (--unshare-all, no --share-net), read-only /usr,
the venv read-only at /tool, the driver file read-only at /driver, the corpus read-only at
/corpus, only /root/cuts-bench/mainstream/angr/out writable (at /out). GNU time runs inside
bwrap around Python, so CPU and RSS are the tool's own.

Configuration (angr's documented one for function recovery + decompilation):
    Project(path, auto_load_libs=False)
    CFGFast(normalize=True, data_references=True, cross_references=True)
    Decompiler(func, cfg=cfg.model)          default options, default preset ("fast")
Project also gets cache_limits={"cfg_segment_bytes": None} by default (ANGR_CFG_PAGING),
which only matters for images with more than 1 MiB of code: angr would otherwise page the
CFG graph to LMDB, and a pickled project with a paged graph does not load in 10.0.7.
cross_references=True is what fills kb.xrefs, which xrefs_to and find_by_string need.
`analyse_light()` times CFGFast() with every option at its default as the lightest
discovery figure (no normalisation, no cross references, nothing saved).

How each question maps onto angr:

  analyse         one process from an empty state dir: Project + CFGFast + inventory, then
                  pickle.dump(Project) (functions, CFG model, xrefs) to /out/state/<bin>/
                  project.pkl. angr has no whole-binary decompile command and no database of
                  its own beyond pickling (AngrDB needs the optional SQLAlchemy extra), so
                  pseudocode is NOT part of analyse (`decompiled: False`); decompile_sweep()
                  decompiles every function separately.
  decompile_sweep every in-binary function (not PLT stubs, SimProcedures or alignment) from
                  the persisted state, one process, Decompiler per function under a timeout
                  (ANGR_FUNC_TIMEOUT_S, default 60 s; a timeout counts as a failure), stopped
                  at SWEEP_BUDGET_S (default 900 s; the rest are `not_reached`). Both limits
                  are process CPU seconds (ITIMER_PROF), because the measurement CPUs are
                  shared with other jobs on this host.
                  Writes /out/state/<bin>/sweep.jsonl.
  first_answer    one fresh process: Project + CFGFast + Decompiler (empty state).
  warm_read       one fresh process: unpickle the persisted project + Decompiler (the CFG is
                  reused, the pseudocode is computed; kb.decompilations is only filled when
                  a sweep was saved with ANGR_SWEEP_SAVE=1). `live` adds the latency of
                  further requests on one running Python session (adapter REPL over the
                  Python API, `serve`); a repeated request for the same function is answered
                  from kb.decompilations, which angr fills itself.
  list_functions  the persisted inventory: kind `code` and `plt` functions of the main object.
  tasks           one Python process each (an agent drives angr by running a script), on the
                  persisted pickle by default; ANGR_TASK_MODE=cold recomputes CFGFast in the
                  task process instead. calls_needed = 1 in both modes.
     find_by_name     exact name match (also without a leading underscore, or demangled)
     find_by_string   CFGFast's memory_data entries of sort string/unicode containing the
                      text, then kb.xrefs to each, mapped to the containing function
     find_by_address  the CFG node containing the address -> its function
     xrefs_to         kb.xrefs sources + call/jump edges into the node at the address
                      (fall-through and fake-return edges excluded): instruction addresses
     callers          kb.functions.callgraph predecessors (function entries)
  mcp             angr ships no MCP server: `mcp_argv()` returns None.
"""
import json
import os
import shutil
import signal
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

NAME = "angr"
VERSION = "10.0.7 (PyPI wheels, Python 3.12.3 venv)"

ROOT = Path(os.environ.get("ANGR_ROOT", "/root/cuts-bench/mainstream/angr"))
VENV = ROOT / "venv"
OUT = ROOT / "out"
DRIVER = Path(__file__).resolve().parent / "angr_driver.py"
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "30")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
SWEEP_BUDGET_S = float(os.environ.get("SWEEP_BUDGET_S", "900"))
FUNC_TIMEOUT_S = float(os.environ.get("ANGR_FUNC_TIMEOUT_S", "60"))
TASK_MODE = os.environ.get("ANGR_TASK_MODE", "warm")
# "resident" (default): Project(cache_limits={"cfg_segment_bytes": None}), so the CFG graph of
# images with > 1 MiB of code stays in memory and the pickled project can be reloaded;
# "default": angr's shipped paging to its LMDB runtime DB (such pickles do not reload in
# 10.0.7; see angr_driver.py).
CFG_PAGING = os.environ.get("ANGR_CFG_PAGING", "resident")
GNU_TIME = "/usr/bin/time"

# From the smoke and support runs of 2026-11-20 (benchmarks/results/mainstream-compare-1/angr;
# CPU 30, one analyse each for the support-only files). The figures marked "contended" were
# taken while other jobs shared CPU 30: on notepad the same CFGFast took 39 s CPU contended
# and 15.7 s quiet, so those figures are inflated about 2.5x and are not comparable.
SUPPORT_NOTES = {
    "pe-x64-notepad.exe": {"status": "supported", "detail": "484 code functions; analyse 15.7 s CPU, 0.41 GB; full sweep 484/484 in 250 s CPU (quiet)"},
    "pe-x64-ntdll.dll": {"status": "supported", "detail": "4931 code functions; CFGFast 253 s CPU (contended), 0.75 GB RSS"},
    "pe-x64-shell32.dll": {"status": "supported", "detail": "33945 code functions; CFGFast 671 s CPU (contended), 1.9 GB RSS"},
    "elf-x64-tar": {"status": "supported", "detail": "791 code functions; analyse 60 s CPU, 0.32 GB; sweep 755/791 within 300 s CPU (quiet)"},
    "elf-x64-python3.12": {"status": "supported", "detail": "8060 code functions; CFGFast 504 s CPU (contended), 1.3 GB RSS"},
    "elf-a64-gofmt": {"status": "supported", "detail": "3477 code functions; CFGFast 186 s CPU (contended); Go ABI args not recovered"},
    "macho-arm64-gofmt": {"status": "supported", "detail": "3585 code functions; CFGFast 134 s CPU (quiet), 0.69 GB RSS"},
    "macho-arm64-BootabilityBrain": {"status": "unsupported", "detail": "CLE crashes in _parse_dyld_chained_fixups (IndexError, arm64e)"},
}
SUPPORTED = [b for b, v in SUPPORT_NOTES.items() if v["status"] in ("supported", "partial")]

_last_cost = {}


def capabilities():
    return {
        "analyse": "native CFGFast + pickled Project (no whole-binary pseudocode; see decompile_sweep)",
        "decompile_sweep": "Decompiler over every function, per-function timeout, budget",
        "first_answer": "native (Project + CFGFast + Decompiler, one process)",
        "warm_read": "native (unpickled Project + Decompiler) plus live session figure",
        "list_functions": "native (kb.functions)",
        "decompile": "native (Decompiler)",
        "find_by_name": "native (kb.functions names)",
        "find_by_string": "native (CFG memory_data strings + kb.xrefs)",
        "find_by_address": "native (CFG node -> function_address)",
        "xrefs_to": "native (kb.xrefs + CFG call/jump edges)",
        "callers": "native (kb.functions.callgraph)",
        "mcp": "unsupported: angr ships no MCP server",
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
        "--ro-bind", str(VENV), "/tool",
        "--ro-bind", str(DRIVER), "/driver/angr_driver.py",
        "--bind", str(OUT), "/out",
        "--ro-bind", str(CORPUS), "/corpus",
        "--unshare-all", "--die-with-parent", "--new-session",
        "--clearenv",
        "--setenv", "PATH", "/usr/bin",
        "--setenv", "HOME", "/tmp",
        # pyvex calls getpass.getuser(); the sandbox has no passwd entry for uid 0.
        "--setenv", "USER", "bench",
        "--setenv", "LC_ALL", "C.UTF-8",
        "--setenv", "PYTHONHASHSEED", "0",
        "--setenv", "ANGR_CFG_PAGING", CFG_PAGING,
        "--chdir", "/out",
    ]


def _python():
    return ["/tool/bin/python", "-I", "/driver/angr_driver.py"]


def _run(args, timeout=None, cpu=None, stdin_text=None):
    """One measured process: taskset + bwrap + GNU time (inside) + python driver."""
    tdir = OUT / ".time"
    tdir.mkdir(parents=True, exist_ok=True)
    fd, tfile = tempfile.mkstemp(prefix="t-", dir=tdir)
    os.close(fd)
    inner = f"/out/.time/{os.path.basename(tfile)}"
    argv = ["taskset", "-c", str(cpu or CPU), *_sandbox(),
            GNU_TIME, "-q", "-f", "%e %U %S %M", "-o", inner, *_python(), *[str(a) for a in args]]
    out = tempfile.TemporaryFile()
    err = tempfile.TemporaryFile()
    start = time.perf_counter()
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE if stdin_text is not None else subprocess.DEVNULL,
                            stdout=out, stderr=err, start_new_session=True)
    timed_out = False
    try:
        if stdin_text is not None:
            proc.stdin.write(stdin_text.encode())
            proc.stdin.close()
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
            wall, cpu_s, rss = float(fields[0]), float(fields[1]) + float(fields[2]), int(fields[3])
    except (OSError, ValueError):
        pass
    finally:
        os.unlink(tfile)
    result = None
    for line in stdout.splitlines():
        if line.startswith("@@RESULT@@ "):
            try:
                result = json.loads(line[len("@@RESULT@@ "):])
            except ValueError:
                pass
    return {
        "argv": ["angr_driver", *[str(a) for a in args]],
        "wall": wall if wall is not None else outer_wall, "wall_outer": outer_wall,
        "cpu": cpu_s, "rss": rss, "exit": proc.returncode, "timed_out": timed_out,
        "stdout": stdout, "stderr": stderr, "result": result,
    }


def _status(run):
    if run["timed_out"]:
        return "timeout"
    if run["exit"] != 0 or run["result"] is None:
        return "failed"
    return "complete"


def _error(run):
    if run["timed_out"]:
        return f"timed out after {TIMEOUT} s"
    tail = (run["stderr"] or "").strip().splitlines()
    return (tail[-1] if tail else f"exit {run['exit']}")[:300]


def _cost(runs):
    global _last_cost
    _last_cost = {
        "wall": sum(r["wall"] or 0 for r in runs),
        "cpu": sum(r["cpu"] or 0 for r in runs),
        "rss": max((r["rss"] or 0 for r in runs), default=0),
        "processes": len(runs),
        "timed_out": any(r["timed_out"] for r in runs),
    }
    return _last_cost


def last_cost():
    return dict(_last_cost)


def mcp_argv(*_args, **_kwargs):
    """angr has no MCP server."""
    return None


def _median(values):
    values = [v for v in values if v is not None]
    return statistics.median(values) if values else None


def _summ(runs, **extra):
    res = {
        "wall": _median([r["wall"] for r in runs]),
        "cpu": _median([r["cpu"] for r in runs]),
        "rss": _median([r["rss"] for r in runs]),
        "wall_outer": _median([r["wall_outer"] for r in runs]),
        "runs": [{k: r[k] for k in ("wall", "wall_outer", "cpu", "rss", "exit", "timed_out")}
                 for r in runs],
        "phases": (runs[-1]["result"] or {}).get("phases") if runs else None,
        "command": runs[-1]["argv"] if runs else None,
    }
    res.update(extra)
    if runs and _status(runs[-1]) != "complete":
        res.setdefault("error", _error(runs[-1]))
    return res


def _file(binary):
    return f"/corpus/{binary}"


def _state(binary):
    return f"/out/state/{binary}"


def _host_state(binary):
    return OUT / "state" / binary


def _hex(addr):
    return f"0x{_int(addr):x}"


def _int(addr):
    return int(addr, 16) if isinstance(addr, str) else int(addr)


def _tree_bytes(path):
    total = 0
    for root, _dirs, names in os.walk(path):
        for name in names:
            try:
                total += os.lstat(os.path.join(root, name)).st_size
            except OSError:
                pass
    return total


def _reset_state(binary):
    path = _host_state(binary)
    if path.exists() and str(path).startswith(str(OUT)):
        shutil.rmtree(path)
    path.mkdir(parents=True, exist_ok=True)


def _ensure_state(binary):
    """Runs analyse once when no state exists. When the project could not be pickled
    (marker file `not_persisted`), later calls fall back to a cold CFGFast in-process."""
    state = _host_state(binary)
    if not (state / "project.pkl").exists() and not (state / "not_persisted").exists():
        _reset_state(binary)
        run = _run(["analyse", _file(binary), _state(binary)])
        _mark(binary, run)
        return run
    return None


def _mark(binary, run):
    res = run["result"] or {}
    if _status(run) == "complete" and not res.get("persisted"):
        (_host_state(binary) / "not_persisted").write_text(res.get("save_error") or "not saved")


# ---------------------------------------------------------------- support

def supports(binary):
    """Loader check (CLE) plus the persisted analyse result when there is one."""
    run = _run(["probe", _file(binary)])
    res = run["result"] or {}
    if _status(run) != "complete":
        return {"status": "failed", "detail": _error(run)}
    if not res.get("loaded"):
        return {"status": "unsupported", "detail": res.get("error")}
    detail = f"{res['loader']} {res['arch']}"
    note = SUPPORT_NOTES.get(binary)
    if note:
        return {"status": note["status"], "detail": f"{detail}; {note['detail']}"}
    return {"status": "supported" if res.get("decompiler_arch") else "partial", "detail": detail}


# ---------------------------------------------------------------- analysis

def analyse(binary, repeat=None):
    """CFGFast from an empty state + pickled project, REPEAT times (state reset each time)."""
    runs = []
    for _ in range(repeat or REPEAT):
        _reset_state(binary)
        run = _run(["analyse", _file(binary), _state(binary)],
                   timeout=float(os.environ.get("ANALYSE_TIMEOUT_S", TIMEOUT)))
        runs.append(run)
        if _status(run) != "complete":
            break
    last = runs[-1]
    _mark(binary, last)
    res = last["result"] or {}
    _cost(runs[-1:])
    extra = {"save_error": res["save_error"]} if res.get("save_error") else {}
    return _summ(runs, functions=res.get("functions"), functions_total=res.get("functions_total"),
                 kinds=res.get("kinds"), xrefs=res.get("xrefs"), arch=res.get("arch"),
                 loader=res.get("loader"), disk=_tree_bytes(_host_state(binary)),
                 persisted=bool(res.get("persisted")), decompiled=False, status=_status(last),
                 **extra)


def analyse_light(binary, repeat=None):
    """CFGFast() with every option at its default; nothing persisted."""
    runs = []
    for _ in range(repeat or REPEAT):
        run = _run(["analyse", _file(binary), "/tmp/none", "--light"],
                   timeout=float(os.environ.get("ANALYSE_TIMEOUT_S", TIMEOUT)))
        runs.append(run)
        if _status(run) != "complete":
            break
    res = runs[-1]["result"] or {}
    _cost(runs[-1:])
    return _summ(runs, functions=res.get("functions"), kinds=res.get("kinds"), disk=0,
                 persisted=False, decompiled=False, status=_status(runs[-1]),
                 config="CFGFast() defaults")


def decompile_sweep(binary, budget=None, func_timeout=None):
    """Every in-binary function through Decompiler, from the persisted state (one process)."""
    _ensure_state(binary)
    budget = budget or SWEEP_BUDGET_S
    func_timeout = func_timeout or FUNC_TIMEOUT_S
    args = ["sweep", _file(binary), _state(binary), budget, func_timeout]
    if os.environ.get("ANGR_SWEEP_SAVE") == "1":
        args.append("--save")
    run = _run(args, timeout=budget + func_timeout + TIMEOUT)
    res = run["result"] or {}
    _cost([run])
    counts = res.get("counts") or {}
    status = _status(run)
    if status == "complete" and (counts.get("failed") or counts.get("timeout") or counts.get("not_reached")):
        status = "partial"
    return _summ([run], functions=res.get("functions"), counts=counts,
                 decompiled=counts.get("complete"), error_kinds=res.get("error_kinds"),
                 budget_s=budget, func_timeout_s=func_timeout, budget_hit=res.get("budget_hit"),
                 sweep_wall=res.get("sweep_wall"),
                 disk=_tree_bytes(_host_state(binary)), status=status)


def sweep_records(binary):
    """The per-function records of the last decompile_sweep (addr, status, text, ...)."""
    path = _host_state(binary) / "sweep.jsonl"
    if not path.exists():
        return []
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def first_answer(binary, addr, repeat=None):
    runs = [_run(["decompile", _file(binary), _hex(addr)]) for _ in range(repeat or REPEAT)]
    res = runs[-1]["result"] or {}
    _cost(runs[-1:])
    extra = {}
    if not res.get("text"):
        extra["error"] = res.get("error") or _error(runs[-1])
    return _summ(runs, text=res.get("text"), status=res.get("status") or _status(runs[-1]),
                 persisted=False, **extra)


def warm_read(binary, addr, repeat=None, live_repeat=5):
    prime = _ensure_state(binary)
    runs = [_run(["decompile", _file(binary), _hex(addr), _state(binary)])
            for _ in range(repeat or REPEAT)]
    res = runs[-1]["result"] or {}
    _cost(runs[-1:])
    extra = {}
    if not res.get("text"):
        extra["error"] = res.get("error") or _error(runs[-1])
    return _summ(runs, text=res.get("text"), status=res.get("status") or _status(runs[-1]),
                 persisted=bool(res.get("warm_state")), warm_cache_used=bool(res.get("warm_state")),
                 cache="project pickle (CFG, functions, xrefs); pseudocode recomputed",
                 primed=prime is not None, live=live(binary, addr, live_repeat),
                 disk=_tree_bytes(_host_state(binary)), **extra)


def live(binary, addr, n=5):
    """Repeated decompile requests on one running Python session over the persisted state,
    timed at the client as a whole round trip (request line written -> reply line read),
    which is how cuts's, Borer's and GhidraMCP's live figures are timed.

    The fairness review of mainstream-compare-1 found the first version of this function
    reported the driver's own server-side `wall` (around the handler only, without the
    reply's JSON encoding, the pipe and the client), so angr's figure left out work every
    other tool's figure includes. That figure is still returned as `server_side_median`.
    The first request computes the pseudocode; the rest hit kb.decompilations."""
    _ensure_state(binary)
    argv = ["taskset", "-c", str(CPU), *_sandbox(), *_python(), "serve", _file(binary), _state(binary)]
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            start_new_session=True)
    rtt, server = [], []
    try:
        while True:  # the ready line ("@@RESULT@@ {"ready": true, ...}")
            line = proc.stdout.readline()
            if not line or b'"ready"' in line:
                break
        req = (json.dumps({"op": "decompile", "arg": _hex(addr)}) + "\n").encode()
        for _ in range(n):
            t0 = time.perf_counter()
            proc.stdin.write(req)
            proc.stdin.flush()
            while True:
                line = proc.stdout.readline()
                if not line or line.startswith(b"{"):
                    break
            dt = time.perf_counter() - t0
            if not line:
                break
            rtt.append(dt)
            try:
                server.append(json.loads(line)["wall"])
            except (ValueError, KeyError):
                pass
        proc.stdin.write(b'{"op": "quit"}\n')
        proc.stdin.close()
        proc.wait(timeout=TIMEOUT)
    except Exception as e:  # noqa: BLE001
        os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()
        if len(rtt) < 2:
            return {"error": repr(e)[:200]}
    if len(rtt) < 2:
        return {"error": "no replies"}
    return {"first_request": rtt[0], "repeat_median": _median(rtt[1:]), "requests": len(rtt),
            "server_side_median": _median(server[1:]) if len(server) > 1 else None,
            "timing": "client round trip (request written to reply read)",
            "note": "adapter JSON-lines REPL over angr's Python API (not MCP)"}


def live_server_side(binary, addr, n=5):
    """The first version's figure: the driver's server-side wall per request."""
    _ensure_state(binary)
    reqs = "".join(json.dumps({"op": "decompile", "arg": _hex(addr)}) + "\n" for _ in range(n))
    run = _run(["serve", _file(binary), _state(binary)], stdin_text=reqs + '{"op": "quit"}\n')
    walls = []
    for line in run["stdout"].splitlines():
        if line.startswith("{"):
            try:
                walls.append(json.loads(line)["wall"])
            except (ValueError, KeyError):
                pass
    if not walls:
        return {"error": _error(run)}
    return {"first_request": walls[0], "repeat_median": _median(walls[1:]),
            "requests": len(walls), "session_cpu": run["cpu"], "session_rss": run["rss"],
            "note": "adapter JSON-lines REPL over angr's Python API (not MCP)"}


def _listing(binary):
    _ensure_state(binary)
    run = _run(["list", _file(binary), _state(binary)])
    _cost([run])
    return run


def list_functions(binary):
    run = _listing(binary)
    res = run["result"]
    if not res:
        return []
    return [(a, n) for a, n, k in res["functions"] if k in ("code", "plt")]


def decompile(binary, addr):
    _ensure_state(binary)
    run = _run(["decompile", _file(binary), _hex(addr), _state(binary)])
    _cost([run])
    return (run["result"] or {}).get("text")


# ---------------------------------------------------------------- agent tasks

def _task(binary, kind, arg):
    if TASK_MODE == "cold":
        state = "-"
    else:
        _ensure_state(binary)
        state = _state(binary)
    run = _run(["task", _file(binary), state, kind, arg])
    _cost([run])
    _last_cost["mode"] = TASK_MODE
    if _status(run) != "complete":
        _last_cost["error"] = _error(run)
        return None, 1
    return run["result"]["answer"], 1


def find_by_name(binary, name):
    return _task(binary, "name", name)


def find_by_string(binary, text):
    return _task(binary, "string", text)


def find_by_address(binary, addr):
    answer, calls = _task(binary, "address", _hex(addr))
    return (tuple(answer) if answer else None), calls


def xrefs_to(binary, addr):
    return _task(binary, "xrefs", _hex(addr))


def callers(binary, addr):
    return _task(binary, "callers", _hex(addr))
