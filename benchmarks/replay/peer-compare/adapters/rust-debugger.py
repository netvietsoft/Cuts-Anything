"""Adapter for rust-debugger (https://github.com/jaszkus/rust-debugger, commit b8e3c91).

Interface: see README.md in this directory. Standard library only; run inside WSL/Linux
as root (the peer directories are under /root).

What rust-debugger offers headlessly (v1.1.0, read from src/cli.rs and src/mcp):
- `rust-debugger --analyze <file> [--fresh]`: parse, disassemble, auto-analysis (it sets
  RD_MAX_DECOMP=0, so no eager decompilation) and a JSON summary on stdout (functions,
  xrefs, strings...). It writes a zstd project database ("RDDB") to
  $HOME/.local/share/rust-debugger/projects/<name>_<hash>/program.rdb plus a .stamp
  file, keyed by the absolute source path and checked against the binary's mtime.
- `rust-debugger --serve <port> [file]`: JSON-RPC 2.0 MCP over HTTP at
  POST http://127.0.0.1:<port>/mcp, 237 tools, one shared program state per server.
  With a file argument the server loads it before it starts listening and reuses the
  RDDB when one exists; otherwise it queues a full auto-analysis in a background
  worker (eager decompilation capped by RD_MAX_DECOMP). `load_binary` (MCP) does not
  read the RDDB and always needs `run_analysis` afterwards.
- `decompile_function` decompiles on demand (x86/x86-64 lifter; the pipeline sets
  supports_decompiler only for x86/x86_64), `list_functions` pages 1..1000 rows,
  `get_function_at`, `search_functions`, `search_strings`, `get_xrefs_to` and
  `get_function_callers` cover the agent tasks. There is no stdio MCP and no
  decompile CLI command.
- The analysis server is never saved back to the RDDB by --serve; only --analyze (and
  the GUI) write it.

Measurement: `taskset -c CPU bwrap ... /usr/bin/time ... <argv>` (GNU time inside the
sandbox; outside it only sees bwrap). For sessions the timed process is the client,
whose waited child is the server, so cpu covers both and rss is the larger of the two.

Sandbox: every process runs in the offline bubblewrap sandbox below (no network,
read-only /usr, bin/ at /tool, corpus at /corpus, only out/ writable at /out). The MCP
server listens on 127.0.0.1 in the sandbox's private network namespace, so the client
(rd_session.py, mounted read-only at /adapter) runs inside the same sandbox: one
sandboxed process = server + client, measured as a whole by /usr/bin/time. rd_session
also reports the server's own CPU and VmHWM from /proc.

HOME is a per-state directory under /out/home/<tag>: "cold-*" ones are wiped before
each run, "main/<binary>" keeps the RDDB that analyse() leaves for warm reads and agent
tasks.
"""
import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

NAME = "rust-debugger"
VERSION = "b8e3c91bdc2c4621a72ef8252021c04f0cec9901"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
PEER = PEER_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "1")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
GNU_TIME = "/usr/bin/time"
HERE = Path(__file__).resolve().parent

TOOL = "/tool/rust-debugger"
# --analyze sets RD_MAX_DECOMP=0 itself. For --serve the default eager cap applies;
# first_answer passes 0 too (documented knob) so the server does not decompile
# hundreds of functions before answering the one asked for.
SERVE_MAX_DECOMP = os.environ.get("RD_SERVE_MAX_DECOMP", "0")
LIVE_REPEAT = int(os.environ.get("RD_LIVE_REPEAT", "5"))

# Measured 2026-11-20 (smoke run, CPU 1): all eight corpus files load and analyse
# (functions, xrefs, strings, listing, xrefs/callers). Pseudocode only on x86-64.
SUPPORTED = [
    "pe-x64-notepad.exe", "pe-x64-ntdll.dll", "pe-x64-shell32.dll", "elf-x64-tar",
    "elf-x64-python3.12", "elf-a64-gofmt", "macho-arm64-BootabilityBrain", "macho-arm64-gofmt",
]
DECOMPILES = ["pe-x64-notepad.exe", "pe-x64-ntdll.dll", "pe-x64-shell32.dll", "elf-x64-tar",
              "elf-x64-python3.12"]

_last_cost = {}


def last_cost():
    return dict(_last_cost)


# ------------------------------------------------------------------ sandbox

def sandbox(argv, home="/tmp", env=()):
    """The offline sandbox. `home` is /tmp or a directory under /out."""
    extra = []
    for key, value in env:
        extra += ["--setenv", key, value]
    return [
        "bwrap",
        "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/lib", "/lib",
        "--symlink", "usr/lib64", "/lib64",
        "--symlink", "usr/bin", "/bin",
        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--ro-bind", str(PEER / "bin"), "/tool",
        "--ro-bind", str(HERE), "/adapter",
        "--ro-bind", str(CORPUS), "/corpus",
        "--bind", str(PEER / "out"), "/out",
        "--setenv", "HOME", home, "--setenv", "LC_ALL", "C",
        "--setenv", "PATH", "/usr/bin",
        "--setenv", "PYTHONDONTWRITEBYTECODE", "1",
        *extra,
        "--unshare-all", "--die-with-parent", "--new-session",
        "--chdir", "/out",
        *argv,
    ]


def run_measured(argv, home="/tmp", env=(), timeout=None):
    """One sandboxed process: `taskset -c CPU bwrap ... /usr/bin/time -o /out/time/x argv`.
    GNU time sits inside the sandbox because, with --unshare-all, a time outside bwrap
    only sees bwrap's own rusage (0 s CPU, ~2 MiB). Wall time is taken outside too."""
    tdir = PEER / "out" / "time"
    tdir.mkdir(parents=True, exist_ok=True)
    fd, tfile = tempfile.mkstemp(prefix="rd-time-", dir=tdir)
    os.close(fd)
    inner = f"/out/time/{Path(tfile).name}"
    full = ["taskset", "-c", CPU,
            *sandbox([GNU_TIME, "-q", "-f", "%e %U %S %M", "-o", inner, *argv], home, env)]
    start = time.perf_counter()
    try:
        proc = subprocess.run(full, stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=timeout or TIMEOUT)
        code, out, err, timed_out = proc.returncode, proc.stdout, proc.stderr, False
    except subprocess.TimeoutExpired as e:
        code, out, err, timed_out = None, e.stdout or b"", e.stderr or b"", True
    outer_wall = time.perf_counter() - start
    rec = {"wall": outer_wall, "outer_wall": outer_wall, "cpu": None, "rss": None,
           "exit": code, "timed_out": timed_out}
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


def corpus_path(binary):
    return f"/corpus/{binary}"


def _home(tag, fresh=False):
    host = PEER / "out" / "home" / tag
    if fresh and host.exists():
        shutil.rmtree(host)
    host.mkdir(parents=True, exist_ok=True)
    return f"/out/home/{tag}", host


def _tree_bytes(path):
    total = 0
    for root, _dirs, names in os.walk(path):
        for n in names:
            try:
                total += os.lstat(os.path.join(root, n)).st_size
            except OSError:
                pass
    return total


def _median(values):
    values = [v for v in values if v is not None]
    return statistics.median(values) if values else None


def _summary(recs, **extra):
    out = {"wall": _median([r["wall"] for r in recs]), "cpu": _median([r["cpu"] for r in recs]),
           "rss": _median([r["rss"] for r in recs]), "runs": len(recs)}
    out.update(extra)
    return out


def _err(rec):
    if rec.get("timed_out"):
        return "timeout"
    return (rec.get("stderr") or rec.get("stdout") or f"exit {rec.get('exit')}")[-300:]


def _hex(v):
    return hex(v) if isinstance(v, int) else hex(int(str(v), 16))


_BIAS = {}


def address_bias(binary):
    """rust-debugger loads every ELF of type ET_DYN (PIE executables and shared objects)
    at 0x100000 (src/parser/formats/elf.rs, pie_base), so its addresses are the file's
    virtual addresses plus that bias. PE and Mach-O keep their own image base. The
    adapter speaks file virtual addresses on both sides and translates."""
    if binary not in _BIAS:
        with open(CORPUS / binary, "rb") as f:
            head = f.read(18)
        is_dyn_elf = head[:4] == b"ELF" and int.from_bytes(head[16:18], "little") == 3
        _BIAS[binary] = 0x100000 if is_dyn_elf else 0
    return _BIAS[binary]


def _to_rd(binary, addr):
    return hex(int(str(addr), 16) + address_bias(binary))


def _from_rd(binary, addr):
    return hex(int(str(addr), 16) - address_bias(binary))


# ------------------------------------------------------------------ MCP session

def session(binary, calls, home, wait_analysis=False, env=(), timeout=None):
    """Starts `rust-debugger --serve 0 /corpus/<binary>` and runs `calls` against it,
    all inside one sandboxed, measured process. Returns (measured record, session json)."""
    spec = {"exe": TOOL, "binary": corpus_path(binary), "calls": calls,
            "wait_analysis_s": (timeout or TIMEOUT) if wait_analysis else 0,
            "call_timeout_s": timeout or TIMEOUT}
    env = (("RD_MAX_DECOMP", SERVE_MAX_DECOMP),) + tuple(env)
    rec = run_measured(["python3", "-I", "/adapter/rd_session.py", json.dumps(spec)],
                       home=home, env=env, timeout=(timeout or TIMEOUT) * 2)
    try:
        data = json.loads(rec["stdout"].strip().splitlines()[-1])
    except (IndexError, ValueError):
        data = {"ok": False, "error": _err(rec)}
    return rec, data


def _ensure_cache(binary):
    """The RDDB in HOME "main"; analyse() normally leaves it. Built here if missing."""
    home, host = _home(f"main/{binary}")
    if not any(host.rglob("program.rdb")):
        rec = run_measured([TOOL, "--analyze", corpus_path(binary)], home=home)
        if rec["exit"] != 0:
            raise RuntimeError(f"--analyze failed: {_err(rec)}")
    return home


def _call_reply(data, i=0):
    calls = data.get("calls") or []
    return calls[i] if len(calls) > i else {}


def _reply_error(reply):
    inner = reply.get("reply", reply)
    if isinstance(inner, dict):
        if inner.get("rpc_error"):
            return str(inner["rpc_error"])[:300]
        if inner.get("ok") is False or inner.get("_is_error"):
            return str(inner.get("error") or inner)[:300]
    return None


# ------------------------------------------------------------------ interface

def supports(binary):
    """--analyze on the file. rust-debugger parses PE, ELF and Mach-O (x86, x86-64,
    AArch64, ARM); its decompiler is x86/x86-64 only, so AArch64 is 'partial'."""
    home, _ = _home("probe", fresh=True)
    rec = run_measured([TOOL, "--analyze", corpus_path(binary), "--fresh"], home=home)
    if rec["timed_out"]:
        return {"status": "failed", "detail": "timeout"}
    try:
        j = json.loads(rec["stdout"])
    except ValueError:
        return {"status": "failed", "detail": _err(rec)}
    if not j.get("ok"):
        return {"status": "unsupported", "detail": str(j.get("error"))[:300]}
    detail = f"{j.get('format')} {j.get('arch')} functions={j.get('functions')}"
    if not j.get("functions"):
        return {"status": "partial", "detail": detail + " (no functions)"}
    if j.get("arch") not in ("x86", "x86_64"):
        return {"status": "partial", "detail": detail + " (decompiler is x86/x86-64 only)"}
    return {"status": "supported", "detail": detail}


def analyse(binary):
    """`--analyze --fresh` in an empty HOME, REPEAT times. disk = bytes of the RDDB it
    keeps. The last run's HOME becomes "main" for warm reads and agent tasks."""
    recs, summary = [], None
    for _ in range(REPEAT):
        home, host = _home("cold-analyse", fresh=True)
        rec = run_measured([TOOL, "--analyze", corpus_path(binary), "--fresh"], home=home)
        rec["disk"] = _tree_bytes(host)
        recs.append(rec)
        try:
            j = json.loads(rec["stdout"])
        except ValueError:
            j = None
        if not (j and j.get("ok")):
            return _summary(recs, status="failed", functions=None, disk=None, error=_err(rec))
        summary = j
    main_host = PEER / "out" / "home" / "main" / binary
    main_host.parent.mkdir(parents=True, exist_ok=True)
    if main_host.exists():
        shutil.rmtree(main_host)
    shutil.move(str(PEER / "out" / "home" / "cold-analyse"), str(main_host))
    return _summary(recs, status="complete", functions=summary.get("functions"),
                    disk=_median([r["disk"] for r in recs]), persisted=True,
                    xrefs=summary.get("xrefs"), strings=summary.get("strings"),
                    arch=summary.get("arch"), format=summary.get("format"),
                    tool_elapsed_ms=summary.get("elapsed_ms"))


def _code(reply):
    """Pseudocode text of a decompile_function reply, or None. On AArch64 the server
    answers ok with the single line 'error' (its lifter is x86/x86-64 only); that is
    reported as no pseudocode."""
    code = reply.get("code") if reply.get("ok") else None
    if code is None or code.strip() in ("", "error"):
        return None
    return code


def _decompile_call(binary, addr, repeat=1):
    return {"name": "decompile_function", "args": {"address": _to_rd(binary, addr)}, "page": "decompile",
            "repeat": repeat}


def first_answer(binary, addr):
    """Empty HOME, `--serve 0 <file>` (load + background auto-analysis), wait until
    the analysis is installed, then decompile_function (all pages). One sandboxed
    process per run; wall/cpu/rss cover server and client."""
    recs, text, err, inner = [], None, None, []
    for _ in range(REPEAT):
        home, _host = _home("cold-first", fresh=True)
        rec, data = session(binary, [_decompile_call(binary, addr)], home, wait_analysis=True)
        recs.append(rec)
        reply = _call_reply(data)
        if _code(reply) is not None:
            text = _code(reply)
        else:
            err = (data.get("error") or _reply_error(reply)
                   or ("unsupported: decompile_function returned 'error' (x86/x86-64 lifter only)"
                       if reply.get("ok") else _err(rec)))
        inner.append({"analysis_ready_s": data.get("analysis_ready_s"),
                      "answer_s": reply.get("since_start_s"), "server": data.get("server")})
    out = _summary(recs, text=text, processes=1, mcp_calls=1,
                   analysis_ready_s=_median([i["analysis_ready_s"] for i in inner]),
                   answer_s=_median([i["answer_s"] for i in inner]),
                   server_cpu=_median([(i["server"] or {}).get("cpu_s") for i in inner]),
                   server_rss=_median([(i["server"] or {}).get("peak_rss_kib") for i in inner]),
                   rd_max_decomp=SERVE_MAX_DECOMP, address_bias=hex(address_bias(binary)))
    if text is None:
        out["error"] = err
    return out


def warm_read(binary, addr):
    """Fresh `--serve 0 <file>` that loads the RDDB analyse() left, then
    decompile_function. `live`: LIVE_REPEAT more calls in the same session (median
    latency; the server keeps the pseudocode it produced)."""
    home = _ensure_cache(binary)
    recs, text, err, live, inner = [], None, None, [], []
    for i in range(REPEAT):
        calls = [_decompile_call(binary, addr)]
        if i == REPEAT - 1:
            calls.append(_decompile_call(binary, addr, LIVE_REPEAT))
        rec, data = session(binary, calls, home, wait_analysis=True)
        recs.append(rec)
        reply = _call_reply(data)
        if _code(reply) is not None:
            text = _code(reply)
        else:
            err = (data.get("error") or _reply_error(reply)
                   or ("unsupported: decompile_function returned 'error' (x86/x86-64 lifter only)"
                       if reply.get("ok") else _err(rec)))
        inner.append({"answer_s": reply.get("since_start_s"),
                      "analysis_ready_s": data.get("analysis_ready_s")})
        # rpc_s: HTTP request -> full reply body per page, without client-side decoding.
        live = [c.get("rpc_s", c.get("latency_s")) for c in (data.get("calls") or [])[1:]]
    out = _summary(recs, text=text, processes=1, mcp_calls=1, persisted=True,
                   address_bias=hex(address_bias(binary)),
                   answer_s=_median([i["answer_s"] for i in inner]),
                   analysis_ready_s=_median([i["analysis_ready_s"] for i in inner]),
                   live={"latency": _median(live), "calls": len(live)})
    if text is None:
        out["error"] = err
    return out


def list_functions(binary):
    """list_functions paged 1000 rows at a time on a server started from the RDDB."""
    home = _ensure_cache(binary)
    rec, data = session(binary, [{"name": "list_functions", "args": {}, "page": "list_functions"}],
                        home, wait_analysis=True)
    reply = _call_reply(data)
    if not reply.get("ok"):
        raise RuntimeError(data.get("error") or _reply_error(reply) or _err(rec))
    rows = []
    for f in reply["rows"]:
        a = f.get("address") or f.get("entry") or f.get("start")
        rows.append((_from_rd(binary, a), f.get("name")))
    return sorted(set(rows), key=lambda r: int(r[0], 16))


def decompile(binary, addr):
    home = _ensure_cache(binary)
    _rec, data = session(binary, [_decompile_call(binary, addr)], home, wait_analysis=True)
    reply = _call_reply(data)
    return _code(reply)


# ------------------------------------------------------------------ agent tasks
# Setup assumed: a server started with the file (`--serve 0 <file>`) on the RDDB that
# analyse() left; calls_needed counts the MCP tool calls after that. From an empty
# server an agent needs load_binary + run_analysis first (2 more calls, full analysis).

def _task(binary, calls, pick):
    global _last_cost
    home = _ensure_cache(binary)
    rec, data = session(binary, calls, home, wait_analysis=True)
    replies = data.get("calls") or []
    _last_cost = {"wall": rec["wall"], "cpu": rec["cpu"], "rss": rec["rss"], "processes": 1,
                  "mcp_calls": len(replies),
                  "latency": sum(c.get("latency_s") or 0 for c in replies),
                  "server": data.get("server"), "error": data.get("error")}
    try:
        answer = pick(replies)
    except (KeyError, TypeError, ValueError, IndexError) as e:
        _last_cost["error"] = f"{type(e).__name__}: {e}"
        answer = None
    return answer, len(calls)


def _r(replies, i=0):
    return replies[i]["reply"]


def _items(reply, *keys):
    for k in keys:
        if isinstance(reply.get(k), list):
            return reply[k]
    return []


def find_by_name(binary, name):
    """search_functions (name substring); exact-name matches first."""
    def pick(replies):
        # the compact envelope strips values that echo an argument, so an exact
        # match comes back without its name
        rows = [(_from_rd(binary, f["address"]), f.get("name", name)) for f in _items(_r(replies), "items")]
        exact = [r for r in rows if r[1] == name]
        return exact or rows or None
    return _task(binary, [{"name": "search_functions", "args": {"query": name, "limit": 1000}}], pick)


def find_by_address(binary, addr):
    def pick(replies):
        r = _r(replies)
        a = r.get("function_address")
        return (_from_rd(binary, a), r.get("function_name")) if a else None
    return _task(binary, [{"name": "get_function_at", "args": {"address": _to_rd(binary, addr)}}], pick)


def _xref_sources(reply):
    out = set()
    for x in _items(reply, "xrefs", "items", "references", "refs"):
        a = x.get("from") or x.get("from_address") or x.get("source")
        if a is not None:
            out.add(_hex(a))
    return sorted(out, key=lambda a: int(a, 16))


def xrefs_to(binary, addr):
    return _task(binary, [{"name": "get_xrefs_to", "args": {"address": _to_rd(binary, addr)}}],
                 lambda replies: [_from_rd(binary, a) for a in _xref_sources(_r(replies))])


def callers(binary, addr):
    def pick(replies):
        out = {_from_rd(binary, c["address"]) for c in _items(_r(replies), "callers")}
        return sorted(out, key=lambda a: int(a, 16))
    return _task(binary, [{"name": "get_function_callers", "args": {"address": _to_rd(binary, addr)}}], pick)


def find_by_string(binary, text):
    """No single tool maps a string to the functions using it: search_strings gives
    the string addresses, get_xrefs_to (one call per string) the referencing
    instructions, and get_function_at (one call per instruction) their functions.
    The three stages run in three sessions on the same RDDB; calls_needed counts every
    MCP call an agent would make, and last_cost() sums the stages."""
    global _last_cost
    total = {"wall": 0.0, "cpu": 0.0, "rss": 0, "processes": 0, "mcp_calls": 0, "latency": 0.0}

    def add(cost):
        for k in ("wall", "cpu", "processes", "mcp_calls", "latency"):
            total[k] += cost.get(k) or 0
        total["rss"] = max(total["rss"], cost.get("rss") or 0)

    strings, n1 = _task(binary, [{"name": "search_strings", "args": {"query": text, "limit": 50}}],
                        lambda replies: [s["address"] for s in _items(_r(replies), "items")])
    add(last_cost())
    calls_used = n1
    answer = None
    if strings:
        srcs, n2 = _task(binary, [{"name": "get_xrefs_to", "args": {"address": a}} for a in strings],
                         lambda replies: sorted({x for rep in replies for x in _xref_sources(rep["reply"])},
                                                key=lambda a: int(a, 16)))
        add(last_cost())
        calls_used += n2
        if srcs:
            funcs, n3 = _task(binary, [{"name": "get_function_at", "args": {"address": a}} for a in srcs],
                              lambda replies: sorted({_from_rd(binary, rep["reply"]["function_address"]) for rep in replies
                                                      if rep["reply"].get("function_address")},
                                                     key=lambda a: int(a, 16)))
            add(last_cost())
            calls_used += n3
            answer = funcs or None
    total["strings"] = [_from_rd(binary, a) for a in strings or []]
    _last_cost = total
    return answer, calls_used


def mcp_argv(binary=None, home="/tmp"):
    """Sandboxed MCP server command line. Note that it is HTTP on 127.0.0.1 inside the
    sandbox's own network namespace: a client must run in the same sandbox."""
    return ["taskset", "-c", CPU, *sandbox([TOOL, "--serve", "0", *( [corpus_path(binary)] if binary else [])], home)]


def describe():
    sha = None
    p = PEER / "bin" / "rust-debugger"
    if p.exists():
        import hashlib
        sha = hashlib.sha256(p.read_bytes()).hexdigest()
    return {"name": NAME, "version": VERSION, "binary_sha256": sha, "cpu": CPU,
            "sandbox": sandbox(["<argv>"], "/out/home/<tag>")}


if __name__ == "__main__":
    # python3 rust-debugger.py <binary> [addr]: quick manual check.
    b = sys.argv[1]
    print(json.dumps(supports(b)))
    if len(sys.argv) > 2:
        print(json.dumps({k: v for k, v in first_answer(b, sys.argv[2]).items() if k != "text"}))
