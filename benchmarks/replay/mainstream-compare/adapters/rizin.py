"""rizin adapter: rizin 0.9.1 + rz-ghidra 0.9.0 (`pdg`) + rizin-mcp (official, commit 4ee627c).

Implements the peer adapter contract of benchmarks/replay/peer-compare/adapters/README.md.

Install (scripts in ../scripts/, all under /root/cuts-bench/mainstream/rizin/):
  rizin_fetch.sh      fetches, inside bwrap with network, the official release tarballs
                      rizin-src-v0.9.1.tar.xz and rz-ghidra-src-v0.9.0.tar.gz (GitHub
                      releases of rizinorg/rizin and rizinorg/rz-ghidra) and the meson 1.12.1
                      wheel (PyPI, build tool only), each checked against its published SHA-256.
  rizin_mcp_fetch.sh  clones rizinorg/rizin-mcp (official org repo; it has no tags or
                      releases, so it is pinned to commit 4ee627c) and `cargo fetch`es its
                      crates into a private CARGO_HOME (Cargo.lock generated at fetch time).
  rizin_build.sh      builds offline in bwrap (no network, sources read-only, CPU 31):
                      rizin with meson --buildtype=release (vendored subprojects, no tests),
                      rz-ghidra with cmake Release (sleigh specs compiled), rizin-mcp with
                      cargo --release --offline --locked (default `api` backend: rizin linked
                      in-process). Everything is installed under prefix/, which every run
                      mounts read-only at /tool.

Every process runs in the offline bubblewrap sandbox from `_sandbox()`: read-only /usr,
prefix read-only at /tool, the corpus read-only at /corpus, only rizin/out writable (at
/out), HOME=/tmp (an empty tmpfs, so no ~/.rizinrc), --unshare-all without network,
--clearenv. GNU time runs *inside* bwrap around the tool, so CPU and RSS are the tool's own.

Analysis levels (FAIRNESS): `aa` (basic) and `aaa` (rizin's documented full analysis, which
adds call/xref/reference passes) are both measured by `analyse` (`levels`). The persisted
project used by `warm_read`, `list_functions` and the agent tasks is the `aaa` one, because
`aa` does not compute the references that xrefs/callers/string tasks need. `first_answer`
reports the lazy `af @ ADDR; pdg @ ADDR` path (the fastest documented way to get one
function's pseudocode, no whole-binary analysis) as the main figure and `aaa; pdg @ ADDR`
under `full`.

How each question maps onto rizin:

  analyse         `aaa; Ps /out/proj/<bin>.rzdb; aflj` (discovery + persisted project),
                  then the whole-binary decompile: `rizin -p <project> -i <script>` with
                  `echo MARK; pdg @ ADDR` for every non-import function (`sym.imp.*` are
                  counted apart). A function that uses more than FN_TIMEOUT_S (default
                  60) CPU seconds, or 4x that in wall time, is killed and counted as a
                  `fn_timeout` failure (explicit); the sweep restarts after it from the
                  project. Budget SWEEP_BUDGET_S (default 1800 s)
                  for the sweep; functions not reached are counted, status `partial`.
                  `disk` is the .rzdb size (rizin persists analysis, not pseudocode).
  first_answer    fresh process from nothing: `af @ ADDR; pdg @ ADDR` (`full`: `aaa; pdg`).
  warm_read       fresh process on the persisted project: `rizin -p PRJ -c 'pdg @ ADDR'`
                  (project load + decompile; pseudocode is never cached), plus `live`
                  (marginal cost of one more `pdg` in the same process) and, when
                  rizin-mcp is installed, `mcp_live` (repeat `decompile` on one server).
  list_functions  `aflj` on the project.
  decompile       `pdg @ ADDR` on the project (or the lazy path when none exists).
  find_by_name    `afl; isj` in 1 process: function name `NAME`/`sym.NAME`/`sym.imp.NAME`/
                  `dbg.NAME`, else a symbol whose realname/name is NAME (its vaddr).
  find_by_string  `izj` (data-section strings, ASCII/UTF-8/UTF-16 decoded by rizin;
                  `izzj` whole-file only when izj has no hit, +1 call), then
                  `axt @ S...; afl` (1 process): holders of the references, mapped to
                  entries. 2 calls (3 with the izzj fallback).
  find_by_address `afij @ ADDR` (rizin resolves the function containing ADDR), 1 call.
  xrefs_to        `axtj @ ADDR`: reference sites, 1 call.
  callers         `axt @ ADDR; afl`: holders of CALL references mapped to entries, 1 call
                  (jump references are kept in last_cost()['jump_holders']).

Task modes (RIZIN_TASK_MODE): `project` (default: each call is one fresh process that loads
the persisted aaa project; analyse/ensure_project builds it), `cold` (each call runs `aaa`
first, from nothing), `mcp` (one rizin-mcp server per binary after `open_file`
analysis=full; setup not counted in calls_needed, its cost is in `mcp_open`):
function_info by name (1, `sym.NAME` retried as a 2nd call), search_string + one raw
`command` `axt @ HIT...; afl` (2; 3 when search_string, which matches UTF-8 bytes only, has
no hit and raw `izj` is filtered client-side), function_info at ADDR (1), xrefs_to (1, limit 1000),
raw `command` `axt @ ADDR; afl` for callers (1; function_summary's caller list names each
site by its nearest flag + offset, not by containing function, so it is not used).
rizin-mcp runs with `--transport pipe --rizin /tool/bin/rizin` by default: its in-process
`api` backend never calls rz_core_loadlibs, so rz-ghidra is not loaded there (see mcp_argv).

Known rizin behaviour seen in the smoke run: references from code that `aaa` did not put
in any function are shown by `axt` as `(nofunc)`; they are counted in last_cost()
(`unattributed_*`) and are not attributed by the adapter.
"""
import json
import os
import re
import shutil
import signal
import statistics
import subprocess
import threading
import queue
import time
import uuid
from pathlib import Path

NAME = "rizin"
VERSION = ("rizin 0.9.1 (rizin-src-v0.9.1.tar.xz sha256 7ac1cd7d...) + rz-ghidra 0.9.0 "
           "(rz-ghidra-src-v0.9.0.tar.gz sha256 6e1027bb...) + rizin-mcp 4ee627c (untagged); "
           "meson 1.12.1 buildtype=release, gcc 13.3")

ROOT = Path(os.environ.get("MAINSTREAM_ROOT", "/root/cuts-bench/mainstream")) / NAME
PREFIX = ROOT / "prefix"
OUT = ROOT / "out"
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "31")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
ANALYSE_TIMEOUT = float(os.environ.get("ANALYSE_TIMEOUT_S", "7200"))
SWEEP_BUDGET = float(os.environ.get("SWEEP_BUDGET_S", "1800"))
FN_TIMEOUT = float(os.environ.get("FN_TIMEOUT_S", "60"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
ANALYSE_REPEAT = int(os.environ.get("RIZIN_ANALYSE_REPEAT", str(REPEAT)))
LIVE_REPEAT = int(os.environ.get("PEER_LIVE_REPEAT", "5"))
TASK_MODE = os.environ.get("RIZIN_TASK_MODE", "project")

# From the smoke run (2026-11-20, CPU 31 shared with another tool, single runs;
# benchmarks/results/mainstream-compare-1/rizin/smoke/). Counts are `aaa` functions
# (sym.imp.* included); Borer counts are the borer-compare batch3/batch4 inventories.
# Every file loads, `pdg` decompiles the sampled function, and all five tasks answer.
SUPPORT_NOTES = {
    "pe-x64-notepad.exe": "supported: 341 aaa functions (Borer 481); aa finds 1; sweep 340/341 "
                          "(0x140013154, 45 KB, needs ~70 CPU s: fn_timeout at 60); no name for __chkstk",
    "pe-x64-ntdll.dll": "supported: 4095 aaa functions (Borer 4441)",
    "pe-x64-shell32.dll": "supported: 17323 aaa functions (Borer 33242); ~7-17 CPU s per project-mode task",
    "elf-x64-tar": "supported: 620 aaa functions incl. 211 sym.imp (Borer 606 + 214 thunks); sweep 409/409; "
                   "the string's users are in code aaa left outside functions ((nofunc))",
    "elf-x64-python3.12": "supported: 4304 aaa functions incl. 502 sym.imp (Borer 11399): low discovery",
    "elf-a64-gofmt": "supported: 3245 aaa functions (Borer 3179)",
    "macho-arm64-BootabilityBrain": "supported (arm64e): 14968 aaa functions incl. 600 sym.imp (Borer 13352); "
                                    "sweep reached 11474 in 900 s (8 failed)",
    "macho-arm64-gofmt": "supported: 3365 aaa functions incl. 34 sym.imp (Borer 3185)",
}
SUPPORTED = list(SUPPORT_NOTES)

_last_cost = {}
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
SEP = "RZBENCHSEP"
MARK = "RZBENCHMARK"


def capabilities():
    return {
        "analyse": "native aaa + persisted project (.rzdb) + every function decompiled with pdg (rz-ghidra)",
        "first_answer": "native lazy (af; pdg), `full` = aaa; pdg",
        "warm_read": "fresh process loading the persisted project, pdg (pseudocode not cached); live + mcp_live",
        "list_functions": "native (aflj)",
        "decompile": "native (pdg, rz-ghidra)",
        "find_by_name": "native listing (afl + isj) + exact name match",
        "find_by_string": "two calls (izj, then axt + afl)",
        "find_by_address": "native (afij @ ADDR, containing function)",
        "xrefs_to": "native (axtj)",
        "callers": "native (axt + afl in one process)",
        "mcp": "rizin-mcp (official rizinorg, stdio, api backend)",
    }


# ---------------------------------------------------------------- sandbox

def _sandbox(env=None):
    argv = [
        "bwrap",
        "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/lib", "/lib",
        "--symlink", "usr/lib64", "/lib64",
        "--symlink", "usr/bin", "/bin",
        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--ro-bind", str(PREFIX), "/tool",
        "--bind", str(OUT), "/out",
        "--ro-bind", str(CORPUS), "/corpus",
        "--unshare-all", "--die-with-parent", "--new-session",
        "--clearenv",
        "--setenv", "PATH", "/tool/bin:/usr/bin",
        "--setenv", "HOME", "/tmp",
        "--setenv", "LC_ALL", "C",
        "--setenv", "NO_COLOR", "1",
        "--chdir", "/out",
    ]
    for k, v in (env or {}).items():
        argv += ["--setenv", k, v]
    return argv


def _proj(binary):
    return OUT / "proj" / f"{binary}.rzdb"


def _inner(path):
    return "/out/" + str(Path(path).relative_to(OUT))


def _tree(root_pid):
    kids, comm = {}, {}
    for p in os.listdir("/proc"):
        if not p.isdigit():
            continue
        try:
            raw = Path(f"/proc/{p}/stat").read_text()
        except OSError:
            continue
        comm[int(p)] = raw[raw.find("(") + 1:raw.rfind(")")]
        rest = raw[raw.rfind(")") + 2:].split()
        kids.setdefault(int(rest[1]), []).append(int(p))
    out, todo = [], [root_pid]
    while todo:
        p = todo.pop()
        out.append((p, comm.get(p, "")))
        todo.extend(kids.get(p, []))
    return out


def _kill_tool(root_pid, name="rizin"):
    """Kill the tool inside the sandbox (not GNU time), so time still writes its figures."""
    hit = False
    for pid, comm in _tree(root_pid):
        if comm == name:
            try:
                os.kill(pid, signal.SIGKILL)
                hit = True
            except OSError:
                pass
    return hit


def _tool_cpu(root_pid, name="rizin"):
    """utime+stime (s) of the tool process inside the sandbox, read from the host /proc."""
    tck = os.sysconf("SC_CLK_TCK")
    total = 0.0
    for pid, comm in _tree(root_pid):
        if comm != name:
            continue
        try:
            raw = Path(f"/proc/{pid}/stat").read_text()
        except OSError:
            continue
        rest = raw[raw.rfind(")") + 2:].split()
        total += (int(rest[11]) + int(rest[12])) / tck
    return total


def _argv(binary, script=None, script_file=None, project=None, tname=None, cpu=None, tool="rizin",
          tool_args=None):
    args = tool_args if tool_args is not None else (
        ["-q", "-e", "scr.color=0"]
        + (["-p", _inner(project)] if project else [])
        + (["-i", script_file] if script_file else [])
        + (["-c", script] if script is not None else [])
        + ([] if project else [f"/corpus/{binary}"]))
    return ["taskset", "-c", str(cpu or CPU), *_sandbox(),
            "/usr/bin/time", "-q", "-f", "%e %U %S %M", "-o", f"/out/time/{tname}",
            f"/tool/bin/{tool}", *args], args


def _read_time(tname):
    tfile = OUT / "time" / tname
    try:
        lines = [l for l in tfile.read_text().splitlines() if re.match(r"^[\d.]+ [\d.]+ [\d.]+ \d+$", l)]
        if lines:
            f = lines[-1].split()
            return float(f[0]), float(f[1]) + float(f[2]), int(f[3])
    except OSError:
        pass
    finally:
        try:
            tfile.unlink()
        except OSError:
            pass
    return None, None, None


def _run(binary, script=None, project=None, script_text=None, timeout=None, cpu=None):
    """One measured rizin process. `script` goes to -c; `script_text` is written to /out and
    run with -i. With `project`, the persisted .rzdb is loaded with -p (no file argument)."""
    (OUT / "time").mkdir(parents=True, exist_ok=True)
    tname = f"{uuid.uuid4().hex}.txt"
    sfile = None
    if script_text is not None:
        (OUT / "scripts").mkdir(parents=True, exist_ok=True)
        sfile = OUT / "scripts" / f"{uuid.uuid4().hex}.rz"
        sfile.write_text(script_text)
    argv, args = _argv(binary, script, _inner(sfile) if sfile else None, project, tname, cpu)
    start = time.perf_counter()
    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, start_new_session=True)
    timed_out = False
    try:
        out, err = proc.communicate(timeout=timeout or TIMEOUT)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill_tool(proc.pid)
        try:
            out, err = proc.communicate(timeout=30)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            out, err = proc.communicate()
    outer_wall = time.perf_counter() - start
    wall, cpu_s, rss = _read_time(tname)
    if sfile:
        sfile.unlink(missing_ok=True)
    return {
        "argv": ["rizin", *args],
        "wall": wall if wall is not None else outer_wall, "outer_wall": outer_wall,
        "cpu": cpu_s, "rss": rss, "exit": proc.returncode, "timed_out": timed_out,
        "stdout": ANSI.sub("", out.decode("utf-8", "replace")),
        "stderr": ANSI.sub("", err[: 1 << 20].decode("utf-8", "replace")),
    }


def _cost(runs, **extra):
    global _last_cost
    _last_cost = {
        "wall": sum(r["wall"] or 0 for r in runs),
        "cpu": sum(r["cpu"] or 0 for r in runs),
        "rss": max((r["rss"] or 0 for r in runs), default=0),
        "processes": len(runs),
        "mode": TASK_MODE,
    }
    _last_cost.update(extra)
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


def _hex(addr):
    return addr if isinstance(addr, str) else hex(addr)


def _int(addr):
    return int(addr, 16) if isinstance(addr, str) else int(addr)


def _ok(run):
    return run["exit"] == 0 and not run["timed_out"]


def _err(run):
    lines = [l for l in run["stderr"].splitlines() if l.strip()]
    return (lines[-1] if lines else f"exit {run['exit']}{' (timeout)' if run['timed_out'] else ''}")[:300]


def _json_after(text, start=0):
    """First JSON array/object in text[start:] (rizin may print progress before it)."""
    i = start
    while True:
        cands = [p for p in (text.find("[", i), text.find("{", i)) if p >= 0]
        if not cands:
            return None
        p = min(cands)
        try:
            doc, _ = json.JSONDecoder().raw_decode(text[p:])
            return doc
        except ValueError:
            i = p + 1


def _sections(text):
    """Split stdout at `echo SEP` lines."""
    parts, cur = [], []
    for line in text.splitlines():
        if line.strip() == SEP:
            parts.append("\n".join(cur))
            cur = []
        else:
            cur.append(line)
    parts.append("\n".join(cur))
    return parts


# ---------------------------------------------------------------- project

def _task_run(binary, cmds, timeout=None):
    """One agent-task process: on the persisted project (default) or from nothing (cold)."""
    if TASK_MODE == "cold":
        return _run(binary, "aaa; " + cmds, timeout=timeout)
    ensure_project(binary)
    return _run(binary, cmds, project=_proj(binary), timeout=timeout)


def ensure_project(binary):
    """Build the persisted aaa project when it is missing (not timed as a task)."""
    proj = _proj(binary)
    if proj.exists() and proj.stat().st_size > 0:
        return None
    proj.parent.mkdir(parents=True, exist_ok=True)
    return _run(binary, f"aaa; Ps {_inner(proj)}", timeout=ANALYSE_TIMEOUT)


def _aflj(text):
    doc = _json_after(text)
    return doc if isinstance(doc, list) else None


AFL_ROW = re.compile(r"^0x([0-9a-fA-F]+)\s+\d+\s+\d+\s+(.+?)\s*$")


def _afl(text):
    """Plain `afl` rows (address, blocks, size, name) as {offset, name}. The tasks use it
    instead of aflj, whose per-function xref lists make it 30x larger (32 MB on
    BootabilityBrain, above rizin-mcp's output cap)."""
    rows = []
    for line in text.splitlines():
        m = AFL_ROW.match(line.strip())
        if m:
            rows.append({"offset": int(m.group(1), 16), "name": m.group(2)})
    return rows or None


def list_functions(binary):
    run = _task_run(binary, "aflj")
    _cost([run])
    rows = _aflj(run["stdout"]) if _ok(run) else None
    return [(hex(r["offset"]), r["name"]) for r in rows or []]


def supports(binary):
    run = _run(binary, "iIj")
    info = _json_after(run["stdout"]) if _ok(run) else None
    if not isinstance(info, dict) or not info.get("arch"):
        return {"status": "unsupported" if run["exit"] != 0 or not info else "failed",
                "detail": _err(run)}
    detail = f"{info.get('bintype')} {info.get('arch')} {info.get('bits')}-bit"
    if binary in SUPPORT_NOTES:
        detail += "; " + SUPPORT_NOTES[binary]
    status = "supported" if info.get("arch") in ("x86", "arm") and info.get("havecode", True) else "partial"
    return {"status": status, "detail": detail, "info": {k: info.get(k) for k in
            ("bintype", "class", "arch", "bits", "machine", "os", "stripped", "lang")}}


# ---------------------------------------------------------------- decompilation

def _pseudo(text):
    """pdg text when it is real pseudocode, else None."""
    t = (text or "").strip()
    if not t or "{" not in t or "Ghidra Decompiler Error" in t:
        return None
    return t


def decompile(binary, addr):
    if _proj(binary).exists():
        run = _run(binary, f"pdg @ {_hex(addr)}", project=_proj(binary))
    else:
        run = _run(binary, f"af @ {_hex(addr)}; pdg @ {_hex(addr)}")
    _cost([run])
    return _pseudo(run["stdout"]) if _ok(run) else None


def _first(binary, addr, script, repeat):
    runs = [_run(binary, script) for _ in range(repeat)]
    last = runs[-1]
    text = _pseudo(last["stdout"]) if _ok(last) else None
    extra = {"text": text, "status": "complete" if text else "failed", "analysis": script.split(";")[0]}
    if text is None:
        extra["error"] = _err(last)
    return runs, _summ(runs, **extra)


def first_answer(binary, addr, repeat=None, full=True):
    """Fresh processes from nothing (no project): `af @ ADDR; pdg @ ADDR`, plus `full`."""
    repeat = repeat or REPEAT
    a = _hex(addr)
    runs, res = _first(binary, addr, f"af @ {a}; pdg @ {a}", repeat)
    res.update(persisted=False, processes=1)
    if full:
        _, f = _first(binary, addr, f"aaa; pdg @ {a}", repeat)
        f.pop("text", None)
        res["full"] = f
    _cost(runs[-1:])
    return res


def warm_read(binary, addr, repeat=None, with_live=True):
    repeat = repeat or REPEAT
    built = ensure_project(binary)
    a = _hex(addr)
    runs = [_run(binary, f"pdg @ {a}", project=_proj(binary)) for _ in range(repeat)]
    last = runs[-1]
    text = _pseudo(last["stdout"]) if _ok(last) else None
    res = _summ(runs, text=text, status="complete" if text else "failed", persisted=True,
                warm_cache_used=True, pseudocode_cached=False, disk=_proj(binary).stat().st_size,
                project_built_here=built is not None)
    if text is None:
        res["error"] = _err(last)
    if with_live:
        one = f"pdg @ {a}\n"
        base = [_run(binary, project=_proj(binary), script_text=one) for _ in range(repeat)]
        many = [_run(binary, project=_proj(binary), script_text=one * (1 + LIVE_REPEAT)) for _ in range(repeat)]
        bw, bc = _median([r["wall"] for r in base]), _median([r["cpu"] for r in base])
        mw, mc = _median([r["wall"] for r in many]), _median([r["cpu"] for r in many])
        if None not in (bw, bc, mw, mc):
            res["live"] = {"wall": max(mw - bw, 0) / LIVE_REPEAT, "cpu": max(mc - bc, 0) / LIVE_REPEAT,
                           "calls": LIVE_REPEAT, "method": "difference of 1-line and 1+N-line -i scripts"}
        if (PREFIX / "bin" / "rizin-mcp").exists():
            try:
                res["mcp_live"] = mcp_live_read(binary, addr)
            except Exception as e:  # noqa: BLE001
                res["mcp_live"] = {"error": str(e)[:300]}
    _cost(runs[-1:])
    return res


def _sweep(binary, addrs, deadline):
    """pdg for every address, project loaded, with a per-function watchdog."""
    records, runs, restarts, timeouts, i = {}, [], 0, [], 0
    proj = _proj(binary)
    while i < len(addrs):
        if deadline - time.monotonic() <= 0:
            break
        (OUT / "time").mkdir(parents=True, exist_ok=True)
        (OUT / "scripts").mkdir(parents=True, exist_ok=True)
        sfile = OUT / "scripts" / f"{uuid.uuid4().hex}.rz"
        sfile.write_text("".join(f"echo {MARK} {a:#x}\npdg @ {a:#x}\n" for a in addrs[i:]) + f"echo {MARK} end\n")
        tname = f"{uuid.uuid4().hex}.txt"
        argv, args = _argv(binary, None, _inner(sfile), proj, tname)
        start = time.perf_counter()
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, start_new_session=True)
        q = queue.Queue()

        def pump(stream=proc.stdout, q=q):
            for raw in stream:
                q.put(raw)
            q.put(None)

        threading.Thread(target=pump, daemon=True).start()
        current, buf, last_mark, killed, stop = None, [], time.monotonic(), None, None
        mark_cpu = 0.0
        while True:
            try:
                raw = q.get(timeout=1.0)
            except queue.Empty:
                now = time.monotonic()
                # The per-function limit is on the tool's CPU time (wall only as a 4x
                # backstop), so a busy shared core does not turn into a false timeout.
                if current is not None and current != "end" and (
                        _tool_cpu(proc.pid) - mark_cpu > FN_TIMEOUT or now - last_mark > 4 * FN_TIMEOUT):
                    killed = "fn_timeout"
                elif now > deadline:
                    killed = "budget"
                if killed:
                    _kill_tool(proc.pid)
                    stop = time.monotonic()
                    # drain
                    while q.get() is not None:
                        pass
                    break
                continue
            if raw is None:
                break
            line = ANSI.sub("", raw.decode("utf-8", "replace")).rstrip("\n")
            if line.startswith(MARK):
                if current not in (None, "end"):
                    records[current] = "\n".join(buf)
                tok = line.split()[1]
                current = "end" if tok == "end" else int(tok, 16)
                buf, last_mark, mark_cpu = [], time.monotonic(), _tool_cpu(proc.pid)
            else:
                buf.append(line)
        proc.wait()
        wall, cpu_s, rss = _read_time(tname)
        sfile.unlink(missing_ok=True)
        runs.append({"argv": ["rizin", *args], "wall": wall if wall is not None else time.perf_counter() - start,
                     "cpu": cpu_s, "rss": rss, "exit": proc.returncode, "timed_out": killed is not None,
                     "stopped": killed})
        if current == "end":
            break
        if killed == "budget" or current is None:
            break
        # The process died or was killed inside `current`.
        records[current] = None
        if killed == "fn_timeout":
            timeouts.append(hex(current))
        restarts += 1
        i = addrs.index(current) + 1
    return records, runs, restarts, timeouts


def _classify(text):
    return "decompiled" if _pseudo(text) else "failed"


def _discover(binary, level):
    proj = _proj(binary)
    proj.parent.mkdir(parents=True, exist_ok=True)
    if level == "aaa":
        if proj.exists():
            proj.unlink()
        run = _run(binary, f"aaa; Ps {_inner(proj)}; echo {SEP}; aflj", timeout=ANALYSE_TIMEOUT)
        rows = _aflj(_sections(run["stdout"])[-1]) if _ok(run) else None
    else:
        run = _run(binary, f"{level}; echo {SEP}; aflj", timeout=ANALYSE_TIMEOUT)
        rows = _aflj(_sections(run["stdout"])[-1]) if _ok(run) else None
    return rows, run


def analyse(binary, repeat=None, decompile_all=True):
    """`aa` and `aaa` discovery figures, then aaa + project + pdg on every function."""
    repeat = repeat or ANALYSE_REPEAT
    levels = {}
    aa_runs = [_discover(binary, "aa") for _ in range(repeat)]
    levels["aa"] = {"wall": _median([r["wall"] for _, r in aa_runs]),
                    "cpu": _median([r["cpu"] for _, r in aa_runs]),
                    "rss": _median([r["rss"] for _, r in aa_runs]),
                    "functions": len(aa_runs[-1][0] or []),
                    "status": "complete" if aa_runs[-1][0] else "failed",
                    "command": "aa; aflj"}
    trials = []
    for _ in range(repeat):
        rows, lrun = _discover(binary, "aaa")
        if not rows:
            trials.append({"runs": [lrun], "functions": 0, "status": "failed", "error": _err(lrun)})
            break
        imports = [r for r in rows if r["name"].startswith("sym.imp.")]
        addrs = [r["offset"] for r in rows if not r["name"].startswith("sym.imp.")]
        disk = _proj(binary).stat().st_size if _proj(binary).exists() else 0
        t = {"runs": [lrun], "functions": len(rows), "imports": len(imports), "disk": disk,
             "discovery": {"wall": lrun["wall"], "cpu": lrun["cpu"], "rss": lrun["rss"]}}
        if decompile_all:
            deadline = time.monotonic() + SWEEP_BUDGET
            records, druns, restarts, timeouts = _sweep(binary, addrs, deadline)
            counts = {"decompiled": 0, "failed": 0}
            for a in addrs:
                if a in records:
                    counts[_classify(records[a])] += 1
            missing = len(addrs) - sum(counts.values())
            t.update(runs=[lrun, *druns], counts=counts, not_reached=missing, restarts=restarts,
                     fn_timeouts=len(timeouts), fn_timeout_addrs=timeouts[:32],
                     decompiled=counts["decompiled"],
                     sweep={"wall": sum(r["wall"] or 0 for r in druns), "cpu": sum(r["cpu"] or 0 for r in druns),
                            "rss": max((r["rss"] or 0 for r in druns), default=0), "processes": len(druns)},
                     status="complete" if missing == 0 else "partial")
        else:
            t.update(status="complete", decompiled=False)
        trials.append(t)
        if t["status"] != "complete":
            break
    levels["aaa"] = {"wall": _median([t["discovery"]["wall"] for t in trials if "discovery" in t]),
                     "cpu": _median([t["discovery"]["cpu"] for t in trials if "discovery" in t]),
                     "rss": _median([t["discovery"]["rss"] for t in trials if "discovery" in t]),
                     "functions": trials[-1]["functions"], "command": "aaa; Ps PRJ; aflj"}
    agg = [{"wall": sum(r["wall"] or 0 for r in t["runs"]), "cpu": sum(r["cpu"] or 0 for r in t["runs"]),
            "rss": max((r["rss"] or 0 for r in t["runs"]), default=0)} for t in trials]
    last = trials[-1]
    _cost(last["runs"])
    res = {"wall": _median([a["wall"] for a in agg]), "cpu": _median([a["cpu"] for a in agg]),
           "rss": _median([a["rss"] for a in agg]), "runs": agg, "levels": levels,
           "analysis_level": "aaa", "persisted": True,
           "budget_s": SWEEP_BUDGET, "fn_timeout_s": FN_TIMEOUT}
    res.update({k: v for k, v in last.items() if k != "runs"})
    return res


# ---------------------------------------------------------------- agent tasks

def _wanted(name):
    """Names rizin may give the function NAME (Mach-O symbols keep their leading `_`)."""
    out = []
    for n in (name, f"_{name}"):
        out += [n, f"sym.{n}", f"sym.imp.{n}", f"dbg.{n}", f"sym.go.{n}"]
    return tuple(out)


def _name_match(rows, name):
    want = _wanted(name)
    for r in rows:
        if r.get("name") in want:
            return r["offset"]
    return None


def find_by_name(binary, name):
    if TASK_MODE == "mcp":
        return _mcp_task(binary, "name", name)
    run = _task_run(binary, f"afl; echo {SEP}; isj")
    _cost([run])
    if not _ok(run):
        return None, 1
    parts = _sections(run["stdout"])
    rows = _afl(parts[0]) or []
    hit = _name_match(rows, name)
    if hit is None and len(parts) > 1:
        syms = _json_after(parts[1]) or []
        cands = [s for s in syms if {s.get("realname"), s.get("name")} & {name, f"_{name}"}
                 and s.get("vaddr") and s.get("type") != "SECT"]
        cands.sort(key=lambda s: (s.get("type") != "FUNC", s.get("is_imported", False)))
        if cands:
            hit = cands[0]["vaddr"]
            _last_cost["matched"] = "symbol"
    return (hex(hit) if hit is not None else None), 1


AXT_ROW = re.compile(r"^(\S+)\s+0x([0-9a-fA-F]+)\s+\[([A-Z_]+)\]")


def _axt(text):
    rows = []
    for line in text.splitlines():
        m = AXT_ROW.match(line.strip())
        if m:
            rows.append((m.group(1), int(m.group(2), 16), m.group(3)))
    return rows


def _holders_to_entries(holders, rows):
    by_name = {r["name"]: r["offset"] for r in rows}
    out, unattributed = set(), 0
    for h in holders:
        if h in by_name:
            out.add(by_name[h])
        elif re.fullmatch(r"fcn\.[0-9a-fA-F]+", h):
            out.add(int(h[4:], 16))
        else:
            unattributed += 1
    return sorted(out), unattributed


def xrefs_to(binary, addr):
    if TASK_MODE == "mcp":
        return _mcp_task(binary, "xrefs", addr)
    run = _task_run(binary, f"axtj @ {_hex(addr)}")
    _cost([run])
    if not _ok(run):
        return None, 1
    doc = _json_after(run["stdout"])
    if not isinstance(doc, list):
        return None, 1
    return sorted({hex(x["from"]) for x in doc}, key=lambda h: int(h, 16)), 1


def callers(binary, addr):
    if TASK_MODE == "mcp":
        return _mcp_task(binary, "callers", addr)
    run = _task_run(binary, f"axt @ {_hex(addr)}; echo {SEP}; afl")
    if not _ok(run):
        _cost([run])
        return None, 1
    parts = _sections(run["stdout"])
    rows = _afl(parts[-1])
    refs = _axt(parts[0])
    calls = [h for h, _, t in refs if t == "CALL"]
    jumps = [h for h, _, t in refs if t in ("CODE", "JMP")]
    if rows is None:
        _cost([run])
        return None, 1
    entries, unattributed = _holders_to_entries(calls, rows)
    _cost([run], jump_holders=sorted(set(jumps))[:64], unattributed_call_sites=unattributed)
    return [hex(a) for a in entries], 1


def find_by_string(binary, text):
    if TASK_MODE == "mcp":
        return _mcp_task(binary, "string", text)
    runs = [_task_run(binary, "izj")]
    calls = 1
    doc = _json_after(runs[0]["stdout"]) if _ok(runs[0]) else None
    hits = [s["vaddr"] for s in doc or [] if text in (s.get("string") or "")]
    if not hits:
        runs.append(_task_run(binary, "izzj"))
        calls += 1
        doc = _json_after(runs[-1]["stdout"]) if _ok(runs[-1]) else None
        hits = [s["vaddr"] for s in doc or [] if text in (s.get("string") or "")]
    if not hits:
        _cost(runs, note="string not found by iz/izz")
        return None, calls
    script = "; ".join(f"axt @ {a:#x}" for a in hits[:64]) + f"; echo {SEP}; afl"
    runs.append(_task_run(binary, script))
    calls += 1
    if not _ok(runs[-1]):
        _cost(runs)
        return None, calls
    parts = _sections(runs[-1]["stdout"])
    rows = _afl(parts[-1]) or []
    refs = _axt(parts[0])
    entries, unattributed = _holders_to_entries([h for h, _, _ in refs], rows)
    _cost(runs, string_addresses=[hex(a) for a in hits[:64]], unattributed_sites=unattributed)
    return [hex(a) for a in entries], calls


def find_by_address(binary, addr):
    if TASK_MODE == "mcp":
        return _mcp_task(binary, "address", addr)
    run = _task_run(binary, f"afij @ {_hex(addr)}")
    _cost([run])
    doc = _json_after(run["stdout"]) if _ok(run) else None
    if not isinstance(doc, list) or not doc:
        return None, 1
    return (hex(doc[0]["offset"]), doc[0]["name"]), 1


# ---------------------------------------------------------------- MCP (rizin-mcp)

MCP_TRANSPORT = os.environ.get("RIZIN_MCP_TRANSPORT", "pipe")


def mcp_argv(binary=None, tname=None, analysis="full", transport=None):
    """Sandboxed rizin-mcp (stdio). With `binary` the server opens it at startup.

    Default transport is `pipe` (rizin-mcp drives `/tool/bin/rizin -q0`): the in-process
    `api` backend calls rz_core_new() without rz_core_loadlibs(), so rz-ghidra is never
    loaded there and `decompile` falls back to pseudo-disassembly (checked on rizin 0.9.1,
    `decompilers` reports ghidra "not installed"). RIZIN_MCP_TRANSPORT=api selects it anyway."""
    transport = transport or MCP_TRANSPORT
    args = ([f"/corpus/{binary}", "--analysis", analysis] if binary else []) + [
        "--transport", transport] + (["--rizin", "/tool/bin/rizin"] if transport == "pipe" else []) + [
        "--startup-timeout", str(int(ANALYSE_TIMEOUT)), "--command-timeout", str(int(TIMEOUT)),
        "--max-output-bytes", str(16 << 20)]
    pre = ["/usr/bin/time", "-q", "-f", "%e %U %S %M", "-o", f"/out/time/{tname}"] if tname else []
    return ["taskset", "-c", str(CPU), *_sandbox(), *pre, "/tool/bin/rizin-mcp", *args]


class McpSession:
    """rizin-mcp on stdio (newline-delimited JSON-RPC), GNU time inside bwrap."""

    def __init__(self):
        (OUT / "time").mkdir(parents=True, exist_ok=True)
        self.tname = f"{uuid.uuid4().hex}.txt"
        t0 = time.perf_counter()
        self.proc = subprocess.Popen(mcp_argv(tname=self.tname), stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.next_id = 0
        init = self.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                           "clientInfo": {"name": "bench", "version": "0"}})
        self.server_info = init.get("result", {}).get("serverInfo")
        self.ready_s = time.perf_counter() - t0
        self.proc.stdin.write(b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
        self.proc.stdin.flush()
        self.requests = 0

    def request(self, method, params):
        self.next_id += 1
        msg = {"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params}
        self.proc.stdin.write((json.dumps(msg) + "\n").encode())
        self.proc.stdin.flush()
        while True:
            line = self.proc.stdout.readline()
            if not line:
                raise RuntimeError("rizin-mcp exited")
            try:
                doc = json.loads(line)
            except ValueError:
                continue
            if doc.get("id") == self.next_id:
                return doc

    def call(self, tool, **args):
        """(structured JSON or text, error or None)."""
        self.requests += 1
        doc = self.request("tools/call", {"name": tool, "arguments": args})
        if "error" in doc:
            return None, (doc["error"].get("message") or "")[:300]
        res = doc.get("result", {})
        text = "".join(p.get("text", "") for p in res.get("content", []) if p.get("type") == "text")
        if res.get("isError"):
            return None, text[:300]
        if res.get("structuredContent") is not None:
            return res["structuredContent"], None
        try:
            return json.loads(text), None
        except ValueError:
            return text, None

    def cpu(self):
        tck = os.sysconf("SC_CLK_TCK")
        total = 0.0
        for pid, _ in _tree(self.proc.pid):
            try:
                raw = Path(f"/proc/{pid}/stat").read_text()
            except OSError:
                continue
            rest = raw[raw.rfind(")") + 2:].split()
            total += sum(int(x) for x in rest[11:15]) / tck
        return total

    def close(self):
        try:
            self.proc.stdin.close()
            self.proc.wait(timeout=60)
        except Exception:  # noqa: BLE001
            self.proc.kill()
            self.proc.wait()
        return _read_time(self.tname)


_sessions = {}


def _items(doc):
    if isinstance(doc, dict):
        for k in ("items", "result"):
            if isinstance(doc.get(k), list):
                return doc[k]
        return [doc] if doc else []
    return doc if isinstance(doc, list) else []


def mcp_open(binary, analysis="full"):
    """One server: initialize + open_file(analysis); figures for the open alone."""
    s = McpSession()
    c0, t0 = s.cpu(), time.perf_counter()
    doc, err = s.call("open_file", path=f"/corpus/{binary}", analysis=analysis)
    open_s = time.perf_counter() - t0
    s.requests = 0
    return s, {"open_wall": open_s, "open_cpu": s.cpu() - c0, "ready_s": s.ready_s,
               "error": err, "analysis": analysis}


def _session(binary):
    if binary not in _sessions:
        _sessions[binary] = mcp_open(binary)
    return _sessions[binary]


def close_sessions():
    out = {}
    for b, (s, _) in list(_sessions.items()):
        out[b] = s.close()
        del _sessions[b]
    return out


def _text(doc):
    """Text of a raw `command` result (plain text, or a structured wrapper around it)."""
    if isinstance(doc, str):
        return doc
    if isinstance(doc, dict):
        for k in ("output", "result", "text"):
            if isinstance(doc.get(k), str):
                return doc[k]
    return json.dumps(doc)


def _fn_entry(doc):
    rows = _items(doc)
    if rows and isinstance(rows[0], dict) and "offset" in rows[0]:
        return rows[0]["offset"], rows[0].get("name")
    if isinstance(doc, dict) and "offset" in doc:
        return doc["offset"], doc.get("name")
    return None, None


def _mcp_task(binary, task, arg):
    s, info = _session(binary)
    n0, c0, t0 = s.requests, s.cpu(), time.perf_counter()
    answer, extra = None, {}
    if task == "name":
        # function_info resolves a flag name; the returned function must carry that name
        # (rizin evaluates an unknown name to an address instead of always failing).
        want = _wanted(arg)
        for at in (arg, f"sym.{arg}", f"sym._{arg}"):
            doc, err = s.call("function_info", at=at)
            e, nm = _fn_entry(doc) if not err else (None, None)
            if e is not None and nm in want:
                answer = hex(e)
                break
            if not err:
                break
    elif task == "address":
        doc, err = s.call("function_info", at=_hex(arg))
        e, nm = _fn_entry(doc) if not err else (None, None)
        answer = (hex(e), nm) if e is not None else None
    elif task == "xrefs":
        doc, err = s.call("xrefs_to", address=_hex(arg), limit=1000)
        answer = None if err else sorted({hex(x["from"]) for x in _items(doc)}, key=lambda h: int(h, 16))
        extra["truncated"] = isinstance(doc, dict) and doc.get("truncated")
    elif task == "callers":
        # function_summary's callers are named `<nearest flag> + off`, not by containing
        # function, so the raw `command` tool runs the same `axt; afl` as the CLI (1 call).
        doc, err = s.call("command", command=f"axt @ {_hex(arg)}; echo {SEP}; afl")
        if not err:
            text = _text(doc)
            parts = _sections(ANSI.sub("", text))
            rows = _afl(parts[-1])
            calls = [h for h, _, t in _axt(parts[0]) if t == "CALL"]
            if rows is not None:
                entries, unattributed = _holders_to_entries(calls, rows)
                answer = [hex(a) for a in entries]
                extra["unattributed_call_sites"] = unattributed
        extra["error"] = err
    elif task == "string":
        # search_string (byte search of the UTF-8 text), then one raw `axt @ hit...; afl`.
        doc, err = s.call("search_string", query=arg, limit=64)
        hits = [h.get("address", h.get("offset")) for h in _items(doc) if isinstance(h, dict)] if not err else []
        hits = [h for h in hits if h is not None]
        if not hits:
            # search_string matches UTF-8 bytes only; UTF-16 literals (PE) need the string
            # table: raw `izj`, filtered client-side (agent-side filter, 1 more call).
            d1, e1 = s.call("command", command="izj")
            table = _json_after(_text(d1)) if not e1 else None
            hits = [x["vaddr"] for x in table or [] if arg in (x.get("string") or "")]
            extra["agent_side_filter"] = True
        if hits:
            cmd = "; ".join(f"axt @ {h:#x}" for h in hits[:64]) + f"; echo {SEP}; afl"
            d2, e2 = s.call("command", command=cmd)
            if not e2:
                text = _text(d2)
                parts = _sections(ANSI.sub("", text))
                rows = _afl(parts[-1]) or []
                refs = _axt(parts[0])
                entries, unattributed = _holders_to_entries([h for h, _, _ in refs], rows)
                answer = [hex(e) for e in entries]
                extra.update(sites=len(refs), unattributed_sites=unattributed)
        extra.update(hits=len(hits), error=err)
    calls = s.requests - n0
    global _last_cost
    _last_cost = {"wall": time.perf_counter() - t0, "cpu": s.cpu() - c0, "rss": None,
                  "processes": 0, "requests": calls, "mode": "mcp", "open": info, **extra}
    return answer, calls


def mcp_live_read(binary, addr, k=None):
    """Repeat `decompile` on one server after open_file(full); first request discarded."""
    k = k or max(REPEAT, 5)
    s, info = mcp_open(binary)
    try:
        doc, err = s.call("decompile", at=_hex(addr))
        walls, cpus = [], []
        rpc = s.request

        def timed_rpc(method, params):
            # Wall = request write -> matching reply only; call()'s json.loads of the
            # tool's text payload stays outside it.
            t0 = time.perf_counter()
            reply = rpc(method, params)
            walls.append(time.perf_counter() - t0)
            return reply

        s.request = timed_rpc
        for _ in range(k):
            c0 = s.cpu()
            doc, err = s.call("decompile", at=_hex(addr))
            cpus.append(s.cpu() - c0)
        engine = doc.get("decompiler") if isinstance(doc, dict) else None
        return {"wall": _median(walls), "cpu": _median(cpus), "requests": k, "open": info,
                "engine": engine, "error": err, "via": "rizin-mcp decompile"}
    finally:
        s.close()
