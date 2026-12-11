"""radare2 adapter (radare2 6.2.6 + r2ghidra 6.2.6 `pdg` + r2dec 6.2.0 `pdd` + r2mcp 1.9.0).

Implements the peer adapter contract of
benchmarks/replay/peer-compare/adapters/README.md for the mainstream radare2
toolchain. Install: benchmarks/replay/mainstream-compare/install/radare2-fetch.sh
(the only networked step: pinned official release assets, radare2 tarball checked
against its release checksums.txt, SHA-256 of everything in dl/SHA256SUMS) and
radare2-build.sh (offline bwrap build that follows the radare2-pm recipes for
r2ghidra, r2dec and r2mcp, installing into the prefix instead of $HOME).

Layout: /root/cuts-bench/mainstream/radare2/{dl,src,prefix,out}. The prefix is
built with --prefix=/tool and mounted read-only at /tool, so plugins
(/tool/lib/radare2/6.2.6: core_r2ghidra, core_pdd, r2ghidra_sleigh/) resolve at
the compiled-in paths. Every process runs in the offline bubblewrap sandbox of
`_sandbox()` (read-only /usr, /tool and /corpus; only out/ writable at /out;
HOME=/tmp tmpfs; --unshare-all, no network) with GNU time *inside* bwrap around
r2 or r2mcp, pinned with taskset to CPU (env PEER_CPU, default 30).

Analysis levels. radare2 documents `aa` (basic: symbols + entry, function
recursion) and `aaa` (aa + call/ref/type propagation passes; what the radare2 book
and r2mcp's `analyze level 2` use). `analyse` reports both: the row figures are
`aaa` (R2_ANAL_LEVEL to change), and `light` holds the `aa` figures from the same
number of runs. `aaaa` is experimental and not used.

Decompiler. Rows use r2ghidra (`pdg`, Ghidra's C++ decompiler in-process;
R2_DECOMPILER=pdd selects r2dec, `pdc` is r2's own pseudo printer). r2ghidra's
own `r2ghidra.timeout` forks a child per call and drops its caches, which would
make the sweep slow, so the adapter enforces the per-function timeout itself
(FUNC_TIMEOUT_S, default 60): the sweep streams r2's output, and when one function
runs past the limit the r2 process is killed, that function is counted as a
`timeout` failure, and a new process (project reload) resumes at the next one.

  analyse         from an empty project dir: one process `<level>; Ps bench`
                  (analysis + persisted r2 project under /out/proj/<binary>),
                  then the whole-binary decompile sweep: project reload + `pdg @ F`
                  for every listed non-import function (`?e` markers between),
                  restarted after a crash or timeout (budget SWEEP_BUDGET_S).
                  wall/cpu are analysis + sweep; per-phase figures are in
                  `pipeline` and `decompile_all`; `disk` is the project size.
                  R2_DECOMPILE_ALL=0 skips the sweep (`decompiled: False`).
  first_answer    fresh process, empty state. FIRST_MODE `af` (default, the
                  fastest documented way to decompile one function: `af @ A;
                  pdg @ A` with no whole-binary pass) and `aaa` (`aaa; pdg @ A`);
                  the other one is in `variants` (R2_FIRST_VARIANTS=0 skips it).
  warm_read       fresh process that reopens the persisted project (`Po bench`)
                  and runs `pdg @ A`, plus `live` (marginal cost of repeated pdg
                  in one process: difference of 1 vs 1+N repeats).
  list_functions  `aflj` on the persisted project (or a cold `aaa`).
  decompile       `pdg @ A` on the persisted project, else the `af` path.
  tasks           R2_TASK_MODE=warm (default: one process per call that reopens
                  the project; the reopen is part of the cost), cold (each process
                  runs `aaa` first), or mcp (r2mcp stdio session after open_file +
                  analyze level 2, which are setup and not counted):
                    find_by_name    `aflj`, name normalised (sym., sym.imp.,
                                    <module>_ export prefix, leading _) (1)
                    find_by_string  `izj` (data-section strings, ASCII and
                                    UTF-16 as r2 detects them), then one process
                                    with `axtj @ S` per match; `fcn_addr` of each
                                    reference (2)
                    find_by_address `afij @ A` (containing function) (1)
                    xrefs_to        `axtj @ A` sources (1)
                    callers         `axtj @ A` rows of type CALL -> fcn_addr (1)
                  MCP: list_functions filter / list_strings filter + xrefs_to
                  per string / disassemble_function header / xrefs_to text.
"""
import json
import os
import re
import select
import shutil
import signal
import statistics
import subprocess
import time
import uuid
from pathlib import Path

NAME = "radare2"
VERSION = "radare2 6.2.6 + r2ghidra 6.2.6 (ghidra-native 0.7.2) + r2dec 6.2.0 + r2mcp 1.9.0"

ROOT = Path(os.environ.get("MAINSTREAM_ROOT", "/root/cuts-bench/mainstream")) / "radare2"
PREFIX = ROOT / "prefix"
OUT = ROOT / "out"
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "30")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
LIVE_REPEAT = int(os.environ.get("PEER_LIVE_REPEAT", "5"))
LEVEL = os.environ.get("R2_ANAL_LEVEL", "aaa")
LIGHT_LEVEL = "aa"
COMPARE_LEVELS = os.environ.get("R2_COMPARE_LEVELS", "aa,aaaa").split(",")
DECOMPILER = os.environ.get("R2_DECOMPILER", "pdg")
FIRST_MODE = os.environ.get("FIRST_MODE", "af")
FIRST_VARIANTS = os.environ.get("R2_FIRST_VARIANTS", "1") != "0"
DECOMPILE_ALL = os.environ.get("R2_DECOMPILE_ALL", "1") != "0"
SWEEP_BUDGET = float(os.environ.get("SWEEP_BUDGET_S", "3600"))
FUNC_TIMEOUT = float(os.environ.get("FUNC_TIMEOUT_S", "60"))
TASK_MODE = os.environ.get("R2_TASK_MODE", "warm")
PROJECT = "bench"
SLEIGH = "/tool/lib/radare2/6.2.6/r2ghidra_sleigh"

R2_OPTS = ["-e", "scr.color=0", "-e", "scr.interactive=false", "-e", "scr.utf8=false",
           "-e", "prj.vc=false", "-e", "log.level=1",
           # r2 prints a hint to apply relocations or "some references may not resolve"
           "-e", "bin.relocs.apply=true"]

# Support survey 2026-11-20 (scripts/radare2_support.py, CPU 30, one run each; the
# CPU figures are aaa + Ps seconds). Every file loads, aaa lists functions and the
# batch-4 target decompiles with af + pdg. Counts include import stubs.
SUPPORT_NOTES = {
    "pe-x64-notepad.exe": "supported: aaa 344 functions (Borer 481, cuts 523); aa finds only the entry",
    "pe-x64-ntdll.dll": "supported: aaa 4095 (Borer 4441, cuts 6352)",
    "pe-x64-shell32.dll": "supported: aaa 17320 (Borer 33242, cuts 34280)",
    "elf-x64-tar": "supported: aaa 624 incl. 214 imports (Borer 606 + 214 thunks); aaaa 975",
    "elf-x64-python3.12": "supported: aaa 4319 (Borer 11399, cuts 12221)",
    "elf-a64-gofmt": "supported: aaa 2935 (Borer 3179, cuts 3181)",
    "macho-arm64-BootabilityBrain": "supported: aaa 13942 (Borer 13352, cuts 13957); project reload keeps 13760",
    "macho-arm64-gofmt": "supported: aaa 3298 (Borer 3185, cuts 3254)",
}
SUPPORTED = list(SUPPORT_NOTES)

_last_cost = {}


def capabilities():
    return {
        "analyse": f"{LEVEL} + persisted r2 project + whole-binary {DECOMPILER} sweep; `light` = {LIGHT_LEVEL}",
        "first_answer": "af + pdg (default) and aaa + pdg (variants)",
        "warm_read": "project reopen (Po) + pdg; live = repeated pdg in one process",
        "list_functions": "aflj",
        "decompile": "pdg (r2ghidra); pdd (r2dec) via decompile(..., decompiler='pdd')",
        "find_by_name": "aflj + name normalisation (1)",
        "find_by_string": "izj, then axtj per matching string (2)",
        "find_by_address": "afij @ A (1)",
        "xrefs_to": "axtj @ A (1)",
        "callers": "axtj @ A, CALL rows -> fcn_addr (1)",
        "mcp": "r2mcp 1.9.0 stdio (mcp_argv, McpSession)",
    }


# ---------------------------------------------------------------- sandbox

def _sandbox(home="/tmp"):
    return [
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
        "--setenv", "HOME", home,
        "--setenv", "LC_ALL", "C",
        "--setenv", "R2_NOCOLOR", "1",
        # r2 has an rpath to /tool/lib; r2mcp's Makefile links without one
        "--setenv", "LD_LIBRARY_PATH", "/tool/lib",
        # r2ghidra's compiled-in default is $HOME/.local/share/radare2/plugins/r2ghidra_sleigh
        "--setenv", "SLEIGHHOME", SLEIGH,
        "--chdir", "/out",
    ]


def _proj_dir(binary):
    return OUT / "proj" / binary


def _inner(path):
    return "/out/" + str(Path(path).relative_to(OUT))


def _timed_argv(tool_argv, tname):
    return ["taskset", "-c", str(CPU), *_sandbox(),
            "/usr/bin/time", "-q", "-f", "%e %U %S %M", "-o", f"/out/time/{tname}", *tool_argv]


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


def _r2_argv(binary, script_inner, project_dir=None):
    pd = _inner(project_dir) if project_dir else "/out/proj/_none"
    return ["/tool/bin/r2", "-q", *R2_OPTS, "-e", f"dir.projects={pd}", "-i", script_inner,
            f"/corpus/{binary}"]


def _descendant_named(pid, name):
    """Host PID of the first descendant of `pid` whose comm is `name`."""
    kids = {}
    for p in Path("/proc").iterdir():
        if not p.name.isdigit():
            continue
        try:
            stat = (p / "stat").read_text()
            ppid = int(stat.rsplit(")", 1)[1].split()[1])
            comm = stat[stat.find("(") + 1: stat.rfind(")")]
        except (OSError, ValueError, IndexError):
            continue
        kids.setdefault(ppid, []).append((int(p.name), comm))
    todo = [pid]
    while todo:
        cur = todo.pop()
        for k, comm in kids.get(cur, []):
            if comm == name:
                return k
            todo.append(k)
    return None


def _pid_cpu(pid):
    """utime+stime of one host pid, seconds (0 when it is gone)."""
    try:
        f = (Path("/proc") / str(pid) / "stat").read_text().rsplit(")", 1)[1].split()
        return (int(f[11]) + int(f[12])) / os.sysconf("SC_CLK_TCK")
    except (OSError, IndexError, ValueError):
        return 0.0


def _run(binary, lines, timeout=None, project_dir=None, watch=None):
    """One measured r2 process running the r2 script `lines`.

    `watch`: (marker, per_item_timeout); output is streamed and when the time since
    the last line starting with `marker` exceeds the limit, r2 (inside the sandbox)
    is killed so GNU time still reports its CPU and RSS."""
    (OUT / "time").mkdir(parents=True, exist_ok=True)
    (OUT / "work").mkdir(parents=True, exist_ok=True)
    tag = uuid.uuid4().hex
    script = OUT / "work" / f"{tag}.r2"
    script.write_text("\n".join(lines) + "\n")
    tname = f"{tag}.txt"
    tool = _r2_argv(binary, f"/out/work/{tag}.r2", project_dir)
    argv = _timed_argv(tool, tname)
    start = time.perf_counter()
    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, start_new_session=True)
    limit = timeout or TIMEOUT
    timed_out = item_timeout = False
    out_chunks, err_chunks = [], []
    last_mark = time.monotonic()
    fds = {proc.stdout.fileno(): out_chunks, proc.stderr.fileno(): err_chunks}
    pending = b""
    marks = 0
    r2pid = None
    mark_cpu = 0.0

    def over_item_limit(now):
        # The per-function limit counts r2's own CPU seconds since the last marker,
        # so other load on the pinned CPU does not turn into false timeouts; a
        # wall-clock backstop of 10x the limit covers a process that blocks.
        if not watch or marks == 0:  # startup and project reload are not an item
            return False
        if r2pid is not None:
            return _pid_cpu(r2pid) - mark_cpu > watch[1] or now - last_mark > 10 * watch[1]
        return now - last_mark > watch[1]

    while fds:
        now = time.monotonic()
        if watch and r2pid is None:
            r2pid = _descendant_named(proc.pid, "r2") or _descendant_named(proc.pid, "radare2")
            mark_cpu = _pid_cpu(r2pid) if r2pid else 0.0
        if now - start > limit or over_item_limit(now):
            if over_item_limit(now):
                item_timeout = True
            else:
                timed_out = True
            victim = _descendant_named(proc.pid, "r2") or _descendant_named(proc.pid, "radare2")
            if victim:
                os.kill(victim, signal.SIGKILL)
                try:
                    proc.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
            else:
                os.killpg(proc.pid, signal.SIGKILL)
            # drain
            for fd, sink in list(fds.items()):
                try:
                    while True:
                        b = os.read(fd, 1 << 16)
                        if not b:
                            break
                        sink.append(b)
                except OSError:
                    pass
            break
        ready, _, _ = select.select(list(fds), [], [], 1.0)
        for fd in ready:
            b = os.read(fd, 1 << 16)
            if not b:
                del fds[fd]
                continue
            fds[fd].append(b)
            if watch and fd == proc.stdout.fileno():
                pending += b
                n = pending.count(watch[0].encode())
                if n:
                    marks += n
                    last_mark = time.monotonic()
                    mark_cpu = _pid_cpu(r2pid) if r2pid else 0.0
                    pending = pending[pending.rfind(watch[0].encode()) + len(watch[0]):]
                pending = pending[-256:]
    proc.wait()
    outer_wall = time.perf_counter() - start
    wall, cpu_s, rss = _read_time(tname)
    try:
        script.unlink()
    except OSError:
        pass
    return {
        "argv": ["r2", *tool[1:-1], binary], "script": lines if len(lines) <= 8 else lines[:8] + ["..."],
        "wall": wall if wall is not None else outer_wall, "outer_wall": outer_wall,
        "cpu": cpu_s, "rss": rss, "exit": proc.returncode, "timed_out": timed_out,
        "item_timeout": item_timeout,
        "stdout": b"".join(out_chunks).decode("utf-8", "replace"),
        "stderr": b"".join(err_chunks)[: 1 << 20].decode("utf-8", "replace"),
    }


def _ok(run):
    return run["exit"] == 0 and not run["timed_out"] and not run["item_timeout"]


def _cost(runs, **extra):
    global _last_cost
    _last_cost = {
        "wall": sum(r["wall"] or 0 for r in runs),
        "cpu": sum(r["cpu"] or 0 for r in runs),
        "rss": max((r["rss"] or 0 for r in runs), default=0),
        "processes": len(runs),
        "task_mode": TASK_MODE,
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
        "command": runs[-1]["argv"] + ["-i <script>"] if runs else None,
        "script": runs[-1]["script"] if runs else None,
    }
    res.update(extra)
    if runs and runs[-1]["exit"] != 0:
        res["stderr_head"] = runs[-1]["stderr"][:400]
    return res


def _hex(addr):
    return addr if isinstance(addr, str) else hex(addr)


def _int(addr):
    return int(addr, 16) if isinstance(addr, str) else int(addr)


def _dir_size(path):
    total = 0
    for root, _, files in os.walk(path):
        for f in files:
            try:
                total += os.path.getsize(os.path.join(root, f))
            except OSError:
                pass
    return total


# ---------------------------------------------------------------- JSON helpers

MARK = "R2BENCHMARK"


def _sections(text):
    """Split stdout on `?e R2BENCHMARK <key>` lines -> {key: text}."""
    out, key, buf = {}, None, []
    for line in text.splitlines():
        # a previous command may leave its output unterminated (`Po` prints numbers
        # without a newline), so the marker can sit in the middle of a line
        i = line.find(MARK + " ")
        if i >= 0:
            if i > 0:
                buf.append(line[:i])
            if key is not None:
                out[key] = "\n".join(buf)
            key, buf = line[i + len(MARK) + 1:].strip(), []
        else:
            buf.append(line)
    if key is not None:
        out[key] = "\n".join(buf)
    return out


def _json(text, default=None):
    if text is None:
        return default
    for opener in ("[", "{"):
        i = text.find(opener)
        if i < 0:
            continue
        try:
            doc, _ = json.JSONDecoder(strict=False).raw_decode(text[i:])
            return doc
        except ValueError:
            continue
    return default


def _faddr(row):
    v = row.get("addr", row.get("offset"))
    return int(v) if v is not None else None


# ---------------------------------------------------------------- project / setup

def _has_project(binary):
    return (_proj_dir(binary) / PROJECT).is_dir()


def _prelude(binary, mode=None):
    """(script lines, project_dir) that give an analysed state for a task process."""
    mode = mode or TASK_MODE
    if mode == "warm" and _has_project(binary):
        return [f"Po {PROJECT}"], _proj_dir(binary)
    return [LEVEL], None


def ensure_project(binary):
    """Create the persisted project once (not timed for the caller)."""
    if _has_project(binary):
        return True
    pd = _proj_dir(binary)
    pd.mkdir(parents=True, exist_ok=True)
    run = _run(binary, [LEVEL, f"Ps {PROJECT}"], timeout=max(TIMEOUT, 7200), project_dir=pd)
    return _ok(run) and _has_project(binary)


# ---------------------------------------------------------------- listing

def _aflj(binary, mode=None):
    pre, pd = _prelude(binary, mode)
    run = _run(binary, pre + [f"?e {MARK} afl", "aflj"], project_dir=pd)
    rows = _json(_sections(run["stdout"]).get("afl"), None) if _ok(run) else None
    return rows, run


def list_functions(binary):
    rows, run = _aflj(binary)
    _cost([run])
    return [(hex(_faddr(r)), r.get("name")) for r in rows or []]


def supports(binary):
    run = _run(binary, ["aa", f"?e {MARK} info", "ij", f"?e {MARK} afl", "aflc"])
    if run["timed_out"]:
        return {"status": "failed", "detail": "aa timed out"}
    secs = _sections(run["stdout"])
    info = _json(secs.get("info"), {}) or {}
    b = info.get("bin", {}) if isinstance(info, dict) else {}
    try:
        n = int((secs.get("afl") or "0").strip().splitlines()[-1])
    except (ValueError, IndexError):
        n = 0
    if run["exit"] != 0 or not b:
        detail = (run["stderr"] or run["stdout"]).strip().splitlines()
        return {"status": "failed", "detail": (detail[-1] if detail else f"exit {run['exit']}")[:300]}
    detail = f"{b.get('bintype')} {b.get('arch')}/{b.get('bits')} loaded; {n} functions after aa (aaa finds more)"
    # `aa` alone only follows symbols and the entry point, so a stripped PE has 1
    # function at this level; support is judged on the loader and decoder.
    ok = bool(b.get("bintype")) and b.get("arch") in ("x86", "arm")
    return {"status": "supported" if ok else "partial", "detail": detail, "functions_aa": n,
            "format": b.get("bintype"), "arch": b.get("arch"), "bits": b.get("bits"),
            "wall": run["wall"], "cpu": run["cpu"], "rss": run["rss"]}


# ---------------------------------------------------------------- decompilation

def _is_pseudocode(text):
    if not text or "{" not in text:
        return False
    head = text.lstrip()[:200].lower()
    return not (head.startswith("ghidra decompiler error") or head.startswith("error")
                or "cannot find function" in head or "no function at" in head)


def _decomp_lines(addr, decompiler=None, mode="af"):
    dec = decompiler or DECOMPILER
    a = _hex(addr)
    if mode == "af":
        return [f"af @ {a}", f"?e {MARK} code", f"{dec} @ {a}"]
    return [mode, f"?e {MARK} code", f"{dec} @ {a}"]


def _code(run):
    text = _sections(run["stdout"]).get("code")
    return text if _ok(run) and _is_pseudocode(text) else None


def decompile(binary, addr, decompiler=None):
    a = _hex(addr)
    dec = decompiler or DECOMPILER
    if _has_project(binary):
        run = _run(binary, [f"Po {PROJECT}", f"?e {MARK} code", f"{dec} @ {a}"], project_dir=_proj_dir(binary))
    else:
        run = _run(binary, _decomp_lines(a, dec, "af"))
    _cost([run])
    return _code(run)


def _first(binary, addr, mode, repeat, decompiler=None):
    runs = [_run(binary, _decomp_lines(addr, decompiler, mode)) for _ in range(repeat or REPEAT)]
    text = _code(runs[-1])
    extra = {"text": text, "status": "complete" if text else "failed", "mode": mode,
             "decompiler": decompiler or DECOMPILER, "persisted": False}
    if text is None:
        extra["error"] = (runs[-1]["stderr"].strip()[-300:] or f"exit {runs[-1]['exit']}")
    return runs, _summ(runs, **extra)


def first_answer(binary, addr, repeat=None, decompiler=None):
    runs, res = _first(binary, addr, FIRST_MODE, repeat, decompiler)
    _cost(runs[-1:])
    if FIRST_VARIANTS:
        other = "aaa" if FIRST_MODE == "af" else "af"
        _, v = _first(binary, addr, other, repeat, decompiler)
        res["variants"] = {other: {k: v.get(k) for k in ("wall", "cpu", "rss", "status", "error")}}
        res["variants"][other]["text_bytes"] = len(v["text"] or "")
    return res


def warm_read(binary, addr, repeat=None, decompiler=None):
    """Fresh process that reopens the persisted project, then pdg. `live` is the
    per-call cost of LIVE_REPEAT further pdg calls in the same process."""
    if not ensure_project(binary):
        return {"wall": None, "cpu": None, "rss": None, "text": None, "status": "failed",
                "error": "project could not be created"}
    dec = decompiler or DECOMPILER
    a = _hex(addr)
    pd = _proj_dir(binary)
    base = [f"Po {PROJECT}", f"?e {MARK} code", f"{dec} @ {a}"]
    runs = [_run(binary, base, project_dir=pd) for _ in range(repeat or REPEAT)]
    text = _code(runs[-1])
    _cost(runs[-1:])
    res = _summ(runs, text=text, status="complete" if text else "failed", persisted=True,
                warm_cache_used=True, disk=_dir_size(pd), decompiler=dec,
                note="the project stores analysis (flags, functions, xrefs, types), not pseudocode")
    if text is None:
        res["error"] = runs[-1]["stderr"].strip()[-300:] or f"exit {runs[-1]['exit']}"
    many = [_run(binary, base + [f"{dec} @ {a}"] * LIVE_REPEAT, project_dir=pd)
            for _ in range(repeat or REPEAT)]
    bw, bc = res["wall"], res["cpu"]
    mw, mc = _median([r["wall"] for r in many]), _median([r["cpu"] for r in many])
    if None not in (bw, bc, mw, mc):
        res["live"] = {"wall": max(mw - bw, 0) / LIVE_REPEAT, "cpu": max(mc - bc, 0) / LIVE_REPEAT,
                       "calls": LIVE_REPEAT, "method": "difference of 1 and 1+N pdg in one process"}
    return res


def _classify(text):
    if text is None:
        return "failed"
    return "decompiled" if _is_pseudocode(text) else "failed"


def _sweep(binary, addrs, decompiler=None):
    """Decompile every address, project reloaded per process, restarting after a crash
    or a per-function timeout."""
    dec = decompiler or DECOMPILER
    pd = _proj_dir(binary)
    records, runs, restarts, timeouts, i = {}, [], 0, [], 0
    deadline = time.monotonic() + SWEEP_BUDGET
    while i < len(addrs):
        left = deadline - time.monotonic()
        if left <= 0:
            break
        lines = [f"Po {PROJECT}"]
        for a in addrs[i:]:
            lines += [f"?e {MARK} {a:#x}", f"{dec} @ {a:#x}"]
        lines.append(f"?e {MARK} END")
        run = _run(binary, lines, timeout=left, project_dir=pd, watch=(MARK, FUNC_TIMEOUT))
        runs.append(run)
        secs = _sections(run["stdout"])
        seen = [k for k in secs if k != "END"]
        last = None
        for k in seen:
            records[int(k, 16)] = secs[k]
            last = int(k, 16)
        if "END" in secs and run["exit"] == 0:
            break
        if run["timed_out"] or last is None:
            break
        # crashed or timed out inside `last`
        records[last] = None
        if run["item_timeout"]:
            timeouts.append(hex(last))
        else:
            restarts += 1
        i = addrs.index(last) + 1
    return records, runs, restarts, timeouts


def _analyse_once(binary, level, decompile_all):
    pd = _proj_dir(binary)
    shutil.rmtree(pd, ignore_errors=True)
    pd.mkdir(parents=True, exist_ok=True)
    arun = _run(binary, [level, f"Ps {PROJECT}", f"?e {MARK} afl", "aflj"],
                timeout=max(TIMEOUT, 7200), project_dir=pd)
    rows = _json(_sections(arun["stdout"]).get("afl"), None) if _ok(arun) else None
    trial = {"runs": [arun], "analysis_run": arun, "functions": len(rows) if rows else 0,
             "disk": _dir_size(pd)}
    if not rows:
        trial.update(status="failed", error=(arun["stderr"].strip()[-300:] or f"exit {arun['exit']}"))
        return trial
    imports = [r for r in rows if (r.get("name") or "").startswith(("sym.imp.", "loc.imp."))]
    trial["imports"] = len(imports)
    if not decompile_all:
        trial.update(status="partial", decompiled=False)
        return trial
    addrs = [_faddr(r) for r in rows if r not in imports]
    records, druns, restarts, timeouts = _sweep(binary, addrs)
    counts = {"decompiled": 0, "failed": 0, "timeout": len(timeouts)}
    for a in addrs:
        if a in records and hex(a) not in timeouts:
            counts[_classify(records[a])] += 1
    missing = len(addrs) - sum(counts.values())
    trial["runs"] += druns
    trial.update(counts=counts, not_reached=missing, restarts=restarts, timeouts=timeouts[:50],
                 sweep_runs=druns, decompiled=True,
                 status="complete" if missing == 0 and not counts["failed"] and not timeouts else "partial")
    return trial


def _agg(runs):
    return {"wall": sum(r["wall"] or 0 for r in runs), "cpu": sum(r["cpu"] or 0 for r in runs),
            "rss": max((r["rss"] or 0 for r in runs), default=0)}


def analyse(binary, repeat=None, level=None, decompile_all=None):
    level = level or LEVEL
    decompile_all = DECOMPILE_ALL if decompile_all is None else decompile_all
    trials = []
    for _ in range(repeat or REPEAT):
        t = _analyse_once(binary, level, decompile_all)
        trials.append(t)
        if t["status"] == "failed":
            break
    last = trials[-1]
    _cost(last["runs"])
    agg = [_agg(t["runs"]) for t in trials]
    res = {"wall": _median([a["wall"] for a in agg]), "cpu": _median([a["cpu"] for a in agg]),
           "rss": _median([a["rss"] for a in agg]), "runs": agg, "level": level,
           "decompiler": DECOMPILER if decompile_all else None,
           "pipeline": {"wall": _median([t["analysis_run"]["wall"] for t in trials]),
                        "cpu": _median([t["analysis_run"]["cpu"] for t in trials]),
                        "rss": _median([t["analysis_run"]["rss"] for t in trials]),
                        "what": f"{level} + Ps (project save)"},
           "persisted": True, "disk": last["disk"]}
    if decompile_all and last.get("sweep_runs"):
        sw = [_agg(t["sweep_runs"]) for t in trials if t.get("sweep_runs")]
        res["decompile_all"] = {"wall": _median([s["wall"] for s in sw]), "cpu": _median([s["cpu"] for s in sw]),
                                "rss": _median([s["rss"] for s in sw]), "func_timeout_s": FUNC_TIMEOUT,
                                "budget_s": SWEEP_BUDGET}
    res.update({k: v for k, v in last.items() if k not in ("runs", "analysis_run", "sweep_runs", "disk")})
    res["levels"] = {level: {"wall": res["pipeline"]["wall"], "cpu": res["pipeline"]["cpu"],
                             "rss": res["pipeline"]["rss"], "functions": last.get("functions"),
                             "disk": last.get("disk"), "row": True}}
    for other in [x for x in COMPARE_LEVELS if x and x != level]:
        res["levels"][other] = analyse_level(binary, other, repeat)
    if LIGHT_LEVEL in res["levels"]:
        res["light"] = res["levels"][LIGHT_LEVEL]
    return res


def analyse_level(binary, level, repeat=None):
    """Discovery figures of one analysis level alone: `<level>; Ps` from an empty
    project dir (no decompile), medians of REPEAT runs."""
    runs = []
    pdl = OUT / f"proj-{level}" / binary
    for _ in range(repeat or REPEAT):
        shutil.rmtree(pdl, ignore_errors=True)
        pdl.mkdir(parents=True, exist_ok=True)
        runs.append(_run(binary, [level, f"Ps {PROJECT}", f"?e {MARK} afl", "aflc"],
                         timeout=max(TIMEOUT, 7200), project_dir=pdl))
    try:
        n = int((_sections(runs[-1]["stdout"]).get("afl") or "0").strip().splitlines()[-1])
    except (ValueError, IndexError):
        n = None
    out = {"level": level, "wall": _median([r["wall"] for r in runs]), "cpu": _median([r["cpu"] for r in runs]),
           "rss": _median([r["rss"] for r in runs]), "functions": n, "disk": _dir_size(pdl),
           "status": "complete" if all(_ok(r) for r in runs) else "failed", "what": f"{level} + Ps, no decompile"}
    shutil.rmtree(pdl, ignore_errors=True)
    return out


# ---------------------------------------------------------------- agent tasks (CLI)

def _norm(name):
    n = name or ""
    for p in ("sym.imp.", "loc.imp.", "sym.", "fcn.", "method."):
        if n.startswith(p):
            n = n[len(p):]
            break
    m = re.match(r"^[A-Za-z0-9_\-]+\.(?:dll|exe|sys|so|dylib)_(.+)$", n, re.I)
    if m:
        n = m.group(1)
    return n


def _name_match(rows, name):
    want = {name, name.lstrip("_")}
    exact = [r for r in rows if r.get("name") == name]
    if exact:
        return exact[0]
    for r in rows:
        n = _norm(r.get("name"))
        if n in want or n.lstrip("_") in want:
            return r
    return None


def find_by_name(binary, name):
    if TASK_MODE == "mcp":
        return _mcp_task(binary, "find_by_name", name)
    rows, run = _aflj(binary)
    _cost([run])
    hit = _name_match(rows or [], name)
    return (hex(_faddr(hit)) if hit else None), 1


def _axtj(binary, addrs, extra=()):
    pre, pd = _prelude(binary)
    lines = list(pre)
    for a in addrs:
        lines += [f"?e {MARK} {a:#x}", f"axtj @ {a:#x}"]
    lines += list(extra)
    run = _run(binary, lines, project_dir=pd)
    secs = _sections(run["stdout"])
    return {int(k, 16): (_json(v, []) or []) for k, v in secs.items() if k.startswith("0x")}, secs, run


def xrefs_to(binary, addr):
    if TASK_MODE == "mcp":
        return _mcp_task(binary, "xrefs_to", addr)
    a = _int(addr)
    rows, _, run = _axtj(binary, [a])
    _cost([run])
    if not _ok(run):
        return None, 1
    return sorted({hex(r["from"]) for r in rows.get(a, []) if "from" in r}, key=lambda h: int(h, 16)), 1


def callers(binary, addr):
    if TASK_MODE == "mcp":
        return _mcp_task(binary, "callers", addr)
    a = _int(addr)
    rows, _, run = _axtj(binary, [a])
    if not _ok(run):
        _cost([run])
        return None, 1
    calls = [r for r in rows.get(a, []) if (r.get("type") or "").upper() == "CALL"]
    no_fcn = [hex(r["from"]) for r in calls if not r.get("fcn_addr")]
    _cost([run], call_sites=len(calls), sites_outside_functions=no_fcn[:32],
          other_ref_types=sorted({(r.get("type") or "") for r in rows.get(a, [])} - {"CALL"}))
    return sorted({hex(r["fcn_addr"]) for r in calls if r.get("fcn_addr")}, key=lambda h: int(h, 16)), 1


def find_by_address(binary, addr):
    if TASK_MODE == "mcp":
        return _mcp_task(binary, "find_by_address", addr)
    pre, pd = _prelude(binary)
    run = _run(binary, pre + [f"?e {MARK} afi", f"afij @ {_hex(addr)}"], project_dir=pd)
    _cost([run])
    rows = _json(_sections(run["stdout"]).get("afi"), []) if _ok(run) else None
    if not rows:
        return None, 1
    r = rows[0] if isinstance(rows, list) else rows
    return (hex(_faddr(r)), r.get("name")), 1


def find_by_string(binary, text):
    if TASK_MODE == "mcp":
        return _mcp_task(binary, "find_by_string", text)
    pre, pd = _prelude(binary)
    run1 = _run(binary, pre + [f"?e {MARK} iz", "izj"], project_dir=pd)
    strs = _json(_sections(run1["stdout"]).get("iz"), []) if _ok(run1) else None
    if strs is None:
        _cost([run1])
        return None, 1
    hits = [s for s in strs if text in (s.get("string") or "")]
    addrs = sorted({int(s["vaddr"]) for s in hits})
    if not addrs:
        _cost([run1], note="string not in izj (data-section strings)", strings_listed=len(strs))
        return None, 1
    rows, _, run2 = _axtj(binary, addrs[:64])
    _cost([run1, run2], string_addresses=[hex(a) for a in addrs[:64]], matched=len(addrs))
    if not _ok(run2):
        return None, 2
    fcns = {r["fcn_addr"] for rs in rows.values() for r in rs if r.get("fcn_addr")}
    return [hex(a) for a in sorted(fcns)], 2


# ---------------------------------------------------------------- MCP (r2mcp)

def mcp_argv(binary=None):
    """Sandboxed stdio command line of r2mcp 1.9.0 (default tool set; the dangerous
    run_* tools stay disabled). Files are opened with open_file /corpus/<binary>."""
    return ["taskset", "-c", str(CPU), *_sandbox(), "/tool/bin/r2mcp"]


def _proc_tree_cpu(pid):
    """utime+stime (+ reaped children) of pid and its descendants, seconds."""
    tick = os.sysconf("SC_CLK_TCK")
    total, todo, seen = 0, [pid], set()
    while todo:
        cur = todo.pop()
        if cur in seen:
            continue
        seen.add(cur)
        try:
            f = (Path("/proc") / str(cur) / "stat").read_text().rsplit(")", 1)[1].split()
            total += sum(int(x) for x in f[11:15])
        except (OSError, IndexError, ValueError):
            pass
        try:
            for t in (Path("/proc") / str(cur) / "task").iterdir():
                kids = (t / "children").read_text().split()
                todo.extend(int(k) for k in kids)
        except OSError:
            pass
    return total / tick


class McpSession:
    """r2mcp stdio in the offline sandbox, GNU time inside bwrap (figures at close)."""

    def __init__(self, binary, level=2, decompiler=None):
        (OUT / "time").mkdir(parents=True, exist_ok=True)
        self.binary = binary
        self.tname = f"mcp-{uuid.uuid4().hex}.txt"
        argv = _timed_argv(["/tool/bin/r2mcp"], self.tname)
        t0 = time.perf_counter()
        self.proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, start_new_session=True)
        self.next_id = 0
        self.requests = 0
        self.last_pagination = None
        self.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                    "clientInfo": {"name": "bench", "version": "0"}})
        self.proc.stdin.write(b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
        self.proc.stdin.flush()
        self.init_s = time.perf_counter() - t0
        t1 = time.perf_counter()
        self.open_text, self.open_err = self.call("open_file", file_path=f"/corpus/{binary}")
        self.open_s = time.perf_counter() - t1
        self.analyze_s = None
        if level is not None:
            t2 = time.perf_counter()
            self.analyze_text, self.analyze_err = self.call("analyze", level=level, timeout_seconds=0)
            self.analyze_s = time.perf_counter() - t2
        if decompiler or DECOMPILER:
            self.call("use_decompiler", name=decompiler or DECOMPILER)
        self.setup_requests = self.requests
        self.requests = 0

    def request(self, method, params):
        self.next_id += 1
        msg = {"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params}
        self.proc.stdin.write((json.dumps(msg) + "\n").encode())
        self.proc.stdin.flush()
        while True:
            line = self.proc.stdout.readline()
            if not line:
                raise RuntimeError("r2mcp exited")
            try:
                doc = json.loads(line)
            except ValueError:
                continue
            if doc.get("id") == self.next_id:
                return doc

    def call(self, tool, **args):
        """(text, error or None)."""
        self.requests += 1
        doc = self.request("tools/call", {"name": tool, "arguments": args})
        if "error" in doc:
            return None, doc["error"].get("message")
        res = doc.get("result", {})
        text = "".join(p.get("text", "") for p in res.get("content", []) if isinstance(p, dict))
        if res.get("isError"):
            return None, text[:300]
        self.last_pagination = res.get("pagination")
        return text, None

    def call_paged(self, tool, **args):
        """Follow r2mcp's `pagination.nextCursor` (pdf/pdc pages are 1000 lines)."""
        parts, pages = [], 0
        while True:
            text, err = self.call(tool, **args)
            if err is not None:
                return ("".join(parts) or None), err
            parts.append(text)
            pages += 1
            pg = self.last_pagination or {}
            if not pg.get("nextCursor") or pages >= 200:
                return "".join(parts), None
            args = dict(args, cursor=pg["nextCursor"])

    def cpu(self):
        return _proc_tree_cpu(self.proc.pid)

    def close(self):
        try:
            self.proc.stdin.close()
            self.proc.wait(timeout=60)
        except Exception:  # noqa: BLE001
            os.killpg(self.proc.pid, signal.SIGKILL)
            self.proc.wait()
        return _read_time(self.tname)


_sessions = {}


def _session(binary):
    s = _sessions.get(binary)
    if s is None or s.proc.poll() is not None:
        s = McpSession(binary)
        _sessions[binary] = s
    return s


def close_sessions():
    for b, s in list(_sessions.items()):
        s.close()
        _sessions.pop(b, None)


HEX = re.compile(r"0x[0-9a-fA-F]+")


def _mcp_list_functions(s, filt=None):
    args = {"max_length": -1}
    if filt:
        args["filter"] = filt
    text, err = s.call("list_functions", **args)
    rows = []
    for line in (text or "").splitlines():
        m = re.match(r"^\s*(0x[0-9a-fA-F]+)\s+(\S+)", line)
        if m:
            rows.append({"addr": int(m.group(1), 16), "name": m.group(2)})
    return rows, err


def _mcp_axt(s, addr):
    text, err = s.call("xrefs_to", address=_hex(addr))
    out = []
    for line in (text or "").splitlines():
        # axt text: "<fcn_name> 0x<from> [<TYPE>:<perm>] <opcode>"
        m = re.match(r"^(\S+)\s+(0x[0-9a-fA-F]+)\s+\[([A-Z]+)", line)
        if m:
            out.append({"fcn_name": m.group(1), "from": int(m.group(2), 16), "type": m.group(3)})
    return out, err


_DASH = set("!\"$%(),-/;<>?@[\\]_`~ ")


def _r2_name_filter(s):
    """Python version of radare2 6.2.6 r_name_filter (libr/util/name.c) for ASCII:
    keep [A-Za-z0-9_.:], turn dash-like characters into '_', drop the rest."""
    out = []
    for i, ch in enumerate(s.strip()):
        if ch.isascii() and (ch.isalnum() or ch in "._:"):
            out.append(ch)
        elif ch in _DASH:
            out.append("_")
    return "".join(out)  # the first-character rule applies to "str." itself


def _mcp_task(binary, task, arg):
    s = _session(binary)
    s.requests = 0
    t0 = time.perf_counter()
    c0 = s.cpu()
    answer = None
    extra = {}
    if task == "find_by_name":
        rows, err = _mcp_list_functions(s, re.escape(arg))
        hit = _name_match(rows, arg)
        answer = hex(hit["addr"]) if hit else None
    elif task == "xrefs_to":
        rows, err = _mcp_axt(s, arg)
        answer = None if err else sorted({hex(r["from"]) for r in rows}, key=lambda h: int(h, 16))
    elif task == "callers":
        rows, err = _mcp_axt(s, arg)
        if err is None:
            frows, _ = _mcp_list_functions(s)
            by_name = {r["name"]: r["addr"] for r in frows}
            ents = set()
            for r in rows:
                if r["type"] != "CALL":
                    continue
                n = r["fcn_name"]
                if n in by_name:
                    ents.add(by_name[n])
                elif re.fullmatch(r"fcn\.[0-9a-fA-F]+", n):
                    ents.add(int(n[4:], 16))
            answer = [hex(a) for a in sorted(ents)]
            extra["note"] = "axt text names the holder; mapped through list_functions (+1 request)"
    elif task == "find_by_address":
        # disassemble_function is `pdf` at the address: it prints the containing
        # function from its entry, with a "<size>: <name> (<args>);" header line.
        text, err = s.call("disassemble_function", address=_hex(arg))  # page 1 has the header
        m = re.search(r"^\s*\d+:\s+(\S+)\s+\(", text or "", re.M)
        first = re.search(r"^(0x[0-9a-fA-F]+)\s", text or "", re.M)
        answer = (hex(int(first.group(1), 16)), m.group(1) if m else None) if (first and not err) else None
        extra["header"] = m.group(0).strip()[:120] if m else None
    elif task == "find_by_string":
        # list_strings (izqq) prints the text only, and r2mcp's default sandbox
        # (grain exec,socket) makes the `search` tool refuse ranges over 64 KiB
        # ("Sandbox restricts search range"). The string's address is therefore
        # reached through r2's `str.<name>` flag: the flag name is derived from the
        # listed text the way r_name_filter does it, resolved with `calculate`, and
        # passed to xrefs_to (1 + 2N + 1 requests; `flag_derived: True`).
        text, err = s.call("list_strings", filter=re.escape(arg), max_length=-1)
        listed = [l for l in (text or "").splitlines() if arg in l][:32]
        if not listed:
            # izqq output is cut before the filter applies on large files (the
            # unfiltered list stops at 1000 lines on BootabilityBrain), so try
            # the flag of the query text itself, as an agent would next.
            listed = [arg]
            extra["fallback"] = "flag derived from the query text (list_strings had no match)"
        addrs, fcn_names, unresolved = set(), set(), []
        for st in listed:
            flag = "str." + _r2_name_filter(st)
            val, _ = s.call("calculate", expression=flag)
            m = HEX.search(val or "")
            if not m or int(m.group(0), 16) == 0:
                unresolved.append(flag)
                continue
            addrs.add(int(m.group(0), 16))
            rows, _ = _mcp_axt(s, flag)
            fcn_names |= {r["fcn_name"] for r in rows}
        extra.update(flag_derived=True, listed_strings=len(listed), unresolved_flags=unresolved[:8])
        frows, _ = _mcp_list_functions(s)
        by_name = {r["name"]: r["addr"] for r in frows}
        ents = {by_name[n] for n in fcn_names if n in by_name}
        ents |= {int(n[4:], 16) for n in fcn_names if re.fullmatch(r"fcn\.[0-9a-fA-F]+", n)}
        answer = [hex(a) for a in sorted(ents)] if addrs else None
        extra["string_addresses"] = [hex(a) for a in sorted(addrs)[:64]]
    wall = time.perf_counter() - t0
    _cost([], wall=wall, cpu=s.cpu() - c0, rss=None, processes=0, requests=s.requests,
          setup_requests=s.setup_requests, open_s=s.open_s, analyze_s=s.analyze_s, **extra)
    return answer, s.requests


def mcp_decompile(binary, addr):
    s = _session(binary)
    text, err = s.call_paged("decompile_function", address=_hex(addr))
    return text if text and _is_pseudocode(text) else None


def mcp_open_cost(binary, level=2, repeat=None):
    """Server start + open_file + analyze(level) + one decompile, GNU time from inside
    bwrap at close (medians of REPEAT fresh servers)."""
    runs = []
    for _ in range(repeat or REPEAT):
        s = McpSession(binary, level=level)
        funcs, _ = _mcp_list_functions(s)
        w, c, r = s.close()
        runs.append({"wall": w, "cpu": c, "rss": r, "open_s": s.open_s, "analyze_s": s.analyze_s,
                     "functions": len(funcs), "analyze_text": (s.analyze_text or s.analyze_err or "")[:200]})
    return {"wall": _median([x["wall"] for x in runs]), "cpu": _median([x["cpu"] for x in runs]),
            "rss": _median([x["rss"] for x in runs]), "runs": runs}
