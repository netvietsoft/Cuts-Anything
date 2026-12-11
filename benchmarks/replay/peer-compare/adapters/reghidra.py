"""Adapter for reghidra (https://github.com/vermi/reghidra), the `reghidra-cli` binary.

Interface: see README.md in this directory. Standard library only; run inside WSL/Linux
as root (the peer directories are under /root).

Build (commit 0adf3af, GPL-3.0-or-later): `cargo fetch` in the network sandbox, then
`cargo build --release --offline -p reghidra-cli --target-dir /out/target` in the
offline sandbox, with CC=gcc, CXX=g++ and CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=gcc
(/usr/bin/cc points into /etc/alternatives, which the sandbox does not mount). Only the
CLI crate is built; the egui GUI is not. The binary embeds the FLIRT signature tree,
type archives and YAML rules, so its size and RSS include those tables.

What reghidra offers headlessly, read from crates/reghidra-cli/src/main.rs:
- `reghidra-cli <cmd> --binary FILE [--json]`. Every process loads the file and runs
  the whole analysis pipeline again (functions, CFGs, IR lifting, xrefs, FLIRT, detection
  rules) before answering. Analysis is single-threaded.
- info, functions [--limit 0] [-n substr], strings [-p substr], xrefs --to/--from ADDR,
  decompile ADDR (function entry only), disasm, ir, cfg, find NAME (case-insensitive
  substring over function names), sources, annotate, session, detect.
- Persistence: `--session FILE` is a JSON file of user annotations (renames, comments,
  retypes) plus data-source toggles. It holds no analysis results, so nothing speeds up
  a later call: `disk` is 0 and `warm_read` equals `first_answer`.
- No MCP or server mode, so `mcp_argv` is absent.
- No containing-function query: find_by_address lists functions (entry + size) and
  applies reghidra's own `function_containing` rule (entry <= addr < entry + size).
- IR lifting, and therefore pseudocode, exists for x86-64 and AArch64 only.

Every peer process runs inside the offline bubblewrap sandbox below and, when timed,
under /usr/bin/time (inside bwrap, see README.md) and taskset.
"""
import json
import os
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

NAME = "reghidra"
VERSION = "0adf3af92f130e96d60293377960da681b708b9d"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
PEER = PEER_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "0")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
GNU_TIME = "/usr/bin/time"
# Address-space cap (RLIMIT_AS via prlimit, inherited through bwrap) protecting the
# shared host: on elf-x64-python3.12 `info` grew past 34 GiB RSS after 4 min CPU (20 min
# wall) and was killed. A run hitting the cap fails with an allocation abort. 0 = no cap.
MEM_LIMIT_GB = int(os.environ.get("REGHIDRA_MEM_LIMIT_GB", "12"))

CLI = "/tool/reghidra-cli"
PSEUDOCODE_ARCHES = {"x86_64", "aarch64"}
MIN_FUNCTIONS = 16  # fewer => discovery collapsed (see supports())

_last_cost = {}


def last_cost():
    return dict(_last_cost)


# ------------------------------------------------------------------ sandbox

def sandbox(argv, work=None):
    """Offline bwrap: no network, read-only /usr, corpus at /corpus, bin/ at /tool,
    only PEER/out writable (at /out). HOME and cwd are a per-call dir under /out."""
    home = "/out/" + work if work else "/tmp"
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
        "--setenv", "HOME", home,
        "--setenv", "PATH", "/usr/bin",
        "--setenv", "LC_ALL", "C",
        "--unshare-all", "--die-with-parent", "--new-session",
        "--chdir", home,
        *argv,
    ]


def corpus_path(binary):
    name = Path(binary).name
    if not (CORPUS / name).is_file():
        raise FileNotFoundError(f"{name} is not in {CORPUS}")
    return "/corpus/" + name


def _fresh_work():
    root = PEER / "out" / "work"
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


def _rm_tree(path):
    for base, dirs, names in os.walk(path, topdown=False):
        for n in names:
            os.unlink(os.path.join(base, n))
        for d in dirs:
            os.rmdir(os.path.join(base, d))
    os.rmdir(path)


TIME_FILE = ".gnu-time"


def timed_argv(argv, work):
    """`taskset -c CPU bwrap ... /usr/bin/time -o /out/<work>/.gnu-time <argv>`. GNU time
    runs inside the sandbox so it sees the tool's own rusage (README.md, Warning)."""
    cap = ["prlimit", f"--as={MEM_LIMIT_GB << 30}"] if MEM_LIMIT_GB > 0 else []
    return ["taskset", "-c", CPU, *cap,
            *sandbox([GNU_TIME, "-q", "-f", "%e %U %S %M", "-o", f"/out/{work}/{TIME_FILE}", *argv],
                     work=work)]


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


def run_measured(argv):
    """One sandboxed process under taskset and /usr/bin/time."""
    work = _fresh_work()
    tfile = work / TIME_FILE
    cmd = timed_argv(argv, f"work/{work.name}")
    start = time.perf_counter()
    timed_out = False
    try:
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=TIMEOUT)
        out, err, code = proc.stdout, proc.stderr, proc.returncode
    except subprocess.TimeoutExpired as e:
        out, err, code, timed_out = e.stdout or b"", e.stderr or b"", None, True
    wall = time.perf_counter() - start
    figures = _gnu_time(tfile)
    disk = _tree_bytes(work)
    _rm_tree(work)
    res = {"wall_outer": wall, "exit": code, "timed_out": timed_out, "disk": disk,
           "stdout": out.decode("utf-8", "replace"), "stderr": err.decode("utf-8", "replace")}
    res.update(figures or {"wall": wall, "cpu": None, "rss": None})
    return res


def _error(r):
    if r["timed_out"]:
        return f"timeout after {TIMEOUT}s"
    tail = (r["stderr"].strip() or r["stdout"].strip()).splitlines()
    key = []
    for i, l in enumerate(tail):
        if "panicked" in l:
            key += tail[i:i + 2]  # the panic message is on the next line
        elif "allocat" in l or l.startswith("Error"):
            key.append(l)
    if key:
        return " | ".join(key)[:300] + (f" (exit {r['exit']})" if r["exit"] else "")
    return (tail[-1] if tail else f"exit {r['exit']}")[:300]


def _median_runs(runs, **extra):
    ok = [r for r in runs if r["exit"] == 0]
    pick = ok or runs

    def med(k):
        vals = [r[k] for r in pick if r.get(k) is not None]
        return statistics.median(vals) if vals else None

    out = {"wall": med("wall"), "cpu": med("cpu"), "rss": med("rss"),
           "samples": [{k: r.get(k) for k in ("wall", "cpu", "rss", "exit")} for r in runs]}
    out.update(extra)
    return out


def _cli(binary, cmd, *args):
    """One `reghidra-cli <cmd> --binary /corpus/<binary> --json <args>` process;
    returns (run, parsed JSON or None)."""
    r = run_measured([CLI, cmd, "--binary", corpus_path(binary), "--json", *args])
    doc = None
    if r["exit"] == 0:
        try:
            doc = json.loads(r["stdout"])
        except ValueError:
            pass
    return r, doc


def _cost(runs, **extra):
    _last_cost.clear()
    _last_cost.update(wall=sum(r["wall"] for r in runs),
                      cpu=sum(r["cpu"] or 0.0 for r in runs),
                      rss=max((r["rss"] or 0) for r in runs), processes=len(runs), **extra)
    bad = [r for r in runs if r["exit"] != 0]
    if bad:
        _last_cost["error"] = _error(bad[-1])


def _hex(v):
    return hex(v) if isinstance(v, int) else hex(int(str(v), 16))


def _int(v):
    return v if isinstance(v, int) else int(str(v), 16)


def _functions(binary):
    """(run, rows) from `functions --limit 0 --json`; rows are reghidra's FunctionJson
    (address, name, display_name, size, instructions, blocks, xrefs_to, source,
    matched_signature_db)."""
    r, doc = _cli(binary, "functions", "--limit", "0")
    return r, (doc if isinstance(doc, list) else None)


def _containing(funcs, addr):
    """reghidra's Analysis::function_containing: first function (in its list order)
    with entry <= addr < entry + size."""
    for f in funcs:
        if f["address"] <= addr < f["address"] + f["size"]:
            return f
    return None


# ------------------------------------------------------------------ interface

def supports(binary):
    """`info --json` (one full analysis). `partial` when functions are found but the
    architecture has no IR lifter (no pseudocode)."""
    r, info = _cli(binary, "info")
    if r["exit"] != 0 or not isinstance(info, dict):
        detail = _error(r)
        low = detail.lower()
        return {"status": "unsupported" if "unsupported" in low or "unknown" in low else "failed",
                "detail": detail}
    arch = str(info.get("architecture", "")).lower()
    n = info.get("functions") or 0
    pseudo = arch in PSEUDOCODE_ARCHES
    status = "supported" if n and pseudo else ("partial" if n else "failed")
    if status == "supported" and n < MIN_FUNCTIONS:
        # Measured on the stripped Go binaries (elf-a64-gofmt, macho-arm64-gofmt): no
        # symbols, no .gopclntab parsing, so discovery stops at the entry point
        # (1 function, 53 instructions). That is not whole-binary analysis.
        status = "partial"
    return {"status": status, "arch": arch, "format": info.get("format"), "functions": n,
            "pseudocode": pseudo,
            "detail": f"{info.get('format')} {arch} functions={n} pseudocode={pseudo} "
                      f"xrefs={info.get('xrefs')} cfgs={info.get('cfgs')}"}


def analyse(binary):
    """`reghidra-cli info --binary FILE --json`: load plus the whole analysis pipeline
    (the same work every other subcommand repeats), then counts. Nothing persisted."""
    runs, info = [], None
    for _ in range(REPEAT):
        r, doc = _cli(binary, "info")
        runs.append(r)
        if isinstance(doc, dict) and info is None:
            info = doc
    if info is None:
        return _median_runs(runs, functions=None, disk=None, status="failed", error=_error(runs[-1]))
    return _median_runs(runs, functions=info.get("functions"), disk=max(r["disk"] for r in runs),
                        status="complete" if (info.get("functions") or 0) >= MIN_FUNCTIONS
                        else "partial", persisted=False,
                        format=info.get("format"), arch=info.get("architecture"),
                        instructions=info.get("instructions"), xrefs=info.get("xrefs"),
                        cfgs=info.get("cfgs"), strings=info.get("strings"),
                        flirt_dbs=info.get("bundled_dbs_loaded"),
                        type_archives=info.get("type_archives_loaded"))


def _decompile_text(r):
    if r["exit"] != 0:
        return None
    text = r["stdout"].strip("\n")
    return text or None


def first_answer(binary, addr):
    """One `reghidra-cli decompile --binary FILE ADDR` process (text output): whole
    analysis, then the pseudocode of the function whose entry is ADDR. A non-entry
    address fails (`no decompile output`)."""
    runs = [run_measured([CLI, "decompile", "--binary", corpus_path(binary), _hex(addr)])
            for _ in range(REPEAT)]
    text = next((_decompile_text(r) for r in runs if r["exit"] == 0), None)
    out = _median_runs(runs, text=text, processes=1)
    if not text:
        out["error"] = _error(runs[-1])
    return out


def warm_read(binary, addr):
    """reghidra keeps no analysis on disk (session files hold annotations only), so a
    fresh process re-analyses: identical to first_answer, reported persisted=False."""
    out = first_answer(binary, addr)
    out["persisted"] = False
    out["warm_cache_used"] = False
    return out


def list_functions(binary):
    """Every function from `functions --limit 0 --json` (raw `name`; FLIRT, symbol,
    call-target, prologue and auto-named entries all included)."""
    r, funcs = _functions(binary)
    if funcs is None:
        raise RuntimeError(f"functions failed: {_error(r)}")
    return sorted(((_hex(f["address"]), f["name"]) for f in funcs), key=lambda row: int(row[0], 16))


def decompile(binary, addr):
    """Pseudocode from one `decompile` process (each one re-analyses the binary; there
    is no server or whole-binary decompile command)."""
    r = run_measured([CLI, "decompile", "--binary", corpus_path(binary), _hex(addr)])
    return _decompile_text(r)


# ------------------------------------------------------------------ agent tasks
# Fresh peer processes per task (cold, like the Borer gate's cli_cold rows).

def find_by_name(binary, name):
    """One `find NAME --limit 0 --json` (case-insensitive substring); the answer is the
    entries whose name or display_name equals NAME, or NAME with a leading underscore
    removed or added (Mach-O). Substring-only hits are not counted as answers."""
    r, hits = _cli(binary, "find", name, "--limit", "0")
    _cost([r])
    if not isinstance(hits, list):
        return None, 1
    alts = {name, name[1:] if name.startswith("_") else "_" + name}
    exact = sorted({_hex(h["address"]) for h in hits
                    if h.get("name") in alts or h.get("display_name") in alts}, key=_int)
    _last_cost["substring_hits"] = len(hits)
    return (exact or None), 1


def find_by_address(binary, addr):
    """One `functions --limit 0 --json`; the agent applies entry <= addr < entry+size."""
    r, funcs = _functions(binary)
    _cost([r])
    if funcs is None:
        return None, 1
    f = _containing(funcs, _int(addr))
    return ({"address": _hex(f["address"]), "name": f["name"]} if f else None), 1


def xrefs_to(binary, addr):
    """One `xrefs --to ADDR --json`: every reference kind (Call, Jump, ConditionalJump,
    DataRead, DataWrite, AddressOf...)."""
    r, rows = _cli(binary, "xrefs", "--to", _hex(addr))
    _cost([r])
    if not isinstance(rows, list):
        return None, 1
    kinds = {}
    for x in rows:
        kinds[x["kind"]] = kinds.get(x["kind"], 0) + 1
    _last_cost["by_kind"] = kinds
    return (sorted({_hex(x["from"]) for x in rows}, key=_int) or None), 1


def callers(binary, addr):
    """`xrefs --to ADDR --json` (rows of kind Call carry only the caller's *name*), then
    one `functions --limit 0 --json` to turn each call site into its containing
    function's entry address. Two processes."""
    r, rows = _cli(binary, "xrefs", "--to", _hex(addr))
    runs = [r]
    if not isinstance(rows, list):
        _cost(runs)
        return None, 1
    sites = [x["from"] for x in rows if x["kind"] == "Call"]
    if not sites:
        _cost(runs, call_sites=0)
        return None, 1
    r2, funcs = _functions(binary)
    runs.append(r2)
    if funcs is None:
        _cost(runs)
        return None, 2
    found, orphans = set(), 0
    for s in sites:
        f = _containing(funcs, s)
        if f:
            found.add(f["address"])
        else:
            orphans += 1
    _cost(runs, call_sites=len(sites), call_sites_without_function=orphans)
    return ([_hex(a) for a in sorted(found)] or None), 2


def find_by_string(binary, text):
    """`strings -p TEXT --limit 0 --json` (case-insensitive; the adapter keeps
    case-sensitive matches with xrefs_to > 0), one `xrefs --to <string>` per such string,
    then one `functions --limit 0 --json` to map reference sites to function entries.
    Calls: 1 + matching referenced strings + 1 (the last only when there are sites)."""
    r, rows = _cli(binary, "strings", "-p", text, "--limit", "0")
    runs = [r]
    if not isinstance(rows, list):
        _cost(runs)
        return None, 1
    strings = [s for s in rows if text in (s.get("value") or "") and s.get("xrefs_to")]
    sites = []
    for st in strings:
        r2, xr = _cli(binary, "xrefs", "--to", _hex(st["address"]))
        runs.append(r2)
        sites += [x["from"] for x in (xr or [])]
    found = set()
    if sites:
        r3, funcs = _functions(binary)
        runs.append(r3)
        for s in sites:
            f = _containing(funcs or [], s)
            if f:
                found.add(f["address"])
    _cost(runs, strings_matched=len(strings), ref_sites=len(sites))
    return ([_hex(a) for a in sorted(found)] or None), len(runs)
