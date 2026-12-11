"""Adapter for RESX (https://github.com/Ryftenius/RESX), the `resx` CLI.

Interface: see README.md in this directory. Standard library only; run inside WSL/Linux
as root (the peer directories are under /root).

What RESX offers headlessly (commit ef7aae8, `resx version` = 2.5.0):
- One Rust binary, `resx <command> <image> ...`, built with `cargo build --release
  --offline` (RUSTUP_TOOLCHAIN=1.98.1, CC/linker = gcc because /etc/alternatives is not in
  the sandbox). It is a Windows PE tool built on iced-x86: ELF and Mach-O fail with
  "Not a PE file", and only x86/x64 PE code is decoded. Of the 8-binary corpus it
  covers the 3 PE x64 files.
- No MCP server, no analysis cache and no database: every process parses and analyses
  the image again. On Linux, PDB, YARA, SDK header and registry features are compiled
  out or return errors, so every call passes `--no-pdb`. The only persistent state is
  optional JSON settings under LOCALAPPDATA, which is unset here; nothing is written.
- No whole-binary function listing command. The listing is the `function_discovery`
  section of `reconstruct-cfg --json` (exports, .pdata ranges, startup routines, direct
  CALL/JMP targets, .rdata code pointers and a 256-hit prologue scan). Its call-target
  sweep is capped by `--max-total` (resx's default keeps 256), so analyse() passes
  `--max-total 100000000`. Direct JMP targets inside functions are counted too, so the
  total overstates real functions. Chained-unwind .pdata fragments are listed as
  functions of their own (flag `chained-unwind`; 1672 in ntdll).
  `functions_unwind_or_export` counts the higher-confidence part (.pdata, export,
  startup and PDB).
- Pseudocode: `dump <image> --at va:ADDR --recomp --c-out FILE`. This is a C-like listing
  that translates one statement per instruction (registers, labels and gotos, with a
  static-ABI signature). It is not structured decompilation, so it is flagged
  `approximate: True`. The function body is the .pdata extent when there is one;
  otherwise it is cut at `--max-insns` (default 500). `dump --at` given an address
  inside a .pdata function snaps to that function's start.
- `xrefs <image> --at va:ADDR --json`: a linear sweep of executable sections. Rows look
  like "CALL <owner> [site 0xRVA] -> <target> [target 0xRVA]" with kinds CALL, JMP,
  ADDRESS (lea/mov of the address), and so on. <owner> is not the containing function:
  it is "sub_<site>" or the nearest export. The adapter maps each site to its containing
  function using the `function_discovery` list in the same JSON document, so callers()
  still takes one process.
- `callers` resolves only exported, PDB or imported names, and searches other images in
  the Windows priority set. For internal functions it fails, so callers() uses `xrefs`.
- `strings --match TEXT --json` gives each literal's RVA. find_by_string then needs one
  `xrefs --at rva:R` per matching literal, plus one `reconstruct-cfg` for function
  extents (a data-target xrefs document has none): 1 + N + 1 processes.
- `eat --json` is the export table (find_by_name: exports only, because no PDB loads on
  Linux).

Every peer process runs inside the offline bubblewrap sandbox below. Timed processes run
under taskset, with /usr/bin/time INSIDE bwrap (outside it, the PID namespace hides the
tool's rusage; see README.md).
"""
import json
import os
import re
import shutil
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

NAME = "resx"
VERSION = "ef7aae84cdd9c40ef19dcd2d99e552b323635156"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
PEER = PEER_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "1")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
SWEEP_BUDGET = float(os.environ.get("SWEEP_BUDGET_S", "900"))
MAX_TOTAL = os.environ.get("RESX_MAX_TOTAL", "100000000")
GNU_TIME = "/usr/bin/time"

CLI = "/tool/resx"
COMMON = ["--no-pdb", "--no-color"]
TIME_FILE = ".gnu-time"
HIGH_SOURCES = {".pdata", "export", "pdb", "startup"}

_last_cost = {}


def last_cost():
    return dict(_last_cost)


# ------------------------------------------------------------------ sandbox

def sandbox(argv, work="/tmp"):
    """Offline bwrap: no network, read-only /usr, corpus at /corpus, PEER/bin at /tool,
    only PEER/out writable (at /out). HOME and cwd are `work`, and LOCALAPPDATA is unset,
    so any settings file resx writes would stay in the per-call dir."""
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
        "--clearenv",
        "--setenv", "HOME", work,
        "--setenv", "PATH", "/usr/bin",
        "--setenv", "LC_ALL", "C",
        "--unshare-all", "--die-with-parent", "--new-session",
        "--chdir", work,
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
            if n == TIME_FILE:
                continue
            try:
                total += os.lstat(os.path.join(base, n)).st_size
            except OSError:
                pass
    return total


def _gnu_time(tfile):
    try:
        lines = Path(tfile).read_text().strip().splitlines()
    except OSError:
        lines = []
    nums = lines[-1].split() if lines else []
    if len(nums) == 4 and all(n.replace(".", "", 1).isdigit() for n in nums):
        e, u, s, m = nums
        return {"wall": float(e), "cpu": float(u) + float(s), "rss": int(m)}
    return None


def run_measured(argv, timeout=None, read=()):
    """One sandboxed process: `taskset -c CPU bwrap ... /usr/bin/time -o ... <argv>`.
    cwd/HOME is a fresh dir under PEER/out/work. Files named in `read` (relative to it)
    are returned in `files` before the dir is removed. `disk` is the bytes resx left in
    the dir, which is nonzero only if it persisted something."""
    work = _fresh_work()
    inner = "/out/work/" + work.name
    cmd = ["taskset", "-c", CPU,
           *sandbox([GNU_TIME, "-q", "-f", "%e %U %S %M", "-o", f"{inner}/{TIME_FILE}", *argv],
                    work=inner)]
    start = time.perf_counter()
    timed_out = False
    try:
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=timeout or TIMEOUT)
        out, err, code = proc.stdout, proc.stderr, proc.returncode
    except subprocess.TimeoutExpired as e:
        out, err, code, timed_out = e.stdout or b"", e.stderr or b"", None, True
    wall = time.perf_counter() - start
    figures = _gnu_time(work / TIME_FILE)
    res = {"wall_outer": wall, "exit": code, "timed_out": timed_out,
           "stdout": out.decode("utf-8", "replace"), "stderr": err.decode("utf-8", "replace"),
           "files": {}}
    res.update(figures or {"wall": wall, "cpu": None, "rss": None})
    for name in read:
        try:
            res["files"][name] = (work / name).read_text("utf-8", "replace")
        except OSError:
            res["files"][name] = None
    leftover = [n for n in os.listdir(work) if n != TIME_FILE and n not in read]
    res["disk"] = sum(_tree_bytes(work / n) if (work / n).is_dir()
                      else os.lstat(work / n).st_size for n in leftover)
    res["leftover"] = leftover
    shutil.rmtree(work, ignore_errors=True)
    return res


def _resx(*args, **kw):
    return run_measured([CLI, *args], **kw)


def _error(r):
    if r["timed_out"]:
        return "timeout"
    lines = [ln for ln in (r["stderr"] + "\n" + r["stdout"]).splitlines() if ln.strip()]
    errs = [ln for ln in lines if ln.lower().startswith("error")]
    return ((errs or lines or [f"exit {r['exit']}"])[-1]).strip()[:300]


def _med(vals):
    vals = [v for v in vals if v is not None]
    return statistics.median(vals) if vals else None


def _median_runs(runs, **extra):
    ok = [r for r in runs if r["exit"] == 0]
    pick = ok or runs
    out = {"wall": _med(r["wall"] for r in pick), "cpu": _med(r["cpu"] for r in pick),
           "rss": _med(r["rss"] for r in pick),
           "samples": [{k: r.get(k) for k in ("wall", "cpu", "rss", "exit", "timed_out")}
                       for r in runs]}
    out.update(extra)
    return out


def _cost(runs, **extra):
    _last_cost.clear()
    _last_cost.update(wall=sum(r["wall"] for r in runs),
                      cpu=sum(r["cpu"] or 0.0 for r in runs),
                      rss=max((r["rss"] or 0) for r in runs), processes=len(runs), **extra)
    bad = [r for r in runs if r["exit"] != 0]
    if bad:
        _last_cost["error"] = _error(bad[-1])


def _json(r, key):
    if r["exit"] != 0:
        return None
    try:
        doc = json.loads(r["stdout"])
    except ValueError:
        return None
    return doc.get(key) if isinstance(doc, dict) else None


def _int(v):
    if v is None or v == "":
        return None
    return v if isinstance(v, int) else int(str(v), 16)


def _hex(v):
    return hex(_int(v))


def _by_addr(addrs):
    return sorted(set(addrs), key=lambda a: int(a, 16))


# ------------------------------------------------------------------ discovery helpers

def _functions_of(discovery):
    """[(start_va, end_va or None, name, source, flags)] from a function_discovery dict."""
    rows = []
    for f in (discovery or {}).get("functions", []):
        start = _int(f.get("va"))
        if start is None:
            continue
        size = _int(f.get("size"))
        rows.append((start, start + size if size else None, f.get("name"), f.get("source"),
                     f.get("flags") or []))
    return rows


def _containing(rows, va):
    """The function that holds `va`. First choice: the innermost sized entry (.pdata or
    PDB extent) with start <= va < end. Fallback: the nearest start at or below va
    (`approximate`)."""
    sized = [r for r in rows if r[1] is not None and r[0] <= va < r[1]]
    if sized:
        best = max(sized, key=lambda r: r[0])
        return best, False
    below = [r for r in rows if r[0] <= va]
    if below:
        return max(below, key=lambda r: r[0]), True
    return None, True


def state_file(binary):
    """Host path of the discovery listing analyse() keeps for list_functions(). This is
    the adapter's own copy: resx itself persists nothing."""
    return PEER / "out" / "state" / (Path(binary).name + ".functions.json")


# ------------------------------------------------------------------ interface

def supports(binary):
    """`resx peinfo <file> --json`. A PE x86/x64 image is `supported`. A non-PE file
    ("Not a PE file") or another PE machine is `unsupported`."""
    r = _resx("peinfo", corpus_path(binary), "--json", *COMMON)
    doc = _json(r, "peinfo")
    if doc is None:
        detail = _error(r)
        st = "unsupported" if "not a pe" in detail.lower() else "failed"
        return {"status": st, "detail": detail}
    arch = doc.get("arch")
    if arch not in ("x64", "x86"):
        return {"status": "unsupported", "arch": arch,
                "detail": f"PE {arch}: resx decodes only x86/x64"}
    return {"status": "supported", "arch": arch,
            "detail": f"PE {arch} {doc.get('image_kind')}; pseudocode is a per-instruction "
                      "C-like listing (approximate)"}


def _discovery_run(binary):
    return _resx("reconstruct-cfg", corpus_path(binary), "--json", "--max-total", MAX_TOTAL,
                 *COMMON)


def analyse(binary):
    """Whole-binary analysis: `resx reconstruct-cfg <file> --json --max-total N`, which
    runs function discovery and the reachable startup-flow trace, REPEAT times (medians).
    resx has no whole-binary decompilation and persists nothing (`disk` 0,
    `persisted: False`), so the status is `partial`. The last run's discovery list is
    saved by the adapter (state_file) for list_functions()."""
    runs = [_discovery_run(binary) for _ in range(REPEAT)]
    last = runs[-1]
    rc = _json(last, "reconstruct_cfg")
    if rc is None:
        out = _median_runs(runs, functions=None, disk=0, status="failed", persisted=False,
                           error=_error(last))
        return out
    disc = rc.get("function_discovery") or {}
    funcs = disc.get("functions", [])
    path = state_file(binary)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(disc))
    by_source = {}
    for f in funcs:
        by_source[f.get("source")] = by_source.get(f.get("source"), 0) + 1
    return _median_runs(
        runs, functions=len(funcs),
        functions_unwind_or_export=sum(1 for f in funcs if f.get("source") in HIGH_SOURCES),
        by_source=by_source, discovery_stats=disc.get("stats"),
        flow_stats=rc.get("stats"), disk=max(r["disk"] for r in runs),
        status="partial", persisted=False, whole_binary_pseudocode=False,
        mode=f"reconstruct-cfg --json --max-total {MAX_TOTAL} --no-pdb",
        note="discovery + reachable-flow trace only; no whole-binary decompilation; "
             "nothing persisted by resx")


def _recomp(binary, addr):
    return _resx("dump", corpus_path(binary), "--at", "va:" + _hex(addr), "--recomp",
                 "--nodis", "--quiet", "--c-out", "f.c", *COMMON, read=("f.c",))


def _recomp_text(r):
    if r["exit"] != 0:
        return None
    text = (r["files"].get("f.c") or "").strip("\n")
    return text or None


def first_answer(binary, addr):
    """One `resx dump <file> --at va:ADDR --recomp --nodis --c-out f.c` process (there is
    no cache, so every process starts empty): parse, function bounds, then the C-like
    listing. `text` is the --c-out file. `function_start` is the start that dump picked
    (an address inside a .pdata range snaps to the range's start)."""
    runs = [_recomp(binary, addr) for _ in range(REPEAT)]
    text = next((_recomp_text(r) for r in runs if r["exit"] == 0), None)
    m = re.search(r"\[RVA 0x[0-9A-Fa-f]+, VA (0x[0-9A-Fa-f]+)\]", runs[-1]["stdout"])
    out = _median_runs(runs, text=text, processes=1, approximate=True,
                       function_start=_hex(m.group(1)) if m else None,
                       disk=max(r["disk"] for r in runs))
    if not text:
        out["error"] = _error(runs[-1])
    return out


def warm_read(binary, addr):
    """resx persists no analysis, so a "warm" read is another fresh process doing the
    same work as first_answer (`persisted: False`, `warm_cache_used: False`). There is no
    server, so there is no `live` figure."""
    out = first_answer(binary, addr)
    out.update(persisted=False, warm_cache_used=False, live=None)
    return out


def _discovery(binary):
    path = state_file(binary)
    if path.is_file():
        return json.loads(path.read_text())
    r = _discovery_run(binary)
    rc = _json(r, "reconstruct_cfg")
    if rc is None:
        raise RuntimeError(f"reconstruct-cfg failed: {_error(r)}")
    disc = rc.get("function_discovery") or {}
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(disc))
    return disc


def list_functions(binary):
    """Every entry of reconstruct-cfg's function_discovery (from analyse()'s saved copy,
    or one fresh run). Names are export/PDB names or resx's `sub_<RVA>`."""
    rows = _functions_of(_discovery(binary))
    return sorted(((hex(s), n) for s, _e, n, _src, _fl in rows), key=lambda x: int(x[0], 16))


def decompile(binary, addr):
    """The C-like --recomp listing from one fresh process (approximate; see docstring)."""
    return _recomp_text(_recomp(binary, addr))


def sweep(binary, budget=None, sources=HIGH_SOURCES):
    """Optional, and not part of analyse(): what an agent would need to produce durable
    whole-binary pseudocode with resx. That is one `dump --recomp` process per
    discovered function (by default only .pdata/export/startup/PDB entries), run one
    after another until `budget` seconds (SWEEP_BUDGET_S) are used up. The C files are
    kept under PEER/out/sweep/<binary>/ and their bytes are reported as `disk`."""
    budget = SWEEP_BUDGET if budget is None else budget
    rows = [r for r in _functions_of(_discovery(binary)) if r[3] in sources]
    dest = PEER / "out" / "sweep" / Path(binary).name
    shutil.rmtree(dest, ignore_errors=True)
    dest.mkdir(parents=True, exist_ok=True)
    wall = cpu = 0.0
    rss = 0
    ok = failed = 0
    for start, _e, _n, _s, _f in sorted(rows):
        if wall >= budget:
            break
        r = _recomp(binary, start)
        wall += r["wall"] or 0.0
        cpu += r["cpu"] or 0.0
        rss = max(rss, r["rss"] or 0)
        text = _recomp_text(r)
        if text:
            ok += 1
            (dest / f"{start:x}.c").write_text(text)
        else:
            failed += 1
    done = ok + failed
    return {"wall": wall, "cpu": cpu, "rss": rss, "functions": ok, "failed": failed,
            "targets": len(rows), "attempted": done, "disk": _tree_bytes(dest),
            "status": "complete" if done == len(rows) else "partial", "approximate": True,
            "processes": done, "budget_s": budget}


# ------------------------------------------------------------------ agent tasks
# Each process is cold: resx keeps no cache.

def find_by_name(binary, name):
    """One `resx eat <file> --json`, filtered for an exact export name. On Linux no PDB
    loads, so only exported names can be found."""
    r = _resx("eat", corpus_path(binary), "--json", *COMMON)
    _cost([r])
    rows = _json(r, "exports")
    if rows is None:
        return None, 1
    base = _image_base(binary)
    hits = [x for x in rows if x.get("name") == name and not x.get("forward_to")]
    if not hits or base is None:
        return None, 1
    return _by_addr(hex(base + _int(x["rva"])) for x in hits), 1


_bases = {}


def _image_base(binary):
    """ImageBase from `peinfo --json`, cached by the adapter. It is not counted as an
    agent call, because resx prints VAs next to RVAs in every dump."""
    if binary not in _bases:
        doc = _json(_resx("peinfo", corpus_path(binary), "--json", *COMMON), "peinfo")
        _bases[binary] = _int(doc.get("image_base")) if doc else None
    return _bases[binary]


def find_by_address(binary, addr):
    """One `resx dump <file> --at va:ADDR --nodis --json`. dump snaps an address inside a
    .pdata range to that range's start. For an address outside every range it treats the
    address itself as a start (`approximate`)."""
    r = _resx("dump", corpus_path(binary), "--at", "va:" + _hex(addr), "--nodis", "--json",
              *COMMON)
    _cost([r])
    doc = _json(r, "dump")
    if doc is None or not doc.get("va"):
        return None, 1
    start = _int(doc["va"])
    rows = _functions_of(doc.get("function_discovery"))
    hit, approx = _containing(rows, _int(addr))
    exact = hit is not None and hit[0] == start and not approx
    return {"address": hex(start), "name": doc.get("function"),
            "approximate": not exact}, 1


_XREF = re.compile(r"^(\S+)\s+(.*?)\s+\[site (0x[0-9A-Fa-f]+)\]\s+->")


def _xrefs_doc(binary, target):
    r = _resx("xrefs", corpus_path(binary), "--at", target, "--nodis", "--json", *COMMON)
    return r, _json(r, "dump")


def _parse_xrefs(doc, base):
    """[(kind, site_va)] from dump.xrefs rows (sites are RVAs)."""
    out = []
    for row in (doc or {}).get("xrefs") or []:
        m = _XREF.match(row.strip())
        if m:
            out.append((m.group(1).upper(), base + int(m.group(3), 16)))
    return out


def _doc_base(doc, binary):
    """ImageBase: `image_base` of a code-target dump; VA - RVA of a data-target dump
    (that one has neither image_base nor function_discovery)."""
    doc = doc or {}
    b = _int(doc.get("image_base"))
    if b is None and doc.get("va") and doc.get("rva"):
        b = _int(doc["va"]) - _int(doc["rva"])
    return b if b is not None else _image_base(binary)


def xrefs_to(binary, addr):
    """One `resx xrefs <file> --at va:ADDR --json`: every reference site (CALL, JMP,
    ADDRESS, ...) found by a linear sweep of executable sections. Returns the source
    VAs; the per-kind counts are in last_cost()."""
    r, doc = _xrefs_doc(binary, "va:" + _hex(addr))
    _cost([r])
    if doc is None:
        return None, 1
    rows = _parse_xrefs(doc, _doc_base(doc, binary))
    kinds = {}
    for k, _ in rows:
        kinds[k] = kinds.get(k, 0) + 1
    _last_cost["by_kind"] = kinds
    return _by_addr(hex(s) for _, s in rows), 1


def callers(binary, addr):
    """The same single `xrefs` process. CALL sites are mapped to their containing
    function using the function_discovery in the same JSON document. resx's own
    `callers` command accepts only export, PDB or import names."""
    r, doc = _xrefs_doc(binary, "va:" + _hex(addr))
    _cost([r])
    if doc is None:
        return None, 1
    fn_rows = _functions_of(doc.get("function_discovery"))
    found, approx, chained = set(), 0, 0
    calls = [s for k, s in _parse_xrefs(doc, _doc_base(doc, binary)) if k == "CALL"]
    for site in calls:
        hit, ap = _containing(fn_rows, site)
        if hit:
            found.add(hex(hit[0]))
            approx += ap
            chained += "chained-unwind" in hit[4]
    # resx lists chained-unwind .pdata fragments as functions of their own and does not
    # print their parent, so such a site maps to the fragment start.
    _last_cost.update(call_sites=len(calls), sites_mapped_by_nearest_start=approx,
                      sites_in_chained_fragments=chained)
    return (_by_addr(found) or None), 1


def find_by_string(binary, text):
    """`resx strings <file> --match TEXT --json` (1 process), then one `xrefs --at rva:R`
    per literal whose value contains `text` (N processes). A data-target xrefs document
    has no function list, so when there are sites, one `reconstruct-cfg --json` at
    resx's default budget (1 process; .pdata and exports are complete there) supplies
    the function extents that map sites to their containing functions:
    1 + N (+1) processes."""
    r = _resx("strings", corpus_path(binary), "--match", text, "--json", *COMMON)
    runs = [r]
    doc = _json(r, "strings")
    if doc is None:
        _cost(runs)
        return None, 1
    lits = [s for s in doc.get("strings", []) if s.get("rva") and text in (s.get("value") or "")]
    sites = set()
    for s in lits:
        xr, xdoc = _xrefs_doc(binary, "rva:" + _hex(s["rva"]))
        runs.append(xr)
        if xdoc is not None:
            sites.update(site for _k, site in _parse_xrefs(xdoc, _doc_base(xdoc, binary)))
    found, approx = set(), 0
    if sites:
        lr = _resx("reconstruct-cfg", corpus_path(binary), "--json", *COMMON)
        runs.append(lr)
        rc = _json(lr, "reconstruct_cfg") or {}
        fn_rows = _functions_of(rc.get("function_discovery"))
        for site in sites:
            hit, ap = _containing(fn_rows, site)
            if hit:
                found.add(hex(hit[0]))
                approx += ap
    _cost(runs, strings_matched=len(lits), sites=len(sites),
          sites_mapped_by_nearest_start=approx, strings_truncated=doc.get("truncated"))
    return (_by_addr(found) or None), len(runs)
