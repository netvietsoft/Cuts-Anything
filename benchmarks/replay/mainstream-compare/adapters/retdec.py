"""Adapter for RetDec (https://github.com/avast/retdec), `retdec-decompiler` and
`retdec-fileinfo` from the official v5.0 Linux release.

Interface: benchmarks/replay/peer-compare/adapters/README.md (same functions, same return
shapes). Standard library only; run inside WSL/Linux as root.

Install (reproducible with ../install/retdec.sh):
- Source: https://github.com/avast/retdec/releases/download/v5.0/RetDec-v5.0-Linux-Release.tar.xz
  (the `latest` release, published 2022-12-08; tag v5.0 = commit 53e55b4b26e9b843787f0e06d867441e32b1604e).
  189,259,788 bytes, SHA-256 e5a7dd82987ff52b8c714892277d0b1d0190ab778c03036d01eb69c7658ab1a5.
  The project publishes no checksums or signatures for its release assets, so the size was
  checked against the GitHub API asset record and the SHA-256 is recorded, not verified.
- Fetched in a bubblewrap sandbox with network, unpacked in an offline sandbox into
  /root/cuts-bench/mainstream/retdec/bin (prefix with bin/, share/retdec/support, ...).
  Prebuilt; nothing compiled. All shared libraries resolve from the host /usr.

What RetDec offers headlessly (v5.0):
- `retdec-decompiler FILE -o OUT.c` is a whole-program pipeline: loader, decoder (capstone
  -> LLVM IR) over the whole image, function detection, LLVM optimisation passes, then the
  llvmir2hll back end that writes OUT.c, plus OUT.dsm (annotated disassembly of the whole
  image with `; function: NAME at A -- B` headers), OUT.config.json (every function with
  start/end, type, names; globals; detected tools) and OUT.ll / OUT.bc.
- `--select-ranges A-B` keeps the whole-image decode and function detection but optimises and
  emits only the functions overlapping the range. `--select-decode-only` also restricts the
  decoder to the range ("Faster decompilation, but worse results" in --help); it needs the
  function extent, because a range that holds no whole instruction fails with
  "No instructions were decoded".
- `retdec-fileinfo --json [--verbose] [--strings]`: format metadata, section table, strings.
- No MCP, server, query or xref interface, and no reusable analysis store: the outputs are
  plain files. `mcp_argv` is therefore absent.

How the interface maps onto that:
- analyse: one whole-binary `retdec-decompiler -s -o /out/state/<bin>/<bin>.c /corpus/<bin>`
  per repetition (RetDec's default pipeline, default options), budget RETDEC_ANALYSE_BUDGET_S
  (default 3600 s, enforced with coreutils `timeout` inside GNU time so CPU is still
  reported; a budget stop is `failed` with error "timeout"). The last run's outputs stay as
  the persisted state. `functions` counts config.json functions that are code in the image
  (`decompilerDefined` + `staticallyLinked`); imports (`dynamicallyLinked`) are reported as
  `imports`. `decompiled` counts the `// Address range:` function bodies in the C output.
  The default pipeline does not emit functions it matched as statically linked library
  code (`library_functions_not_emitted`, 14 on notepad), so `complete` means every
  `decompilerDefined` function has a body.
- first_answer: fresh `retdec-decompiler -s --select-ranges A-(A+1)` processes (whole-image
  decode, one function optimised/emitted; the agent needs only the address). RetDec
  removes functions it matched as statically linked library code before the back end
  (--backend-keep-library-funcs does not restore them; measured on notepad 0x1400041f0),
  so an empty result is retried once with --disable-static-code-detection and both
  processes are counted (`processes` 2, `retried_with_static_detection_off`). When the
  function's extent is known from a persisted run, `fast` adds the median of
  `--select-ranges START-END --select-decode-only` processes (RETDEC_FAST=0 disables it).
- warm_read: a process of RetDec itself (the rule for every tool). RetDec has no reader for
  its outputs, but the persisted config.json gives the function's extent, so the warm read
  is `retdec-decompiler --select-ranges START-END --select-decode-only` (only that range is
  decoded). Without a persisted extent, or when that run emits no text, it is the fresh
  whole-image `--select-ranges` process (`warm_cache_used` False). mainstream-compare-1
  ranked a sandboxed `python3 -I` cut of the function out of the whole-binary C instead.
- Agent tasks read RetDec's own output files with one sandboxed `python3 -I` process per
  step (the measured equivalent of the agent running jq/grep over them), counted in
  `calls_needed`. Default RETDEC_TASK_MODE=warm assumes the persisted outputs of `analyse`
  exist (or, failing that, an `index` run, see below) and counts 0 setup calls.
  RETDEC_TASK_MODE=cold adds the setup an agent with only the binary needs:
  `retdec-fileinfo` (entry point / first code section) plus one `--select-ranges` index run,
  i.e. 2 extra calls and their cost.
  - The index run: `--select-ranges S-(S+1)` at the entry point, or at the start of the first
    executable section when there is none. Because decode and detection are whole-image,
    it writes the same .dsm and config.json function list as the full run, at the cost of
    the whole-image decode (5 s CPU on notepad, 47 s on ntdll). It runs under the analyse
    budget, not CALL_TIMEOUT_S.
  - find_by_name: config.json function names (raw and demangled; `_name` and `name` are
    both accepted, for Mach-O). 1 call.
  - find_by_address: config.json code functions, start <= addr < end, smallest. 1 call.
  - xrefs_to / callers: RetDec has no xref query. The read step parses the .dsm: direct
    branch/call targets that RetDec printed, x86-64 `[rip +/- disp]` operands resolved as
    next-instruction + disp, and AArch64 adr / adrp+add / adrp+ldr/str pairs within one
    function. Answers are flagged `agent_side_scan: True`. callers keeps call/bl sites
    (including `call qword ptr [rip+X]` through an import slot) and maps each site to the
    `; function:` header range that holds it. 1 call each.
  - find_by_string: `retdec-fileinfo --json --verbose --strings` (1 call: strings with file
    offsets plus the section table to map them to addresses), then one .dsm scan for
    references into each matching string (1 call). 2 calls.

Every process runs in the offline bubblewrap sandbox of the peer harness (read-only /usr,
corpus at /corpus, the install prefix read-only at /tool, only MAINSTREAM/retdec/out
writable at /out, no network), pinned with taskset, with /usr/bin/time inside bwrap.
"""
import json
import os
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

NAME = "retdec"
VERSION = "v5.0 (53e55b4b26e9b843787f0e06d867441e32b1604e), release asset SHA-256 " \
          "e5a7dd82987ff52b8c714892277d0b1d0190ab778c03036d01eb69c7658ab1a5"

MAINSTREAM_ROOT = Path(os.environ.get("MAINSTREAM_ROOT", "/root/cuts-bench/mainstream"))
PEER = MAINSTREAM_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "31")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
ANALYSE_REPEAT = int(os.environ.get("RETDEC_ANALYSE_REPEAT", str(REPEAT)))
ANALYSE_BUDGET = float(os.environ.get("RETDEC_ANALYSE_BUDGET_S",
                                      os.environ.get("SWEEP_BUDGET_S", "3600")))
TASK_MODE = os.environ.get("RETDEC_TASK_MODE", "warm")
FAST = os.environ.get("RETDEC_FAST", "1") != "0"
GNU_TIME = "/usr/bin/time"
DEC = "/tool/bin/retdec-decompiler"
FILEINFO = "/tool/bin/retdec-fileinfo"
TIME_FILE = ".gnu-time"

_last_cost = {}


def last_cost():
    return dict(_last_cost)


# ------------------------------------------------------------------ sandbox

def sandbox(argv, work=None):
    """Offline bwrap: no network, read-only /usr, corpus at /corpus, the RetDec prefix at
    /tool, only PEER/out writable (at /out). HOME and cwd are /tmp (tmpfs) or a per-call
    dir under /out."""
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


def _host(p):
    """Host path of a sandbox /out path."""
    assert p.startswith("/out/")
    return PEER / "out" / p[len("/out/"):]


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
    if not os.path.exists(path):
        return
    for base, dirs, names in os.walk(path, topdown=False):
        for n in names:
            os.unlink(os.path.join(base, n))
        for d in dirs:
            os.rmdir(os.path.join(base, d))
    os.rmdir(path)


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


def run_measured(argv, budget=None, keep=False):
    """One sandboxed process: `taskset -c CPU bwrap ... /usr/bin/time -o ... timeout B argv`.
    GNU time runs inside bwrap (README.md, Warning) and outside coreutils `timeout`, so a
    budget stop still reports the tool's CPU and RSS. Returns the run dict; `work` is the
    sandbox path of the per-call dir (removed unless keep=True)."""
    budget = budget or TIMEOUT
    work = _fresh_work()
    wname = f"work/{work.name}"
    inner = ["timeout", "--kill-after=10", str(int(budget)), *argv]
    cmd = ["taskset", "-c", CPU,
           *sandbox([GNU_TIME, "-q", "-f", "%e %U %S %M", "-o", f"/out/{wname}/{TIME_FILE}",
                     *inner], work=wname)]
    start = time.perf_counter()
    timed_out = False
    try:
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=budget + 60)
        out, err, code = proc.stdout, proc.stderr, proc.returncode
    except subprocess.TimeoutExpired as e:
        out, err, code, timed_out = e.stdout or b"", e.stderr or b"", None, True
    wall = time.perf_counter() - start
    figures = _gnu_time(work / TIME_FILE)
    if code in (124, 137):
        timed_out = True
    res = {"wall_outer": wall, "exit": code, "timed_out": timed_out,
           "stdout": out.decode("utf-8", "replace"), "stderr": err.decode("utf-8", "replace"),
           "work": "/out/" + wname, "budget": budget}
    res.update(figures or {"wall": wall, "cpu": None, "rss": None})
    res["disk"] = _tree_bytes(work)
    if not keep:
        _rm_tree(work)
    return res


def _error(r):
    if r.get("timed_out"):
        return f"timeout after {r.get('budget')}s"
    text = (r["stderr"].strip() + "\n" + r["stdout"].strip()).strip().splitlines()
    key = [l for l in text if "Error" in l or "error" in l or "[capstone2llvmir]" in l
           or "Assertion" in l or "Segmentation" in l]
    msg = " | ".join(key[-3:]) if key else (text[-1] if text else "")
    return (msg[:300] or "no output") + (f" (exit {r['exit']})" if r["exit"] else "")


def _median_runs(runs, **extra):
    ok = [r for r in runs if r["exit"] == 0]
    pick = ok or runs

    def med(k):
        vals = [r[k] for r in pick if r.get(k) is not None]
        return statistics.median(vals) if vals else None

    out = {"wall": med("wall"), "cpu": med("cpu"), "rss": med("rss"),
           "samples": [{k: r.get(k) for k in ("wall", "cpu", "rss", "exit", "timed_out")}
                       for r in runs]}
    out.update(extra)
    return out


def _cost(runs, **extra):
    _last_cost.clear()
    _last_cost.update(wall=sum(r["wall"] or 0.0 for r in runs),
                      cpu=sum(r["cpu"] or 0.0 for r in runs),
                      rss=max((r["rss"] or 0) for r in runs) if runs else 0,
                      processes=len(runs), **extra)
    bad = [r for r in runs if r["exit"] != 0]
    if bad:
        _last_cost["error"] = _error(bad[-1])


def _hex(v):
    return hex(v) if isinstance(v, int) else hex(int(str(v), 16))


def _int(v):
    return v if isinstance(v, int) else int(str(v), 16)


# ------------------------------------------------------------------ read-step scripts
# Run as `python3 -I -c SCRIPT ARGS...` inside the sandbox; print one JSON document.

_PY_COMMON = r'''
import json, re, sys
def h(v): return int(v, 16) if isinstance(v, str) else v
def funcs(cfg):
    out = []
    for f in json.load(open(cfg)).get("functions", []):
        s, e = f.get("startAddr"), f.get("endAddr")
        if s is None: continue
        out.append({"start": h(s), "end": h(e) if e else h(s) + 1, "name": f.get("name"),
                    "demangled": f.get("demangledName"), "type": f.get("fncType")})
    return out
INS = re.compile(r"^0x([0-9a-f]+):\s+((?:[0-9a-f]{2} )+)\s*\t(\S+)\s*(.*)$")
HDR = re.compile(r"^; function: (.*) at 0x([0-9a-f]+) -- 0x([0-9a-f]+)")
RIP = re.compile(r"\[rip ([+-]) 0x([0-9a-f]+)\]")
LEAD = re.compile(r"^#?(0x[0-9a-f]+)\b")
LAST = re.compile(r"#?(0x[0-9a-f]+)(?:\s*<[^>]*>)?\s*$")
ANN = re.compile(r"<([^<>+]+)>\s*$")
BR_ARM = {"b", "bl", "cbz", "cbnz", "tbz", "tbnz"}
def refs(dsm):
    """Yield (src, target, kind, fstart, annotation) from a RetDec .dsm; annotation is the
    `<name>` RetDec printed after a branch/call operand (None otherwise)."""
    cur = None; regs = {}
    for line in open(dsm, errors="replace"):
        if line.startswith("; function: "):
            m = HDR.match(line)
            if m: cur = (int(m.group(2), 16), int(m.group(3), 16)); regs = {}
            continue
        if line.startswith(";"):
            if line.startswith("; section"): cur = None
            continue
        m = INS.match(line)
        if not m: continue
        a = int(m.group(1), 16); n = len(m.group(2).split()); mn = m.group(3); ops = m.group(4)
        fs = cur[0] if cur and cur[0] <= a < cur[1] else None
        ops_nc = ops.split("<", 1)[0].strip() if "<" in ops and not ops.startswith("<") else ops
        an = ANN.search(ops); an = an.group(1) if an else None
        if mn.startswith("call") or mn.startswith("j") or mn.startswith("loop"):
            kind = "call" if mn.startswith("call") else "jump"
            t = LEAD.match(ops_nc)
            if t: yield a, int(t.group(1), 16), kind, fs, an
        if "rip" in ops:
            for sg, d in RIP.findall(ops):
                t = a + n + (int(d, 16) if sg == "+" else -int(d, 16))
                yield a, t, ("call" if mn.startswith("call") else ("jump" if mn.startswith("j") else "data")), fs, an
            continue
        if mn in BR_ARM or mn.startswith("b."):
            t = LAST.search(ops_nc)
            if t: yield a, int(t.group(1), 16), ("call" if mn == "bl" else "jump"), fs, an
            continue
        if mn in ("adr", "adrp"):
            parts = [p.strip() for p in ops_nc.split(",")]
            t = LAST.search(ops_nc)
            if t and parts:
                v = int(t.group(1), 16)
                if mn == "adr": yield a, v, "data", fs, None
                else: regs[parts[0]] = v
            continue
        if regs and (mn == "add" or mn.startswith("ldr") or mn.startswith("str") or mn.startswith("ldp") or mn.startswith("stp")):
            parts = [p.strip() for p in ops_nc.replace("[", ",").replace("]", ",").split(",") if p.strip()]
            if mn == "add" and len(parts) >= 3 and parts[1] in regs:
                im = parts[2].lstrip("#")
                if im.startswith("0x") or im.isdigit():
                    yield a, regs[parts[1]] + int(im, 0), "data", fs, None
            elif mn != "add":
                for i, p in enumerate(parts):
                    if p in regs and i + 1 < len(parts):
                        im = parts[i + 1].lstrip("#")
                        if im.startswith("0x") or im.isdigit():
                            yield a, regs[p] + int(im, 0), "data", fs, None
                        break
            if parts and parts[0] in regs and mn == "add": regs.pop(parts[0], None)
'''

_PY_FUNCS = _PY_COMMON + r'''
print(json.dumps(funcs(sys.argv[1])))
'''

_PY_NAME = _PY_COMMON + r'''
name = sys.argv[2]
alts = {name, name[1:] if name.startswith("_") else "_" + name}
hits = sorted({f["start"] for f in funcs(sys.argv[1]) if f["name"] in alts or f["demangled"] in alts})
print(json.dumps(hits))
'''

_PY_CONTAIN = _PY_COMMON + r'''
a = int(sys.argv[2], 16)
fs = [f for f in funcs(sys.argv[1]) if f["type"] != "dynamicallyLinked" and f["start"] <= a < f["end"]]
fs.sort(key=lambda f: f["end"] - f["start"])
print(json.dumps(fs[0] if fs else None))
'''

_PY_XREFS = _PY_COMMON + r'''
t = int(sys.argv[2], 16)
# A call to an import goes through a PLT entry or stub that RetDec annotates with the
# import's name (`call 0xaec0 <abort>`), so for an import address (config argument given)
# that name also identifies call sites. Rows: (src, kind, fstart, via_name).
names = set()
if len(sys.argv) > 3:
    names = {f["name"] for f in funcs(sys.argv[3])
             if f["start"] == t and f["type"] == "dynamicallyLinked" and f["name"]}
rows = [(s, k, f, x != t) for s, x, k, f, an in refs(sys.argv[1])
        if x == t or (names and k == "call" and an in names)]
print(json.dumps(rows))
'''

_PY_STRREFS = _PY_COMMON + r'''
fi = json.load(open(sys.argv[2])); text = sys.argv[3]
secs = [(h(s["offset"]), h(s.get("sizeInFile", "0")), h(s["address"]))
        for s in fi.get("sectionTable", {}).get("sections", [])
        if s.get("address") not in (None, "0", "0x0") and s.get("offset") is not None]
def va(off):
    for o, n, a in secs:
        if o <= off < o + n: return a + off - o
    return None
spans = []
for s in fi.get("strings", {}).get("strings", []):
    c = s.get("content") or ""
    if text in c:
        v = va(h(s["fileOffset"]))
        if v is not None:
            w = 2 if s.get("type") == "wide" else 1
            spans.append((v, v + (len(c.encode("utf-8")) if w == 1 else 2 * len(c)) + w))
spans.sort()
import bisect
starts = [s for s, _ in spans]
hits = []
for src, x, k, f, _an in refs(sys.argv[1]):
    i = bisect.bisect_right(starts, x) - 1
    if i >= 0 and spans[i][0] <= x < spans[i][1]:
        hits.append((src, x, f))
print(json.dumps({"strings": len(spans), "refs": hits}))
'''

_PY_CFUNC = r'''
import json, re, sys
want = int(sys.argv[2], 16)
cur = None; body = []; found = None; rngs = []
RNG = re.compile(r"^// Address range: 0x([0-9a-f]+) - 0x([0-9a-f]+)")
def close():
    global found
    if cur and found is None and (cur[0] == want or cur[0] <= want < cur[1]):
        found = {"start": cur[0], "end": cur[1], "text": "".join(body).rstrip("\n")}
for line in open(sys.argv[1], errors="replace"):
    m = RNG.match(line)
    if m or line.startswith("// --------------------- Meta-Information"):
        close(); body = []
        cur = (int(m.group(1), 16), int(m.group(2), 16)) if m else None
    if cur: body.append(line)
close()
print(json.dumps(found))
'''


def _read_step(script, *args):
    """One sandboxed `python3 -I -c SCRIPT ARGS` read of RetDec's output files.
    Returns (run, parsed JSON or None)."""
    r = run_measured(["/usr/bin/python3", "-I", "-c", script, *map(str, args)])
    doc = None
    if r["exit"] == 0:
        try:
            doc = json.loads(r["stdout"])
        except ValueError:
            pass
    return r, doc


# ------------------------------------------------------------------ state

def _state_dir(binary):
    return f"/out/state/{Path(binary).name}"


def _index_dir(binary):
    return f"/out/index/{Path(binary).name}"


def _outputs(d, binary):
    stem = f"{d}/{Path(binary).name}"
    return {"c": stem + ".c", "dsm": stem + ".dsm", "config": stem + ".config.json",
            "fileinfo": f"{d}/fileinfo.json"}


def _have(d, binary, *kinds):
    o = _outputs(d, binary)
    return all(_host(o[k]).is_file() and _host(o[k]).stat().st_size > 0 for k in kinds)


def _fileinfo(binary, dest_dir, strings=False):
    """`retdec-fileinfo --json --verbose [--strings]` written to dest_dir/fileinfo.json."""
    argv = ["sh", "-c", f'{FILEINFO} --json --verbose {"--strings " if strings else ""}'
                        f'"$1" > "$2"', "sh", corpus_path(binary), f"{dest_dir}/fileinfo.json"]
    _host(dest_dir).mkdir(parents=True, exist_ok=True)
    r = run_measured(argv)
    doc = None
    try:
        doc = json.loads(_host(f"{dest_dir}/fileinfo.json").read_text(errors="replace"))
    except (OSError, ValueError):
        pass
    return r, doc


def _seed_address(fi):
    """Entry point, else the start of the first executable / __text section."""
    ep = (fi or {}).get("entryPoint") or {}
    if ep.get("address"):
        return _int(ep["address"])
    for s in (fi or {}).get("sectionTable", {}).get("sections", []):
        desc = " ".join((s.get("flags") or {}).get("descriptors", []))
        if s.get("name") in ("__text", ".text") or "execut" in desc:
            if s.get("address"):
                return _int(s["address"])
    return None


def _decompile_argv(binary, out_c, *extra):
    return [DEC, "-s", "-o", out_c, *extra, corpus_path(binary)]


def _move_outputs(src_dir, dst_dir):
    hs, hd = _host(src_dir), _host(dst_dir)
    _rm_tree(hd)
    hd.parent.mkdir(parents=True, exist_ok=True)
    os.rename(hs, hd)


def index(binary):
    """Setup an agent needs when only the binary is given: fileinfo (seed address) plus one
    `--select-ranges S-(S+1)` run, whose whole-image decode writes the full .dsm and
    config.json. Kept under /out/index/<bin>. Returns (runs, ok, error)."""
    d = _index_dir(binary)
    tmp = d + ".tmp"
    _rm_tree(_host(tmp))
    r1, fi = _fileinfo(binary, tmp)
    runs = [r1]
    seed = _seed_address(fi)
    if seed is None:
        return runs, False, "no entry point or executable section in retdec-fileinfo output"
    r2 = run_measured(_decompile_argv(binary, f"{tmp}/{Path(binary).name}.c",
                                      "--select-ranges", f"{_hex(seed)}-{_hex(seed + 1)}"),
                      budget=ANALYSE_BUDGET)
    runs.append(r2)
    if r2["exit"] != 0 or not _have(tmp, binary, "dsm", "config"):
        return runs, False, _error(r2)
    _move_outputs(tmp, d)
    return runs, True, None


def _task_state(binary):
    """(dir, setup_runs, error). warm: the persisted analyse outputs, else a persisted index
    (built once, not charged). cold: a fresh index, charged to the task."""
    if TASK_MODE == "cold":
        runs, ok, err = index(binary)
        return (_index_dir(binary) if ok else None), runs, err
    for d in (_state_dir(binary), _index_dir(binary)):
        if _have(d, binary, "dsm", "config"):
            return d, [], None
    runs, ok, err = index(binary)
    return (_index_dir(binary) if ok else None), [], err


# ------------------------------------------------------------------ interface

def supports(binary):
    """retdec-fileinfo plus the index run (whole-image decode and function detection, one
    function decompiled). `failed` when the decompiler aborts (e.g. an AArch64 decode
    abort), `unsupported` when RetDec rejects the format or architecture."""
    try:
        runs, ok, err = index(binary)
    except FileNotFoundError as e:
        return {"status": "failed", "detail": str(e)}
    fi = None
    try:
        fi = json.loads(_host(f"{_index_dir(binary) if ok else _index_dir(binary) + '.tmp'}"
                              f"/fileinfo.json").read_text(errors="replace"))
    except (OSError, ValueError):
        pass
    fmt = (fi or {}).get("fileFormat")
    arch = (fi or {}).get("architecture")
    if not ok:
        low = (err or "").lower()
        status = "unsupported" if ("unsupported" in low or "not supported" in low) else "failed"
        return {"status": status, "format": fmt, "arch": arch,
                "detail": f"{fmt} {arch}: {err}",
                "cost": {k: runs[-1].get(k) for k in ("wall", "cpu", "rss")}}
    o = _outputs(_index_dir(binary), binary)
    funcs = json.loads(_host(o["config"]).read_text(errors="replace")).get("functions", [])
    code = [f for f in funcs if f.get("fncType") != "dynamicallyLinked"]
    return {"status": "supported" if code else "failed", "format": fmt, "arch": arch,
            "functions": len(code), "imports": len(funcs) - len(code),
            "detail": f"{fmt} {arch} functions={len(code)} imports={len(funcs) - len(code)}",
            "index_cost": {k: runs[-1].get(k) for k in ("wall", "cpu", "rss")}}


def _count_c(path):
    try:
        with open(path, errors="replace") as f:
            return sum(1 for l in f if l.startswith("// Address range: "))
    except OSError:
        return 0


def analyse(binary):
    """Whole-binary `retdec-decompiler -s -o OUT.c FILE` (default pipeline) per repetition,
    budget ANALYSE_BUDGET; the last run's outputs are kept under /out/state/<bin>."""
    name = Path(binary).name
    runs = []
    final = _state_dir(binary)
    tmp = f"/out/state/.{name}.run"
    for i in range(ANALYSE_REPEAT):
        _rm_tree(_host(tmp))
        _host(tmp).mkdir(parents=True)
        r = run_measured(_decompile_argv(binary, f"{tmp}/{name}.c"), budget=ANALYSE_BUDGET)
        o = _outputs(tmp, binary)
        r["decompiled"] = _count_c(_host(o["c"]))
        r["c_bytes"] = _host(o["c"]).stat().st_size if _host(o["c"]).exists() else 0
        r["disk_state"] = _tree_bytes(_host(tmp))
        runs.append(r)
        if i == ANALYSE_REPEAT - 1 or r["exit"] != 0:
            if _host(tmp).exists():
                _move_outputs(tmp, final)
            break
        _rm_tree(_host(tmp))
    last = runs[-1]
    o = _outputs(final, binary)
    funcs = []
    try:
        funcs = json.loads(_host(o["config"]).read_text(errors="replace")).get("functions", [])
    except (OSError, ValueError):
        pass
    code = [f for f in funcs if f.get("fncType") != "dynamicallyLinked"]
    ok = last["exit"] == 0 and last["decompiled"] > 0
    extra = dict(functions=len(code) if funcs else None, imports=len(funcs) - len(code),
                 decompiled=last["decompiled"], disk=last["disk_state"],
                 c_bytes=last["c_bytes"], persisted=True, budget_s=ANALYSE_BUDGET,
                 state=str(_host(final)))
    if not ok:
        return _median_runs(runs, status="failed", error=_error(last), **extra)
    # The default back end leaves out functions RetDec identified as statically linked
    # library code (they are emitted only with --backend-keep-library-funcs), so
    # completeness is judged on the decompiler-defined functions.
    defined = sum(1 for f in code if f.get("fncType") == "decompilerDefined")
    extra["library_functions_not_emitted"] = len(code) - defined
    status = "complete" if last["decompiled"] >= defined else "partial"
    if status == "partial":
        extra["note"] = f"C output has {last['decompiled']} of {defined} decompiler-defined functions"
    return _median_runs(runs, status=status, **extra)


def _extract(c_host_path, addr):
    """Function text from a RetDec .c (adapter-side, no process): the body whose
    `// Address range:` starts at addr, else the one containing addr."""
    try:
        lines = open(c_host_path, errors="replace").read().splitlines(keepends=True)
    except OSError:
        return None
    want = _int(addr)
    blocks, cur, body = [], None, []
    for line in lines:
        is_rng = line.startswith("// Address range: 0x")
        if is_rng or line.startswith("// --------------------- Meta-Information"):
            if cur:
                blocks.append((cur, "".join(body).rstrip("\n")))
            body = []
            cur = None
            if is_rng:
                a, _, b = line[len("// Address range: "):].strip().partition(" - ")
                cur = (int(a, 16), int(b, 16))
        if cur:
            body.append(line)
    if cur:
        blocks.append((cur, "".join(body).rstrip("\n")))
    for (s, e), t in blocks:
        if s == want:
            return t
    for (s, e), t in blocks:
        if s <= want < e:
            return t
    return None


def _one_select(binary, addr, *extra):
    """One fresh selective process writing into an empty /out/sel/<id>; returns
    (run, function text)."""
    (PEER / "out" / "sel").mkdir(parents=True, exist_ok=True)
    out_dir = "/out/sel/" + Path(tempfile.mkdtemp(prefix="s-", dir=PEER / "out" / "sel")).name
    r = run_measured(_decompile_argv(binary, f"{out_dir}/f.c", *extra))
    text = _extract(_host(f"{out_dir}/f.c"), addr) if r["exit"] == 0 else None
    r["disk"] = _tree_bytes(_host(out_dir))
    _rm_tree(_host(out_dir))
    return r, text


def _select(binary, addr, *args):
    """What an agent does to get one function: a selective run; when it exits 0 but emits
    no body for the address (RetDec removes functions it matched as statically linked
    library code before the back end, and --backend-keep-library-funcs does not bring
    them back), one retry with --disable-static-code-detection. The returned run sums
    both processes (`processes`, `retried`)."""
    r, text = _one_select(binary, addr, *args)
    r["processes"], r["retried"] = 1, False
    if text is None and r["exit"] == 0:
        r2, text = _one_select(binary, addr, *args, "--disable-static-code-detection")
        r = {**r2, "wall": (r["wall"] or 0) + (r2["wall"] or 0),
             "cpu": (r["cpu"] or 0) + (r2["cpu"] or 0),
             "rss": max(r["rss"] or 0, r2["rss"] or 0), "processes": 2, "retried": True}
    return r, text


def _select_series(binary, addr, args):
    pairs = [_select(binary, addr, *args) for _ in range(REPEAT)]
    runs = [p[0] for p in pairs]
    text = next((t for _, t in pairs if t), None)
    out = _median_runs(runs, processes=max(r["processes"] for r in runs),
                       retried_with_static_detection_off=any(r["retried"] for r in runs),
                       mode=" ".join(args))
    if not text:
        out["error"] = _error(runs[-1]) if runs[-1]["exit"] else "function not in RetDec output"
    return out, text


def _extent(binary, addr):
    for d in (_state_dir(binary), _index_dir(binary)):
        o = _outputs(d, binary)
        try:
            funcs = json.loads(_host(o["config"]).read_text(errors="replace"))["functions"]
        except (OSError, ValueError, KeyError):
            continue
        a = _int(addr)
        for f in funcs:
            if f.get("fncType") != "dynamicallyLinked" and _int(f["startAddr"]) <= a < _int(f.get("endAddr", f["startAddr"])):
                return _int(f["startAddr"]), _int(f["endAddr"])
    return None


def first_answer(binary, addr):
    """REPEAT fresh `--select-ranges A-(A+1)` processes (whole-image decode, the function
    holding A optimised and emitted). `fast`: `--select-ranges START-END
    --select-decode-only` when the extent is known from a persisted run. A function that
    RetDec drops as statically linked library code is retried once with
    --disable-static-code-detection (see _select)."""
    a = _int(addr)
    out, text = _select_series(binary, a, ["--select-ranges", f"{_hex(a)}-{_hex(a + 1)}"])
    out["text"] = text
    ext = _extent(binary, a) if FAST else None
    if ext:
        fargs = ["--select-ranges", f"{_hex(ext[0])}-{_hex(ext[1] - 1)}", "--select-decode-only"]
        fast, ftext = _select_series(binary, a, fargs)
        fast.update(text_bytes=len(ftext or ""), ok=bool(ftext), needs_extent=True)
        out["fast"] = fast
    return out


def warm_read(binary, addr):
    """A warm read is a process of the tool itself (the rule for every tool). RetDec has no
    reader for its outputs, but its persisted config.json gives the function's extent, and
    `retdec-decompiler --select-ranges START-END --select-decode-only` decodes only that
    range: REPEAT such processes, the extent read from the persisted analysis
    (`via: retdec-decompiler --select-decode-only`). Without a persisted extent the read is
    first_answer's whole-image `--select-ranges` process (`warm_cache_used` False).
    mainstream-compare-1 ranked a `python3 -I` cut of the function out of the whole-binary
    C instead, which is not a RetDec process."""
    a = _int(addr)
    ext = _extent(binary, a)
    if ext:
        fargs = ["--select-ranges", f"{_hex(ext[0])}-{_hex(ext[1] - 1)}", "--select-decode-only"]
        out, text = _select_series(binary, a, fargs)
        if text:
            out.update(text=text, persisted=True, warm_cache_used=True, tool_process=True,
                       via="retdec-decompiler --select-decode-only (extent from the persisted config.json)",
                       extent=[_hex(ext[0]), _hex(ext[1])])
            return out
    out = first_answer(binary, addr)
    out.pop("fast", None)
    out.update(persisted=_have(_state_dir(binary), binary, "c"), warm_cache_used=False, tool_process=True,
               via="retdec-decompiler --select-ranges (no persisted extent, or the decode-only run gave no text)")
    return out


def list_functions(binary):
    """Code functions from config.json (decompilerDefined + staticallyLinked); imports are
    left out. Uses the persisted analyse outputs, else the index run."""
    d, _runs, err = _task_state(binary)
    if d is None:
        raise RuntimeError(f"RetDec produced no function list: {err}")
    funcs = json.loads(_host(_outputs(d, binary)["config"]).read_text(errors="replace"))["functions"]
    rows = {(_int(f["startAddr"]), f.get("name")) for f in funcs
            if f.get("fncType") != "dynamicallyLinked"}
    return [(_hex(a), n) for a, n in sorted(rows)]


def list_meta(binary):
    d, _runs, err = _task_state(binary)
    if d is None:
        return {"error": err}
    funcs = json.loads(_host(_outputs(d, binary)["config"]).read_text(errors="replace"))["functions"]
    by = {}
    for f in funcs:
        by[f.get("fncType")] = by.get(f.get("fncType"), 0) + 1
    return {"source": d, "by_type": by}


def decompile(binary, addr):
    """From the persisted whole-binary C when it holds the function, else one fresh
    `--select-ranges` process."""
    o = _outputs(_state_dir(binary), binary)
    if _have(_state_dir(binary), binary, "c"):
        t = _extract(_host(o["c"]), addr)
        if t:
            return t
    _r, t = _select(binary, addr, "--select-ranges", f"{_hex(addr)}-{_hex(_int(addr) + 1)}")
    return t


# ------------------------------------------------------------------ agent tasks

def _task(binary, steps_fn):
    d, setup, err = _task_state(binary)
    if d is None:
        _cost(setup, mode=TASK_MODE, error=err)
        return None, len(setup) or 1
    runs = list(setup)
    answer, extra = steps_fn(d, runs)
    _cost(runs, mode=TASK_MODE, **extra)
    return answer, len(runs)


def find_by_name(binary, name):
    """config.json names (raw or demangled; Mach-O underscore accepted). 1 read."""
    def steps(d, runs):
        r, hits = _read_step(_PY_NAME, _outputs(d, binary)["config"], name)
        runs.append(r)
        return ([_hex(a) for a in hits] or None) if isinstance(hits, list) else None, {}
    return _task(binary, steps)


def find_by_address(binary, addr):
    """config.json code functions, start <= addr < end (smallest). 1 read."""
    def steps(d, runs):
        r, f = _read_step(_PY_CONTAIN, _outputs(d, binary)["config"], _hex(addr))
        runs.append(r)
        return ({"address": _hex(f["start"]), "name": f["name"]} if f else None), {}
    return _task(binary, steps)


def xrefs_to(binary, addr):
    """Every reference to addr derived from RetDec's .dsm (agent-side scan). 1 read."""
    def steps(d, runs):
        r, rows = _read_step(_PY_XREFS, _outputs(d, binary)["dsm"], _hex(addr))
        runs.append(r)
        if not isinstance(rows, list):
            return None, {}
        kinds = {}
        for row in rows:
            kinds[row[1]] = kinds.get(row[1], 0) + 1
        return (sorted({_hex(row[0]) for row in rows}, key=_int) or None), \
            {"by_kind": kinds, "agent_side_scan": True}
    return _task(binary, steps)


def callers(binary, addr):
    """Call/bl sites to addr in the .dsm, mapped to the `; function:` range holding them.
    For an import address, calls RetDec annotated with the import's name (through the
    PLT entry or stub) count too (`via_import_name`). 1 read."""
    def steps(d, runs):
        o = _outputs(d, binary)
        r, rows = _read_step(_PY_XREFS, o["dsm"], _hex(addr), o["config"])
        runs.append(r)
        if not isinstance(rows, list):
            return None, {}
        sites = [(s, f) for s, k, f, _via in rows if k == "call"]
        found = sorted({f for _s, f in sites if f is not None})
        return ([_hex(a) for a in found] or None), \
            {"call_sites": len(sites),
             "via_import_name": sum(1 for row in rows if row[1] == "call" and row[3]),
             "call_sites_without_function": sum(1 for _s, f in sites if f is None),
             "agent_side_scan": True}
    return _task(binary, steps)


def find_by_string(binary, text):
    """`retdec-fileinfo --json --verbose --strings` (1), then one .dsm scan for references
    into the matching strings (1). 2 calls."""
    def steps(d, runs):
        fdir = f"/out/strings/{Path(binary).name}"
        r1, fi = _fileinfo(binary, fdir, strings=True)
        runs.append(r1)
        if fi is None:
            return None, {}
        r2, doc = _read_step(_PY_STRREFS, _outputs(d, binary)["dsm"], f"{fdir}/fileinfo.json", text)
        runs.append(r2)
        if not isinstance(doc, dict):
            return None, {}
        found = sorted({f for _s, _x, f in doc["refs"] if f is not None})
        return ([_hex(a) for a in found] or None), \
            {"strings_matched": doc["strings"], "ref_sites": len(doc["refs"]),
             "agent_side_scan": True}
    return _task(binary, steps)
