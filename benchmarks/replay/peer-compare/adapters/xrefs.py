"""Adapter for xrefs (https://github.com/thebabush/xrefs), the `xr` CLI.

Interface: see README.md in this directory. Standard library only; run inside WSL/Linux
as root (the peer directories are under /root).

Build (commit d4dd083, crate version 0.1.0, MIT OR Apache-2.0): `cargo fetch` in the
network sandbox, then `cargo build --release --offline` in the offline sandbox with
CC=gcc, CXX=g++, the gcc linker and LIBCLANG_PATH=/usr/lib/llvm-18/lib set by env var
(bad64-sys compiles its vendored C and runs bindgen). /usr/bin/cc points into the
unmounted /etc/alternatives, hence the env vars. Rust 1.100.0, default features, thin LTO.
The binary is PEER/bin/xr (4.2 MB).

What xr is: an xref extractor, not a decompiler or a function-level analyser. One process
maps the file, linearly disassembles every executable segment (x86-64 with register
propagation, AArch64 with ADRP pairing), byte-scans data segments for pointers, and
prints every `(from, to, kind, confidence)` tuple (`-f jsonl`). Names are attached only
to an address that exactly matches a symbol, export, GOT/IAT slot or PLT/stub.
- No function list, no function extents, no decompiler, no string search, no persistence
  and no MCP or other server. Each call re-reads the whole file; nothing is cached, so
  `disk` is 0 (the adapter reports the bytes of xr's jsonl output as `output_bytes`).
- `first_answer`, `warm_read` and `decompile` are unsupported (`text` None).
- `list_functions` returns []. xr reports no functions, and the README forbids presenting
  inferred functions as the tool's. `call_targets(binary)` is an explicitly inferred
  extra (distinct targets of `call` xrefs); `analyse` reports its count as
  `inferred_call_targets` and leaves `functions` None.
- Agent tasks: `xrefs_to` is native and exact: one process with
  `--ref-start A --ref-end A+1`, sorted `from`. `callers` cannot be answered, because xr
  gives the call sites but not the functions that contain them; the answer is None and
  `last_cost()["call_sites"]` holds the sites (one process, `-k call`). `find_by_name`
  is one full run, looking for the name in `from_names`/`to_names`. It finds only names
  that occur at an xref endpoint: PE IAT slots are `Func@DLL`, and either form matches.
  It is flagged `approximate`, because an unreferenced symbol is invisible.
  `find_by_string` and `find_by_address` are unsupported (None, 0 calls).
- Addresses: xr rebases a zero-based ELF PIE (ET_DYN, first PT_LOAD at 0) to 0x400000.
  The adapter keeps that default and translates: it adds 0x400000 to query addresses
  and subtracts it from answers, so callers see the file's own VAs, as cuts and the
  corpus targets use them. `--base 0` is not used: it also lowers xr's automatic
  `--min-ref-va` to 0, and on tar it adds about 2900 byte-scan `data_ptr` rows that
  point into the ELF header (27107 xrefs against 24072).
- Threads: `-j 1` (`XREFS_WORKERS`), because every timed run is pinned to one CPU.
- Formats: ELF x86-64/AArch64, single-arch Mach-O (arm64 and arm64e), PE x86-64/ARM64.
  All 8 corpus files load. `supports` says `partial` for them (xrefs only).

Every peer process runs inside the offline bubblewrap sandbox below and, when timed,
under taskset with /usr/bin/time INSIDE bwrap (outside it the PID namespace hides the
tool's rusage; see README.md).
"""
import json
import os
import shutil
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

NAME = "xrefs"
VERSION = "d4dd083315ae180e03c00c300c882e1a36f45141"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
PEER = PEER_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "11")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
WORKERS = os.environ.get("XREFS_WORKERS", "1")
GNU_TIME = "/usr/bin/time"

CLI = "/tool/xr"
TIME_FILE = ".gnu-time"
UNSUPPORTED_DECOMPILE = "xr has no decompiler or pseudocode output (xref extractor only)"

_last_cost = {}


def last_cost():
    return dict(_last_cost)


# ------------------------------------------------------------------ sandbox

def sandbox(argv, work="/tmp"):
    """Offline bwrap: no network, read-only /usr, corpus at /corpus, PEER/bin at /tool,
    only PEER/out writable (at /out). HOME and cwd are `work`."""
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


def run_measured(argv, timeout=None, stdout_path=None):
    """One sandboxed process: `taskset -c CPU bwrap ... /usr/bin/time -o ... <argv>`.
    cwd/HOME is a fresh dir under PEER/out/work, removed afterwards; `disk` is the bytes
    the process left there. When `stdout_path` (a host path) is given, stdout goes to
    that file instead of being captured."""
    work = _fresh_work()
    inner = "/out/work/" + work.name
    cmd = ["taskset", "-c", CPU,
           *sandbox([GNU_TIME, "-q", "-f", "%e %U %S %M", "-o", f"{inner}/{TIME_FILE}", *argv],
                    work=inner)]
    start = time.perf_counter()
    timed_out = False
    sink = open(stdout_path, "wb") if stdout_path else subprocess.PIPE
    try:
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=sink,
                              stderr=subprocess.PIPE, timeout=timeout or TIMEOUT)
        out, err, code = proc.stdout or b"", proc.stderr, proc.returncode
    except subprocess.TimeoutExpired as e:
        out, err, code, timed_out = e.stdout or b"", e.stderr or b"", None, True
    finally:
        if stdout_path:
            sink.close()
    wall = time.perf_counter() - start
    figures = _gnu_time(work / TIME_FILE)
    try:
        os.unlink(work / TIME_FILE)
    except OSError:
        pass
    res = {"wall_outer": wall, "exit": code, "timed_out": timed_out,
           "stdout": out.decode("utf-8", "replace"), "stderr": err.decode("utf-8", "replace")}
    res.update(figures or {"wall": wall, "cpu": None, "rss": None})
    res["disk"] = _tree_bytes(work)
    shutil.rmtree(work, ignore_errors=True)
    return res


def _error(r):
    if r["timed_out"]:
        return "timeout"
    tail = [ln for ln in (r["stderr"].strip() or r["stdout"].strip()).splitlines()
            if ln.strip()]
    errs = [ln for ln in tail if ln.lower().startswith("error")]
    return ((errs or tail or [f"exit {r['exit']}"])[-1])[:300]


def _med(vals):
    vals = [v for v in vals if v is not None]
    return statistics.median(vals) if vals else None


def _cost(runs, **extra):
    _last_cost.clear()
    _last_cost.update(wall=sum(r["wall"] for r in runs),
                      cpu=sum(r["cpu"] or 0.0 for r in runs),
                      rss=max(((r["rss"] or 0) for r in runs), default=0), processes=len(runs), **extra)
    bad = [r for r in runs if r["exit"] != 0]
    if bad:
        _last_cost["error"] = _error(bad[-1])


_BIAS = {}
PIE_BASE = 0x400000


def _bias(binary):
    """0x400000 for a zero-based ELF PIE (xr's DEFAULT_PIE_BASE), else 0. Reads only the
    ELF header and program headers of the corpus file (observed bytes)."""
    name = Path(binary).name
    if name not in _BIAS:
        bias = 0
        with open(CORPUS / name, "rb") as fh:
            hdr = fh.read(64)
            if hdr[:4] == b"ELF" and hdr[4] == 2 and hdr[5] == 1:
                e_type = int.from_bytes(hdr[16:18], "little")
                phoff = int.from_bytes(hdr[32:40], "little")
                phentsize = int.from_bytes(hdr[54:56], "little")
                phnum = int.from_bytes(hdr[56:58], "little")
                if e_type == 3:
                    fh.seek(phoff)
                    for _ in range(phnum):
                        ph = fh.read(phentsize)
                        if int.from_bytes(ph[0:4], "little") == 1:  # first PT_LOAD
                            if int.from_bytes(ph[16:24], "little") == 0:
                                bias = PIE_BASE
                            break
        _BIAS[name] = bias
    return _BIAS[name]


def _xr(binary, *opts):
    return [CLI, corpus_path(binary), "-j", WORKERS, "-f", "jsonl", *opts]


def _rows(text):
    for ln in text.splitlines():
        ln = ln.strip()
        if ln.startswith("{"):
            try:
                yield json.loads(ln)
            except ValueError:
                continue


def _hex(v):
    return f"0x{int(v):x}"


def _int(addr):
    return int(addr, 16) if isinstance(addr, str) else int(addr)


def _dump_path(binary):
    d = PEER / "out" / "dumps"
    d.mkdir(parents=True, exist_ok=True)
    return d / (Path(binary).name + ".jsonl")


# ------------------------------------------------------------------ interface

def supports(binary):
    r = run_measured(_xr(binary, "--limit", "1"))
    if r["exit"] != 0:
        return {"status": "failed", "detail": _error(r)}
    if not any(True for _ in _rows(r["stdout"])):
        return {"status": "failed", "detail": "loaded but emitted no xrefs"}
    return {"status": "partial",
            "detail": "xrefs (call/jump/data_read/data_write/data_ptr) only; no functions, "
                      "decompiler, string search or persistence"}


def analyse(binary):
    """Whole-binary xref extraction (`xr FILE -f jsonl`), REPEAT fresh processes. xr has
    no function discovery: `functions` is None, `xrefs` counts the emitted tuples and
    `inferred_call_targets` the distinct `call` targets (adapter-side inference)."""
    dump = _dump_path(binary)
    runs = []
    for _ in range(REPEAT):
        runs.append(run_measured(_xr(binary), stdout_path=dump))
    ok = [r for r in runs if r["exit"] == 0]
    pick = ok or runs
    res = {"wall": _med(r["wall"] for r in pick), "cpu": _med(r["cpu"] for r in pick),
           "rss": _med(r["rss"] for r in pick), "functions": None, "disk": 0,
           "persisted": False, "runs": len(runs),
           "samples": [{k: r.get(k) for k in ("wall", "cpu", "rss", "exit", "timed_out")}
                       for r in runs]}
    if not ok:
        res.update(status="failed", error=_error(runs[-1]))
        return res
    kinds, targets, xrefs = {}, set(), 0
    with open(dump, "r", encoding="utf-8", errors="replace") as fh:
        for row in _rows(fh.read()):
            xrefs += 1
            kinds[row.get("kind")] = kinds.get(row.get("kind"), 0) + 1
            if row.get("kind") == "call":
                targets.add(row["to"])
    res.update(status="partial", xrefs=xrefs, kinds=kinds,
               inferred_call_targets=len(targets), output_bytes=dump.stat().st_size,
               summary=pick[-1]["stderr"].strip().splitlines()[-2:],
               note="xr reports xrefs only; no function list or pseudocode")
    return res


def _unsupported_read(binary, addr):
    return {"wall": None, "cpu": None, "rss": None, "text": None, "status": "unsupported",
            "error": UNSUPPORTED_DECOMPILE, "persisted": False, "address": addr}


def first_answer(binary, addr):
    return _unsupported_read(binary, addr)


def warm_read(binary, addr):
    return _unsupported_read(binary, addr)


def decompile(binary, addr):
    return None


def list_functions(binary):
    """xr reports no functions; see `call_targets` for the inferred set."""
    return []


def list_meta():
    return {"status": "unsupported", "detail": "xr has no function discovery",
            "inferred_alternative": "call_targets(binary): distinct direct call targets"}


def call_targets(binary):
    """Inferred, not reported by xr: sorted distinct `call` targets with their exact-VA
    names, from one `-k call` process."""
    r = run_measured(_xr(binary, "-k", "call"))
    _cost([r], inferred=True)
    if r["exit"] != 0:
        return None
    seen, b = {}, _bias(binary)
    for row in _rows(r["stdout"]):
        names = row.get("to_names") or []
        seen.setdefault(row["to"], names[0] if names else None)
    return [(_hex(a - b), n) for a, n in sorted(seen.items())]


def _name_matches(want, names):
    for n in names or ():
        if n == want or n.split("@", 1)[0] == want or n.lstrip("_") == want.lstrip("_"):
            return True
    return False


def find_by_name(binary, name):
    """One full run. The answer is the sorted addresses where the name is attached to an
    xref endpoint (approximate: a symbol that nothing references never appears)."""
    r = run_measured(_xr(binary))
    hits = set()
    if r["exit"] == 0:
        for row in _rows(r["stdout"]):
            if _name_matches(name, row.get("to_names")):
                hits.add(row["to"])
            if _name_matches(name, row.get("from_names")):
                hits.add(row["from"])
    _cost([r], approximate=True)
    if r["exit"] != 0 or not hits:
        return None, 1
    return [_hex(a - _bias(binary)) for a in sorted(hits)], 1


def find_by_string(binary, text):
    _cost([], status="unsupported",
          error="xr has no string listing or search (only --rust literal heuristics)")
    return None, 0


def find_by_address(binary, addr):
    _cost([], status="unsupported", error="xr has no function boundaries")
    return None, 0


def xrefs_to(binary, addr):
    b = _bias(binary)
    a = _int(addr) + b
    r = run_measured(_xr(binary, "--ref-start", _hex(a), "--ref-end", _hex(a + 1)))
    _cost([r])
    if r["exit"] != 0:
        return None, 1
    rows = [row for row in _rows(r["stdout"]) if row.get("to") == a]
    _last_cost["kinds"] = sorted({row.get("kind") for row in rows})
    return sorted({_hex(row["from"] - b) for row in rows}, key=_int), 1


def callers(binary, addr):
    """xr gives the call sites but not the functions containing them, so the answer is
    None. The sites are in last_cost()['call_sites']."""
    b = _bias(binary)
    a = _int(addr) + b
    r = run_measured(_xr(binary, "-k", "call", "--ref-start", _hex(a), "--ref-end", _hex(a + 1)))
    sites = sorted({row["from"] for row in _rows(r["stdout"]) if row.get("to") == a}) \
        if r["exit"] == 0 else []
    _cost([r], status="unsupported", call_sites=[_hex(s - b) for s in sites],
          detail="call sites only; xr has no function boundaries to map them to callers")
    return None, 1


def mcp_argv(*_args, **_kw):
    return None


if __name__ == "__main__":
    import sys
    b = sys.argv[1] if len(sys.argv) > 1 else "elf-x64-tar"
    print(json.dumps(supports(b), indent=1))
    print(json.dumps({k: v for k, v in analyse(b).items() if k != "samples"}, indent=1))
