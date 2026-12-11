"""panopticon adapter (https://github.com/das-labor/panopticon, commit 12f99d9, archived 2019).

Interface: see README.md in this directory.

Only the CLI `panop` (crate panopticon-cli 0.16.0) is built; the Qt GUI needs
the Qt5 SDK, which the sandbox does not have. Build, all in bubblewrap:
`cargo fetch` with network, then `cargo build --release --offline -p
panopticon-cli` offline, with two deviations from a plain build that are
needed on this host and change no panopticon code:
  * toolchain Rust 1.79.0 (RUSTUP_TOOLCHAIN=1.79.0): num-bigint 0.1.40 uses the
    built-in `RustcEncodable`/`RustcDecodable` derives that current rustc
    (1.93+) no longer has;
  * Cargo.lock: rustc-serialize 0.3.24 -> 0.3.25 (crates.io patch release),
    because 0.3.24 fails with E0310 on every toolchain >= 1.79.
The binary is /root/cuts-bench/peers/panopticon/bin/panop (SHA-256
70bbac3b9c1086444312a4146fa47a4039d692ab1b9fe92fa392a3d668e93366).

What panop can do: `panop <file>` loads the file, recursively disassembles
every function it finds (amd64/ia32/AVR, its own RREIL IL underneath) and
prints the whole listing (`%08x <name>:` header, `%8x: mnemonic` lines,
`Aliases: [...]`). `-a <hex>` / `-f <name>` print only the function that
STARTS at that address / has that name or alias, `-c` adds called addresses,
`--il` adds RREIL, `--reverse-deps` with `-a`/`-f` lists the calling
functions. Every invocation re-analyses the whole binary; nothing is
persisted. There is no decompiler, no string search, no data/xref query, no
containing-function lookup and no MCP or server mode.

Consequences here:
  * analyse: one full `panop <file>` run; `functions` = listed headers;
    `disk` = 0. Status comes from the RREIL pipeline log line
    ("first wave done: success: S failures: F"): failures > 0 -> partial.
  * first_answer / warm_read / decompile: no pseudocode (`text` None). The
    cost of the closest native answer, `panop -a <addr>` (disassembly of that
    function after a whole-binary analysis), is measured and returned in
    `disassembly`. warm_read equals first_answer (nothing persisted).
  * find_by_name: `panop -f <name>`, 1 call. callers: `panop --reverse-deps
    -a <addr>`, 1 call.
  * find_by_string, find_by_address, xrefs_to: not native -> (None, None).
    For find_by_address and xrefs_to the adapter additionally derives an
    answer from the full listing (instruction ranges; instruction text that
    mentions the target) and stores it in last_cost()["adapter_derived"]
    only; it is not the tool's answer.

Observed corpus behaviour (bubblewrap 0.9.0, CPU 1):
  * PE x64 (notepad, ntdll, shell32): load error "Cannot cover bound" (the PE
    loader also always selects Ia32, i.e. 32-bit decoding) -> failed.
  * elf-x64-tar: loads, but every entry point begins with `endbr64`, which
    the amd64 decoder rejects as an undefined opcode -> 0 functions, failed.
  * elf-x64-python3.12: only 40 functions (PLT stubs); 1544 of 1584 first-wave
    functions fail to disassemble (endbr64) -> partial.
  * AArch64 ELF and Mach-O: "Unsupported machine" -> unsupported.

Measurement: GNU time runs INSIDE the sandbox around panop (an outside GNU
time does not see the tool's rusage under --unshare-all); taskset is applied
outside and inherited. Python 3 standard library only; run in WSL as root.
"""
import os
import re
import statistics
import subprocess
import time
import uuid
from pathlib import Path

NAME = "panopticon"
VERSION = "12f99d9a95df3f2ff455e2737c3668b372244a65"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
PEER = PEER_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "1")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))

TOOL = "/tool/panop"
# Pipeline summary lines only; keeps stderr small.
RUST_LOG = "panop=info,panopticon_analysis::pipeline=info"
NO_PSEUDOCODE = "unsupported: panopticon has no decompiler (disassembly and RREIL IL only)"

_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_HEADER = re.compile(r"^([0-9a-f]{8,16}) <(.*)>:$")
_INSN = re.compile(r"^\s*([0-9a-f]+): (.*)$")
_WAVE = re.compile(r"first wave done: success: (\d+) failures: (\d+)")
_REVDEP = re.compile(r"^\s*([0-9a-f]+) (.*)$")
_last_cost = {}
_listing_cache = {}


def bwrap_argv(argv):
    """The offline sandbox: no network, read-only system, corpus and tool."""
    return [
        "bwrap",
        "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/lib", "/lib",
        "--symlink", "usr/lib64", "/lib64",
        "--symlink", "usr/bin", "/bin",
        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--ro-bind", str(PEER / "bin"), "/tool",
        "--ro-bind", str(CORPUS), "/corpus",
        "--bind", str(PEER / "out"), "/out",
        "--setenv", "HOME", "/tmp", "--setenv", "LC_ALL", "C",
        "--setenv", "PATH", "/usr/bin", "--setenv", "RUST_LOG", RUST_LOG,
        "--unshare-all", "--die-with-parent", "--new-session",
        "--chdir", "/tmp",
        *argv,
    ]


def run(binary, *args, timeout=None):
    """One sandboxed `panop [args] /corpus/<binary>` process pinned with
    taskset and timed by GNU time inside the sandbox. Returns wall/cpu
    (user+sys) seconds, rss KiB, exit code, stdout, stderr."""
    tdir = PEER / "out" / "time"
    tdir.mkdir(parents=True, exist_ok=True)
    tname = f"{uuid.uuid4().hex}.txt"
    inner = ["/usr/bin/time", "-q", "-f", "%e %U %S %M", "-o", f"/out/time/{tname}",
             TOOL, *args, f"/corpus/{binary}"]
    full = ["taskset", "-c", CPU, *bwrap_argv(inner)]
    start = time.perf_counter()
    try:
        proc = subprocess.run(full, stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=timeout or TIMEOUT)
        code, out, err, timed_out = proc.returncode, proc.stdout, proc.stderr, False
    except subprocess.TimeoutExpired as e:
        code, out, err, timed_out = None, e.stdout or b"", e.stderr or b"", True
    outer_wall = time.perf_counter() - start
    rec = {"wall": None, "cpu": None, "rss": None, "outer_wall": outer_wall,
           "exit": code, "timed_out": timed_out, "argv": [*args, binary]}
    tfile = tdir / tname
    try:
        fields = tfile.read_text().strip().splitlines()[-1].split()
        rec.update(wall=float(fields[0]), cpu=float(fields[1]) + float(fields[2]),
                   rss=int(fields[3]))
    except (IndexError, ValueError, OSError):
        pass
    finally:
        try:
            tfile.unlink()
        except OSError:
            pass
    rec["stdout"] = _ANSI.sub("", out.decode("utf-8", "replace"))
    rec["stderr"] = _ANSI.sub("", err.decode("utf-8", "replace"))
    return rec


def _ok(rec):
    return rec["exit"] == 0 and not rec["timed_out"]


def _error(rec):
    if rec["timed_out"]:
        return "timeout"
    for line in (rec["stdout"] + "\n" + rec["stderr"]).splitlines():
        if line.startswith(("Error:", "ERROR:panop")) or "panicked" in line:
            return line.strip()[:300]
    return (rec["stderr"] or rec["stdout"])[-300:]


def _median(recs, key):
    vals = [r[key] for r in recs if r.get(key) is not None]
    return statistics.median(vals) if vals else None


def _slim(rec):
    keep = {k: v for k, v in rec.items() if k not in ("stdout", "stderr")}
    if not _ok(rec):
        keep["error"] = _error(rec)
    return keep


def _summary(recs):
    return {"wall": _median(recs, "wall"), "cpu": _median(recs, "cpu"),
            "rss": _median(recs, "rss"), "outer_wall": _median(recs, "outer_wall"),
            "runs": [_slim(r) for r in recs]}


def _norm(addr):
    return f"{int(addr, 16) if isinstance(addr, str) else int(addr):#x}"


def _hex_arg(addr):
    """panop parses -a with u64::from_str_radix(.., 16): no 0x prefix."""
    return f"{int(addr, 16) if isinstance(addr, str) else int(addr):x}"


def parse_listing(text):
    """[(addr, name, [(insn_addr, insn_text), ...]), ...] from panop output."""
    funcs = []
    for line in text.splitlines():
        m = _HEADER.match(line)
        if m:
            funcs.append((f"{int(m.group(1), 16):#x}", m.group(2), []))
            continue
        m = _INSN.match(line)
        if m and funcs and not line.startswith("Aliases"):
            funcs[-1][2].append((int(m.group(1), 16), m.group(2)))
    return funcs


def _wave(rec):
    m = _WAVE.search(rec["stderr"])
    return (int(m.group(1)), int(m.group(2))) if m else (None, None)


def _classify(rec, functions):
    """(status, detail) for one full analysis run."""
    if not _ok(rec):
        err = _error(rec)
        if "Unsupported machine" in err:
            return "unsupported", err
        return "failed", err
    success, failures = _wave(rec)
    detail = f"{functions} functions listed; first wave success={success} failures={failures}"
    if functions == 0:
        return "failed", detail + " (no function could be disassembled)"
    if failures:
        return "partial", detail
    return "complete", detail


def _listing(binary):
    """Full listing of the binary (one untimed-for-the-task run, cached)."""
    if binary not in _listing_cache:
        rec = run(binary)
        _listing_cache[binary] = (rec, parse_listing(rec["stdout"]) if _ok(rec) else None)
    return _listing_cache[binary]


# --- interface ---------------------------------------------------------------

def supports(binary):
    rec, funcs = _listing(binary)
    status, detail = _classify(rec, len(funcs) if funcs is not None else 0)
    if status == "complete":
        status = "supported"
    return {"status": status, "detail": detail}


def analyse(binary):
    """Whole-binary analysis: REPEAT full `panop <file>` runs (load, recursive
    disassembly, RREIL lifting, listing to stdout). Nothing is persisted."""
    recs = [run(binary) for _ in range(REPEAT)]
    last = recs[-1]
    funcs = parse_listing(last["stdout"]) if _ok(last) else None
    _listing_cache[binary] = (last, funcs)
    status, detail = _classify(last, len(funcs) if funcs is not None else 0)
    success, failures = _wave(last)
    res = {**_summary(recs), "functions": len(funcs) if funcs is not None else None,
           "disk": 0, "persisted": False, "status": status, "detail": detail,
           "wave_success": success, "wave_failures": failures,
           "listing_bytes": len(last["stdout"].encode())}
    if status in ("failed", "unsupported") and not _ok(last):
        res["error"] = _error(last)
    return res


def _function_answer(binary, addr):
    recs = [run(binary, "-a", _hex_arg(addr)) for _ in range(REPEAT)]
    last = recs[-1]
    funcs = parse_listing(last["stdout"]) if _ok(last) else []
    res = {**_summary(recs), "text": None, "error": NO_PSEUDOCODE,
           "measured": "panop -a <addr>: whole-binary analysis + disassembly of one function"}
    if not _ok(last):
        res["disassembly"] = None
        res["tool_error"] = _error(last)
    elif not funcs:
        res["disassembly"] = None
        res["tool_error"] = "no function starts at this address in panop's analysis"
    else:
        res["disassembly"] = last["stdout"]
        res["instructions"] = len(funcs[0][2])
    return res


def first_answer(binary, addr):
    """text is None (no decompiler); `disassembly` holds panop's listing of
    the function, and the timings are for producing it."""
    return _function_answer(binary, addr)


def warm_read(binary, addr):
    """panop persists nothing: every call re-analyses the binary."""
    res = _function_answer(binary, addr)
    res.update(persisted=False, warm_cache_used=False)
    return res


def list_functions(binary):
    rec, funcs = _listing(binary)
    if funcs is None:
        return None
    return sorted(((a, n) for a, n, _ in funcs), key=lambda r: int(r[0], 16))


def decompile(binary, addr):
    return None


def _cost(task, recs, **extra):
    global _last_cost
    _last_cost = {"wall": sum(r["wall"] or 0 for r in recs),
                  "cpu": sum(r["cpu"] or 0 for r in recs),
                  "rss": max((r["rss"] or 0 for r in recs), default=None),
                  "processes": len(recs), "task": task, **extra}


def _unsupported(task, detail, **extra):
    global _last_cost
    _last_cost = {"wall": None, "cpu": None, "rss": None, "processes": 0,
                  "task": task, "status": "unsupported", "detail": detail, **extra}
    return (None, None)


def find_by_name(binary, name):
    """`panop -f <name>`: matches the function name or any alias. 1 call."""
    rec = run(binary, "-f", name)
    funcs = parse_listing(rec["stdout"]) if _ok(rec) else []
    _cost("find_by_name", [rec], status="ok" if _ok(rec) else "failed",
          **({} if _ok(rec) else {"error": _error(rec)}))
    if not funcs:
        return (None, 1)
    return (funcs[0][0], 1)


def find_by_string(binary, text):
    return _unsupported("find_by_string", "panop has no string listing, string search or data references")


def find_by_address(binary, addr):
    """Not native (`-a` matches function starts only). The adapter's own
    derivation from the full listing is in last_cost()['adapter_derived']."""
    rec, funcs = _listing(binary)
    target = int(addr, 16) if isinstance(addr, str) else int(addr)
    derived = None
    # A function contains addr when one of its listed instructions starts at
    # addr, or (fallback) addr lies inside one of its instructions (<= 15 bytes).
    for exact in (True, False):
        for start, _name, insns in funcs or []:
            if any(a == target if exact else a <= target < a + 15 for a, _ in insns):
                derived = start
                break
        if derived:
            break
    return _unsupported("find_by_address",
                        "panop -a only matches a function's start address; no containing-function query",
                        adapter_derived=derived)


def xrefs_to(binary, addr):
    """Not native. The adapter's scan of the full listing for instructions
    whose text mentions the address is in last_cost()['adapter_derived']."""
    rec, funcs = _listing(binary)
    needle = f"{int(addr, 16) if isinstance(addr, str) else int(addr):x}"
    word = re.compile(r"(?<![0-9a-fx])(0x)?" + needle + r"(?![0-9a-f])")
    derived = sorted({f"{a:#x}" for _s, _n, insns in funcs or [] for a, t in insns
                      if word.search(t)}, key=lambda h: int(h, 16)) if funcs is not None else None
    return _unsupported("xrefs_to", "panop has no cross-reference query", adapter_derived=derived)


def callers(binary, addr):
    """`panop --reverse-deps -a <addr>`: functions whose call targets include
    addr (or a PLT stub for it). 1 call."""
    rec = run(binary, "--reverse-deps", "-a", _hex_arg(addr))
    if not _ok(rec):
        _cost("callers", [rec], status="failed", error=_error(rec))
        return (None, 1)
    rows = []
    for line in rec["stdout"].splitlines()[1:]:
        m = _REVDEP.match(line)
        if m:
            rows.append(f"{int(m.group(1), 16):#x}")
    _cost("callers", [rec], status="ok")
    return (sorted(set(rows), key=lambda h: int(h, 16)), 1)


def last_cost():
    return dict(_last_cost)


if __name__ == "__main__":
    import json
    import sys
    names = sys.argv[1:] or ["pe-x64-notepad.exe", "elf-x64-tar"]
    for b in names:
        out = {"binary": b, "analyse": analyse(b), "supports": supports(b)}
        fl = list_functions(b)
        out["list_functions_count"] = None if fl is None else len(fl)
        if fl:
            addr, fname = fl[len(fl) // 2]
            fa = first_answer(b, addr)
            fa.pop("disassembly", None)
            out["first_answer"] = {"addr": addr, **fa}
            out["find_by_name"] = {"query": fname, "answer": find_by_name(b, fname), "cost": last_cost()}
            out["callers"] = {"query": addr, "answer": callers(b, addr), "cost": last_cost()}
        print(json.dumps(out, indent=1))
