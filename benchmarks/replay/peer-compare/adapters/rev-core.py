"""Peer adapter for rev-core (https://github.com/ronitgupta138/Rev-Core), CLI `rev-core`.

Interface: see README.md in this directory. Python 3 standard library only;
run inside WSL/Linux as root. Load by path (the file name has a dash):
importlib.util.spec_from_file_location("rev_core", ".../rev-core.py").

Every rev-core process runs inside the offline bubblewrap sandbox below: no
network, read-only /usr, the built binary read-only at /tool, the corpus
read-only at /corpus, and only <peer>/out writable (mounted at /out). GNU time
runs inside the sandbox, directly around the tool (see the README warning).

What rev-core offers (commit 0e2b82c, crate version 2.x), as read from its
source and --help:
  * no whole-binary analysis. `inspect --json` parses headers only: format,
    machine, entry point, imports/DT_NEEDED and, for ELF, the section list
    (name/type/addr/size) plus the dynamic symbol table (name, st_value).
    PE and Mach-O reports carry no sections and no symbols. That is the
    closest thing to "analyse", and the adapter times it as such.
  * no function discovery, no function list, no xrefs, no callers, no string
    search, no address-to-function lookup, no persistence/cache. The only
    "functions" it can report are ELF dynamic symbols with a non-zero
    st_value; list_functions returns those and analyse() reports them as
    `symbols`, with `function_discovery: False` and `functions: 0`.
  * `lift <file> --offset <FILE OFFSET> --max-instructions N` decodes x86-64
    linearly from a raw *file offset* (not a virtual address), stops at the
    first `ret` or after N instructions, splits basic blocks and prints a
    heuristic "C-like" rendering (`rax = call(rdi, rsi, rdx)`, `cond = (a ==
    b)`, `asm("...")` for anything else). Addresses in the output are file
    offsets. It is x86-64 only (no arch flag), so AArch64 targets are
    reported unsupported. The adapter converts the caller's VA to a file
    offset itself (rev-core cannot: it exposes no PE section table), and
    marks the text `approximate: True`. Observed in the smoke test: decoding
    does not stop at `jmp`/`hlt`, so a tail-jumping function runs on through
    int3 padding into the next function until a `ret`. Also, `test r,r` is
    rendered as `cond = (r == r)`, which is wrong.
  * `decompile <file> <symbol>` shells out to rizin/radare2, which are not
    present in the sandbox (and the symbol is passed unsanitised to r2 -c),
    so the adapter never uses it.
  * MCP: `rev-core mcp` is a stdio JSON-RPC server whose tools take a path
    and re-read the file on every call (inspect_binary, disassemble_slice,
    generate_cfg, ...). It keeps an in-memory evidence ledger only, so it
    costs the same per call as the CLI; the adapter uses the CLI and exposes
    mcp_argv() for drivers that want the server.

Agent tasks: find_by_name works for ELF exported dynamic symbols (one
`inspect --json` call, filtered client side); everything else returns
(None, 0) and an `unsupported` record in last_cost().
"""
import json
import os
import re
import statistics
import struct
import subprocess
import tempfile
import time
from pathlib import Path

NAME = "rev-core"
VERSION = "0e2b82ca0feae573e6c36c46c4c81ddefa3bece4"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
P = PEER_ROOT / "rev-core"
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "0")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
LIFT_MAX = int(os.environ.get("REVCORE_LIFT_MAX_INSTRUCTIONS", "100000"))
GNU_TIME = "/usr/bin/time"
TOOL = "/tool/rev-core"

_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_last_cost = None


def _bwrap_argv():
    return [
        "bwrap",
        "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/lib", "/lib",
        "--symlink", "usr/lib64", "/lib64",
        "--symlink", "usr/bin", "/bin",
        "--ro-bind", "/etc/alternatives", "/etc/alternatives",
        "--ro-bind", "/etc/ld.so.cache", "/etc/ld.so.cache",
        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--ro-bind", str(P / "bin"), "/tool",
        "--bind", str(P / "out"), "/out",
        "--ro-bind", str(CORPUS), "/corpus",
        "--unshare-all", "--die-with-parent", "--new-session",
        "--clearenv",
        "--setenv", "PATH", "/usr/bin",
        "--setenv", "HOME", "/tmp",
        "--setenv", "NO_COLOR", "1",
        "--setenv", "LC_ALL", "C",
        "--chdir", "/out",
    ]


def mcp_argv():
    """Sandboxed command line of rev-core's stdio MCP server (stateless tools)."""
    return ["taskset", "-c", str(CPU), *_bwrap_argv(), TOOL, "mcp"]


def run(args, *, timeout=None):
    """One rev-core process in the offline sandbox, pinned to CPU, timed by GNU
    time inside the sandbox. Returns wall/cpu/rss and the output."""
    tdir = P / "out" / "time"
    tdir.mkdir(parents=True, exist_ok=True)
    fd, tf = tempfile.mkstemp(prefix="t-", dir=str(tdir))
    os.close(fd)
    argv = ["taskset", "-c", str(CPU), *_bwrap_argv(),
            GNU_TIME, "-f", "%e %U %S %M", "-o", f"/out/time/{Path(tf).name}",
            TOOL, *args]
    start = time.perf_counter()
    try:
        proc = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=timeout or TIMEOUT)
        rc, out, err, timed_out = proc.returncode, proc.stdout, proc.stderr, False
    except subprocess.TimeoutExpired as e:
        rc, out, err, timed_out = None, e.stdout or b"", e.stderr or b"", True
    rec = {"argv": list(args), "exit_code": rc, "timed_out": timed_out,
           "wall": time.perf_counter() - start, "cpu": None, "rss": None}
    try:
        lines = [l for l in Path(tf).read_text().splitlines() if l.strip()]
        parts = lines[-1].split() if lines else []
        if len(parts) == 4:
            rec["wall"] = float(parts[0])
            rec["cpu"] = float(parts[1]) + float(parts[2])
            rec["rss"] = int(parts[3])
    except (OSError, ValueError):
        pass
    finally:
        os.unlink(tf)
    rec["stdout"] = _ANSI.sub("", out.decode("utf-8", "replace"))
    rec["stderr"] = _ANSI.sub("", err.decode("utf-8", "replace"))
    rec["ok"] = rc == 0 and not timed_out
    return rec


def _json(rec):
    if not rec["ok"]:
        return None
    try:
        return json.loads(rec["stdout"])
    except ValueError:
        return None


def _median(values):
    values = [v for v in values if v is not None]
    return statistics.median(values) if values else None


def _err(rec):
    return (rec.get("stderr") or rec.get("stdout") or "")[-400:].strip()


def _addr(value):
    return int(value, 16) if isinstance(value, str) else int(value)


def _cost(recs, **extra):
    out = {
        "wall": sum(r["wall"] or 0 for r in recs),
        "cpu": sum(r["cpu"] or 0 for r in recs),
        "rss": max((r["rss"] or 0 for r in recs), default=0),
        "processes": len(recs),
        "ok": all(r["ok"] for r in recs),
    }
    out.update(extra)
    return out


def last_cost():
    return _last_cost


# ------------------------------------------------- format facts (adapter side)
# rev-core's lift takes a raw file offset and only decodes x86-64. Mapping a VA
# to a file offset is done here from the corpus file's own headers, because
# rev-core exposes no PE section table and no ELF segment offsets.

def _arch(binary):
    data = (CORPUS / binary).read_bytes()[:0x1000]
    if data[:4] == b"\x7fELF":
        machine = struct.unpack_from("<H", data, 18)[0]
        return "elf", {62: "x86_64", 183: "aarch64"}.get(machine, f"elf-machine-{machine}")
    if data[:2] == b"MZ":
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        machine = struct.unpack_from("<H", data, pe + 4)[0]
        return "pe", {0x8664: "x86_64", 0xAA64: "aarch64", 0x14C: "x86"}.get(machine, hex(machine))
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic in (0xFEEDFACF, 0xCAFEBABE, 0xBEBAFECA):
        cpu = struct.unpack_from("<I", data, 4)[0]
        return "macho", {0x01000007: "x86_64", 0x0100000C: "aarch64"}.get(cpu, hex(cpu))
    return "unknown", "unknown"


def _va_to_offset(binary, va):
    data = (CORPUS / binary).read_bytes()
    if data[:4] == b"\x7fELF":
        phoff = struct.unpack_from("<Q", data, 0x20)[0]
        phentsize, phnum = struct.unpack_from("<HH", data, 0x36)
        for i in range(phnum):
            base = phoff + i * phentsize
            p_type, _flags, p_off, p_vaddr, _paddr, p_filesz = struct.unpack_from("<IIQQQQ", data, base)
            if p_type == 1 and p_vaddr <= va < p_vaddr + p_filesz:
                return p_off + (va - p_vaddr)
        return None
    if data[:2] == b"MZ":
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        nsec = struct.unpack_from("<H", data, pe + 6)[0]
        optsz = struct.unpack_from("<H", data, pe + 20)[0]
        opt = pe + 24
        magic = struct.unpack_from("<H", data, opt)[0]
        image_base = struct.unpack_from("<Q", data, opt + 24)[0] if magic == 0x20B \
            else struct.unpack_from("<I", data, opt + 28)[0]
        rva = va - image_base if va >= image_base else va
        sec = opt + optsz
        for i in range(nsec):
            s = sec + i * 40
            vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", data, s + 8)
            if vaddr <= rva < vaddr + max(vsize, rawsize) and rva - vaddr < rawsize:
                return rawptr + (rva - vaddr)
        return None
    return None


# ----------------------------------------------------------------- analysis

def supports(binary):
    rec = run(["inspect", "--json", f"/corpus/{binary}"])
    data = _json(rec)
    if not isinstance(data, dict):
        return {"status": "failed" if rec["exit_code"] in (None, 0) else "unsupported",
                "detail": _err(rec)}
    _fmt, arch = _arch(binary)
    if arch == "x86_64":
        return {"status": "partial",
                "detail": "headers/imports via inspect; lift (heuristic, x86-64, file offsets) "
                          "works; no function discovery, xrefs, strings or persistence"}
    return {"status": "partial",
            "detail": f"headers/imports only ({arch}); lift decodes x86-64 only, so no "
                      "pseudocode; no function discovery, xrefs, strings or persistence"}


def _symbols(data):
    """(addr, name) of ELF dynamic symbols with a non-zero value; [] otherwise."""
    if not isinstance(data, dict):
        return []
    out = {}
    for s in data.get("dynamic_symbols") or []:
        if s.get("addr"):
            out.setdefault(int(s["addr"]), s.get("name") or "")
    return sorted(out.items())


def analyse(binary):
    recs = [run(["inspect", "--json", f"/corpus/{binary}"]) for _ in range(REPEAT)]
    good = [r for r in recs if r["ok"]]
    data = _json(good[-1]) if good else None
    syms = _symbols(data)
    result = {
        "status": "partial" if isinstance(data, dict) else "failed",
        "wall": _median([r["wall"] for r in good]),
        "cpu": _median([r["cpu"] for r in good]),
        "rss": _median([r["rss"] for r in good]),
        "functions": 0 if isinstance(data, dict) else None,
        "function_discovery": False,
        "symbols": len(syms),
        "disk": 0,
        "persisted": False,
        "runs": len(recs),
        "ok_repeats": len(good),
        "route": "inspect --json (header parse; rev-core has no whole-binary analysis)",
    }
    if not isinstance(data, dict):
        result["error"] = _err(recs[-1])
    return result


def list_functions(binary):
    """ELF dynamic symbols with a non-zero value (data objects included: the
    report carries no symbol type). PE and Mach-O: []."""
    global _last_cost
    rec = run(["inspect", "--json", f"/corpus/{binary}"])
    _last_cost = _cost([rec], source="elf dynamic_symbols")
    return [(hex(a), n) for a, n in _symbols(_json(rec))]


# --------------------------------------------------------------- decompile

def _lift_rec(binary, addr):
    _fmt, arch = _arch(binary)
    if arch != "x86_64":
        return None, f"unsupported: lift decodes x86-64 only, target is {arch}"
    off = _va_to_offset(binary, _addr(addr))
    if off is None:
        return None, f"unsupported: {addr} is not backed by file bytes"
    return run(["lift", f"/corpus/{binary}", "--offset", hex(off),
                "--max-instructions", str(LIFT_MAX)]), hex(off)


def _lift_text(rec):
    if not rec or not rec["ok"]:
        return None
    text = rec["stdout"]
    marker = text.find("// Decompiled from entry")
    return text[marker:].rstrip() + "\n" if marker >= 0 else None


def decompile(binary, addr):
    global _last_cost
    rec, info = _lift_rec(binary, addr)
    _last_cost = _cost([rec] if rec else [], file_offset=info, approximate=True)
    return _lift_text(rec)


def _timed_text(binary, addr):
    first, info = _lift_rec(binary, addr)
    if first is None:
        return {"wall": None, "cpu": None, "rss": None, "text": None, "error": info,
                "status": "unsupported", "processes": 0}
    recs = [first] + [_lift_rec(binary, addr)[0] for _ in range(REPEAT - 1)]
    good = [r for r in recs if r["ok"]]
    out = {
        "wall": _median([r["wall"] for r in good]),
        "cpu": _median([r["cpu"] for r in good]),
        "rss": _median([r["rss"] for r in good]),
        "text": _lift_text(good[-1]) if good else None,
        "processes": 1,
        "repeats": REPEAT,
        "ok_repeats": len(good),
        "file_offset": info,
        "approximate": True,
        "ip_base": "file_offset",
    }
    if out["text"] is None:
        out["error"] = _err(recs[-1])
    return out


def first_answer(binary, addr):
    out = _timed_text(binary, addr)
    out["route"] = "lift <file> --offset <VA mapped to file offset by the adapter>"
    return out


def warm_read(binary, addr):
    out = _timed_text(binary, addr)
    out["route"] = "lift (rev-core persists nothing; same stateless process as first_answer)"
    out["persisted"] = False
    out["warm_cache_used"] = False
    return out


# ------------------------------------------------------------- agent tasks

def _unsupported(what):
    global _last_cost
    _last_cost = {"wall": 0, "cpu": 0, "rss": 0, "processes": 0, "ok": False,
                  "status": "unsupported", "detail": what}
    return None, 0


def find_by_name(binary, name):
    """One `inspect --json`, filtered client side; only ELF dynamic symbols."""
    global _last_cost
    rec = run(["inspect", "--json", f"/corpus/{binary}"])
    _last_cost = _cost([rec], source="elf dynamic_symbols")
    hits = [hex(a) for a, n in _symbols(_json(rec)) if n == name or n.split("@")[0] == name]
    return (hits or None), 1


def find_by_string(binary, text):
    return _unsupported("rev-core has no string listing or string references")


def find_by_address(binary, addr):
    return _unsupported("rev-core has no function boundaries")


def xrefs_to(binary, addr):
    return _unsupported("rev-core computes no cross references")


def callers(binary, addr):
    return _unsupported("rev-core computes no call graph")
