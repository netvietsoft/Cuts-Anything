"""Peer adapter for dEXE (https://github.com/turtle170/dEXE), CLI `dexe`.

Interface: see README.md in this directory. Python 3 standard library only.
Every dexe process runs inside the offline bubblewrap sandbox below: no network,
read-only /usr, the corpus read-only at /corpus, the peer's bin/ read-only at
/tool, and only <peer>/out writable (mounted at /out).

Build: commit 0b71262, `cargo build --release --offline` (default features,
Rust 1.100.0) in bwrap without network, CARGO_TARGET_DIR=/out/target. The build
sandbox also binds /etc/alternatives read-only, so `cc` resolves for
capstone-sys's bundled C. Upstream ships no Cargo.lock. The lock created by the
sandboxed `cargo fetch` is <peer>/src/Cargo.lock (54 crates.io packages, no git
sources). The committed prebuilt dexe.zip was never extracted or run.

What dexe offers, as read from its source (src/main.rs, frontend.rs, backend.rs):
  * One headless operation: `dexe -i FILE -o OUT.c`. It is x86-64 only
    (capstone in x86-64 mode) and reads ELF/PE through the `object` crate. It
    disassembles only `.text`, or failing that the section holding the entry,
    with capstone disasm_all, which stops at the first undecodable byte.
  * Function starts come from Text symbols (object's .symtab/COFF symbols, not
    the dynamic table), the entry point, every `push rbp`, and direct call
    targets. A function runs to the next start, so extents are dexe's own
    partition of .text.
  * Output is one C99 file: a simulated CPU_State, a 16 MB stack, one
    `uint64_t NAME(void)` per function with goto-labelled `BLOCK_0x<addr>`
    blocks, stubs for unrecovered call targets, and a main() wrapper. This is a
    per-instruction register-level lift, not structured pseudocode, so text is
    flagged `approximate`.
  * RIP-relative operands are not resolved and there are no string literals,
    so find_by_string is unsupported. There is no listing, name, xref, JSON or
    persistence command, and no MCP or other server.
  * stderr (env_logger, default level info) prints one
    `Function: NAME @ 0xADDR (N insns)` line per function. The adapter uses
    those lines for the name -> address map, and the C file for bodies.
  * Addresses are absolute VAs for both PE (object adds ImageBase) and ELF.

How the functions map:
  * analyse: one whole-binary run per repeat. `functions` is the number of
    `Function:` lines. `disk` is None because nothing is persisted;
    `dump_bytes` is the size of the C file.
  * first_answer / decompile: one whole-binary run, then the body of the
    function whose entry is `addr`. warm_read is the same fresh run, because
    the tool has no cache (persisted False).
  * Agent tasks: each is one whole-binary run (calls_needed 1). With
    DEXE_REUSE_DUMP=1, the dump left by analyse() is parsed instead (0
    processes, marked reused_dump).
      - find_by_name: exact match on dexe's function names (symbol names when
        the file has a symbol table, otherwise func_0x<addr>).
      - find_by_address: the dexe function whose [start, next start) range
        holds addr. The address must also be at or after one of the function's
        BLOCK labels.
      - xrefs_to: direct call sites only. The C keeps only the pushed return
        address, so the source is that address minus 5 (E8 rel32), flagged
        approximate. Jumps and data references are not visible.
      - callers: functions whose body calls the target (`NAME()` for an emitted
        function, or `stub_0x<addr>`).
      - find_by_string: unsupported (None).

Measurement: GNU time runs INSIDE the sandbox, directly around dexe, because a
time outside bwrap --unshare-all sees only bwrap's rusage. The taskset pin sits
outside bwrap and is inherited.
"""
import os
import re
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

NAME = "dexe"
VERSION = "0b7126202b7e56851f1421b36ef9688e356fc690"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
P = PEER_ROOT / "dexe"
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "2")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
REUSE_DUMP = os.environ.get("DEXE_REUSE_DUMP") == "1"
GNU_TIME = "/usr/bin/time"

_last_cost = None


def _bwrap_argv():
    return [
        "bwrap",
        "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/lib", "/lib",
        "--symlink", "usr/lib64", "/lib64",
        "--symlink", "usr/bin", "/bin",
        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--ro-bind", str(P / "bin"), "/tool",
        "--bind", str(P / "out"), "/out",
        "--ro-bind", str(CORPUS), "/corpus",
        "--unshare-all", "--die-with-parent", "--new-session",
        "--clearenv",
        "--setenv", "PATH", "/usr/bin",
        "--setenv", "HOME", "/tmp",
        "--setenv", "LC_ALL", "C",
        "--chdir", "/out",
    ]


def run(args, *, timeout=None):
    """One dexe process in the offline sandbox, pinned to CPU, timed by GNU time
    inside the sandbox. Returns wall/cpu/rss (the tool's own) and output."""
    tdir = P / "out" / "time"
    tdir.mkdir(parents=True, exist_ok=True)
    fd, tf = tempfile.mkstemp(prefix="t-", dir=str(tdir))
    os.close(fd)
    argv = ["taskset", "-c", str(CPU), *_bwrap_argv(),
            GNU_TIME, "-f", "%e %U %S %M", "-o", f"/out/time/{Path(tf).name}",
            "/tool/dexe", *args]
    start = time.perf_counter()
    try:
        proc = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=timeout or TIMEOUT)
        rc, out, err, timed_out = proc.returncode, proc.stdout, proc.stderr, False
    except subprocess.TimeoutExpired as e:
        rc, out, err, timed_out = None, e.stdout or b"", e.stderr or b"", True
    wall_outer = time.perf_counter() - start
    rec = {"argv": list(args), "exit_code": rc, "timed_out": timed_out,
           "wall": wall_outer, "wall_outer": wall_outer, "cpu": None, "rss": None}
    try:
        lines = [l for l in Path(tf).read_text().splitlines() if l.strip()]
        if lines:
            parts = lines[-1].split()
            if len(parts) == 4:
                rec["wall"] = float(parts[0])
                rec["cpu"] = float(parts[1]) + float(parts[2])
                rec["rss"] = int(parts[3])
    except (OSError, ValueError):
        pass
    finally:
        os.unlink(tf)
    rec["stdout"] = out.decode("utf-8", "replace")
    rec["stderr"] = err.decode("utf-8", "replace")
    rec["ok"] = rc == 0 and not timed_out
    return rec


def _median(values):
    values = [v for v in values if v is not None]
    return statistics.median(values) if values else None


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


def _err(rec):
    if rec.get("timed_out"):
        return f"timed out after {TIMEOUT:.0f}s"
    text = rec.get("stderr") or rec.get("stdout") or ""
    m = re.search(r"panicked at [^\n]*\n[^\n]*", text)
    if m:
        return m.group(0).strip()
    errs = [l for l in text.splitlines() if "ERROR" in l]
    return (errs[-1] if errs else text[-400:]).strip() or f"exit code {rec.get('exit_code')}"


# ------------------------------------------------------------ binary checks

def _machine(binary):
    """('pe'|'elf'|'macho'|None, 'x86-64'|'aarch64'|other) from the headers."""
    try:
        with open(CORPUS / binary, "rb") as fh:
            head = fh.read(4096)
    except OSError:
        return None, None
    if head[:4] == b"\x7fELF" and len(head) > 0x14:
        em = int.from_bytes(head[0x12:0x14], "little")
        return "elf", {0x3E: "x86-64", 0xB7: "aarch64"}.get(em, hex(em))
    if head[:2] == b"MZ" and len(head) >= 0x40:
        off = int.from_bytes(head[0x3C:0x40], "little")
        if off + 6 <= len(head) and head[off:off + 4] == b"PE\0\0":
            m = int.from_bytes(head[off + 4:off + 6], "little")
            return "pe", {0x8664: "x86-64", 0xAA64: "aarch64"}.get(m, hex(m))
    if head[:4] in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        cpu = int.from_bytes(head[4:8], "little")
        return "macho", {0x01000007: "x86-64", 0x0100000C: "aarch64"}.get(cpu, hex(cpu))
    return None, None


def _support_gate(binary):
    """dexe hard-codes x86-64 and ELF/PE. Other inputs are not run: the object
    crate parses Mach-O as format Unknown and capstone would decode AArch64
    bytes as x86, which yields garbage rather than an error."""
    fmt, arch = _machine(binary)
    if fmt not in ("elf", "pe"):
        return f"format {fmt or 'unknown'} is not ELF/PE (dexe: x86-64 ELF/PE only)"
    if arch != "x86-64":
        return f"architecture {arch} is not x86-64 (dexe decodes everything as x86-64)"
    return None


# ------------------------------------------------------------ dump handling

_FUNC_LOG = re.compile(r"Function: (\S+) @ 0x([0-9a-f]+) \((\d+) insns\)")
_HEADER = re.compile(r"^uint64_t ([A-Za-z_]\w*)\(void\) \{$")
_BLOCK = re.compile(r"^BLOCK_0x([0-9a-f]+):$")
_CALL = re.compile(r"= 0x([0-9a-f]+); cpu\.rax = (.*)$")
_DIRECT = re.compile(r"^([A-Za-z_]\w*)\(\);$")
_INDIRECT = re.compile(r"\(uintptr_t\)\(([^()]*)\)\)\(cpu\.rdi")


def _sanitise(name):
    """Mirror of dexe's sanitise_func_name (backend.rs)."""
    ident = re.sub(r"[^A-Za-z0-9_]", "_", name) or "_anon"
    if ident[0].isdigit():
        ident = "_" + ident
    if ident in ("main", "init_state", "cpu", "process_memory", "tmp"):
        ident = "fn_" + ident
    return ident


def parse(stderr_text, c_text):
    """Returns a list of functions in address order:
    {entry, name, ident, insns, end, blocks, text}. `end` is the next entry
    (dexe's partition); the last function's end is None (end of .text)."""
    funcs = []
    for m in _FUNC_LOG.finditer(stderr_text or ""):
        funcs.append({"entry": int(m.group(2), 16), "name": m.group(1),
                      "ident": _sanitise(m.group(1)), "insns": int(m.group(3))})
    funcs.sort(key=lambda f: f["entry"])
    for i, f in enumerate(funcs):
        f["end"] = funcs[i + 1]["entry"] if i + 1 < len(funcs) else None
    # Bodies, matched to log entries by the first BLOCK label (== entry).
    by_entry = {f["entry"]: f for f in funcs}
    cur, ident, first_block = None, None, None
    for line in (c_text or "").splitlines():
        if cur is None:
            m = _HEADER.match(line)
            if m and m.group(1) not in ("init_state",):
                cur, ident, first_block = [line], m.group(1), None
            continue
        cur.append(line)
        if first_block is None:
            b = _BLOCK.match(line)
            if b:
                first_block = int(b.group(1), 16)
        if line == "}":
            f = by_entry.get(first_block)
            if f is not None and f["ident"] == ident:
                f["text"] = "\n".join(cur) + "\n"
                f["blocks"] = [int(x, 16) for x in re.findall(r"^BLOCK_0x([0-9a-f]+):$",
                                                               f["text"], re.M)]
            cur = None
    return funcs


def _calls(func):
    """[(call_return_address, callee_text)] for every call in a function body."""
    out = []
    for line in (func.get("text") or "").splitlines():
        m = _CALL.search(line)
        if not m:
            continue
        ret, rest = int(m.group(1), 16), m.group(2).strip()
        d = _DIRECT.match(rest)
        if d:
            out.append((ret, d.group(1)))
            continue
        i = _INDIRECT.search(rest)
        out.append((ret, i.group(1).strip() if i else rest))
    return out


_LOADED = re.compile(r"\.text @ 0x([0-9a-f]+) \((\d+) bytes\)")


def text_coverage(stderr_text, funcs):
    """How far into the code section dexe's functions reach: the highest BLOCK
    label (or entry) relative to the section size. disasm_all stops at the first
    byte capstone cannot decode, so a low value means truncated disassembly."""
    m = _LOADED.search(stderr_text or "")
    if not m:
        return {"text_coverage": None}
    start, size = int(m.group(1), 16), int(m.group(2))
    m2 = re.search(r"Disassembled (\d+) instructions", stderr_text or "")
    top = start
    for f in funcs:
        top = max([top, f["entry"], *(f.get("blocks") or [])])
    return {"text_start": hex(start), "text_bytes": size,
            "instructions": int(m2.group(1)) if m2 else None,
            "highest_block": hex(top),
            "text_coverage": (top - start) / size if size else None}


def _dump_paths(binary, tag):
    d = P / "out" / "dumps" / tag
    return d / f"{binary}.c", d / f"{binary}.log"


def _full_run(binary, tag):
    """One whole-binary dexe run. Returns (rec, stderr_text, c_text or None)."""
    c_host, log_host = _dump_paths(binary, tag)
    c_host.parent.mkdir(parents=True, exist_ok=True)
    for p in (c_host, log_host):
        try:
            p.unlink()
        except FileNotFoundError:
            pass
    rec = run(["-i", f"/corpus/{binary}", "-o", f"/out/dumps/{tag}/{binary}.c"])
    log_host.write_text(rec["stderr"], "utf-8")
    text = None
    if rec["ok"] and c_host.is_file():
        text = c_host.read_text("utf-8", "replace")
        rec["dump_bytes"] = c_host.stat().st_size
    return rec, rec["stderr"], text


def _cached_or_run(binary):
    """Dump for tasks: analyse()'s dump when DEXE_REUSE_DUMP=1 and it exists;
    otherwise a fresh run. Returns (rec or None, funcs or None)."""
    c_host, log_host = _dump_paths(binary, "analyse")
    if REUSE_DUMP and c_host.is_file() and log_host.is_file():
        return None, parse(log_host.read_text("utf-8", "replace"),
                           c_host.read_text("utf-8", "replace"))
    rec, err, text = _full_run(binary, "task")
    return rec, (parse(err, text) if text is not None else None)


# ---------------------------------------------------------------- analysis

def supports(binary):
    gate = _support_gate(binary)
    if gate:
        return {"status": "unsupported", "detail": gate}
    rec, err, text = _full_run(binary, "supports")
    if text is None:
        return {"status": "failed", "detail": _err(rec)}
    funcs = parse(err, text)
    cov = text_coverage(err, funcs).get("text_coverage")
    ok = funcs and (cov is None or cov >= 0.95)
    return {"status": "supported" if ok else "partial",
            "detail": f"{len(funcs)} functions, code-section coverage "
                      f"{'?' if cov is None else f'{cov:.0%}'}, wall {rec['wall']:.2f}s cpu {rec['cpu']}s "
                      f"rss {rec['rss']} KiB (heuristic starts: symbols, entry, push rbp, "
                      f"call targets; register-level C lift)"}


def analyse(binary):
    gate = _support_gate(binary)
    if gate:
        return {"status": "unsupported", "error": gate, "wall": None, "cpu": None,
                "rss": None, "functions": None, "disk": None, "runs": []}
    recs, err, text = [], None, None
    for _ in range(REPEAT):
        rec, e, t = _full_run(binary, "analyse")
        recs.append(rec)
        if t is not None:
            err, text = e, t
        elif not rec["ok"]:
            break  # deterministic failure or timeout: do not repeat it
    good = [r for r in recs if r["ok"]]
    result = {
        "status": "complete" if text is not None else "failed",
        "wall": _median([r["wall"] for r in good]),
        "cpu": _median([r["cpu"] for r in good]),
        "rss": _median([r["rss"] for r in good]),
        "repeats": len(recs),
        "ok_repeats": len(good),
        "route": "dexe -i FILE -o OUT.c (whole-binary C99 lift; only mode)",
        "functions": None,
        "disk": None,
        "persisted": False,
        "runs": [{k: r.get(k) for k in ("wall", "cpu", "rss", "exit_code", "timed_out")}
                 for r in recs],
    }
    if text is None:
        result["error"] = _err(recs[-1])
        return result
    funcs = parse(err, text)
    result["functions"] = len(funcs)
    result["with_body"] = sum(1 for f in funcs if f.get("text"))
    result["dump_bytes"] = good[-1].get("dump_bytes")
    result["unknown_insn_lines"] = text.count("/* UNKNOWN:")
    cov = text_coverage(err, funcs)
    result.update(cov)
    if cov.get("text_coverage") is not None and cov["text_coverage"] < 0.95:
        result["status"] = "partial"
        result["partial_reason"] = (
            f"capstone disasm_all stopped at the first undecodable byte: functions "
            f"cover only {cov['text_coverage']:.0%} of the code section")
    if not funcs:
        result["status"] = "partial"
        result["partial_reason"] = "no functions discovered"
    result["approximate"] = True
    result["seeding"] = "symbols + entry + push rbp + direct call targets; extent = next start"
    return result


def list_functions(binary):
    """Every function dexe reports, from analyse()'s log when it exists."""
    c_host, log_host = _dump_paths(binary, "analyse")
    if log_host.is_file() and c_host.is_file():
        funcs = parse(log_host.read_text("utf-8", "replace"), "")
    else:
        if _support_gate(binary):
            return []
        _rec, err, text = _full_run(binary, "analyse")
        if text is None:
            return []
        funcs = parse(err, "")
    return [(hex(f["entry"]), f["name"]) for f in funcs]


# --------------------------------------------------------------- decompile

def _body(funcs, addr):
    if not funcs:
        return None
    a = _addr(addr)
    for f in funcs:
        if f["entry"] == a:
            return f.get("text")
    return None


def decompile(binary, addr):
    global _last_cost
    if _support_gate(binary):
        _last_cost = _cost([], unsupported=_support_gate(binary))
        return None
    rec, funcs = _cached_or_run(binary)
    body = _body(funcs, addr)
    _last_cost = _cost([rec] if rec else [], reused_dump=rec is None, approximate=True)
    return body


def _timed_text(binary, addr):
    gate = _support_gate(binary)
    if gate:
        return {"wall": None, "cpu": None, "rss": None, "text": None,
                "status": "unsupported", "error": gate}
    recs, last = [], (None, None)
    for _ in range(REPEAT):
        rec, err, text = _full_run(binary, "first")
        recs.append(rec)
        if text is not None:
            last = (err, text)
        if not rec["ok"]:
            break
    good = [r for r in recs if r["ok"]]
    funcs = parse(*last) if last[1] is not None else None
    text = _body(funcs, addr)
    out = {
        "wall": _median([r["wall"] for r in good]),
        "cpu": _median([r["cpu"] for r in good]),
        "rss": _median([r["rss"] for r in good]),
        "text": text,
        "processes": 1,
        "repeats": len(recs),
        "ok_repeats": len(good),
        "approximate": True,
    }
    if not good:
        out["error"] = _err(recs[-1])
    elif text is None:
        out["error"] = (f"no dexe function starts at {hex(_addr(addr))} "
                        f"(not seeded by symbols/entry/push rbp/call targets)")
    return out


def first_answer(binary, addr):
    out = _timed_text(binary, addr)
    out["route"] = "dexe -i FILE -o OUT.c, then the body whose first BLOCK is addr"
    return out


def warm_read(binary, addr):
    out = _timed_text(binary, addr)
    out["route"] = "same whole-binary run: dexe persists no analysis"
    out["persisted"] = False
    out["warm_cache_used"] = False
    return out


# ------------------------------------------------------------- agent tasks

def _task(rec, answer, **extra):
    global _last_cost
    _last_cost = _cost([rec] if rec else [], reused_dump=rec is None, **extra)
    return answer, 1


def _gated(binary):
    global _last_cost
    gate = _support_gate(binary)
    if gate:
        _last_cost = _cost([], unsupported=gate)
    return gate


def find_by_name(binary, name):
    if _gated(binary):
        return None, None
    rec, funcs = _cached_or_run(binary)
    if funcs is None:
        return _task(rec, None)
    hits = sorted(f["entry"] for f in funcs if f["name"] == name)
    return _task(rec, [hex(a) for a in hits] or None)


def find_by_string(binary, text):
    """Unsupported: no string literals, RIP-relative operands are unresolved."""
    global _last_cost
    _last_cost = _cost([], unsupported="no string or data-reference surface")
    return None, None


def find_by_address(binary, addr):
    if _gated(binary):
        return None, None
    rec, funcs = _cached_or_run(binary)
    if not funcs:
        return _task(rec, None)
    a = _addr(addr)
    hit = None
    for f in funcs:
        if f["entry"] <= a and (f["end"] is None or a < f["end"]):
            hit = f
            break
    if hit is None:
        return _task(rec, None)
    return _task(rec, {"entry": hex(hit["entry"]), "name": hit["name"],
                       "end": hex(hit["end"]) if hit["end"] else None},
                 extent="dexe partition: entry to next discovered entry")


def _target_names(funcs, a):
    names = {f"stub_0x{a:x}"}
    for f in funcs:
        if f["entry"] == a:
            names.add(f["ident"])
    return names


def xrefs_to(binary, addr):
    """Direct call sites to addr; source = pushed return address - 5."""
    if _gated(binary):
        return None, None
    rec, funcs = _cached_or_run(binary)
    if funcs is None:
        return _task(rec, None)
    names = _target_names(funcs, _addr(addr))
    srcs = sorted({ret - 5 for f in funcs for ret, callee in _calls(f) if callee in names})
    return _task(rec, [hex(s) for s in srcs] or None, approximate=True,
                 source="direct calls only; source = return address - 5")


def callers(binary, addr):
    if _gated(binary):
        return None, None
    rec, funcs = _cached_or_run(binary)
    if funcs is None:
        return _task(rec, None)
    names = _target_names(funcs, _addr(addr))
    hits = sorted({f["entry"] for f in funcs for _r, callee in _calls(f) if callee in names})
    return _task(rec, [hex(a) for a in hits] or None, source="direct calls in emitted C")
