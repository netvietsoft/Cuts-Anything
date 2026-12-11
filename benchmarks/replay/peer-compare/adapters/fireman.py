"""Peer adapter for fireman (https://github.com/Eveheeero/fireman), CLI `fireman`.

Interface: see README.md in this directory. Python 3 standard library only.
Every fireman process runs inside the offline bubblewrap sandbox below: no
network, read-only /usr, the corpus read-only at /corpus, the peer's bin/
read-only at /tool, and only <peer>/out writable (mounted at /out).

Build: commit ad77ab2, `cargo build --release --offline -p fireman` with default
features (no unicorn/keystone, no firebat GUI). The crate graph resolved by
`cargo fetch` (upstream ships no Cargo.lock) is in <peer>/out/Cargo.lock.

What fireman offers, as read from its source (fireman/src/main.rs, decompile.rs):
  * The CLI has a single headless operation: `fireman -i FILE [-o OUT]`.
    It runs Fireball::analyze_all(), lifts every reached block into one AST,
    optimises it and prints the whole program as C-like text. Executables are
    seeded only at the entry point; shared libraries at their exports/symbols
    and entry. There is no per-function, per-address, xref, string, name, JSON
    or listing command.
  * `--tui` is an interactive ratatui front end, and firebat is a GUI. Neither
    can be driven headlessly, and there is no MCP or other server mode.
  * Nothing is persisted. The only file it writes is the `-o` dump, which the
    adapter keeps under /out/dumps for parsing, so `disk` is None and
    `dump_bytes` gives that file's size.
  * Function names are always `f<hex address>` (AstFunctionId default name).
    For PE that address is an RVA, because fireman's PE section addresses
    exclude ImageBase. The adapter adds ImageBase so that returned addresses
    are absolute VAs, as in cuts and Borer. ELF and Mach-O addresses are
    already absolute.
  * The pseudocode has no string literals and no instruction addresses, so
    find_by_string and xrefs_to cannot be answered (None). callers() is read
    from the direct `f<hex>(` calls in the printed function bodies.
    find_by_address returns the nearest function entry at or below the address
    and is flagged approximate, because the output has no function extents.

How the functions map:
  * analyse: one whole-binary run per repeat. `functions` is the number of
    function bodies printed.
  * first_answer / decompile: one whole-binary run, then the body of the
    function whose entry is `addr`. warm_read is the same fresh run, because
    the tool has no cache (warm_cache_used False).
  * Agent tasks: each is one fresh whole-binary run (calls_needed 1), and its
    cost is that run. With FIREMAN_REUSE_DUMP=1, the dump left by analyse() is
    parsed instead, the cost is 0 processes, and that is marked reused_dump.

Measurement: GNU time runs INSIDE the sandbox, directly around fireman,
because a time outside bwrap --unshare-all sees only bwrap's own rusage. The
taskset pin sits outside bwrap and is inherited.
"""
import os
import re
import statistics
import struct
import subprocess
import tempfile
import time
from pathlib import Path

NAME = "fireman"
VERSION = "ad77ab2a3d137ece31828cb6ee10a47ef9c5e751"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
P = PEER_ROOT / "fireman"
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "11")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
REUSE_DUMP = os.environ.get("FIREMAN_REUSE_DUMP") == "1"
GNU_TIME = "/usr/bin/time"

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
        "--setenv", "HOME", "/out/home",
        "--setenv", "LC_ALL", "C",
        "--chdir", "/out",
    ]


def run(args, *, timeout=None):
    """One fireman process in the offline sandbox, pinned to CPU, timed by GNU
    time inside the sandbox. Returns wall/cpu/rss (the tool's own) and output."""
    (P / "out" / "home").mkdir(parents=True, exist_ok=True)
    tdir = P / "out" / "time"
    tdir.mkdir(parents=True, exist_ok=True)
    fd, tf = tempfile.mkstemp(prefix="t-", dir=str(tdir))
    os.close(fd)
    argv = ["taskset", "-c", str(CPU), *_bwrap_argv(),
            GNU_TIME, "-f", "%e %U %S %M", "-o", f"/out/time/{Path(tf).name}",
            "/tool/fireman", *args]
    start = time.perf_counter()
    try:
        proc = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=timeout or TIMEOUT)
        rc, out, err, timed_out = proc.returncode, proc.stdout, proc.stderr, False
    except subprocess.TimeoutExpired as e:
        rc, out, err, timed_out = None, e.stdout or b"", e.stderr or b"", True
    wall_outer = time.perf_counter() - start
    rec = {"argv": list(args), "exit_code": rc, "timed_out": timed_out,
           "wall": wall_outer, "cpu": None, "rss": None}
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
    text = rec.get("stderr") or rec.get("stdout") or ""
    if rec.get("timed_out"):
        return f"timed out after {TIMEOUT:.0f}s"
    m = re.search(r"panicked at [^\n]*\n[^\n]*", text)
    return (m.group(0) if m else text[-400:]).strip()


# ------------------------------------------------------- address conventions

def _image_base(binary):
    """ImageBase for PE files, 0 otherwise. fireman prints PE addresses as RVAs."""
    try:
        with open(CORPUS / binary, "rb") as fh:
            head = fh.read(4096)
    except OSError:
        return 0
    if head[:2] != b"MZ" or len(head) < 0x40:
        return 0
    off = struct.unpack_from("<I", head, 0x3C)[0]
    if off + 0x38 > len(head) or head[off:off + 4] != b"PE\0\0":
        return 0
    magic = struct.unpack_from("<H", head, off + 0x18)[0]
    if magic == 0x20B:
        return struct.unpack_from("<Q", head, off + 0x30)[0]
    if magic == 0x10B:
        return struct.unpack_from("<I", head, off + 0x34)[0]
    return 0


# ------------------------------------------------------------ dump handling

_HEADER = re.compile(r"^[A-Za-z_][^(]*?\b([A-Za-z_][\w$.@?]*)\(")
_FNAME = re.compile(r"^f([0-9a-f]+)$")


def parse_dump(text, base=0):
    """Splits a fireman dump into functions: {abs_entry: {name, text}}.
    A function starts at a column-0 line with `name(` and ends at a `}` line in
    column 0. Names that are not f<hex> (none were seen) are kept in `named`."""
    funcs, named = {}, {}
    cur_name, cur = None, None
    for line in text.splitlines():
        if cur is None:
            if line and not line[0].isspace() and line[0] not in "})":
                m = _HEADER.match(line)
                if m:
                    cur_name, cur = m.group(1), [line]
            continue
        cur.append(line)
        if line == "}":
            body = "\n".join(cur) + "\n"
            fm = _FNAME.match(cur_name)
            if fm:
                funcs[int(fm.group(1), 16) + base] = {"name": cur_name, "text": body}
            else:
                named[cur_name] = {"name": cur_name, "text": body}
            cur_name, cur = None, None
    return funcs, named


def dump_quality(text):
    """Share of statement lines that fireman left as `<ASSEMBLY: ...>`, i.e.
    instructions it could not lift (most AArch64 output)."""
    stmts = unlifted = 0
    for line in text.splitlines():
        s = line.strip()
        if not s or not line[0].isspace() or s in ("{", "}"):
            continue
        stmts += 1
        if s.startswith("<ASSEMBLY:"):
            unlifted += 1
    return {"statement_lines": stmts, "unlifted_lines": unlifted,
            "unlifted_fraction": (unlifted / stmts) if stmts else 0.0}


def _dump_path(binary, tag):
    return P / "out" / "dumps" / tag / f"{binary}.c"


def _full_run(binary, tag):
    """One whole-binary fireman run. Returns (rec, dump_text or None)."""
    host = _dump_path(binary, tag)
    host.parent.mkdir(parents=True, exist_ok=True)
    try:
        host.unlink()
    except FileNotFoundError:
        pass
    rec = run(["-i", f"/corpus/{binary}", "-o", f"/out/dumps/{tag}/{binary}.c"])
    text = None
    if rec["ok"] and host.is_file():
        text = host.read_text("utf-8", "replace")
        rec["dump_bytes"] = host.stat().st_size
    return rec, text


# ---------------------------------------------------------------- analysis

def supports(binary):
    """Runs the whole-binary decompile once (fireman has no lighter load/info
    command). A panic or error exit is `failed`. goblin rejecting the format
    is `unsupported`."""
    rec, text = _full_run(binary, "supports")
    if rec["ok"] and text is not None:
        funcs, named = parse_dump(text, _image_base(binary))
        n = len(funcs) + len(named)
        q = dump_quality(text)
        partial = q["unlifted_fraction"] > 0.5 or n <= 1
        return {"status": "partial" if partial else "supported",
                "detail": f"{n} functions printed, {q['unlifted_fraction']:.0%} of statement "
                          f"lines unlifted <ASSEMBLY:>, wall {rec['wall']:.1f}s "
                          f"cpu {rec['cpu']}s rss {rec['rss']} KiB"}
    err = _err(rec)
    status = "unsupported" if "UnsupportedFormat" in err else "failed"
    return {"status": status, "detail": err}


def analyse(binary):
    recs, text = [], None
    base = _image_base(binary)
    for _ in range(REPEAT):
        rec, t = _full_run(binary, "analyse")
        recs.append(rec)
        if t is not None:
            text = t
        elif not rec["ok"]:
            break  # a deterministic failure: do not burn more repeats on it
    good = [r for r in recs if r["ok"]]
    result = {
        "status": "complete" if good and text is not None else "failed",
        "wall": _median([r["wall"] for r in good]),
        "cpu": _median([r["cpu"] for r in good]),
        "rss": _median([r["rss"] for r in good]),
        "repeats": len(recs),
        "ok_repeats": len(good),
        "route": "fireman -i FILE -o OUT (whole-program decompile; only headless mode)",
        "functions": None,
        "disk": None,
        "persisted": False,
        "runs": [{k: r.get(k) for k in ("wall", "cpu", "rss", "exit_code", "timed_out")}
                 for r in recs],
    }
    if text is None:
        result["error"] = _err(recs[-1])
        return result
    funcs, named = parse_dump(text, base)
    result["functions"] = len(funcs) + len(named)
    quality = dump_quality(text)
    result.update(quality)
    reasons = []
    if quality["unlifted_fraction"] > 0.5:
        reasons.append("most instructions not lifted (raw <ASSEMBLY: ...> placeholders; "
                       "fireman's ARM lifter is incomplete)")
    if result["functions"] <= 1:
        reasons.append("only the entry function was reached (entry-seeded traversal "
                       "stops at indirect calls)")
    if reasons:
        result["status"] = "partial"
        result["partial_reason"] = "; ".join(reasons)
    result["dump_bytes"] = good[-1].get("dump_bytes")
    result["dump_lines"] = text.count("\n")
    result["image_base"] = hex(base)
    result["seeding"] = ("executables: entry point only; libraries: exports/symbols + entry "
                         "(Fireball::analyze_all)")
    return result


def _cached_or_run(binary):
    """Dump for list_functions/decompile/tasks: analyse()'s dump when
    REUSE_DUMP is set and it exists; otherwise a fresh run."""
    path = _dump_path(binary, "analyse")
    if REUSE_DUMP and path.is_file():
        return None, path.read_text("utf-8", "replace")
    return _full_run(binary, "task")


def list_functions(binary):
    """Every function fireman printed. Uses analyse()'s dump when it exists,
    because it is the same deterministic output."""
    path = _dump_path(binary, "analyse")
    if path.is_file():
        text = path.read_text("utf-8", "replace")
    else:
        _rec, text = _full_run(binary, "analyse")
        if text is None:
            return []
    funcs, named = parse_dump(text, _image_base(binary))
    out = [(hex(a), f["name"]) for a, f in sorted(funcs.items())]
    out += [(None, n) for n in sorted(named)]
    return out


# --------------------------------------------------------------- decompile

def _extract(binary, text, addr):
    if text is None:
        return None
    funcs, _named = parse_dump(text, _image_base(binary))
    f = funcs.get(_addr(addr))
    return f["text"] if f else None


def decompile(binary, addr):
    global _last_cost
    rec, text = _cached_or_run(binary)
    body = _extract(binary, text, addr)
    _last_cost = _cost([rec] if rec else [], reused_dump=rec is None,
                       approximate=bool(body and "<ASSEMBLY:" in body))
    return body


def _timed_text(binary, addr):
    recs, texts = [], []
    for _ in range(REPEAT):
        rec, text = _full_run(binary, "first")
        recs.append(rec)
        texts.append(text)
        if not rec["ok"]:
            break
    good = [r for r in recs if r["ok"]]
    dump = next((t for t in reversed(texts) if t is not None), None)
    text = _extract(binary, dump, addr)
    out = {
        "wall": _median([r["wall"] for r in good]),
        "cpu": _median([r["cpu"] for r in good]),
        "rss": _median([r["rss"] for r in good]),
        "text": text,
        "processes": 1,
        "repeats": len(recs),
        "ok_repeats": len(good),
    }
    if text is not None and "<ASSEMBLY:" in text:
        out["approximate"] = True
        out["unlifted_lines"] = text.count("<ASSEMBLY:")
    if not good:
        out["error"] = _err(recs[-1])
    elif text is None:
        out["error"] = (f"no function starting at {hex(_addr(addr))} in the dump "
                        f"(fireman did not reach it or merged it into another function)")
    return out


def first_answer(binary, addr):
    out = _timed_text(binary, addr)
    out["route"] = "fireman -i FILE -o OUT, then the f<addr> body (no per-function command)"
    return out


def warm_read(binary, addr):
    out = _timed_text(binary, addr)
    out["route"] = "same whole-binary run: fireman persists no analysis"
    out["persisted"] = False
    out["warm_cache_used"] = False
    return out


# ------------------------------------------------------------- agent tasks

def _task(rec, answer, **extra):
    global _last_cost
    _last_cost = _cost([rec] if rec else [], reused_dump=rec is None, **extra)
    return answer, 1


def find_by_name(binary, name):
    """No name command. Matches the printed function names, which are always
    f<hex> in practice, so a symbol name is not found."""
    rec, text = _cached_or_run(binary)
    if text is None:
        return _task(rec, None)
    funcs, named = parse_dump(text, _image_base(binary))
    hits = sorted(a for a, f in funcs.items() if f["name"] == name)
    if name in named:
        return _task(rec, [name])
    return _task(rec, [hex(a) for a in hits] or None)


def find_by_string(binary, text):
    """Not answerable: the dump has no string literals and no data xrefs."""
    rec, dump = _cached_or_run(binary)
    return _task(rec, None, unsupported="no string literals or string references in output")


def find_by_address(binary, addr):
    """Nearest printed function entry at or below addr (approximate: no extents)."""
    rec, text = _cached_or_run(binary)
    if text is None:
        return _task(rec, None)
    funcs, _named = parse_dump(text, _image_base(binary))
    target = _addr(addr)
    below = [a for a in funcs if a <= target]
    if not below:
        return _task(rec, None, approximate=True)
    entry = max(below)
    return _task(rec, {"entry": hex(entry), "name": funcs[entry]["name"],
                       "approximate": True}, approximate=True)


def xrefs_to(binary, addr):
    """Not answerable: the output carries no instruction addresses."""
    rec, _text = _cached_or_run(binary)
    return _task(rec, None, unsupported="no xref surface; pseudocode has no source addresses")


def callers(binary, addr):
    """Functions whose printed body calls f<target>( directly."""
    rec, text = _cached_or_run(binary)
    if text is None:
        return _task(rec, None)
    base = _image_base(binary)
    funcs, _named = parse_dump(text, base)
    callee = re.compile(r"\bf%x\(" % (_addr(addr) - base))
    hits = []
    for entry, f in funcs.items():
        body = f["text"].split("\n", 1)[1] if "\n" in f["text"] else ""
        if callee.search(body):
            hits.append(entry)
    return _task(rec, [hex(a) for a in sorted(hits)] or None,
                 source="direct calls in printed pseudocode")
