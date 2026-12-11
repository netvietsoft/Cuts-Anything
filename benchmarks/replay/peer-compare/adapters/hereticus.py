"""Adapter for hereticus (https://github.com/wc0x2b/hereticus), hereticus-cli 0.7.2, a
two-binary function differ ("compare two versions of a binary and find the functions that
changed"). It is not a decompiler.

Interface: see README.md in this directory. Standard library only. Run it inside WSL/Linux
as root, because the peer directories are under /root.

Build (commit 29b2f13): `cargo fetch` in the network sandbox, then in the offline sandbox
`cargo build --release --offline --target x86_64-unknown-linux-gnu -p hereticus-cli` with
RUSTUP_TOOLCHAIN=stable. The repo's rust-toolchain.toml and .cargo/config.toml ask for the
x86_64-unknown-linux-musl target, which is not installed. The env var and --target override
them; the sandbox is not loosened. The build has no build.rs of its own and needs no network.
The binary is copied to PEER/bin/hereticus.

What hereticus offers headlessly (read from `--help`, the book and hereticus-cli/src):
- `hereticus BEFORE AFTER [--all] [--format json]`: match the functions of two binaries.
- `--functions FILE [--format json]`: one binary's functions (address, size, isa, code/data).
- `--diff NAME|sub_<hex> [--view asm|il] BEFORE AFTER`: one function's instruction diff.
  `sub_<hex>` is looked up by address first, so it works for named functions too.
  `--view il` prints one IL statement per instruction (`rax = load.64 [@0x140034400]`,
  `call sub_1400012dc`, `if (...) goto $+0x18`), with no instruction addresses.
- `--diff-all [--all]`: that diff for every function (with `--all`, the unchanged ones too).
- `--save P` / `--open P`: a JSON project with both inputs' function tables and the match.
  `--open` skips the match, but the binaries are read and decoded again.
- No MCP or other server, no xref, caller or string query, no decompiler.

The adapter passes the same corpus file as BEFORE and AFTER (a self-diff). A self-diff of
every function in the IL view is the closest thing hereticus has to whole-binary pseudocode.
It is a register-level, per-instruction listing with no types, variables or expressions,
so every text is flagged `approximate` and `kind: "il-listing"`.

How the functions map:
- supports: one `--functions --format json`. Every corpus file loads (ELF, PE and Mach-O,
  x86-64 and AArch64). The status is `partial` because there is no pseudocode and no xrefs.
- analyse: `--diff-all --all --view il --save /out/proj/<bin>.json F F`, one process per
  repeat from an empty /out/proj. `functions` is the number of function blocks printed;
  `listed` is the count from `--functions` (its own timed figure is in `discovery`). `disk`
  is the project size (the IL dump the adapter keeps for parsing is `dump_bytes`).
- first_answer: one `--diff sub_<hex> --view il F F` process with no project.
- warm_read: one `--open PROJECT --diff sub_<hex> --view il` process on analyse()'s
  project (`warm_cache_used: True`; the match is reused and the IL is decoded again).
- decompile: the function's block from analyse()'s dump when it exists, else the
  first_answer process.
- list_functions, find_by_name, find_by_address: one `--functions --format json` process
  each. find_by_address uses the listed sizes as extents.
- find_by_string, callers: one IL dump (`--open PROJECT --diff-all --all --view il` when
  analyse() left a project, else the cold self-diff), plus one `--functions` process to map
  the printed block names to addresses: 2 processes, or 1 with HERETICUS_REUSE_DUMP=1
  (analyse()'s dump is parsed, `reused_dump`).
  find_by_string: hereticus has no string query, but its IL prints a text an instruction
  points at as `&"text"` (first 40 chars + `...`, escape_debug). The adapter scans the
  file's non-executable sections for the text (ASCII, plus UTF-16LE in PE), and a block
  matches when it shows such a literal (cut literals are resolved against the scanned
  whole strings) or uses a matching string's start address as an `@0x<va>` operand, which
  is how wide strings appear (`agent_side_scan`). Strings reached through pointer tables
  or CFStrings are missed. callers: blocks with
  `call NAME` / `goto NAME` (tail calls) naming the target. Both are `approximate`.
- xrefs_to: unsupported. No xref surface, and the listings print no instruction addresses.

Every process runs in the offline bubblewrap sandbox below, pinned with taskset, with GNU
time INSIDE bwrap (outside, the PID namespace hides the tool's rusage; see README.md).
Measured on this host: wall time is several times user+system CPU even pinned to one CPU
(for example shell32 `--functions`: 30.8 s wall, 6.3 s CPU), so prefer `cpu`.
"""
import json
import os
import re
import shutil
import statistics
import struct
import subprocess
import tempfile
import time
from pathlib import Path

NAME = "hereticus"
VERSION = "29b2f1367743c43ba872da244f244c02f986a71d"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
PEER = PEER_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "0")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
ANALYSE_BUDGET = float(os.environ.get("SWEEP_BUDGET_S", "900"))
REUSE_DUMP = os.environ.get("HERETICUS_REUSE_DUMP") == "1"
GNU_TIME = "/usr/bin/time"
TOOL = "/tool/hereticus"
QUIET = ["--progress", "never", "--color", "never"]

_last_cost = {}


def last_cost():
    return dict(_last_cost)


# ------------------------------------------------------------------ sandbox

def sandbox(argv):
    """Offline bwrap: no network, read-only /usr, corpus at /corpus, PEER/bin at /tool,
    only PEER/out writable at /out (cwd)."""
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
        "--unshare-all", "--die-with-parent", "--new-session",
        "--clearenv",
        "--setenv", "PATH", "/usr/bin",
        "--setenv", "HOME", "/tmp",
        "--setenv", "LC_ALL", "C",
        "--chdir", "/out",
        *argv,
    ]


def corpus_path(binary):
    name = Path(binary).name
    if not (CORPUS / name).is_file():
        raise FileNotFoundError(f"{name} is not in {CORPUS}")
    return "/corpus/" + name


def run_measured(argv, *, timeout=None):
    """One sandboxed process: `taskset -c CPU bwrap ... /usr/bin/time -o ... argv`."""
    tdir = PEER / "out" / "time"
    tdir.mkdir(parents=True, exist_ok=True)
    fd, tf = tempfile.mkstemp(prefix="t-", dir=str(tdir))
    os.close(fd)
    cmd = ["taskset", "-c", str(CPU),
           *sandbox([GNU_TIME, "-q", "-f", "%e %U %S %M", "-o", f"/out/time/{Path(tf).name}",
                     *argv])]
    start = time.perf_counter()
    timed_out = False
    try:
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=timeout or TIMEOUT)
        out, err, code = proc.stdout, proc.stderr, proc.returncode
    except subprocess.TimeoutExpired as e:
        out, err, code, timed_out = e.stdout or b"", e.stderr or b"", None, True
    wall_outer = time.perf_counter() - start
    res = {"argv": list(argv), "wall_outer": wall_outer, "exit": code,
           "timed_out": timed_out,
           "stdout": out.decode("utf-8", "replace"), "stderr": err.decode("utf-8", "replace"),
           "wall": wall_outer, "cpu": None, "rss": None}
    try:
        lines = [l for l in Path(tf).read_text().splitlines() if l.strip()]
        nums = lines[-1].split() if lines else []
        if len(nums) == 4:
            res["wall"] = float(nums[0])
            res["cpu"] = float(nums[1]) + float(nums[2])
            res["rss"] = int(nums[3])
    except (OSError, ValueError):
        pass
    finally:
        os.unlink(tf)
    res["ok"] = code == 0 and not timed_out
    return res


def _error(r):
    if r.get("timed_out"):
        return "timeout"
    text = r["stderr"].strip() or r["stdout"].strip()
    lines = [ln for ln in text.splitlines() if ln.strip()]
    errs = [ln for ln in lines if "hereticus:" in ln or "rror" in ln or "panicked" in ln]
    return ((errs or lines or [f"exit {r['exit']}"])[-1])[:300]


def _med(vals):
    vals = [v for v in vals if v is not None]
    return statistics.median(vals) if vals else None


def _samples(runs):
    return [{k: r.get(k) for k in ("wall", "cpu", "rss", "exit", "timed_out")} for r in runs]


def _set_cost(runs, **extra):
    _last_cost.clear()
    _last_cost.update(wall=sum(r["wall"] or 0 for r in runs),
                      cpu=sum(r["cpu"] or 0 for r in runs),
                      rss=max((r["rss"] or 0 for r in runs), default=0),
                      processes=len(runs), **extra)
    bad = [r for r in runs if not r["ok"]]
    if bad:
        _last_cost["error"] = _error(bad[-1])


# ------------------------------------------------------------ tool surfaces

def _project(binary):
    return PEER / "out" / "proj" / (Path(binary).name + ".json")


def _inner(host):
    return "/out/" + str(Path(host).relative_to(PEER / "out"))


def _dump_path(binary, tag):
    return PEER / "out" / "dumps" / tag / (Path(binary).name + ".il")


def _list(binary):
    """(rec, functions or None): one `--functions --format json` process."""
    rec = run_measured([TOOL, "--functions", "--format", "json", *QUIET, corpus_path(binary)])
    if not rec["ok"]:
        return rec, None
    try:
        doc = json.loads(rec["stdout"])
    except ValueError as e:
        rec["ok"] = False
        rec["stderr"] += f"\nadapter: bad JSON from --functions: {e}"
        return rec, None
    rec["found_by"] = doc.get("found_by")
    rec["isa"] = doc.get("isa")
    return rec, doc.get("functions", [])


def _is_header(line, prev_blank):
    if not line or not prev_blank:
        return False
    c = line[0]
    return not c.isspace() and not ("─" <= c <= "╿")


def parse_dump(text):
    """[(name, body)] in printed order. Each block is a name line at column 0 after a
    blank line (or at the start), then its indented, box-drawn statements."""
    blocks, cur, prev_blank = [], None, True
    for line in text.splitlines():
        if _is_header(line, prev_blank):
            cur = [line.rstrip(), []]
            blocks.append(cur)
        elif cur is not None:
            cur[1].append(line)
        prev_blank = not line.strip()
    return [(n, "\n".join([n, *b]).rstrip("\n") + "\n") for n, b in blocks]


def _il_dump(binary, *, save=None, use_project=False, timeout=None):
    if use_project:
        argv = [TOOL, "--open", _inner(_project(binary)), "--diff-all", "--all",
                "--view", "il", *QUIET]
    else:
        f = corpus_path(binary)
        argv = [TOOL, "--diff-all", "--all", "--view", "il", *QUIET]
        if save:
            argv += ["--save", _inner(save)]
        argv += [f, f]
    rec = run_measured(argv, timeout=timeout)
    return rec, (rec["stdout"] if rec["ok"] else None)


def _one(binary, addr, *, warm):
    label = "sub_%x" % int(addr, 16)
    if warm:
        argv = [TOOL, "--open", _inner(_project(binary)), "--diff", label, "--view", "il",
                *QUIET]
    else:
        f = corpus_path(binary)
        argv = [TOOL, "--diff", label, "--view", "il", *QUIET, f, f]
    rec = run_measured(argv)
    text = None
    if rec["ok"]:
        blocks = parse_dump(rec["stdout"])
        text = blocks[0][1] if blocks else (rec["stdout"] or None)
    return rec, text


# ---------------------------------------------------------------- analysis

def supports(binary):
    rec, funcs = _list(binary)
    if funcs is None:
        return {"status": "failed", "detail": _error(rec)}
    code = sum(1 for f in funcs if f.get("holds") == "code")
    return {"status": "partial" if code else "failed",
            "detail": f"{len(funcs)} functions listed ({code} code, isa {rec.get('isa')}, "
                      f"found by {rec.get('found_by')}); no decompiler (per-instruction IL "
                      "listing only), no xrefs, no string search, no MCP"}


def analyse(binary):
    proj = _project(binary)
    proj.parent.mkdir(parents=True, exist_ok=True)
    runs, text = [], None
    for _ in range(REPEAT):
        if proj.exists():
            proj.unlink()
        rec, t = _il_dump(binary, save=proj, timeout=ANALYSE_BUDGET)
        runs.append(rec)
        if t is not None:
            text = t
        else:
            break
    good = [r for r in runs if r["ok"]]
    out = {"wall": _med(r["wall"] for r in good), "cpu": _med(r["cpu"] for r in good),
           "rss": _med(r["rss"] for r in good), "runs": _samples(runs),
           "route": "hereticus --diff-all --all --view il --save PROJECT F F (self-diff)",
           "functions": None, "disk": None, "kind": "il-listing", "approximate": True,
           "decompiled": False}
    if text is None:
        out.update(status="failed", error=_error(runs[-1]))
        if runs[-1].get("timed_out"):
            out["budget_s"] = ANALYSE_BUDGET
        return out
    host = _dump_path(binary, "analyse")
    host.parent.mkdir(parents=True, exist_ok=True)
    host.write_text(text)
    blocks = parse_dump(text)
    drec, funcs = _list(binary)
    out.update(functions=len(blocks), dump_bytes=host.stat().st_size,
               disk=proj.stat().st_size if proj.exists() else None,
               persisted="JSON project: both function tables and the match (no IL)",
               listed=len(funcs) if funcs is not None else None,
               discovery={"wall": drec["wall"], "cpu": drec["cpu"], "rss": drec["rss"],
                          "route": "hereticus --functions --format json F",
                          "found_by": drec.get("found_by")})
    # IL for every function printed, but it is not pseudocode.
    out["status"] = "partial"
    return out


def list_functions(binary):
    rec, funcs = _list(binary)
    _set_cost([rec], route="hereticus --functions --format json F")
    return [(hex(f["address"]), f["name"]) for f in sorted(funcs or [],
                                                            key=lambda f: f["address"])]


# --------------------------------------------------------------- decompile

def _timed(binary, addr, warm):
    runs, text = [], None
    for _ in range(REPEAT):
        rec, t = _one(binary, addr, warm=warm)
        runs.append(rec)
        if t is not None and text is None:
            text = t
        if not rec["ok"]:
            break
    good = [r for r in runs if r["ok"]]
    res = {"wall": _med(r["wall"] for r in good), "cpu": _med(r["cpu"] for r in good),
           "rss": _med(r["rss"] for r in good), "text": text, "processes": 1,
           "route": " ".join(runs[-1]["argv"]), "samples": _samples(runs),
           "kind": "il-listing", "approximate": True}
    if text is None:
        res["error"] = _error(runs[-1])
    return res


def first_answer(binary, addr):
    out = _timed(binary, addr, warm=False)
    out["cache"] = "none (self-diff of the corpus file, no project)"
    return out


def warm_read(binary, addr):
    if not _project(binary).is_file():
        out = _timed(binary, addr, warm=False)
        out.update(persisted=False, warm_cache_used=False,
                   note="no project from analyse(); fresh self-diff")
        return out
    out = _timed(binary, addr, warm=True)
    out.update(persisted="JSON project (match reused; IL decoded again)",
               warm_cache_used=True)
    return out


def decompile(binary, addr):
    """IL listing (approximate) from analyse()'s dump when present, else one process."""
    label = "sub_%x" % int(addr, 16)
    path = _dump_path(binary, "analyse")
    if path.is_file():
        rec, funcs = _list(binary)
        names = {f["name"] for f in funcs or [] if f["address"] == int(addr, 16)}
        names.add(label)
        for n, body in parse_dump(path.read_text("utf-8", "replace")):
            if n in names:
                _set_cost([rec], reused_dump=True, approximate=True)
                return body
    rec, text = _one(binary, addr, warm=_project(binary).is_file())
    _set_cost([rec], approximate=True)
    return text


# ------------------------------------------------------------- agent tasks

def _task(runs, answer, **extra):
    _set_cost(runs, **extra)
    return answer, len(runs)


def find_by_name(binary, name):
    """One `--functions` process; exact name match."""
    rec, funcs = _list(binary)
    if funcs is None:
        return _task([rec], None)
    hits = sorted({f["address"] for f in funcs if f["name"] == name})
    return _task([rec], [hex(a) for a in hits] or None,
                 route="hereticus --functions --format json F")


def find_by_address(binary, addr):
    """One `--functions` process; the listed function whose [address, address+size)
    contains `addr`."""
    rec, funcs = _list(binary)
    if funcs is None:
        return _task([rec], None)
    t = int(addr, 16)
    hit = [f for f in funcs if f["address"] <= t < f["address"] + max(f["size"], 1)]
    if not hit:
        return _task([rec], None, route="hereticus --functions --format json F")
    f = max(hit, key=lambda f: f["address"])
    return _task([rec], {"address": hex(f["address"]), "name": f["name"],
                         "holds": f.get("holds")},
                 route="hereticus --functions --format json F (listed sizes as extents)")


def _dump_and_names(binary):
    """(runs, blocks or None, {block name: [addr]}). The block names are mapped to
    addresses through one `--functions` listing (`sub_<hex>` names carry their own)."""
    runs, text, reused = [], None, False
    path = _dump_path(binary, "analyse")
    if REUSE_DUMP and path.is_file():
        text, reused = path.read_text("utf-8", "replace"), True
    else:
        rec, text = _il_dump(binary, use_project=_project(binary).is_file())
        runs.append(rec)
    lrec, funcs = _list(binary)
    runs.append(lrec)
    if text is None:
        return runs, None, {}, reused
    by_name = {}
    for f in funcs or []:
        by_name.setdefault(f["name"], []).append(f["address"])
    return runs, parse_dump(text), by_name, reused


def _addr_of(name, by_name):
    if name in by_name:
        return by_name[name]
    m = re.fullmatch(r"sub_([0-9a-f]+)", name)
    return [int(m.group(1), 16)] if m else []


def _string_addrs(binary, text):
    """Start VAs of NUL-terminated strings containing `text` in the file's allocated,
    non-executable sections (ELF, PE, Mach-O 64). Observed bytes scanned by the adapter,
    because hereticus has no string query."""
    data = (CORPUS / Path(binary).name).read_bytes()
    regions = []  # (va, bytes, utf16)
    if data[:4] == b"\x7fELF":
        e = "<" if data[5] == 1 else ">"
        shoff = struct.unpack_from(e + "Q", data, 0x28)[0]
        shentsize, shnum = struct.unpack_from(e + "HH", data, 0x3A)
        for i in range(shnum):
            o = shoff + i * shentsize
            sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
                e + "IQQQQ", data, o + 4)
            if sh_type == 1 and sh_flags & 0x2 and not sh_flags & 0x4:
                regions.append((sh_addr, data[sh_offset:sh_offset + sh_size], False))
    elif data[:2] == b"MZ":
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        nsec, = struct.unpack_from("<H", data, pe + 6)
        optsz, = struct.unpack_from("<H", data, pe + 20)
        opt = pe + 24
        base = struct.unpack_from("<Q", data, opt + 24)[0]
        for i in range(nsec):
            s = opt + optsz + 40 * i
            vsize, va, rawsz, rawptr = struct.unpack_from("<IIII", data, s + 8)
            ch, = struct.unpack_from("<I", data, s + 36)
            if ch & 0x20000000 or not ch & 0x40:
                continue
            blob = data[rawptr:rawptr + min(rawsz, vsize or rawsz)]
            regions.append((base + va, blob, False))
            regions.append((base + va, blob, True))
    elif data[:4] == b"\xcf\xfa\xed\xfe":
        ncmds, = struct.unpack_from("<I", data, 16)
        off = 32
        for _ in range(ncmds):
            cmd, size = struct.unpack_from("<II", data, off)
            if cmd == 0x19:
                nsects, = struct.unpack_from("<I", data, off + 64)
                for j in range(nsects):
                    s = off + 72 + 80 * j
                    addr, ssize, soff = struct.unpack_from("<QQI", data, s + 32)
                    flags, = struct.unpack_from("<I", data, s + 64)
                    if flags & 0x80000400 or (flags & 0xFF) in (1, 0xC, 0x12) or not soff:
                        continue
                    regions.append((addr, data[soff:soff + ssize], False))
            off += size
    found = {}  # start VA -> the whole string
    for va, sec, utf16 in regions:
        if utf16:
            needle = text.encode("utf-16-le")
            pos = sec.find(needle)
            while pos >= 0:
                start = pos - (pos % 2)
                while start >= 2 and sec[start - 2:start] != b"\0\0":
                    start -= 2
                end = start
                while end + 1 < len(sec) and sec[end:end + 2] != b"\0\0":
                    end += 2
                found[va + start] = sec[start:end].decode("utf-16-le", "replace")
                pos = sec.find(needle, pos + 1)
        else:
            needle = text.encode()
            pos = sec.find(needle)
            while pos >= 0:
                start = sec.rfind(b"\0", 0, pos) + 1
                end = sec.find(b"\0", pos)
                found[va + start] = sec[start:end if end >= 0 else len(sec)].decode(
                    "utf-8", "replace")
                pos = sec.find(needle, pos + 1)
    return found


# The IL shows a text an instruction points at as `&"text"`, `&"text"[off]` or
# `["text"]`: its first 40 chars, plus `...` when longer, then Rust's escape_debug
# (hereticus-view/src/lib.rs, Pointed::of).
_IL_TEXT = re.compile(r'[&\[]"((?:[^"\\]|\\.)*)"')
_ESC = re.compile(r"\\(u\{[0-9a-fA-F]+\}|.)")
_ESC_MAP = {"n": "\n", "t": "\t", "r": "\r", "0": "\0"}


def _unescape(s):
    def sub(m):
        g = m.group(1)
        if g.startswith("u{"):
            return chr(int(g[2:-1], 16))
        return _ESC_MAP.get(g, g)
    return _ESC.sub(sub, s)


def _shown(s):
    return s[:40] + ("..." if len(s.encode()) > 40 else "")


def find_by_string(binary, text):
    """Functions whose IL shows a matching text literal (`&"..."`, possibly cut at 40
    chars), or uses the start address of a matching string as an `@0x<va>` operand (wide
    strings are printed that way). The strings come from an adapter-side scan of the
    file, which also resolves cut literals to whole strings."""
    runs, blocks, by_name, reused = _dump_and_names(binary)
    if blocks is None:
        return _task(runs, None)
    strings = _string_addrs(binary, text)
    addrs = sorted(strings)
    shown = {_shown(s) for s in strings.values()}
    pats = [re.compile(r"@0x0*%x\b" % a) for a in addrs]

    def literal_hit(body):
        for raw in _IL_TEXT.findall(body):
            lit = _unescape(raw)
            if lit in shown or text in (lit[:-3] if lit.endswith("...") else lit):
                return True
        return False

    hits, unmapped = set(), []
    for name, body in blocks:
        if literal_hit(body) or any(p.search(body) for p in pats):
            a = _addr_of(name, by_name)
            hits.update(a)
            if not a:
                unmapped.append(name)
    return _task(runs, [hex(a) for a in sorted(hits)] or None, approximate=True,
                 agent_side_scan=True, matching_strings=len(addrs), reused_dump=reused,
                 unmapped_blocks=unmapped,
                 source="text literals and string start addresses (adapter scan) in the IL")


def xrefs_to(binary, addr):
    """Unsupported: no xref surface, and the listings print no instruction addresses."""
    _set_cost([], unsupported="no xref query; IL/asm listings carry no instruction addresses")
    return None, None


def callers(binary, addr):
    """Blocks whose IL has `call NAME` or `goto NAME` (tail call) for the target, where
    NAME is its listed name, the name without `@plt`, `sub_<hex>` or `@0x<hex>`."""
    runs, blocks, by_name, reused = _dump_and_names(binary)
    if blocks is None:
        return _task(runs, None)
    t = int(addr, 16)
    names = {n for n, a in by_name.items() if t in a}
    names |= {n[:-4] for n in names if n.endswith("@plt")}
    names |= {"sub_%x" % t, "@0x%x" % t}
    alt = "|".join(re.escape(n) for n in sorted(names, key=len, reverse=True))
    pat = re.compile(r"\b(?:call|goto)\s+(?:%s)\s*$" % alt, re.M)
    hits, unmapped = set(), []
    for name, body in blocks:
        own = _addr_of(name, by_name)
        if t in own:
            continue
        if pat.search(body.split("\n", 1)[1] if "\n" in body else ""):
            hits.update(own)
            if not own:
                unmapped.append(name)
    return _task(runs, [hex(a) for a in sorted(hits)] or None, approximate=True,
                 reused_dump=reused, unmapped_blocks=unmapped,
                 source="direct `call NAME` / `goto NAME` statements in the IL listing")
