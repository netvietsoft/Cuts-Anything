"""Adapter for univdreams (https://github.com/KarpelesLab/univdreams), the `ud` CLI.

Interface: see README.md in this directory. Standard library only; run inside WSL/Linux
as root (the peer directories are under /root).

Build (commit 5d24cd5, crate 0.5.1, default features `cli` + `sleigh` only): `cargo fetch`
in the network sandbox, then `cargo build --release --offline` in the offline sandbox with
`CC=gcc` and `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=gcc` (the sandbox does not
mount /etc/alternatives, so /usr/bin/cc is a dangling link inside it). No Cargo.lock is
committed upstream; the one `cargo fetch` resolved is in src/Cargo.lock (sha256
578b896c...b360). Binary: bin/ud.

What univdreams offers headlessly (read from README, docs/source-language.md, --help and
src/bin/ud/main.rs):
- `ud decompile <file> [-o out.ud]`: the ONLY analysis entry point. It decompiles the
  whole file to `.ud` source, the project's byte-exact round-trip language: an `@module`
  header (every header field), one `@section` per section, `@raw`/`@strings` data items
  and one `fn NAME() { ... }` block per discovered function. Bodies mix lifted statements
  (`if`/`goto`/`switch`, assignments, `sub_12dc() #[target=0x12dc]` calls, inline string
  literals such as `&[&"bad allocation"]`) with `@asm("text", [bytes])` lines, and most
  statements carry their pinned encoding bytes. For ELF the source is compiled back by
  default and a function that does not rebuild is kept as `@raw` (stderr warning).
- No per-function decompile, no function list, no xrefs/callers query, no search, no
  cache/database/project, no MCP or HTTP server. (`analyze` is an emulator; `evm` and
  `solana` fetch from the network and are never used.)

Addresses. A function's address is explicit only when the tool prints `@addr(0x..)`
before it; the decompiler drops `@addr` whenever the function starts exactly where the
previous item ended, because its address is then implied by the byte sizes. The adapter
takes the address from `@addr`, else from a `sub_<hex>` name (upstream's convention:
"that name encodes the address"), else from lifted call statements that name the block
(`_obstack_newchunk() #[target=0x488c0]`; only for a unique block name with one agreed
target), else reports None: it does not re-encode instructions to recover implied
addresses. analyse() counts each source. PE output uses RVAs (`@addr`, `sub_` names, `#[target=]`);
the adapter adds the `image_base` printed in the `@module` header so every address is a
VA like the other tools'. ELF and Mach-O output is already in VAs.

Costs. Every question needs one whole-binary `ud decompile` process (there is nothing
narrower and nothing persisted), so first_answer, every agent task and warm_read each
cost a full decompile; `disk` is 0 (the .ud text is output, reported as
`output_bytes`, and deleted). decompile() and list_functions() reuse one parsed .ud per
binary held in this Python process (stated as `adapter_cache`), so a bulk read over a
sample does not re-run the tool per function. Agent answers are the adapter's text
search over that one output (which an agent would have to page through itself:
`output_bytes` says how much); `calls_needed` counts ud processes.

Every peer process runs inside the offline bubblewrap sandbox below, pinned with taskset
and with GNU time inside the sandbox around the tool (see the README warning).
"""
import os
import re
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

NAME = "univdreams"
VERSION = "5d24cd576f25bc084b75b405124201ad49fb8ddd"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
PEER = PEER_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "2")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
GNU_TIME = "/usr/bin/time"

CLI = "/tool/ud"
# Extra `ud decompile` flags. Default: none (the tool's default, which compiles ELF
# output back and keeps non-rebuilding code as @raw). UD_DECOMPILE_ARGS=--no-verify
# skips that check: much less CPU, and python3.12 then yields functions at all.
DECOMPILE_ARGS = os.environ.get("UD_DECOMPILE_ARGS", "").split()
TIME_FILE = ".gnu-time"
OUT_FILE = "out.ud"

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
        "--setenv", "XDG_CACHE_HOME", home + "/cache",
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


def _tree_bytes(path, skip=()):
    total = 0
    for base, _dirs, names in os.walk(path):
        for n in names:
            if n in skip and base == str(path):
                continue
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


def timed_argv(argv, work):
    """`taskset -c CPU bwrap ... /usr/bin/time -o /out/<work>/.gnu-time <argv>`."""
    return ["taskset", "-c", CPU,
            *sandbox([GNU_TIME, "-q", "-f", "%e %U %S %M", "-o", f"/out/{work}/{TIME_FILE}", *argv],
                     work=work)]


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


def run_decompile(binary, extra=None):
    """One sandboxed, timed `ud decompile /corpus/<binary> -o /out/work/<run>/out.ud`.
    Returns wall/cpu/rss (GNU time, inside the sandbox), exit, stderr, the .ud text,
    output_bytes and disk (bytes left in the per-run dir besides out.ud and the time
    file; expected 0)."""
    work = _fresh_work()
    rel = f"work/{work.name}"
    args = DECOMPILE_ARGS if extra is None else extra
    cmd = timed_argv([CLI, "decompile", *args, corpus_path(binary), "-o", f"/out/{rel}/{OUT_FILE}"],
                     rel)
    start = time.perf_counter()
    timed_out = False
    try:
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=TIMEOUT)
        out, err, code = proc.stdout, proc.stderr, proc.returncode
    except subprocess.TimeoutExpired as e:
        out, err, code, timed_out = e.stdout or b"", e.stderr or b"", None, True
    wall = time.perf_counter() - start
    figures = _gnu_time(work / TIME_FILE)
    text = None
    try:
        text = (work / OUT_FILE).read_text("utf-8", "replace")
    except OSError:
        pass
    disk = _tree_bytes(work, skip=(OUT_FILE, TIME_FILE))
    _rm_tree(work)
    res = {"wall_outer": wall, "exit": code, "timed_out": timed_out, "disk": disk,
           "stdout": out.decode("utf-8", "replace"), "stderr": err.decode("utf-8", "replace"),
           "text": text if code == 0 else None,
           "output_bytes": len(text.encode("utf-8")) if text else 0}
    res.update(figures or {"wall": wall, "cpu": None, "rss": None})
    return res


def _error(r):
    if r["timed_out"]:
        return f"timeout after {TIMEOUT}s"
    tail = (r["stderr"].strip() or r["stdout"].strip()).splitlines()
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


def _cost(runs, **extra):
    _last_cost.clear()
    _last_cost.update(wall=sum(r["wall"] for r in runs),
                      cpu=sum(r["cpu"] or 0.0 for r in runs),
                      rss=max((r["rss"] or 0) for r in runs), processes=len(runs),
                      output_bytes=sum(r["output_bytes"] for r in runs), **extra)
    bad = [r for r in runs if r["exit"] != 0]
    if bad:
        _last_cost["error"] = _error(bad[-1])


# ------------------------------------------------------------------ .ud parsing

_FN = re.compile(r"^(\s*)fn ([^\s(]+)\(")
_ADDR = re.compile(r"^\s*@addr\((0x[0-9a-fA-F]+)\)\s*$")
_SUB = re.compile(r"sub_([0-9a-fA-F]+)")
_KEPT = re.compile(r"(\d+|all) (?:function\(s\)|code) kept as bytes")
_TARGET = re.compile(r"#\[[^\]]*\btarget=(0x[0-9a-fA-F]+)")
_CALLNAME = re.compile(r"^\s*([A-Za-z_.$@][\w.$@]*)\([^\n]*\)\s*#\[[^\]\n]*\btarget=(0x[0-9a-fA-F]+)", re.M)
_STRLIT = re.compile(r'"((?:[^"\\]|\\.)*)"')


class Ud:
    """Parsed `ud decompile` output: functions with name, address source, body text."""

    def __init__(self, text, stderr=""):
        self.text = text
        lines = text.splitlines()
        m = re.search(r"^\s*image_base:\s*(0x[0-9a-fA-F]+)", text[:200000], re.M)
        fmt = re.search(r'^\s*format:\s*"([^"]+)"', text[:4000], re.M)
        arch = re.search(r'^\s*arch:\s*"([^"]+)"', text[:4000], re.M)
        self.format = fmt.group(1) if fmt else None
        self.arch = arch.group(1) if arch else None
        self.base = int(m.group(1), 16) if (m and self.format == "pe") else 0
        k = _KEPT.search(stderr or "")
        self.kept_as_bytes = (k.group(1) if k.group(1) == "all" else int(k.group(1))) if k else 0
        self.funcs = []
        pending = None
        i = 0
        while i < len(lines):
            line = lines[i]
            am = _ADDR.match(line)
            if am:
                pending = int(am.group(1), 16)
                i += 1
                continue
            fm = _FN.match(line)
            if not fm:
                if line.strip():
                    pending = None
                i += 1
                continue
            indent, name = fm.group(1), fm.group(2)
            end = i + 1
            if not line.rstrip().endswith("}"):
                close = indent + "}"
                while end < len(lines) and lines[end].rstrip() != close:
                    end += 1
                end += 1
            src = None
            if pending is not None:
                addr, src = pending + self.base, "addr"
            else:
                sm = _SUB.fullmatch(name)
                addr, src = ((int(sm.group(1), 16) + self.base, "name") if sm else (None, None))
            start = i - 1 if pending is not None else i
            self.funcs.append({"name": name, "addr": addr, "addr_source": src,
                               "lines": (start, min(end, len(lines))), "index": len(self.funcs)})
            self._lines = lines
            pending = None
            i = end
        self._lines = lines
        # Third address source: lifted call statements print the callee's name and
        # address (`_obstack_newchunk() #[target=0x488c0]`). Used for a block with no
        # @addr and no sub_ name when its name is unique among blocks and every call
        # naming it gives the same target.
        counts = {}
        for f in self.funcs:
            counts[f["name"]] = counts.get(f["name"], 0) + 1
        targets = {}
        for m in _CALLNAME.finditer(text):
            targets.setdefault(m.group(1), set()).add(int(m.group(2), 16))
        for f in self.funcs:
            t = targets.get(f["name"])
            if f["addr"] is None and counts[f["name"]] == 1 and t and len(t) == 1:
                f["addr"], f["addr_source"] = next(iter(t)) + self.base, "call_target"
        known = sorted((f["addr"], f["index"]) for f in self.funcs if f["addr"] is not None)
        self.known = known

    def asm_lines(self):
        return self.text.count("@asm(")

    def undecoded_lines(self):
        """Instruction words the decoder printed as `<arm64 0x....>` placeholders."""
        return len(re.findall(r'<\w+ 0x[0-9a-f]{8}>', self.text))

    def body(self, f):
        a, b = f["lines"]
        return "\n".join(self._lines[a:b])

    def by_addr(self, addr):
        for f in self.funcs:
            if f["addr"] == addr:
                return f
        return None

    def containing(self, addr):
        """Function with the greatest known start <= addr. Its end is not printed, so the
        bound is the next item in declaration order; `exact` is False when an
        unaddressed function sits between it and the next known start."""
        best = None
        for a, idx in self.known:
            if a <= addr:
                best = (a, idx)
            else:
                break
        if best is None:
            return None, False
        f = self.funcs[best[1]]
        nxt = next((x for x in self.funcs[f["index"] + 1:]), None)
        exact = nxt is None or nxt["addr"] is not None
        return f, exact

    def rva_or_va(self, v):
        return v + self.base


_parsed = {}


def _parsed_ud(binary):
    """One decompile per binary per Python process (adapter_cache)."""
    p = _parsed.get(binary)
    if p is None:
        r = run_decompile(binary)
        if r["text"] is None:
            raise RuntimeError(f"ud decompile failed: {_error(r)}")
        p = _parsed[binary] = Ud(r["text"], r["stderr"])
    return p


def _hexs(v):
    return hex(v) if isinstance(v, int) else hex(int(v, 16))


def _int(v):
    return v if isinstance(v, int) else int(v, 16)


# ------------------------------------------------------------------ interface

def supports(binary):
    """One whole decompile. `supported` when it exits 0 with addressed functions;
    `partial` when some functions were kept as raw bytes or have no address; `failed`
    otherwise (`unsupported` when ud names the format/arch as unsupported)."""
    r = run_decompile(binary)
    if r["text"] is None:
        detail = _error(r)
        return {"status": "unsupported" if "nsupported" in detail or "unknown" in detail.lower()
                else "failed", "detail": detail}
    ud = Ud(r["text"], r["stderr"])
    n = len(ud.funcs)
    unaddr = sum(1 for f in ud.funcs if f["addr"] is None)
    undecoded = ud.undecoded_lines()
    base = {"format": ud.format, "arch": ud.arch, "functions": n, "unaddressed": unaddr,
            "kept_as_bytes": ud.kept_as_bytes, "undecoded_asm_lines": undecoded,
            "cpu": r["cpu"], "rss": r["rss"], "output_bytes": r["output_bytes"]}
    if not n and ud.kept_as_bytes == "all" and "--no-verify" not in DECOMPILE_ARGS:
        r2 = run_decompile(binary, extra=[*DECOMPILE_ARGS, "--no-verify"])
        n2 = len(Ud(r2["text"]).funcs) if r2["text"] is not None else 0
        return {"status": "partial" if n2 else "failed", **base,
                "no_verify": {"functions": n2, "cpu": r2["cpu"], "rss": r2["rss"]},
                "detail": f"{ud.format} {ud.arch}: default decompile kept all code as bytes "
                          f"(its source did not compile back), 0 fn; with --no-verify fn={n2}"}
    if not n:
        return {"status": "unsupported", **base,
                "detail": f"{ud.format} {ud.arch}: no fn blocks (only an informational "
                          f"listing in comments); {undecoded} undecoded instruction lines"}
    if n <= 1 or undecoded * 2 > ud.asm_lines():
        return {"status": "unsupported", **base,
                "detail": f"{ud.format} {ud.arch}: fn={n}, {undecoded} of {ud.asm_lines()} "
                          "@asm lines are undecoded `<arch 0x..>` words; no function discovery"}
    status = "partial" if (unaddr or ud.kept_as_bytes) else "supported"
    return {"status": status, **base,
            "detail": f"{ud.format} {ud.arch} fn={n} unaddressed={unaddr} "
                      f"kept_as_bytes={ud.kept_as_bytes}"}


def analyse(binary):
    """`ud decompile <file> -o out.ud` from nothing, REPEAT times. functions = `fn`
    blocks; nothing is persisted (disk 0, the .ud is output, see output_bytes). The
    last run's parse is kept in adapter_cache for list_functions/decompile."""
    runs, ud = [], None
    for _ in range(REPEAT):
        r = run_decompile(binary)
        runs.append(r)
        if r["text"] is not None:
            ud = Ud(r["text"], r["stderr"])
        r["text"] = None
    if ud is None:
        return _median_runs(runs, functions=None, disk=None, status="failed",
                            error=_error(runs[-1]))
    _parsed[binary] = ud
    unaddr = sum(1 for f in ud.funcs if f["addr"] is None)
    return _median_runs(runs, functions=len(ud.funcs), disk=max(r["disk"] for r in runs),
                        status="partial" if (unaddr or ud.kept_as_bytes) else "complete",
                        persisted=False, output_bytes=runs[-1]["output_bytes"],
                        addressed=len(ud.funcs) - unaddr, unaddressed=unaddr,
                        addr_from_directive=sum(1 for f in ud.funcs if f["addr_source"] == "addr"),
                        addr_from_sub_name=sum(1 for f in ud.funcs if f["addr_source"] == "name"),
                        addr_from_call_target=sum(1 for f in ud.funcs
                                                  if f["addr_source"] == "call_target"),
                        kept_as_bytes=ud.kept_as_bytes, format=ud.format, arch=ud.arch)


def _fn_text(ud, addr):
    f = ud.by_addr(addr)
    exact = True
    if f is None:
        f, exact = ud.containing(addr)
        exact = False
    return (ud.body(f) if f else None), f, exact


def first_answer(binary, addr):
    """One whole `ud decompile` process (the only way to get any function), then the
    `fn` block at addr (or, flagged `exact_start: False`, the one containing it)."""
    a = _int(addr)
    runs, text, info = [], None, {}
    for _ in range(REPEAT):
        r = run_decompile(binary)
        runs.append(r)
        if text is None and r["text"] is not None:
            ud = Ud(r["text"], r["stderr"])
            text, f, exact = _fn_text(ud, a)
            if f:
                info = {"name": f["name"], "exact_start": exact}
        r["text"] = None
    out = _median_runs(runs, text=text, processes=1, output_bytes=runs[-1]["output_bytes"], **info)
    if not text:
        out["error"] = _error(runs[-1]) if runs[-1]["exit"] != 0 else "no function at address"
    return out


def warm_read(binary, addr):
    """univdreams persists nothing, so a read from a fresh process is a whole decompile
    again: identical to first_answer (persisted=False, warm_cache_used=False)."""
    out = first_answer(binary, addr)
    out["persisted"] = False
    out["warm_cache_used"] = False
    return out


def list_functions(binary):
    """Every `fn` block, in address order; functions whose address the output does not
    state (no @addr, not a sub_<hex> name) come last with addr None."""
    ud = _parsed_ud(binary)
    rows = [(_hexs(f["addr"]) if f["addr"] is not None else None, f["name"]) for f in ud.funcs]
    return sorted(rows, key=lambda r: (r[0] is None, int(r[0], 16) if r[0] else 0))


def decompile(binary, addr):
    """The `fn` block starting at addr, exactly as printed (pinned byte lists included),
    from the cached parse. None when no function starts there."""
    f = _parsed_ud(binary).by_addr(_int(addr))
    return _parsed_ud(binary).body(f) if f else None


# ------------------------------------------------------------------ agent tasks
# One fresh `ud decompile` per task (cold, like the Borer gate's cli_cold rows); the
# answer is a text search over its output.

def _task_ud(binary):
    r = run_decompile(binary)
    ud = Ud(r["text"], r["stderr"]) if r["text"] is not None else None
    r["text"] = None
    return r, ud


def find_by_name(binary, name):
    """Function blocks named `name` (also tried with a leading underscore removed or
    added, Mach-O style) in one decompile."""
    r, ud = _task_ud(binary)
    if ud is None:
        _cost([r])
        return None, 1
    alts = {name, name[1:] if name.startswith("_") else "_" + name}
    hits = [f for f in ud.funcs if f["name"] in alts]
    addrs = sorted({_hexs(f["addr"]) for f in hits if f["addr"] is not None}, key=lambda a: int(a, 16))
    _cost([r], matched_blocks=len(hits), matched_without_address=sum(1 for f in hits if f["addr"] is None))
    return (addrs or None), 1


def find_by_address(binary, addr):
    """The block with the greatest stated start <= addr (one decompile). Function ends
    are implied, not printed; `exact` in last_cost() is False when an unaddressed
    function follows it."""
    r, ud = _task_ud(binary)
    if ud is None:
        _cost([r])
        return None, 1
    f, exact = ud.containing(_int(addr))
    _cost([r], exact=exact, approximate=not exact)
    return ({"address": _hexs(f["addr"]), "name": f["name"]} if f else None), 1


def find_by_string(binary, text):
    """Functions whose body contains a string literal that contains `text`: the
    decompiler resolves string operands inline (`rdx = &[&"FailFast"]`). One decompile."""
    r, ud = _task_ud(binary)
    if ud is None:
        _cost([r])
        return None, 1
    found, sites, unaddr = set(), 0, 0
    for f in ud.funcs:
        hit = False
        for line in ud.body(f).splitlines():
            s = line.strip()
            if s.startswith("@asm(") or s.startswith("@raw(") or s.startswith("//"):
                continue
            if any(text in lit for lit in _STRLIT.findall(s)):
                sites += 1
                hit = True
        if hit:
            if f["addr"] is None:
                unaddr += 1
            else:
                found.add(f["addr"])
    _cost([r], ref_sites=sites, functions_without_address=unaddr)
    return (sorted((_hexs(a) for a in found), key=lambda a: int(a, 16)) or None), 1


def _is_call(stmt):
    s = stmt.strip()
    return not (s.startswith("if ") or s.startswith("if(") or s.startswith("goto ")
                or s.startswith("}") or s.startswith("tail_") or s.startswith("@")
                or s.startswith("switch") or s.startswith("return"))


def xrefs_to(binary, addr):
    """Not answerable: the output gives no per-instruction addresses, so reference
    *source* addresses cannot be stated. last_cost() records the function-level
    matches (`#[target=..]` attributes naming addr) for reference."""
    r, ud = _task_ud(binary)
    if ud is None:
        _cost([r])
        return None, 1
    a = _int(addr)
    funcs = set()
    for f in ud.funcs:
        for t in _TARGET.findall(ud.body(f)):
            if ud.rva_or_va(int(t, 16)) == a and f["addr"] is not None:
                funcs.add(_hexs(f["addr"]))
    _cost([r], unsupported="no instruction addresses in .ud output",
          referencing_functions=sorted(funcs, key=lambda x: int(x, 16)))
    return None, 1


def callers(binary, addr):
    """Entry addresses of functions with a lifted call statement `f(...) #[target=addr]`
    (one decompile). Calls left as `@asm("call ...")` lines, indirect calls and calls
    from unaddressed functions are not counted (the latter reported in last_cost)."""
    r, ud = _task_ud(binary)
    if ud is None:
        _cost([r])
        return None, 1
    a = _int(addr)
    found, sites, unaddr = set(), 0, 0
    for f in ud.funcs:
        for line in ud.body(f).splitlines():
            m = _TARGET.search(line)
            if m and _is_call(line) and ud.rva_or_va(int(m.group(1), 16)) == a:
                sites += 1
                if f["addr"] is None:
                    unaddr += 1
                else:
                    found.add(f["addr"])
    _cost([r], call_sites=sites, call_sites_in_unaddressed=unaddr)
    return (sorted((_hexs(x) for x in found), key=lambda x: int(x, 16)) or None), 1
