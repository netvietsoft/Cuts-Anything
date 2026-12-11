"""rair adapter (https://github.com/rair-project/rair, commit 1f0d873).

Interface: see README.md in this directory.

rair is an early radare2 rewrite that, at this commit, is only an interactive
hex/IO REPL (rustyline). It does not parse PE, ELF or Mach-O, has no
disassembler, function discovery, cross-references, string search or
decompiler, no MCP server and no batch/JSON mode. The only scriptable surface
is piping REPL commands on stdin: `rair /corpus/<binary>` opens the file
read-only as raw bytes at physical address 0; `s <offset>` seeks, `px <n>`
hexdumps, `q` quits.

So this adapter reports explicit unsupported states for every analysis
question (functions, pseudocode, xrefs, callers, find-*), and measures only
what rair can do: open a file (`analyse` -> load cost, `functions: None`) and
hexdump the bytes at a function address (`first_answer`/`warm_read` ->
`text: None` plus a `hexdump` field). The VA -> file-offset translation for
the hexdump is done by THIS ADAPTER (minimal ELF64 / PE32+ / Mach-O 64 header
parsing in Python), not by rair, and is flagged `offset_from: "adapter"`.

Measurement note: rair runs inside the offline bubblewrap sandbox. GNU time is
started INSIDE the sandbox, directly around rair, because with --unshare-all
bwrap's PID namespace hides the tool's rusage from a GNU time outside bwrap
(an outside /usr/bin/time reports 0.00 s CPU and bwrap's own ~2 MiB RSS).
taskset is applied outside; the affinity is inherited.

rair saves REPL history to $HOME/.local/share/rair/history after every line
(and panics if the directory is missing); HOME=/tmp is a tmpfs in the sandbox
and the directory is created before rair starts.

Python 3 standard library only. Run inside WSL/Linux as root.
"""
import os
import re
import statistics
import struct
import subprocess
import time
import uuid
from pathlib import Path

NAME = "rair"
VERSION = "1f0d87376769a3ef378af581692e7fb8028d7c38"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
PEER = PEER_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "0")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
HEXDUMP_BYTES = 64

TOOL = "/tool/rair"
CAPABILITY = ("raw byte I/O only (open, map, seek, hexdump); no executable format parsing, "
              "disassembly, function discovery, xrefs, string search, decompiler or MCP")

_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_last_cost = {}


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
        "--setenv", "PATH", "/usr/bin",
        "--unshare-all", "--die-with-parent", "--new-session",
        "--chdir", "/out",
        *argv,
    ]


def run(binary, commands, timeout=None):
    """One sandboxed `rair /corpus/<binary>` process fed `commands` (REPL lines)
    on stdin, pinned with taskset, timed by GNU time inside the sandbox.
    Returns wall/cpu (user+sys) seconds, rss KiB, exit code, stdout (ANSI
    colours stripped), stderr."""
    tdir = PEER / "out" / "time"
    tdir.mkdir(parents=True, exist_ok=True)
    tname = f"{uuid.uuid4().hex}.txt"
    inner = ("mkdir -p /tmp/.local/share/rair && exec /usr/bin/time -q -f '%e %U %S %M' "
             f"-o /out/time/{tname} {TOOL} \"$1\"")
    full = ["taskset", "-c", CPU, *bwrap_argv(["sh", "-c", inner, "sh", f"/corpus/{binary}"])]
    stdin = ("\n".join([*commands, "q"]) + "\n").encode()
    start = time.perf_counter()
    try:
        proc = subprocess.run(full, input=stdin, capture_output=True, timeout=timeout or TIMEOUT)
        code, out, err, timed_out = proc.returncode, proc.stdout, proc.stderr, False
    except subprocess.TimeoutExpired as e:
        code, out, err, timed_out = None, e.stdout or b"", e.stderr or b"", True
    outer_wall = time.perf_counter() - start
    rec = {"wall": None, "cpu": None, "rss": None, "outer_wall": outer_wall,
           "exit": code, "timed_out": timed_out}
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
    return rec["exit"] == 0 and not rec["timed_out"] and "Error" not in rec["stderr"]


def _median(recs, key):
    vals = [r[key] for r in recs if r.get(key) is not None]
    return statistics.median(vals) if vals else None


def _slim(rec):
    keep = {k: v for k, v in rec.items() if k not in ("stdout", "stderr")}
    if not _ok(rec):
        keep["stderr_head"] = rec["stderr"][:300]
    return keep


def _summary(recs):
    return {"wall": _median(recs, "wall"), "cpu": _median(recs, "cpu"),
            "rss": _median(recs, "rss"), "runs": [_slim(r) for r in recs]}


# --- adapter-side VA -> file offset (rair itself has no loader) ------------

def va_to_offset(binary, addr):
    """File offset of virtual address `addr` in a thin ELF64, PE32+ or Mach-O
    64 file, or None. Done by the adapter, not by rair."""
    va = int(addr, 16) if isinstance(addr, str) else int(addr)
    data = (CORPUS / binary).read_bytes()
    try:
        if data[:4] == b"\x7fELF" and data[4] == 2:
            end = "<" if data[5] == 1 else ">"
            phoff, = struct.unpack_from(end + "Q", data, 0x20)
            phentsize, phnum = struct.unpack_from(end + "HH", data, 0x36)
            for i in range(phnum):
                p = phoff + i * phentsize
                ptype, = struct.unpack_from(end + "I", data, p)
                off, vaddr, _pa, filesz = struct.unpack_from(end + "QQQQ", data, p + 8)
                if ptype == 1 and vaddr <= va < vaddr + filesz:
                    return off + va - vaddr
            return None
        if data[:2] == b"MZ":
            pe, = struct.unpack_from("<I", data, 0x3C)
            nsec, = struct.unpack_from("<H", data, pe + 6)
            optsize, = struct.unpack_from("<H", data, pe + 20)
            opt = pe + 24
            magic, = struct.unpack_from("<H", data, opt)
            base = (struct.unpack_from("<Q", data, opt + 24)[0] if magic == 0x20B
                    else struct.unpack_from("<I", data, opt + 28)[0])
            rva = va - base
            sec = opt + optsize
            for i in range(nsec):
                s = sec + i * 40
                vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", data, s + 8)
                if vaddr <= rva < vaddr + max(vsize, rawsize) and rva - vaddr < rawsize:
                    return rawptr + rva - vaddr
            return None
        if data[:4] == b"\xcf\xfa\xed\xfe":
            ncmds, = struct.unpack_from("<I", data, 16)
            p = 32
            for _ in range(ncmds):
                cmd, size = struct.unpack_from("<II", data, p)
                if cmd == 0x19:  # LC_SEGMENT_64
                    vmaddr, _vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", data, p + 24)
                    if vmaddr <= va < vmaddr + filesize:
                        return fileoff + va - vmaddr
                p += size
            return None
    except struct.error:
        return None
    return None


def _format(binary):
    head = (CORPUS / binary).read_bytes()[:4]
    if head == b"\x7fELF":
        return "elf"
    if head[:2] == b"MZ":
        return "pe"
    if head in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return "macho"
    return "unknown"


# --- interface ---------------------------------------------------------------

def supports(binary):
    """rair opens every corpus file, but only as raw bytes."""
    rec = run(binary, ["files"])
    if not _ok(rec) or f"/corpus/{binary}" not in rec["stdout"]:
        return {"status": "failed", "detail": (rec["stderr"] or rec["stdout"])[:300]}
    return {"status": "unsupported",
            "detail": f"opens the {_format(binary)} file as raw bytes; {CAPABILITY}"}


def analyse(binary):
    """No whole-binary analysis exists. Measures opening the file and quitting
    (the load cost), REPEAT times. functions is None (not 0: unsupported)."""
    recs = [run(binary, ["files"]) for _ in range(REPEAT)]
    ok = all(_ok(r) for r in recs)
    res = {**_summary(recs), "functions": None, "disk": 0, "persisted": False,
           "status": "unsupported" if ok else "failed",
           "measured": "file open + quit only (rair has no analysis)",
           "detail": CAPABILITY}
    if not ok:
        res["error"] = (recs[-1]["stderr"] or recs[-1]["stdout"])[:300]
    return res


def _hexdump_answer(binary, addr):
    off = va_to_offset(binary, addr)
    if off is None:
        recs = [run(binary, []) for _ in range(REPEAT)]
        res = {**_summary(recs), "hexdump": None, "offset_from": "adapter",
               "hexdump_error": "adapter could not map the address to a file offset"}
    else:
        recs = [run(binary, [f"s {off:#x}", f"px {HEXDUMP_BYTES:#x}"]) for _ in range(REPEAT)]
        lines = [ln for ln in recs[-1]["stdout"].splitlines() if ln.startswith("0x")]
        res = {**_summary(recs), "hexdump": "\n".join(lines) or None,
               "file_offset": f"{off:#x}", "offset_from": "adapter"}
    res.update(text=None, error="unsupported: rair has no disassembler or decompiler",
               measured=f"open + seek + {HEXDUMP_BYTES}-byte hexdump")
    return res


def first_answer(binary, addr):
    """text is None (no pseudocode). The cost of the closest thing rair can
    do (hexdump the function's first bytes) is reported, with `hexdump`."""
    return _hexdump_answer(binary, addr)


def warm_read(binary, addr):
    """rair persists nothing for a file, so a warm read equals a first answer."""
    res = _hexdump_answer(binary, addr)
    res.update(persisted=False, warm_cache_used=False)
    return res


def list_functions(binary):
    """None: rair has no function discovery."""
    return None


def decompile(binary, addr):
    return None


def _unsupported(task):
    global _last_cost
    _last_cost = {"wall": None, "cpu": None, "rss": None, "processes": 0,
                  "task": task, "status": "unsupported", "detail": CAPABILITY}
    return (None, None)


def find_by_name(binary, name):
    """No symbol parsing: (None, None)."""
    return _unsupported("find_by_name")


def find_by_string(binary, text):
    """No search command and no references: (None, None)."""
    return _unsupported("find_by_string")


def find_by_address(binary, addr):
    """No function boundaries: (None, None)."""
    return _unsupported("find_by_address")


def xrefs_to(binary, addr):
    return _unsupported("xrefs_to")


def callers(binary, addr):
    return _unsupported("callers")


def last_cost():
    return dict(_last_cost)


if __name__ == "__main__":
    import json
    import sys
    names = sys.argv[1:] or ["pe-x64-notepad.exe", "elf-x64-tar"]
    for b in names:
        print(json.dumps({"binary": b, "supports": supports(b), "analyse": analyse(b)}, indent=1))
