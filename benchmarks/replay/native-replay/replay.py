"""Native behaviour replay of decompiled C on the real corpus binaries.

For a seeded sample of functions of each binary (sample.py), the original
machine code runs in the freestanding harness (harness/harness.c) on eight
generated input vectors; each tool's text for the same function is
translated (translate.py), compiled against that tool's shim header and run
on the same vectors in the same memory. A function passes for a tool only
when, on every vector on which the original code completed, the text
completed too with the same return value (at the width the text declares),
the same calls in the same order with the same arguments (as many as the
text passes), and the same bytes written to every compared region.

The original run of every vector is executed twice, the second time under
address-space randomization; a vector on which the two executions differ is
set aside (recorded with its reason, compared for no tool): see README.md,
"Reproducible original runs".

Usage (environment as for the Borer gate, see ../borer-compare/README.md):
    python3 replay.py [--sample N] [--only name,...]
Writes $BENCH_OUT/raw/m5-native/<binary>.json and summary.json."""
import argparse
import bisect
import collections
import hashlib
import os
import platform
import random
import re
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "borer-compare"))
sys.path.insert(0, str(HERE.parent / "competitor-cache"))

import evidence as EV  # noqa: E402
import layout as L  # noqa: E402
import sample as S  # noqa: E402
import translate as T  # noqa: E402
from common import Config, loadavg, read_json, write_json  # noqa: E402
from image import Image, merged, module_id, sanitize  # noqa: E402
from m4_quality import analyze_borer, analyze_ghidra, analyze_cuts  # noqa: E402

# Ghidra's texts and listing (benchmarks/replay/ghidra-compare): when GHIDRA_TEXTS names a
# directory holding <binary>.json.gz (ZwBench.java `list` output for the sampled entries)
# and <binary>.inventory.json.gz, Ghidra is replayed as a third tool under the same rules.
GHIDRA_TEXTS = os.environ.get("GHIDRA_TEXTS")


def tools_for(name):
    tools = ["cuts", "borer"]
    if GHIDRA_TEXTS and (Path(GHIDRA_TEXTS) / f"{name}.json.gz").exists():
        tools.append("ghidra")
    return tools

VECTORS = 8
# The conditions of every run (original and text), the same on every start and under any
# host load; see README.md, "Reproducible original runs".
# A run ends as "timeout instructions" when the process (the harness, or qemu running it) has
# executed this many user-mode instructions (harness/launch.c). The value lies between the
# costliest completed run of the corpus sample and the cheapest run the 2 s limit used to end,
# so it ends the runs that limit ended and no others: cuts's text of tar 0x47da0 needs 3.7e9
# on one input (every other completed run, original or text, at most 0.21e9), and the original
# code of the same function completes on input 6 only after 18.5e9 (2.9 s). Every result
# records its own costliest completed run (`max_completed_instructions`). On the benchmark
# host the budget is 0.3 s under qemu, 0.3 to 1.1 s for an ordinary x86-64 loop and 6.8 s for
# a `lock cmpxchg` spin (notepad 0x140001a14), which retires few instructions per second.
INSTRUCTION_BUDGET = 8_000_000_000
# Limits that depend on the host's speed and load. With the instruction budget armed they are
# backstops no run of the corpus reaches; without an instruction counter (no PMU: many VMs)
# the CPU-time limit is the budget, as before batch 9, and every result says so.
CPU_LIMIT_MS = 2_000        # the budget when no instruction counter is available
CPU_BACKSTOP_MS = 20_000    # the CPU-time limit beside an instruction budget
WALL_LIMIT_S = 120
# qemu-user draws the AArch64 pointer-authentication keys (and AT_RANDOM, RNDR) from its own
# random generator: a signed pointer a function stores or passes, and whether a forged one
# authenticates (1 in 128), differed from run to run. Every qemu process gets this seed, so
# the original run and every text run share one set of keys.
QEMU_SEED = "20261119"
HOST_ARCH = "x86_64" if platform.machine() in ("x86_64", "AMD64") else "aarch64"
GLOBAL_FILL = {5, 7}  # vectors whose zero globals point into the input buffers
NORETURN = {
    "abort", "exit", "_exit", "_Exit", "quick_exit", "__stack_chk_fail", "__stack_chk_fail_local",
    "__assert_fail", "__assert_rtn", "__assert_perror_fail", "__assert", "__fortify_fail", "__chk_fail",
    "__longjmp_chk", "longjmp", "_longjmp", "siglongjmp", "__cxa_throw", "__cxa_rethrow", "__cxa_bad_cast",
    "__cxa_bad_typeid", "__cxa_pure_virtual", "__cxa_call_unexpected", "_CxxThrowException", "__std_terminate",
    "_invalid_parameter_noinfo_noreturn", "_invoke_watson", "terminate", "ExitProcess", "ExitThread",
    "FatalExit", "FatalAppExitA", "FatalAppExitW", "RaiseFailFastException", "__report_gsfailure",
    "__report_rangecheckfailure", "__report_securityfailure", "__fastfail", "RtlRaiseStatus", "RtlExitUserProcess",
    "RtlExitUserThread", "RtlFailFast", "err", "errx", "verr", "verrx", "error_at_line_noreturn",
    "objc_exception_throw", "objc_exception_rethrow", "_os_crash", "abort_with_payload", "abort_with_reason",
    "__libc_fatal", "pthread_exit", "runtime_throw", "runtime_fatal", "runtime_gopanic", "runtime_panicmem",
    "runtime_panicIndex", "runtime_panicSlice", "runtime_panicBounds", "runtime_panicdivide",
    "runtime_panicshift", "runtime_panicnildottype", "runtime_panicdottypeE", "runtime_panicdottypeI",
    "runtime_goPanicIndex", "runtime_goPanicIndexU", "runtime_goPanicSliceAlen", "runtime_goPanicSliceB",
    "swift_unexpectedError", "_swift_stdlib_reportFatalError",
}
CC = "clang"
# Position-independent code so the harness can sit far above every image.
FLAGS = ["-ffreestanding", "-fno-stack-protector", "-fpie", "-fshort-wchar",
         "-fno-strict-aliasing", "-fwrapv", "-fno-builtin", "-fno-exceptions", "-fno-asynchronous-unwind-tables"]
TEXT_FLAGS = ["-O0", "-std=gnu11", "-w", "-Wno-error=int-conversion", "-Wno-error=incompatible-pointer-types",
              "-Wno-error=implicit-function-declaration", "-Wno-error=implicit-int", "-Wno-error=return-type",
              "-Wno-error=incompatible-function-pointer-types", "-Wno-error=int-to-pointer-cast",
              "-ferror-limit=5"]


def target_flags(arch):
    return ["--target=x86_64-linux-gnu"] if arch == "x86_64" else ["--target=aarch64-linux-gnu", "-march=armv8.3-a"]


def link_flags(arch):
    flags = ["-nostdlib", "-static", "-fuse-ld=lld", "-no-pie", f"-Wl,--image-base={L.HARNESS_IMAGE_BASE:#x}",
             "-Wl,-z,norelro", "-Wl,--build-id=none"]
    if arch == "x86_64":
        libgcc = subprocess.run(["gcc", "-print-libgcc-file-name"], capture_output=True, text=True).stdout.strip()
        if libgcc and os.path.exists(libgcc):
            flags.append(libgcc)
    return flags


class Toolchain:
    def __init__(self, work, cpu):
        self.work = work
        self.cpu = cpu
        self.qemu = os.environ.get("QEMU_AARCH64") or shutil.which("qemu-aarch64")
        self.objects = {}
        self.native = {}
        self.includes = ["-I", str(HERE / "harness"), "-I", str(REPO / "include"), "-I", str(HERE / "shims")]
        self.launcher = None
        self.budget = None

    def launch(self):
        """Builds the launcher (harness/launch.c) and finds out, by running it, whether this
        host can end a run after a number of instructions: a loop under a small budget must
        die of SIGXCPU. Returns the run conditions every result records."""
        if self.budget:
            return self.budget
        exe = self.work / "launch"
        r = self.run([CC, *target_flags(HOST_ARCH), "-ffreestanding", "-fno-stack-protector", "-fno-builtin", "-O1",
                      "-nostdlib", "-static", "-fuse-ld=lld", "-Wl,--build-id=none",
                      str(HERE / "harness" / "launch.c"), "-o", str(exe)])
        if r.returncode:
            raise RuntimeError("launcher does not build: " + r.stderr.decode()[:2000])
        self.launcher = exe
        try:
            probe = self.run([str(exe), "0", "50000000", str(exe), "spin"], timeout=20, stdin=subprocess.DEVNULL)
            code, why = probe.returncode, probe.stderr.decode(errors="replace").strip()[:200]
        except subprocess.TimeoutExpired:
            code, why = None, "the counter did not end a loop within 20 s"
        self.budget = run_conditions(code == -24, why or f"probe exit {code}")
        return self.budget

    def run(self, argv, timeout=60, **kw):
        return subprocess.run(["taskset", "-c", str(self.cpu), *argv], capture_output=True, timeout=timeout, **kw)

    def harness(self, arch):
        if arch in self.objects:
            return self.objects[arch]
        out = self.work / f"harness-{arch}.o"
        r = self.run([CC, *target_flags(arch), *FLAGS, "-O1", *self.includes, "-c", str(HERE / "harness" / "harness.c"),
                      "-o", str(out)])
        if r.returncode:
            raise RuntimeError("harness does not build: " + r.stderr.decode()[:2000])
        stub = self.work / f"native-{arch}.c"
        stub.write_text('#include "zr_runtime.h"\nconst int zr_has_text = 0;\nconst int zr_return_bits = 0;\n'
                        'zr_u64 zr_invoke(void) { return 0; }\n')
        exe = self.work / f"harness-native-{arch}"
        err = self.compile_link(arch, stub, exe, text=False)
        if err:
            raise RuntimeError("native harness does not link: " + err[1])
        self.objects[arch] = out
        self.native[arch] = exe
        return out

    def compile_link(self, arch, source, exe, text=True):
        """None when it built, else (stage, message)."""
        obj = Path(str(exe) + ".o")
        flags = TEXT_FLAGS if text else ["-O1"]
        r = self.run([CC, *target_flags(arch), *FLAGS, *flags, *self.includes, "-c", str(source), "-o", str(obj)])
        if r.returncode:
            return "compile", r.stderr.decode(errors="replace")
        objs = [str(self.work / f"harness-{arch}.o"), str(obj)]
        r = self.run([CC, *target_flags(arch), *objs, *link_flags(arch), "-o", str(exe)])
        if r.returncode:
            return "link", r.stderr.decode(errors="replace")
        return None

    def execute(self, arch, exe, image, run_file, aslr=False):
        """One run of the harness under the launcher: address-space randomization off (on
        for `aslr`, the second execution of an original run), the instruction budget armed
        when the host has a counter, an empty environment, no standard input."""
        conditions = self.launch()
        argv = [str(exe), str(image), str(run_file)]
        if arch != "x86_64":
            if not self.qemu:
                return {"status": "error", "detail": "no qemu-aarch64"}
            argv = [self.qemu, "-cpu", "max", "-seed", QEMU_SEED, *argv]
        argv = [str(self.launcher), "1" if aslr else "0", str(conditions["instructions"] or 0), *argv]
        try:
            r = self.run(argv, timeout=WALL_LIMIT_S, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            return {"status": "timeout", "detail": "wall"}
        return parse_output(r.stdout.decode(errors="replace"), r.returncode, r.stderr.decode(errors="replace"))


def run_conditions(counter, why=None):
    """The conditions every run of a replay has, as each result records them. `counter`:
    whether the host can end a run after a number of instructions."""
    out = {"budget": "instructions" if counter else "cpu-time",
           "instructions": INSTRUCTION_BUDGET if counter else None,
           "cpu_ms": CPU_BACKSTOP_MS if counter else CPU_LIMIT_MS, "wall_s": WALL_LIMIT_S,
           "qemu_seed": QEMU_SEED, "address_space_randomization": "off",
           "original_executions": 2,
           "second_execution": "under address-space randomization; a vector on which it differs is set aside"}
    if not counter:
        out["budget_note"] = (f"no instruction counter on this host ({why}): the budget is {CPU_LIMIT_MS} ms of CPU "
                              "time, which depends on the host's speed and load; a run that ends at it is set aside")
    return out


def time_limit(result):
    """Which limit ended a run that timed out: "instructions" (the budget; the same point of
    the run on every host), "cpu-time" or "wall" (both depend on the host's speed and load).
    None for a run that did not time out."""
    if result.get("status") != "timeout":
        return None
    return (result.get("detail") or "cpu-time").split()[0]


def parse_output(text, code, stderr):
    result = {"status": None, "events": [], "ret": None, "diffs": [], "summary": None, "fault": None,
              "instructions": None}
    for line in text.splitlines():
        parts = line.split()
        if not parts:
            continue
        if parts[0] == "S" and result["status"] is None:
            result["status"] = parts[1]
            result["detail"] = " ".join(parts[2:])
        elif parts[0] == "E":
            args = [tuple(a.rsplit("/", 1)) for a in parts[4:]]
            result["events"].append((parts[2], int(parts[3]), [(c, int(r, 16)) for c, r in args]))
        elif parts[0] == "C":
            # Where a recorded call came from: its return address, and whether it was a
            # tail jump (the entry's own stack and return address). Not compared.
            result.setdefault("sites", {})[int(parts[1])] = (int(parts[2], 16), parts[3] == "1")
        elif parts[0] == "R":
            result["ret"] = (int(parts[1], 16), int(parts[2], 16))
        elif parts[0] == "D":
            result["diffs"].append((int(parts[1], 16), int(parts[3], 16)))
        elif parts[0] == "H":
            result["summary"] = (int(parts[1]), parts[2])
        elif parts[0] == "P":
            result["fault"] = (parts[1], parts[2])
        elif parts[0] == "I":
            result["instructions"] = int(parts[1])
    if result["status"] is None:
        result["status"] = "error"
        result["detail"] = f"exit {code}: {stderr[-300:]}"
    return result


# ---------------------------------------------------------------- inputs
def make_vectors(abi, entry, seed):
    out = []
    buf = L.buffer_address
    for k in range(VECTORS):
        rng = random.Random(f"{seed}:{entry:#x}:{k}")
        if k in (0, 2):
            args = [buf(i % 4) for i in range(8)]
        elif k == 1:
            args = list(range(1, 9))
        elif k == 3:
            args = [0] * 8
        elif k == 4:
            args = [buf(0), 16, buf(1), 8, buf(2), 4, buf(3), 2]
        elif k == 5:
            args = [buf(i % 4) if i % 2 == 0 else i for i in range(8)]
        elif k == 6:
            args = [rng.getrandbits(64) for _ in range(8)]
        else:
            args = [buf(1), 0x7FFFFFFF, buf(2), 0xFFFFFFFFFFFFFFFF, buf(3), 0x80, buf(0), 1]
        buffers = bytearray()
        for b in range(L.BUF_COUNT):
            if k in (0,):
                data = bytes(L.BUF_SIZE)
            elif k == 1:
                data = b"".join(struct.pack("<I", (i % 7) + 1) for i in range(L.BUF_SIZE // 4))
            elif k == 7:
                # Objects whose first word points at a table of function
                # pointers: buffers 0 and 1 point into buffer 2, whose every
                # word is the indirect-call trap; buffer 3 holds small integers.
                if b < 2:
                    words = [buf(2, 0x100 + (i * 8) % 0x1000) for i in range(L.BUF_SIZE // 8)]
                elif b == 2:
                    words = [L.INDIRECT_TARGET] * (L.BUF_SIZE // 8)
                else:
                    words = [i % 7 for i in range(L.BUF_SIZE // 8)]
                data = struct.pack(f"<{len(words)}Q", *words)
            elif k in (2, 5):
                words = []
                for i in range(L.BUF_SIZE // 8):
                    if k == 5 and b == 0:
                        words.append(0)
                    else:
                        words.append(buf((b + i) % 4, 0x100 + (i * 8) % 0x1000))
                data = struct.pack(f"<{len(words)}Q", *words)
            elif k == 4:
                text = b"abcdefghijklmnopqrstuvwxyz0123456789 \0"
                data = (text * (L.BUF_SIZE // len(text) + 1))[:L.BUF_SIZE]
            else:
                data = bytes(rng.getrandbits(8) for _ in range(L.BUF_SIZE))
            buffers += data
        call_return = [0, 1, buf(3, 0x100)][k % 3]
        out.append({"args": args, "buffers": bytes(buffers), "call_return": call_return, "kind": k})
    return out


def entry_registers(abi, entry, args):
    """32 general registers, pc, fs base, gs base: argument registers from
    the vector, the rest fixed so both runs see the same values."""
    regs = [0x5245470000000000 | (i << 8) for i in range(32)]
    names = L.X64_REGS if abi != L.ABI_A64 else L.A64_REGS
    for i, reg in enumerate(L.ARGS[abi]):
        regs[names.index(reg)] = args[i]
    if abi == L.ABI_A64:
        regs[8] = L.buffer_address(3, 0x800)  # indirect result location
        regs[16] = regs[17] = entry
        regs[18] = 0
        regs[28] = L.G_BASE
        regs[29] = L.STK_ENTRY + 0x100
        regs[30] = L.TRAP_BASE  # return lands on the return trap
        regs[31] = L.STK_ENTRY
    else:
        regs[0] = 0
        regs[4] = L.STK_ENTRY
        regs[5] = L.STK_ENTRY + 0x100
    return regs + [entry, L.FS_BASE, L.TEB_BASE]


def stack_words(abi, args):
    words = [0] * 64
    nreg = len(L.ARGS[abi])
    if abi != L.ABI_A64:
        words[0] = L.TRAP_BASE  # return address: the return trap
    for i in range(nreg, 8):
        words[(L.STACK_ARG0[abi] + 8 * (i - nreg)) // 8] = args[i]
    return words


def write_run(path, abi, entry, text_mode, vector, patches, exits, keeps, cpu_ms=0):
    """`cpu_ms`: the CPU-time limit of the run in milliseconds (0: the harness's two seconds)."""
    words = [0x3130304E5552525A, abi, entry, 1 if text_mode else 0, vector["call_return"],
             1 if vector["kind"] in GLOBAL_FILL else 0, cpu_ms, len(patches)]
    words += patches
    words += [len(exits)] + exits
    words += [len(keeps)] + keeps
    words += entry_registers(abi, entry, vector["args"])
    sw = stack_words(abi, vector["args"])
    words += [len(sw)] + sw
    Path(path).write_bytes(struct.pack(f"<{len(words)}Q", *words) + vector["buffers"])


# -------------------------------------------------------------- identities
MAX_THUNK_HOPS = 4


def msvc_qualified(name):
    """The qualified name of an MSVC-decorated function, `?Name@Scope@Outer@@...`
    -> `Outer::Scope::Name`, as both tools print it; a constructor
    `??0Class@Scope@@...` -> `Scope::Class::Class` and a destructor
    `??1Class@Scope@@...` -> `Scope::Class::~Class`. None for any other name
    and for other special or template names, which keep their decorated
    spelling."""
    special = re.match(r"\?\?([01])(?=[A-Za-z_])", name)
    if not name.startswith("?") or (name.startswith("??") and not special):
        return None
    parts = name[3 if special else 1:].split("@@", 1)[0].split("@")
    if not all(re.fullmatch(r"[A-Za-z_]\w*", part) for part in parts):
        return None
    if special:
        parts.insert(0, ("~" if special.group(1) == "1" else "") + parts[0])
    return "::".join(reversed(parts))


# A printed name of at least this many characters that is no symbol's whole name
# but the beginning of longer ones is taken as cut short (cuts prints at most 160
# bytes of a name).
MIN_CUT_NAME = 96


class Names:
    """Canonical identity of a call target: the import a slot, thunk, PLT
    entry or stub reaches, else the address of an image function."""

    def __init__(self, image, inventory):
        self.image = image
        self.all_by_name = collections.defaultdict(set)
        self.data = {}
        for addr, name in image.data_symbols.items():
            self.data.setdefault(sanitize(name), addr)
            if image.kind == "macho" and name.startswith("_"):
                self.data.setdefault(sanitize(name[1:]), addr)
        # Every name the tables give an address (the linker folds identical
        # code: one address, several names), in both spellings of a C identifier.
        names_at = getattr(image, "names_at", None) or {a: [n] for a, n in image.symbols.items()}
        for addr, names in names_at.items():
            for name in names:
                for spelled in (sanitize, merged):
                    self.all_by_name[spelled(name)].add(addr)
                    if image.kind == "macho" and name.startswith("_"):
                        self.all_by_name[spelled(name[1:])].add(addr)
        for row in inventory["borer"]:
            if row.get("name") and not row["name"].startswith("sub_"):
                self.all_by_name[sanitize(row["name"])].add(int(row["address"], 16))
        for addr, row in inventory["cuts"].items():
            for name in row.get("names") or []:
                self.all_by_name[sanitize(name)].add(int(addr, 16))
        # A name several functions share (Mach-O OUTLINED_FUNCTION_n, local
        # symbols) stands for any of them.
        self.by_name = {n: min(a) for n, a in self.all_by_name.items()}
        self.imports = {}
        for name in image.trap_of_name:
            bare = name.split("#")[0] if "#" in name else name
            self.imports.setdefault(sanitize(bare), name)
            if image.kind == "macho" and bare.startswith("_"):
                self.imports.setdefault(sanitize(bare[1:]), name)
            # An MSVC-decorated C++ import as both tools print it: its
            # qualified name (`DirectUI::Element::GetValue`).
            qualified = msvc_qualified(bare)
            if qualified:
                self.imports.setdefault(sanitize(qualified), name)

    def at_address(self, name, test):
        canon = self.of_name(name)
        return isinstance(canon, str) and canon.startswith("fn:") and test(int(canon[3:], 16))

    def value_of(self, name):
        """Address a name stands for as a value: a function or export, or an
        import's trap (what its slot holds)."""
        s = sanitize(name)
        if s in self.by_name:
            addr = self.by_name[s]
            # Mach-O __TEXT also holds constants: a function is a listed start.
            is_code = self.image.executable(addr) and (self.image.kind != "macho" or addr in self.image.starts)
            return addr, is_code
        if s in self.data:
            return self.data[s], False
        # An imported variable (`stderr` through a GOT entry) names the cell
        # the harness gives it, as the original reads it through the slot.
        for raw, (cell, _) in getattr(self.image, "data_imports", {}).items():
            if sanitize(raw) == s:
                return cell, False
        if s in self.imports:
            return self.image.trap_of_name[self.imports[s]], True
        return None

    def of_address(self, addr):
        """Canonical identity of the code at addr. An import thunk or stub
        is its import; a function whose whole body is one direct jump (an
        incremental-link or adjustor-free thunk) is what it jumps to. The
        same rule serves the original's recorded targets and the texts'
        names, so a call to a thunk and a call to its destination agree for
        both tools."""
        for _ in range(MAX_THUNK_HOPS):
            if addr in self.image.traps:
                return "import:" + self._bare(self.image.traps[addr])
            fwd = self.image.forwards_to(addr)
            if fwd:
                return "import:" + self._bare(fwd)
            nxt = self.image.jump_thunk(addr)
            if nxt is None or nxt == addr:
                break
            addr = nxt
        return f"fn:{addr:#x}"

    def _bare(self, name):
        if "#" in name:
            dll, ordinal = name.split("#", 1)
            if ordinal.isdigit():
                return f"{module_id(dll)}#{int(ordinal)}"
            name = dll
        if self.image.kind == "macho" and name.startswith("_"):
            name = name[1:]
        qualified = msvc_qualified(name)
        return sanitize(qualified or name)

    def of_name(self, name):
        # A call through a control-flow guard pointer, named after it: the
        # function the pointer holds (the image's dispatch trampoline).
        slot = getattr(self.image, "guard_slots", {}).get(name)
        if slot and self.image.u64(slot):
            return self.of_address(self.image.u64(slot))
        m = re.fullmatch(r"(?:sub|fn|FUN|func|loc|j|thunk)_([0-9a-fA-F]+)", name)
        if m:
            return self.of_address(int(m.group(1), 16))
        # A function a vtable slot holds, as both tools name it (cuts
        # `vtable_<table>::vfunc_<n>`, Borer `class_<table>::vfunc_<n>`, either
        # spelled as a C identifier): the slot's pointer.
        m = re.fullmatch(r"(?:vtable|class)_([0-9a-f]+)(?:::|__)vfunc_(\d+)", name)
        target = m and self.image.u64(int(m.group(1), 16) + 8 * int(m.group(2)))
        if target:
            return self.of_address(target)
        m = re.fullmatch(r"(?i)(\w+?)_(?:ordinal_?|ord_?)(\d+)", name)
        if m:
            # An export of this image that has no name, called from inside it.
            own = getattr(self.image, "export_ordinals", {}).get(int(m.group(2)))
            if own is not None and module_id(m.group(1)) == getattr(self.image, "export_module", None):
                return self.of_address(own)
            return f"import:{module_id(m.group(1))}#{int(m.group(2))}"
        s = sanitize(name)
        if s in self.imports and s not in self.by_name:
            return "import:" + self._bare(self.imports[s])
        if s in self.by_name:
            if len(self.all_by_name[s]) > 1:
                return frozenset(self.of_address(a) for a in self.all_by_name[s])
            return self.of_address(self.by_name[s])
        if s.startswith("_") and s[1:] in self.imports:
            return "import:" + self._bare(self.imports[s[1:]])
        # Other tools' address-derived names (peer comparison; one rule for every
        # tool, tried only after every real name): fcn_<hex> (radare-style
        # fcn.<hex> spelled as an identifier), and f<hex>/sub<hex> with at least
        # five hex digits.
        m = re.fullmatch(r"(?:fcn|fun|function|proc|f|sub)_?([0-9a-fA-F]{5,})", name)
        if m:
            return self.of_address(int(m.group(1), 16))
        # A long name cut short: any function whose name begins with it.
        if len(s) >= MIN_CUT_NAME:
            cut = {self.of_address(a) for n, addrs in self.all_by_name.items() if n.startswith(s) for a in addrs}
            if cut:
                return frozenset(cut)
        return "unresolved:" + s


# ------------------------------------------------------------- comparison
def same_arg(native, text):
    """Arguments agree when their canonical forms do (same buffer offset,
    any stack address, same string, same value) or when the text's value
    fits a narrower width (16 or 32 bits) and the original register holds
    it in those low bits: a callee reads only its parameter's width, and
    the register above it holds whatever the caller left there. (Not 8
    bits: every input pointer has a zero low byte.)"""
    (ncanon, nraw), (tcanon, traw) = native, text
    if ncanon == tcanon:
        return True
    if tcanon.startswith("s:") and "@" in ncanon:
        # A string the text spells as a literal; the original's bytes are not
        # zero-terminated there (Go strings carry a length instead).
        peek = ncanon.split("@", 1)[1]
        literal = tcanon[2:]
        return peek.startswith(literal) or (len(peek) == 64 and literal.startswith(peek))
    if "@" in ncanon and "@" in tcanon:
        # Two pointers to the same 32 bytes (a long literal and the
        # original's copy of it): the same string.
        npeek, tpeek = ncanon.split("@", 1)[1], tcanon.split("@", 1)[1]
        if len(npeek) == 64 and npeek == tpeek:
            return True
    # The text's value is narrow when it fits the width zero- or
    # sign-extended: a recorded C argument of type int arrives widened to 64
    # bits by sign extension (`f(-1)`), while the original register holds
    # the 32-bit value with whatever the caller left above it. When the
    # original passes a pointer (into an input buffer, a stack, or readable
    # memory), only the 32-bit rule applies: a NULL in the text must not
    # agree with a pointer whose low 16 bits are zero (an image base).
    pointer = "@" in ncanon or ncanon.startswith(("b", "stk", "s:", "w:"))
    for bits in ((32,) if pointer else (16, 32)):
        low = (1 << bits) - 1
        if traw <= low or traw >= (1 << 64) - (1 << (bits - 1)):
            return (nraw & low) == (traw & low)
    return nraw == traw


def width_agrees(native, text, bits):
    """Whether an argument agrees at `bits` (8 or 16), the width instruction evidence
    says the callee consumes (evidence.ArgWidths): the text's value fits that width,
    zero- or sign-extended, and the original register holds it in its low bits."""
    (_, nraw), (_, traw) = native, text
    low = (1 << bits) - 1
    fits = traw <= low or traw >= (1 << 64) - (1 << (bits - 1))
    return fits and (nraw & low) == (traw & low)


def compare(native, text, names, callees, return_bits, transparent=frozenset(), widths=None, agreed=None):
    """Differences between a native run and a text run of one vector.

    `transparent`: canonical callees whose calls are not compared in either
    run (MSVC's stack-cookie check: with the cookie intact, which every run
    keeps, it returns with no effect, so printing or omitting it is not a
    difference in behaviour).

    `widths(target, site, j)`: instruction evidence that argument j of the
    original's call to `target` returning to `site` is consumed at a narrower
    width (evidence.ArgWidths), or None. An argument that agrees only at that
    width is appended to `agreed` (`agreed_at_width`, kept apart from full
    agreement); without evidence the full register is compared."""
    if text["status"] not in ("ok", "exit"):
        kind = {"fault": "crash", "timeout": "timeout", "stopped": "stopped", "calls": "call_limit"}.get(
            text["status"], "error")
        return kind, f"{text['status']} {text.get('detail', '')}".strip()
    if text["status"] != native["status"]:
        return "mismatch_outcome", f"native {native['status']}, text {text['status']}"
    sites = native.get("sites") or {}
    nev = [(names.of_address(int(t, 16)), args, int(t, 16), (sites.get(i) or (0, False))[0])
           for i, (t, n, args) in enumerate(native["events"])]
    tev = []
    for t, n, args in text["events"]:
        if t.startswith("@"):
            tev.append((names.of_name(callees[int(t[1:])]), args[:n]))
        else:
            tev.append((names.of_address(int(t, 16)), args[:n]))
    nev = [e for e in nev if not (isinstance(e[0], str) and e[0] in transparent)]
    tev = [e for e in tev if not (isinstance(e[0], str) and e[0] in transparent)]
    same = len(nev) == len(tev) and all(
        n[0] == t[0] or (isinstance(t[0], frozenset) and n[0] in t[0]) for n, t in zip(nev, tev))
    if not same:
        shown = lambda t: sorted(t)[0] + "|..." if isinstance(t, frozenset) else t  # noqa: E731
        return "mismatch_calls", f"native {[e[0] for e in nev][:6]} text {[shown(e[0]) for e in tev][:6]}"
    narrow = []
    for i, ((target, nargs, raw_target, site), (_, targs)) in enumerate(zip(nev, tev)):
        for j, value in enumerate(targs):
            if j < len(nargs) and same_arg(nargs[j], value):
                continue
            ev = widths(raw_target, site, j) if widths and j < len(nargs) else None
            if ev and width_agrees(nargs[j], value, ev["bits"]):
                narrow.append(dict(ev, call=i, callee=target, arg=j, site=hex(site)))
                continue
            return "mismatch_args", (f"call {i} {target} arg {j}: native {nargs[j][0] if j < len(nargs) else None} "
                                     f"text {value[0]}")
    if agreed is not None:
        agreed.extend(narrow)
    return_bits = text["ret"][1] if text.get("ret") else return_bits
    if return_bits >= 1 << 63:
        return_bits -= 1 << 64  # negative: a floating-point result
    if native["status"] == "ok" and return_bits:
        # An integer result is the integer return register (rax / x0); a
        # floating-point one the low bits of the vector one (xmm0 / d0).
        which = 1 if return_bits < 0 else 0
        bits = abs(return_bits)
        mask = (1 << min(bits, 64)) - 1
        if (native["ret"][which] & mask) != (text["ret"][0] & mask):
            kind = "float " if which else ""
            return "mismatch_return", (f"native {native['ret'][which] & mask:#x} text {text['ret'][0] & mask:#x} "
                                       f"({kind}{bits} bits)")
    if native["summary"] != text["summary"] or native["diffs"] != text["diffs"]:
        nd, td = dict(native["diffs"]), dict(text["diffs"])
        first = sorted(set(nd.items()) ^ set(td.items()))[:1]
        return "mismatch_memory", f"native {native['summary']} text {text['summary']} first {[(hex(a), v) for a, v in first]}"
    return None, None


# What compare() reads of an original run. The status detail and the fault line (`P`) are not
# compared: they name the faulting instruction for the reader.
OBSERVED = ("status", "events", "ret", "diffs", "summary")


def observed(result):
    return [result.get(k) for k in OBSERVED]


def irreproducible(first, second):
    """Why two executions of the original code on one input do not establish what the code
    does there, as (kind, detail), or None when they do.

    They do when both observed the same status, calls, arguments, return registers and
    memory effects, and neither ended at a limit that depends on the host's speed or load
    (CPU time, wall time). A run that ends at the instruction budget ends at the same point
    on every host and is reproducible as a timeout."""
    for which, result in (("first", first), ("second", second)):
        limit = time_limit(result)
        if limit and limit != "instructions":
            return "time_limit", f"the {which} execution ended at the {limit} limit, which depends on the host's load"
    if first["status"] != second["status"]:
        return "status", f"{first['status']} in the first execution, {second['status']} in the second"
    fe, se = first.get("events") or [], second.get("events") or []
    if len(fe) != len(se) or any(a[0] != b[0] for a, b in zip(fe, se)):
        return "calls", f"{len(fe)} calls {[e[0] for e in fe][:4]} / {len(se)} calls {[e[0] for e in se][:4]}"
    for i, (a, b) in enumerate(zip(fe, se)):
        if a != b:
            j = next((j for j, (x, y) in enumerate(zip(a[2], b[2])) if x != y), None)
            if j is None:
                return "arguments", f"call {i} to {a[0]}: {a[1]} / {b[1]} arguments"
            return "arguments", f"call {i} to {a[0]}, argument {j}: {a[2][j][0]} / {b[2][j][0]}"
    if first.get("ret") != second.get("ret"):
        return "return", f"{first.get('ret')} / {second.get('ret')}"
    if first.get("summary") != second.get("summary") or first.get("diffs") != second.get("diffs"):
        fd, sd = dict(first.get("diffs") or []), dict(second.get("diffs") or [])
        where = sorted(set(fd.items()) ^ set(sd.items()))[:1]
        return "memory", (f"digest {(first.get('summary') or ('', ''))[1]} / {(second.get('summary') or ('', ''))[1]}"
                          f"{', first at ' + hex(where[0][0]) if where else ''}")
    return None


def original_run(tc, arch, image_file, run_files, system_call):
    """The original code on every input vector: each executed twice, the second time under
    address-space randomization (everything else equal).

    Returns the first execution's result per vector, the vectors the original code
    completed on reproducibly (`defined`: only these are compared with a text), the vectors
    set aside ({vector: {reason, detail, completed}}: the two executions differ, so what the
    code does there is not established and no tool is judged on it; `completed` when one of
    them completed, so the rule kept the input out of the comparison), and the seconds the
    second executions took."""
    native, set_aside, check_seconds = [], {}, 0.0
    for k, run_file in enumerate(run_files):
        if system_call:
            native.append({"status": "skipped", "detail": "system call instruction in the function"})
            continue
        first = tc.execute(arch, tc.native[arch], image_file, run_file)
        started = time.monotonic()
        second = tc.execute(arch, tc.native[arch], image_file, run_file, aslr=True)
        check_seconds += time.monotonic() - started
        why = irreproducible(first, second)
        if why:
            set_aside[k] = {"reason": why[0], "detail": why[1],
                            "completed": any(r["status"] in ("ok", "exit") for r in (first, second))}
        native.append(first)
    defined = [k for k, r in enumerate(native) if r["status"] in ("ok", "exit") and k not in set_aside]
    return native, defined, set_aside, check_seconds


def original_record(native, defined, set_aside):
    """The fields of a function's record that describe its original run."""
    record = {"native": collections.Counter(r["status"] for r in native), "native_defined_vectors": defined}
    limits = collections.Counter(time_limit(r) for r in native if time_limit(r))
    if limits:
        record["native_timeouts"] = dict(limits)
    counts = [r["instructions"] for r in native if r["status"] in ("ok", "exit") and r.get("instructions")]
    if counts:
        # The most instructions a completed execution needed (a measurement, like `seconds`:
        # it varies by a few hundred between executions and is not compared).
        record["native_instructions"] = max(counts)
    if set_aside:
        # Explicit state: the original run is not reproducible on these inputs.
        record["native_set_aside"] = [dict(vector=k, **why) for k, why in sorted(set_aside.items())]
    if not defined:
        record["native_failures"] = [f"{r['status']} {r.get('detail', '')}"[:120] for r in native][:3]
    return record


def unreplayable(set_aside):
    """The failure of every tool on a function without a defined vector: the original code
    never completed (`not_replayable`), or it did only on inputs that were set aside
    (`original_not_reproducible`). Neither is a statement about any tool's text."""
    completed = any(why.get("completed") for why in (set_aside or {}).values())
    return "original_not_reproducible" if completed else "not_replayable"


def structured(tool, lines, meta, address):
    if tool == "cuts":
        row = analyze_cuts(lines, meta or {}, address)
    elif tool == "ghidra":
        row = analyze_ghidra(lines)
    else:
        row = analyze_borer(lines)
    return bool(row.get("structured")), bool(row.get("has_output"))


MAX_TAIL_HOPS = 4


def arg_widths(image, known, abi):
    """The instruction evidence of argument widths for an x86-64 image (evidence.py),
    None elsewhere (every argument is compared as before)."""
    if image.arch != "x86_64":
        return None
    return EV.ArgWidths(EV.Disassembler(image), sorted(set(known) | set(image.starts)), L.ARGS[abi])


def tail_entries(run):
    """The entries the original run reached by a tail jump (the harness's `C` line) on an
    input a text is compared on, among the entries it traps."""
    patched = set(run["patches"])
    out = set()
    for k in run["defined"]:
        r = run["native"][k]
        for i, (t, _, _) in enumerate(r.get("events") or []):
            site = (r.get("sites") or {}).get(i)
            if site and site[1] and int(t, 16) in patched:
                out.add(int(t, 16))
    return out


def tails_to_follow(run, known, noreturn, followed, named, names):
    """Entries of `run`'s tail jumps to follow next for a text that names `named`: known
    function entries (never an import or another address) that are not known not to
    return, not yet followed, and that the text does not name by address or identity."""
    return {a for a in tail_entries(run)
            if a in known and a not in noreturn and a not in followed
            and a not in named and names.of_address(a) not in named
            and not names.of_address(a).startswith("import:")}


def text_mentions(lines, names, delta=0):
    """What a text names: the addresses of `sub_`/`fn_`/`FUN_`/`func_0x` names (less
    `delta`, Ghidra's load offset) and the canonical identity of every name it calls."""
    out = set()
    for line in lines or []:
        for m in re.finditer(r"\b(?:sub_|fn_|FUN_|func_0x)([0-9a-fA-F]{3,})\b", line):
            out.add(int(m.group(1), 16) - delta)
        for m in re.finditer(r"([A-Za-z_][\w:~$.]*)\s*\(", line):
            canon = names.of_name(m.group(1))
            if isinstance(canon, frozenset):
                out |= canon
            elif not canon.startswith("unresolved:"):
                out.add(canon)
    return out


# --------------------------------------------------------------- per binary
def replay_binary(cfg, row, size, tc, keep_sources):
    name = row["name"]
    work = cfg.work / "native-replay" / name
    work.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    image = Image(row["path"])
    arch, abi = image.arch, image.abi
    image_file = work / "image.bin"
    image.write_image(image_file)
    picked, rule, inventory = S.draw(cfg, image, name, size, cfg.seed)
    texts = S.capture(cfg, row, picked, work / "texts.json.gz")
    tools = tools_for(name)
    ghidra_listing = set()
    if "ghidra" in tools:
        gtexts = read_json(Path(GHIDRA_TEXTS) / f"{name}.json.gz")
        for address in picked:
            rec = gtexts.get(address) or {"status": "not_captured"}
            texts[address]["ghidra"] = (rec.get("c") or "").splitlines() if rec.get("status") == "ok" else []
            texts[address]["ghidra_meta"] = rec
        inv = Path(GHIDRA_TEXTS) / f"{name}.inventory.json.gz"
        if inv.exists():
            ghidra_listing = {int(f["address"], 16) for f in read_json(inv)["functions"]}
    names = Names(image, inventory)
    tc.harness(arch)
    borer_rows = {r["address"]: r for r in inventory["borer"]}
    known = set(image.starts) | {int(a, 16) for a in inventory["cuts"]} | {int(a, 16) for a in borer_rows} | \
        set(image.plt_entries())
    # Ghidra's listing and its FUN_/func_0x names join the known entries for Ghidra's own
    # original run only (ghidra-compare-1's rule for Ghidra: every listing and every
    # tool's names). cuts's and Borer's original run keeps the gate's rule exactly; when
    # Ghidra adds no trapped entry for a function, the three tools share one original run.
    noreturn_imports = [addr for addr, n in image.traps.items() if names._bare(n) in NORETURN]
    noreturn_fns = {addr for addr, n in image.symbols.items() if sanitize(n.lstrip("_")) in NORETURN or sanitize(n) in NORETURN}
    for r in inventory["borer"]:
        if sanitize(r.get("name") or "") in NORETURN:
            noreturn_fns.add(int(r["address"], 16))
    shim = T.shim_names(HERE / "shims" / "borer.h")
    widths = arg_widths(image, known, abi)
    functions = []
    conditions = tc.launch()
    context = replay_context(image_file, inventory, abi, arch, cfg.seed, conditions)
    common = sorted({int(a, 16) for a in inventory["cuts"]} & {int(a, 16) for a in borer_rows})
    check_seconds = 0.0
    for address in picked:
        entry = int(address, 16)
        t = texts[address]
        extent = function_extent(image, entry, common)
        mentioned = set()
        for line in t["cuts"] + t["borer"]:
            for m in re.finditer(r"\b(?:sub|fn)_([0-9a-f]{3,})\b", line):
                mentioned.add(int(m.group(1), 16))
        # Ghidra's FUN_<hex> / func_0x<hex> names, in the file's address space.
        gdelta = (t.get("ghidra_meta") or {}).get("delta") or 0
        gmentioned = set()
        for line in t.get("ghidra", []):
            for m in re.finditer(r"\b(?:FUN_|func_0x)([0-9a-f]{3,})\b", line):
                gmentioned.add(int(m.group(1), 16) - gdelta)

        def trapped(entries):
            return sorted(a for a in entries
                          if not (entry <= a < extent) and image.in_code(a) and not image.jumps_through_rax(a))

        patches = trapped(known | mentioned)
        vectors = make_vectors(abi, entry, cfg.seed)
        fdir = work / address
        fdir.mkdir(exist_ok=True)
        # The safety scan reaches as far as anyone says the function does.
        system_call = image.has_system_call(
            entry, max(extent, entry + (borer_rows.get(address, {}).get("size") or 0x400)))

        def original(patches, prefix, followed=()):
            nonlocal check_seconds
            exits = sorted(set(noreturn_imports) | {a for a in noreturn_fns if a in patches})
            keeps = sorted(a for a in patches if image.preserves_result(a))
            run_files = []
            for k, v in enumerate(vectors):
                run_files.append(fdir / f"{prefix}-{k}.run")
                write_run(run_files[-1], abi, entry, False, v, patches, exits, keeps, conditions["cpu_ms"])
            # A followed entry's body runs too: the safety scan covers it.
            scan = system_call or any(image.has_system_call(a, max(function_extent(image, a, common), a + 0x400))
                                      for a in followed)
            native, defined, set_aside, seconds = original_run(tc, arch, image_file, run_files, scan)
            check_seconds += seconds
            return {"prefix": prefix, "patches": patches, "exits": exits, "native": native, "defined": defined,
                    "set_aside": set_aside, "transparent": frozenset(names.of_address(a) for a in keeps),
                    "widths": widths}

        runs = {"base": original(patches, "native")}
        if "ghidra" in tools:
            gpatches = trapped(known | mentioned | ghidra_listing | gmentioned)
            runs["ghidra"] = runs["base"] if gpatches == patches else original(gpatches, "native-ghidra")
        base = runs["base"]
        tail_runs = {}

        def follow_tails(run, tool, lines):
            """The original run a tool's text is compared with, and the entries it follows.

            A tail jump of the original into another known entry (the harness's `C` line:
            the entry's own stack and return address at the breakpoint) is recorded as a
            call, and the run ends there. A text that does not name that entry anywhere
            claims the function goes on into its body (cuts prints the body of a tail
            jump's target). For such a text the original runs again with that entry no
            longer trapped, so both sides execute the same code; entries reached by tail
            jump from there are followed the same way, up to MAX_TAIL_HOPS. A text that
            names the entry is compared with the run that traps it, as before; an entry
            that is not a known function entry (an import, an address inside a function)
            is never followed."""
            delta = (t.get("ghidra_meta") or {}).get("delta") or 0 if tool == "ghidra" else 0
            named = text_mentions(lines, names, delta)
            follow, current = set(), run
            for _ in range(MAX_TAIL_HOPS):
                new = tails_to_follow(current, known, noreturn_fns, follow, named, names)
                if not new:
                    break
                follow |= new
                key = (run["prefix"], frozenset(follow))
                if key not in tail_runs:
                    tail_runs[key] = original([a for a in run["patches"] if a not in follow],
                                              f"{run['prefix']}-tail{len(tail_runs)}", follow)
                current = tail_runs[key]
            return current, sorted(follow)
        record = {"address": address, "extent": extent - entry, "patches": len(patches),
                  **original_record(base["native"], base["defined"], base["set_aside"]), "tools": {}}
        if "ghidra" in runs and runs["ghidra"] is not base:
            g = runs["ghidra"]
            record["ghidra_original"] = {"patches": len(g["patches"]),
                                         **original_record(g["native"], g["defined"], g["set_aside"])}
            record["ghidra_original"].pop("native_failures", None)
        for tool in tools:
            run = runs["ghidra"] if tool == "ghidra" else base
            lines = t[tool]
            st, has = structured(tool, lines, t.get("cuts_meta"), address)
            res = {"output": has, "structured": st, "compiled": False, "ran": False, "passed": False}
            record["tools"][tool] = res
            if has:
                tail_run, followed = follow_tails(run, tool, lines)
                if followed and tail_run["defined"]:
                    run = tail_run
                    res["followed_tail_entry"] = [hex(a) for a in followed]
                    res["followed_original"] = {"patches": len(run["patches"]),
                                                **original_record(run["native"], run["defined"], run["set_aside"])}
                    res["followed_original"].pop("native_failures", None)
                elif followed:
                    # The followed run completed on no input: compared with the trapping run.
                    res["tail_entry_not_followed"] = {"entries": [hex(a) for a in followed],
                                                      "reason": "the followed original run completed on no input"}
            if not has:
                res["failure"] = "no_output"
                if tool == "ghidra":
                    meta = t.get("ghidra_meta") or {}
                    res["detail"] = f"{meta.get('status')} {meta.get('message', '')}".strip()[:300]
                continue

            def execute(tool=tool, lines=lines, run=run):
                return run_text(tc, tool, lines, t.get("ghidra_meta"), abi, arch, image, image_file, names, shim,
                                fdir, run)
            if tool == "cuts":
                res.update(execute())
            else:
                # A competitor's replay result is a function of its text and the original
                # run; through the competitor-output cache when COMPETITOR_CACHE is set.
                res.update(competitor_result(cfg, tool, row, address, lines, t.get("ghidra_meta"), run, vectors,
                                             extent - entry, context, execute))
        if not keep_sources:
            for f in fdir.glob("*.exe*"):
                f.unlink()
            for f in fdir.glob("*.run"):
                f.unlink()
        functions.append(record)
    out = summarize_binary(name, image, rule, functions, time.monotonic() - started, arch, tools)
    out.update(original_summary(functions, conditions, check_seconds))
    return out


# The code that turns a tool's text into a replay result: the producer of a cached
# competitor replay result (borer_cache, COMPETITOR_CACHE). Any change here, in the
# translator, the image reader whose symbols, imports and thunks `Names` and `sanitize`
# map calls and globals with, the shim of that tool or the harness refuses every stored
# result. The programs that build and run it (clang, ld.lld, libgcc, QEMU) are in the
# key's settings by content hash (replay_context).
REPLAY_PRODUCER = [
    ("native-replay/replay.py", ["py:run_text", "py:compare", "py:same_arg", "py:width_agrees", "py:arg_widths",
                                 "py:Names", "py:Toolchain",
                                 "py:parse_output", "py:write_run", "py:entry_registers", "py:stack_words",
                                 "py:first_error", "py:CC", "py:FLAGS", "py:TEXT_FLAGS", "py:target_flags",
                                 "py:link_flags", "py:msvc_qualified", "py:MAX_THUNK_HOPS", "py:MIN_CUT_NAME",
                                 "py:run_conditions", "py:time_limit", "py:unreplayable", "py:INSTRUCTION_BUDGET",
                                 "py:CPU_LIMIT_MS", "py:CPU_BACKSTOP_MS", "py:WALL_LIMIT_S", "py:QEMU_SEED"]),
    ("native-replay/image.py", None), ("native-replay/evidence.py", None),
    ("native-replay/translate.py", None), ("native-replay/layout.py", None),
    ("native-replay/harness/harness.c", None), ("native-replay/harness/zr_runtime.h", None),
    ("native-replay/harness/launch.c", None),
]
_TOOLCHAIN = {}


def run_text(tc, tool, lines, meta, abi, arch, image, image_file, names, shim, fdir, run):
    """Translates one tool's text, compiles it against its shim and runs it on every input
    the original run defined, comparing each with the original. Returns the result fields
    (compiled, ran, passed, failure, detail, notes, vectors)."""
    native, defined, exits, transparent = run["native"], run["defined"], run["exits"], run["transparent"]
    res = {"compiled": False, "ran": False, "passed": False}
    exit_canon = {names.of_address(a) for a in exits}
    try:
        if tool == "cuts":
            unit = T.cuts_unit(lines, abi, lambda n: names.of_name(n), exit_canon,
                                lambda n: names.at_address(n, image.jumps_through_rax),
                                lambda n: names.at_address(n, image.preserves_result))
        elif tool == "ghidra":
            unit = T.ghidra_unit(meta["c"], meta.get("sidecar"), abi, lambda n: names.of_name(n),
                                 exit_canon, names.value_of, image.kind == "pe")
        else:
            unit = T.borer_unit(lines, abi, lambda n: names.of_name(n), exit_canon, shim,
                                names.value_of)
    except (T.TranslationError, ValueError, IndexError, KeyError, TypeError, AttributeError) as error:
        res["failure"] = "translate_error"
        res["detail"] = str(error)[:300]
        return res
    res["notes"] = unit.notes
    source = fdir / f"{tool}.c"
    source.write_text(unit.source)
    exe = fdir / f"{tool}.exe"
    err = tc.compile_link(arch, source, exe)
    if err:
        res["failure"] = f"{err[0]}_error"
        res["detail"] = first_error(err[1])
        return res
    res["compiled"] = True
    if not defined:
        res["failure"] = unreplayable(run.get("set_aside"))
        return res
    outcomes = []
    at_width = {}
    for k in defined:
        run_file = fdir / f"{run['prefix']}-{k}.run"
        text_run = fdir / f"{tool}-{k}.run"
        data = bytearray(run_file.read_bytes())
        data[24:32] = struct.pack("<Q", 1)
        text_run.write_bytes(bytes(data))
        tr = tc.execute(arch, exe, image_file, text_run)
        agreed = []
        kind, detail = compare(native[k], tr, names, unit.callees, unit.return_bits, transparent,
                               run.get("widths"), agreed)
        if not kind:
            for a in agreed:
                key = (a["call"], a["arg"], a["site"])
                at_width.setdefault(key, dict(a, callee=str(a["callee"]), vectors=[]))["vectors"].append(k)
        outcomes.append((k, kind, detail, tr["status"]))
        if tr["status"] in ("ok", "exit") and tr.get("instructions"):
            res["instructions"] = max(res.get("instructions") or 0, tr["instructions"])
        if kind in ("crash", "timeout", "error", "stopped", "call_limit"):
            break  # the text cannot run this function: later vectors add nothing
    res["vectors"] = [{"vector": k, "result": kind or "agree", "detail": detail} for k, kind, detail, _ in outcomes]
    res["ran"] = any(status in ("ok", "exit") for _, _, _, status in outcomes)
    bad = [o for o in outcomes if o[1]]
    res["passed"] = not bad and len(outcomes) == len(defined)
    if bad:
        res["failure"] = bad[0][1]
        res["detail"] = bad[0][2]
    if at_width:
        # Arguments that agreed only at the width the instruction evidence gives (the
        # caller's narrow write and/or the callee's narrow first read), for audit.
        res["agreed_at_width"] = [at_width[key] for key in sorted(at_width)]
    return res


def replay_context(image_file, inventory, abi, arch, seed, conditions=None):
    """What every replay result of a binary depends on besides the text and the original
    run: the loaded image, the names the inventory gives (both tools'), ABI, seed, the
    C toolchain and the run conditions (which budget ends a run on this host)."""
    import competitor_cache as cachelib
    names = {"cuts": {a: r.get("names") for a, r in inventory["cuts"].items() if r.get("names")},
             "borer": sorted([r["address"], r.get("name")] for r in inventory["borer"])}
    return {"image_sha256": cachelib.sha256_file(image_file), "names_sha256": cachelib.digest(names), "abi": abi,
            "arch": arch, "seed": seed, "toolchain": toolchain_identity(arch),
            "conditions": {k: v for k, v in (conditions or {}).items() if k != "budget_note"}}


def toolchain_identity(arch):
    """The programs a replay result depends on, by content: clang (its whole --version and
    the SHA-256 of the resolved binary), ld.lld, libgcc for x86_64, and QEMU for AArch64.
    A program replaced at the same path changes the key."""
    import competitor_cache as cachelib
    if arch in _TOOLCHAIN:
        return _TOOLCHAIN[arch]

    def binary(path):
        if not path:
            return None
        real = os.path.realpath(path)
        return {"path": path, "sha256": cachelib.sha256_file(real) if os.path.isfile(real) else None}
    try:
        version = subprocess.run([CC, "--version"], capture_output=True, text=True).stdout.strip()
    except OSError:
        version = "unavailable"
    ident = {"clang_version": version, "clang": binary(shutil.which(CC)), "ld.lld": binary(shutil.which("ld.lld"))}
    if arch == "x86_64":
        libgcc = subprocess.run(["gcc", "-print-libgcc-file-name"], capture_output=True, text=True).stdout.strip()
        ident["libgcc"] = binary(libgcc if libgcc and os.path.exists(libgcc) else None)
    else:
        ident["qemu"] = binary(os.environ.get("QEMU_AARCH64") or shutil.which("qemu-aarch64"))
    _TOOLCHAIN[arch] = ident
    return ident


def competitor_result(cfg, tool, row, address, lines, meta, run, vectors, extent, context, execute):
    """A competitor's replay result for one function: from the competitor-output cache
    when it holds one for this exact text, original run and context, else `execute()`."""
    import borer_cache
    import competitor_cache as cachelib
    if not borer_cache.enabled(cfg, "m5_native"):
        return execute()
    if tool == "borer":
        ident = borer_cache.identity(cfg.borer)
    else:
        path = Path(GHIDRA_TEXTS or "") / "identity.json"
        if not GHIDRA_TEXTS or not path.exists():
            return execute()  # no verified identity for this tool's texts: not cached
        ident = read_json(path)
    text = cachelib.digest(lines) if tool != "ghidra" else cachelib.digest({"c": (meta or {}).get("c"),
                                                                            "sidecar": (meta or {}).get("sidecar")})
    # The original run is keyed by what it is given (image, entry, inputs, trapped entries,
    # exits, result-preserving callees) and by what it observed: the status of every input
    # and, for every input a text is compared on, everything compare() reads (calls,
    # arguments, return registers, memory effects). A result is a comparison with exactly
    # that record, so a stored result is never served against another one. Until batch 9
    # the key held the statuses only: the records were not reproducible (qemu drew new
    # pointer-authentication keys in every process, and RDTSC read the clock), so on
    # BootabilityBrain and shell32 a stored result could be served against an original run
    # whose arguments or memory effects differed from the ones it had been compared with.
    # Every defined input is now reproducible by rule (original_run), which is what makes
    # the record usable as a key.
    settings = dict(context, text_sha256=text, address=address, extent=extent, vectors=cachelib.digest(vectors),
                    patches=cachelib.digest(run["patches"]), exits=cachelib.digest(run["exits"]),
                    transparent=cachelib.digest(sorted(map(str, run["transparent"]))),
                    original_statuses=[r["status"] for r in run["native"]], defined=run["defined"],
                    set_aside=sorted(run.get("set_aside") or {}),
                    original_sha256=cachelib.digest([observed(run["native"][k]) for k in run["defined"]]))
    # cuts's text compiles against include/cuts.h and the generated type shim.
    specs = REPLAY_PRODUCER + [(f"native-replay/shims/{'cuts_types' if tool == 'cuts' else tool}.h", None)]
    key = cachelib.make_key(ident, borer_cache.input_sha256(cfg, row["path"]), "m5_native.replay",
                      f"seed{cfg.seed}:{address}:{tool}", settings, _replay_producer(specs))
    # A text whose run ended at a limit that depends on the host's load (CPU time, wall
    # time) is not a replay result: returned but never stored, so the next run replays it
    # again. A run that ends at the instruction budget ends there on every host.
    return borer_cache.cache_for(cfg, "m5_native").fetch(key, execute, provenance={"cpu": cfg.cpu}, keep=storable)


def storable(res):
    """Whether a replay result may be stored: not when a time limit that depends on the
    host's load produced it."""
    return res.get("failure") != "timeout" or (res.get("detail") or "").startswith("timeout instructions")


_PRODUCERS = {}


def _replay_producer(specs):
    import competitor_cache as cachelib
    label = specs[-1][0]
    if label not in _PRODUCERS:
        _PRODUCERS[label] = cachelib.producer(specs, root=HERE.parent)
    return _PRODUCERS[label]


def replay_texts(cfg, row, picked, texts, dialects, tc, structured_of, keep_sources=False, work=None):
    """Native replay of any set of tools' texts (benchmarks/replay/peer-compare).

    picked: sampled entry addresses (hex strings, from sample.draw); texts:
    {tool: {address: [lines] or None}}; dialects: {tool: "cuts" | "borer" |
    "generic"} picks the translation rules (cuts and Borer keep their own; every
    other tool gets generic_unit, one rule set for all of them); structured_of(tool,
    lines, address) -> (structured, has_output). Everything else (image, sample,
    vectors, patches, comparison) is replay_binary's, applied to every tool alike."""
    name = row["name"]
    work = work or (cfg.work / "native-replay" / name)
    work.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    image = Image(row["path"])
    arch, abi = image.arch, image.abi
    image_file = work / "image.bin"
    image.write_image(image_file)
    inventory = read_json(cfg.out / "raw" / "inventory" / f"{name}.json.gz")
    names = Names(image, inventory)
    tc.harness(arch)
    borer_rows = {r["address"]: r for r in inventory["borer"]}
    known = set(image.starts) | {int(a, 16) for a in inventory["cuts"]} | {int(a, 16) for a in borer_rows} | \
        set(image.plt_entries())
    noreturn_imports = [addr for addr, n in image.traps.items() if names._bare(n) in NORETURN]
    noreturn_fns = {addr for addr, n in image.symbols.items() if sanitize(n.lstrip("_")) in NORETURN or sanitize(n) in NORETURN}
    for r in inventory["borer"]:
        if sanitize(r.get("name") or "") in NORETURN:
            noreturn_fns.add(int(r["address"], 16))
    shim_b = T.shim_names(HERE / "shims" / "borer.h")
    shim_g = T.shim_names(HERE / "shims" / "generic.h")
    shim_generic = tuple(a | b for a, b in zip(shim_b, shim_g))
    widths = arg_widths(image, known, abi)
    tools = sorted(texts)
    functions = []
    conditions = tc.launch()
    check_seconds = 0.0
    common = sorted({int(a, 16) for a in inventory["cuts"]} & {int(a, 16) for a in borer_rows})
    for address in picked:
        entry = int(address, 16)
        extent = function_extent(image, entry, common)
        mentioned = set()
        for tool in tools:
            for line in texts[tool].get(address) or []:
                for m in re.finditer(r"\b(?:sub|fn|FUN|fcn)_([0-9a-fA-F]{3,})\b", line):
                    mentioned.add(int(m.group(1), 16))
        patches = sorted(a for a in (known | mentioned)
                         if not (entry <= a < extent) and image.in_code(a) and not image.jumps_through_rax(a))
        exits = sorted(set(noreturn_imports) | {a for a in noreturn_fns if a in patches})
        keeps = sorted(a for a in patches if image.preserves_result(a))
        transparent = frozenset(names.of_address(a) for a in keeps)
        vectors = make_vectors(abi, entry, cfg.seed)
        fdir = work / address
        fdir.mkdir(exist_ok=True)
        system_call = image.has_system_call(
            entry, max(extent, entry + (borer_rows.get(address, {}).get("size") or 0x400)))
        run_files = []
        for k, v in enumerate(vectors):
            run_files.append(fdir / f"native-{k}.run")
            write_run(run_files[-1], abi, entry, False, v, patches, exits, keeps, conditions["cpu_ms"])
        native, defined, set_aside, seconds = original_run(tc, arch, image_file, run_files, system_call)
        check_seconds += seconds
        record = {"address": address, "extent": extent - entry, "patches": len(patches),
                  **original_record(native, defined, set_aside), "tools": {}}
        record.pop("native_failures", None)
        exit_canon = {names.of_address(a) for a in exits}
        for tool in tools:
            lines = texts[tool].get(address)
            if lines is None:
                record["tools"][tool] = {"output": False, "structured": False, "compiled": False, "ran": False,
                                         "passed": False, "failure": "no_output"}
                continue
            st, has = structured_of(tool, lines, address)
            res = {"output": has, "structured": st, "compiled": False, "ran": False, "passed": False}
            record["tools"][tool] = res
            if not has:
                res["failure"] = "no_output"
                continue
            dialect = dialects.get(tool, "generic")
            try:
                if dialect == "cuts":
                    unit = T.cuts_unit(lines, abi, lambda n: names.of_name(n), exit_canon,
                                        lambda n: names.at_address(n, image.jumps_through_rax),
                                        lambda n: names.at_address(n, image.preserves_result))
                elif dialect == "borer":
                    unit = T.borer_unit(lines, abi, lambda n: names.of_name(n), exit_canon, shim_b, names.value_of)
                else:
                    unit = T.generic_unit(lines, abi, lambda n: names.of_name(n), exit_canon, shim_generic,
                                          names.value_of)
            except (T.TranslationError, ValueError, IndexError, KeyError) as error:
                res["failure"] = "translate_error"
                res["detail"] = str(error)[:300]
                continue
            res["notes"] = unit.notes
            source = fdir / f"{tool}.c"
            source.write_text(unit.source)
            exe = fdir / f"{tool}.exe"
            try:
                err = tc.compile_link(arch, source, exe)
            except subprocess.TimeoutExpired:
                err = ("compile", "compiler timeout")
            if err:
                res["failure"] = f"{err[0]}_error"
                res["detail"] = first_error(err[1])
                continue
            res["compiled"] = True
            if not defined:
                res["failure"] = unreplayable(set_aside)
                continue
            outcomes = []
            for k in defined:
                run_file = fdir / f"native-{k}.run"
                text_run = fdir / f"{tool}-{k}.run"
                data = bytearray(run_file.read_bytes())
                data[24:32] = struct.pack("<Q", 1)
                text_run.write_bytes(bytes(data))
                tr = tc.execute(arch, exe, image_file, text_run)
                agreed = []
                kind, detail = compare(native[k], tr, names, unit.callees, unit.return_bits, transparent,
                                       widths, agreed)
                if not kind and agreed:
                    res.setdefault("agreed_at_width", []).extend(dict(a, callee=str(a["callee"]), vector=k)
                                                                 for a in agreed)
                outcomes.append((k, kind, detail, tr["status"]))
                if tr["status"] in ("ok", "exit") and tr.get("instructions"):
                    res["instructions"] = max(res.get("instructions") or 0, tr["instructions"])
                if kind in ("crash", "timeout", "error", "stopped", "call_limit"):
                    break
            res["vectors"] = [{"vector": k, "result": kind or "agree", "detail": detail} for k, kind, detail, _ in outcomes]
            res["ran"] = any(status in ("ok", "exit") for _, _, _, status in outcomes)
            bad = [o for o in outcomes if o[1]]
            res["passed"] = not bad and len(outcomes) == len(defined)
            if bad:
                res["failure"] = bad[0][1]
                res["detail"] = bad[0][2]
        if not keep_sources:
            for f in fdir.glob("*.exe*"):
                f.unlink()
            for f in fdir.glob("*.run"):
                f.unlink()
        functions.append(record)
    out = {"binary": name, "arch": arch, "abi": {1: "microsoft_x64", 2: "sysv_amd64", 3: "aapcs64"}[image.abi],
           "image_notes": image.notes, "seconds": round(time.monotonic() - started, 1), "sampled": len(functions),
           "replayable": sum(1 for f in functions if f["native_defined_vectors"]),
           "vectors_per_function": VECTORS, "dialects": dialects,
           **original_summary(functions, conditions, check_seconds), "tools": {}, "functions": functions}
    for tool in tools:
        rows = [f["tools"][tool] for f in functions]
        failures = collections.Counter(r.get("failure") for r in rows if r.get("failure"))
        examples = {}
        for f in functions:
            r = f["tools"][tool]
            if r.get("failure") and r.get("failure") not in UNREPLAYABLE:
                examples.setdefault(r["failure"], [])
                if len(examples[r["failure"]]) < 4:
                    examples[r["failure"]].append({"address": f["address"], "detail": r.get("detail")})
        out["tools"][tool] = {
            "sampled": len(rows), "output_present": sum(r["output"] for r in rows),
            "structured": sum(r["structured"] for r in rows), "compiled": sum(r["compiled"] for r in rows),
            "ran": sum(r["ran"] for r in rows), "passed": sum(r["passed"] for r in rows),
            "structured_and_passed": sum(r["passed"] and r["structured"] for r in rows),
            "failures": dict(failures.most_common()), "failure_examples": examples}
    return out


def function_extent(image, entry, common):
    """End of the function at entry, from the image alone where it can say:
    the format's own extent (.pdata, symbol sizes, .eh_frame, Go's pclntab,
    Mach-O function starts). Elsewhere (a PE leaf function, which has no
    .pdata entry) the function ends at the next start the format lists or,
    sooner, at the next entry both tools list; no single tool's idea of the
    function's size decides which entries the original run traps."""
    if entry in image.extents and image.extents[entry] > entry:
        return image.extents[entry]
    bounds = [a for a in (image.next_start(entry), next_after(common, entry)) if a]
    return min(bounds) if bounds else entry + 1


def next_after(ordered, value):
    i = bisect.bisect_right(ordered, value)
    return ordered[i] if i < len(ordered) else None


def first_error(stderr):
    for line in stderr.splitlines():
        if "error:" in line:
            return re.sub(r"^.*?error: ", "", line)[:300]
    return stderr.strip()[:300]


UNREPLAYABLE = ("not_replayable", "original_not_reproducible")


def original_summary(functions, conditions, check_seconds):
    """The fields of a binary's result about its original runs: the run conditions, the
    seconds the second executions took, and what was set aside.

    `set_aside`: `functions` with at least one input set aside, `vectors` set aside in all,
    `completed_vectors` of them an execution completed on (the inputs the rule kept out of
    every tool's comparison), `functions_without_a_reproducible_vector` (they pass
    for no tool, as `original_not_reproducible`), the vectors per reason, and up to eight
    examples."""
    rows = [(f["address"], v) for f in functions for v in f.get("native_set_aside") or []]
    # The costliest completed execution, original or text, against the budget: how far the
    # budget is from deciding anything on this binary.
    costs = [f.get("native_instructions") or 0 for f in functions] + \
        [t.get("instructions") or 0 for f in functions for t in f["tools"].values()]
    return {
        "original_runs": dict(conditions, second_execution_seconds=round(check_seconds, 1),
                              max_completed_instructions=max(costs, default=0) or None),
        "set_aside": {
            "functions": len({a for a, _ in rows}),
            "vectors": len(rows),
            "completed_vectors": sum(1 for _, v in rows if v.get("completed")),
            "functions_without_a_reproducible_vector": sum(
                1 for f in functions if f.get("native_set_aside") and not f["native_defined_vectors"]
                and any(v.get("completed") for v in f["native_set_aside"])),
            "reasons": dict(collections.Counter(v["reason"] for _, v in rows).most_common()),
            "examples": [{"address": a, "vector": v["vector"], "reason": v["reason"], "detail": v["detail"]}
                         for a, v in rows[:8]],
        },
    }


def summarize_binary(name, image, rule, functions, seconds, arch, tools=("cuts", "borer")):
    out = {"binary": name, "arch": arch, "abi": {1: "microsoft_x64", 2: "sysv_amd64", 3: "aapcs64"}[image.abi],
           "image_notes": image.notes, "sample_rule": rule, "seconds": round(seconds, 1),
           "sampled": len(functions),
           "replayable": sum(1 for f in functions if f["native_defined_vectors"]),
           "vectors_per_function": VECTORS, "tools": {}, "functions": functions}
    for tool in tools:
        rows = [f["tools"][tool] for f in functions]
        failures = collections.Counter(r.get("failure") for r in rows if r.get("failure"))
        examples = {}
        for f in functions:
            r = f["tools"][tool]
            if r.get("failure") and r.get("failure") not in UNREPLAYABLE:
                examples.setdefault(r["failure"], [])
                if len(examples[r["failure"]]) < 4:
                    examples[r["failure"]].append({"address": f["address"], "detail": r.get("detail")})
        out["tools"][tool] = {
            "sampled": len(rows),
            "output_present": sum(r["output"] for r in rows),
            "structured": sum(r["structured"] for r in rows),
            "compiled": sum(r["compiled"] for r in rows),
            "ran": sum(r["ran"] for r in rows),
            "passed": sum(r["passed"] for r in rows),
            "structured_and_passed": sum(r["passed"] and r["structured"] for r in rows),
            "failures": dict(failures.most_common()),
            "failure_examples": examples,
            # Passes that rest on a harness rule to audit: an argument agreed only at the
            # width instruction evidence gives, or the text was compared with an original
            # run that followed a tail jump into a known entry.
            "agreed_at_width": [{"address": f["address"], "passed": f["tools"][tool]["passed"],
                                 "arguments": f["tools"][tool]["agreed_at_width"]}
                                for f in functions if f["tools"][tool].get("agreed_at_width")],
            "followed_tail_entry": [{"address": f["address"], "passed": f["tools"][tool]["passed"],
                                     "entries": f["tools"][tool]["followed_tail_entry"]}
                                    for f in functions if f["tools"][tool].get("followed_tail_entry")],
        }
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--sample", type=int, default=int(os.environ.get("REPLAY_SAMPLE", "100")))
    parser.add_argument("--keep", action="store_true", help="keep executables and run files")
    options = parser.parse_args()
    cfg = Config()
    tc = Toolchain(cfg.work / "native-replay", cfg.cpu)
    (cfg.work / "native-replay").mkdir(parents=True, exist_ok=True)
    results = {}
    for row in cfg.binaries():
        result = replay_binary(cfg, row, options.sample, tc, options.keep)
        write_json(cfg.out / "raw" / "m5-native" / f"{row['name']}.json", result)
        results[row["name"]] = {k: v for k, v in result.items() if k != "functions"}
        z, b = result["tools"]["cuts"], result["tools"]["borer"]
        print(f"m5-native {row['name']:30} n={result['sampled']} replayable={result['replayable']} "
              f"cuts passed={z['passed']} (structured+passed {z['structured_and_passed']}) "
              f"borer passed={b['passed']} (structured+passed {b['structured_and_passed']}) {result['seconds']}s",
              flush=True)
    write_json(cfg.out / "raw" / "m5-native" / "summary.json",
               {"seed": cfg.seed, "sample": options.sample, "load_average_1m": loadavg(), "binaries": results})


if __name__ == "__main__":
    main()
