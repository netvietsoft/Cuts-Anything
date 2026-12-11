"""Instruction evidence for the width at which a call argument is compared.

A callee may read only the low 8 or 16 bits of an argument register (a `bool` or
`char` parameter): the rest of the register is whatever the caller left there. The
harness then compares the argument at that width, but only when the machine code
says so (README, "Comparing values"):

- the caller's last write of the argument register before the call is an 8- or
  16-bit write (`mov dl, dil`, `mov r8b, 1`, `setne dl`) on the only path to the
  call: the caller defined no more than that; and/or
- the callee's first use of the register reads only that width (`movzx edi, dl`,
  `test dl, dl`, `cmp dl, 1`), in straight code from its entry.

A callee whose first use is anything else (`mov [rsp+10h], rdx`, `mov rax, rdx`, an
address `[rdx+8]`, an instruction this module does not know) decides the full width
whatever the caller wrote. Without evidence the full register is compared, as
before. x86-64 only: AArch64 has no narrow register writes, and its narrow reads
(`uxtb`, `tst w1, #0xff`) are not recognised, so its arguments are compared as before.

The instructions are decoded by GNU objdump (binutils, beside the gcc the harness
already needs), never by a tool under test."""
import bisect
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

# Register families: every name objdump's Intel syntax gives a part of the register,
# with that part's width. A high byte (`dh`, width -8) is not the low bits: a reference
# to it is never evidence.
FAMILIES = {
    "rax": {"rax": 64, "eax": 32, "ax": 16, "al": 8, "ah": -8},
    "rbx": {"rbx": 64, "ebx": 32, "bx": 16, "bl": 8, "bh": -8},
    "rcx": {"rcx": 64, "ecx": 32, "cx": 16, "cl": 8, "ch": -8},
    "rdx": {"rdx": 64, "edx": 32, "dx": 16, "dl": 8, "dh": -8},
    "rsi": {"rsi": 64, "esi": 32, "si": 16, "sil": 8},
    "rdi": {"rdi": 64, "edi": 32, "di": 16, "dil": 8},
    "rbp": {"rbp": 64, "ebp": 32, "bp": 16, "bpl": 8},
    "rsp": {"rsp": 64, "esp": 32, "sp": 16, "spl": 8},
}
for _n in range(8, 16):
    FAMILIES[f"r{_n}"] = {f"r{_n}": 64, f"r{_n}d": 32, f"r{_n}w": 16, f"r{_n}b": 8, f"r{_n}l": 8}
PART = {part: (family, width) for family, parts in FAMILIES.items() for part, width in parts.items()}
_TOKEN = re.compile(r"[a-z][a-z0-9]*")

# Instructions whose register effects are their explicit operands alone, by what they do
# to the first operand. Anything else (mul, div, cqo, xchg, cmpxchg, cpuid, rep- and
# lock-prefixed forms, ...) may use an argument register implicitly: it is "other".
WRITE_DEST = {"mov", "movzx", "movsx", "movsxd", "lea", "pop", "movd", "movq"}
READ_ONLY = {"cmp", "test", "push", "bt"}
RMW_DEST = {"add", "sub", "and", "or", "xor", "adc", "sbb", "inc", "dec", "neg", "not",
            "shl", "shr", "sar", "sal", "rol", "ror", "imul"}
NEUTRAL = {"nop", "endbr64", "int3", "movaps", "movups", "movdqa", "movdqu", "xorps", "xorpd", "pxor",
           "movss", "movsd", "movapd", "movupd", "prefetcht0", "prefetchnta"}
ENDS = {"call", "jmp", "ret", "ud2", "hlt", "int3"}


class Insn:
    __slots__ = ("addr", "size", "mnem", "ops")

    def __init__(self, addr, size, mnem, ops=()):
        self.addr, self.size, self.mnem, self.ops = addr, size, mnem, list(ops)

    @property
    def end(self):
        return self.addr + self.size

    def __repr__(self):
        return f"Insn({self.addr:#x}, {self.size}, {self.mnem!r}, {self.ops!r})"


def split_operands(text):
    out, depth, cur = [], 0, ""
    for c in text:
        depth += c in "[(" and 1 or (c in "])" and -1 or 0)
        if c == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += c
    if cur.strip():
        out.append(cur.strip())
    return out


def parse_objdump(text):
    """Instructions from `objdump -D -M intel` output. A line with bytes only continues
    the instruction before it. Branch prefixes objdump prints as words (`bnd`,
    `notrack`, and `rex.W` before an indirect `call`/`jmp`, MSVC's import call form)
    are dropped; any other prefix word stays the mnemonic, which no rule knows."""
    out = []
    for line in text.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\t([0-9a-f ]+?)\s*(?:\t(.*))?$", line)
        if not m:
            continue
        addr, size = int(m.group(1), 16), len(m.group(2).split())
        asm = (m.group(3) or "").split("#")[0].split("<")[0].strip()
        if not asm:
            if out and out[-1].end == addr:
                out[-1].size += size
            continue
        words = asm.split()
        while len(words) > 1 and (words[0] in ("bnd", "notrack") or
                                  (re.fullmatch(r"rex(\.[WRXB]+)?", words[0]) and words[1] in ("call", "jmp"))):
            words = words[1:]
        mnem = words[0]
        rest = asm.split(mnem, 1)[1].strip() if len(words) > 1 else ""
        out.append(Insn(addr, size, mnem, split_operands(rest) if rest else []))
    return out


def is_conditional(insn):
    return (insn.mnem.startswith("j") and insn.mnem != "jmp") or insn.mnem.startswith("loop")


def effect(insn, family):
    """What one instruction does to a register family: None (nothing), "control" (it
    ends straight code), "other" (a use this module cannot size: implicit, high byte,
    an address, an unknown instruction), or (read_bits, write_bits, rmw) for its
    explicit operands; widths are of the low bits, 0 for none."""
    mnem = insn.mnem
    refs = []
    for i, op in enumerate(insn.ops):
        for tok in _TOKEN.findall(op.lower()):
            part = PART.get(tok)
            if part and part[0] == family:
                refs.append((i, part[1], "[" in op))
    if mnem in ENDS or is_conditional(insn):
        return "control"
    if mnem in NEUTRAL:
        return "other" if refs else None
    known = mnem in WRITE_DEST or mnem in READ_ONLY or mnem in RMW_DEST or \
        mnem.startswith("set") or mnem.startswith("cmov")
    if not known or (mnem == "imul" and len(insn.ops) < 2):
        return "other"
    if not refs:
        return None
    if any(w < 0 or mem for _, w, mem in refs):
        return "other"
    if mnem in ("xor", "sub") and len(insn.ops) == 2 and insn.ops[0] == insn.ops[1]:
        return (0, refs[0][1], False)  # the zero idiom reads nothing
    reads, writes, rmw = [], [], False
    for i, w, _ in refs:
        if i == 0 and mnem not in READ_ONLY:
            if mnem in RMW_DEST or mnem.startswith("cmov"):
                reads.append(w)
                rmw = True
            writes.append(w)
        else:
            reads.append(w)
    return (max(reads, default=0), max(writes, default=0), rmw)


def branch_targets(listing):
    out = set()
    for insn in listing:
        if (insn.mnem in ("jmp", "call") or is_conditional(insn)) and insn.ops:
            m = re.fullmatch(r"(?:0x)?([0-9a-f]+)", insn.ops[-1].strip())
            if m:
                out.add(int(m.group(1), 16))
    return out


def caller_write(listing, site, family):
    """(bits, address) of the caller's last write of `family` before the call that
    returns to `site`, when that write is 8 or 16 bits wide and reaches the call on the
    only path there; None otherwise.

    The walk goes back from the call through straight code: a conditional branch falls
    through, a read leaves the register as it was, a read-modify-write of the same
    narrow width leaves the bits above it as they were. A call, an unconditional
    transfer, a branch target, a gap in the decoding or any other use ends it with no
    evidence."""
    at = {insn.end: i for i, insn in enumerate(listing)}
    i = at.get(site)
    if i is None or listing[i].mnem != "call":
        return None
    targets = branch_targets(listing)
    narrow_rmw = set()
    while True:
        if listing[i].addr in targets or i == 0 or listing[i - 1].end != listing[i].addr:
            return None
        i -= 1
        insn = listing[i]
        e = effect(insn, family)
        if e is None:
            continue
        if e == "control":
            if is_conditional(insn):
                continue
            return None
        if e == "other":
            return None
        read, write, rmw = e
        if not write:
            continue  # read only
        if rmw:
            if write in (8, 16):
                narrow_rmw.add(write)
                continue
            return None
        if read or write not in (8, 16) or any(w != write for w in narrow_rmw):
            return None
        return write, insn.addr


def callee_first_use(listing, family):
    """The callee's first use of `family`, in straight code from its entry:
    ("narrow", bits, address) when it reads only the low 8 or 16 bits; ("wide", None,
    address) when it reads more or uses the register in a way this module cannot size;
    None when it overwrites the register unread, or when the straight code ends (a
    control transfer, a gap) before any use."""
    for k, insn in enumerate(listing):
        if k and listing[k - 1].end != insn.addr:
            return None
        e = effect(insn, family)
        if e is None:
            continue
        if e == "control":
            return None
        if e == "other":
            return ("wide", None, insn.addr)
        read, write, _ = e
        if not read:
            return None
        if read in (8, 16):
            return ("narrow", read, insn.addr)
        return ("wide", None, insn.addr)
    return None


def evidence(caller, callee, family):
    """The width argument `family` is compared at, from the caller's write (or None)
    and the callee's first use (or None): {bits, register, caller_write, callee_read},
    or None for the full register. A callee that reads more than the low bits decides
    the full width."""
    if callee and callee[0] == "wide":
        return None
    widths = [w for w in ((caller or (0,))[0], (callee or (None, 0))[1]) if w]
    if not widths:
        return None
    return {"bits": min(widths), "register": family,
            "caller_write": hex(caller[1]) if caller else None,
            "callee_read": hex(callee[2]) if callee else None}


class Disassembler:
    """Linear disassembly of the image's bytes by GNU objdump, cached by range."""

    def __init__(self, image, objdump=None):
        self.image = image
        self.objdump = objdump or shutil.which("objdump") or shutil.which("x86_64-linux-gnu-objdump")
        self.cache = {}

    def listing(self, start, end):
        key = (start, end)
        if key not in self.cache:
            self.cache[key] = self._decode(start, end)
        return self.cache[key]

    def _decode(self, start, end):
        blob = self.image.read_any(start, end - start) if end > start else None
        if not blob or not self.objdump:
            return []
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "code.bin"
            path.write_bytes(blob)
            try:
                text = subprocess.run(
                    [self.objdump, "-D", "-b", "binary", "-m", "i386:x86-64", "-M", "intel",
                     f"--adjust-vma={start:#x}", str(path)],
                    capture_output=True, text=True, timeout=60).stdout
            except (OSError, subprocess.TimeoutExpired):
                return []
        return parse_objdump(text)


# How far back from a call site its function is decoded, and how far into a callee its
# first use is looked for.
CALLER_WINDOW = 0x4000
CALLEE_WINDOW = 0x100


class ArgWidths:
    """Width evidence for argument j of a call to `target` that returns to `site`, or
    None. `starts`: sorted known function entries (a caller is decoded from the last one
    at or before the site, an instruction boundary); `arg_regs`: the convention's
    argument registers in order (stack arguments are compared at full width)."""

    def __init__(self, disassembler, starts, arg_regs):
        self.dis = disassembler
        self.starts = starts
        self.arg_regs = list(arg_regs)
        self.memo = {}

    def __call__(self, target, site, j):
        if j >= len(self.arg_regs) or not site:
            return None
        key = (target, site, j)
        if key not in self.memo:
            family = self.arg_regs[j]
            i = bisect.bisect_right(self.starts, site - 1) - 1
            caller = None
            if i >= 0 and site - self.starts[i] <= CALLER_WINDOW:
                caller = caller_write(self.dis.listing(self.starts[i], site), site, family)
            callee = None
            if self.dis.image.in_code(target):
                callee = callee_first_use(self.dis.listing(target, target + CALLEE_WINDOW), family)
            self.memo[key] = evidence(caller, callee, family)
        return self.memo[key]
