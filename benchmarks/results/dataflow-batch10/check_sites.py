#!/usr/bin/env python3
"""Independent check of zword value-origin at call sites against llvm-objdump.

For each binary, llvm-objdump (Intel syntax for x86-64) is parsed into
instructions. For every direct call, the last write to the argument register
before the call is found by a backward scan inside straight-line code (the
scan stops at any instruction that is a branch target of the same function's
decoded branches, or at any branch, return, or unrecognised write). Sites
whose defining instruction falls in one of these classes are expected values:

  constant      mov reg, imm / xor reg, reg / mov wN, #imm / movz
  address       lea reg, [rip + d] # A   /   adrp xN, P ; add xN, xN, #o
  call_result   mov rdi, rax right after a call (x86)   /   arm64 x0 untouched since a bl
  load          mov reg, qword ptr [rip + d] # A   (global load)
  clobbered     SysV/Win64: the last write to the register is an earlier call

zword is asked `value-origin <id> <call> --what arg:N --detail full` and its
answer is compared with the expectation. Nothing here reads zword's code.
"""
import hashlib
import json
import re
import subprocess
import sys
import time

ZWORD = sys.argv[1]
STORE = sys.argv[2]
OUT = sys.argv[3]
PER_CLASS = int(sys.argv[4]) if len(sys.argv) > 4 else 3
CORPUS = "/root/zword-bench/corpus/"

BINARIES = [
    ("elf-x64-tar", "sysv"),
    ("elf-x64-python3.12", "sysv"),
    ("pe-x64-notepad.exe", "win64"),
    ("pe-x64-shell32.dll", "win64"),
    ("macho-arm64-BootabilityBrain", "arm64"),
]

ARG_REGS = {
    "sysv": [["rdi", "edi", "di", "dil"], ["rsi", "esi", "si", "sil"]],
    "win64": [["rcx", "ecx", "cx", "cl"], ["rdx", "edx", "dx", "dl"]],
    "arm64": [["x0", "w0"], ["x1", "w1"]],
}
RESULT_REGS = {"sysv": ["rax", "eax"], "win64": ["rax", "eax"]}

LINE = re.compile(r"^\s*([0-9a-f]+):\s+(\S+)\s*(.*)$")
FUNC = re.compile(r"^([0-9a-f]+) <(.*)>:$")


def disassemble(path, abi):
    args = ["llvm-objdump", "-d", "--no-show-raw-insn", path]
    if abi != "arm64":
        args[2:2] = ["-M", "intel"]
    text = subprocess.run(args, capture_output=True, text=True, check=True).stdout
    functions = []
    current = None
    for line in text.splitlines():
        m = FUNC.match(line)
        if m:
            current = []
            functions.append(current)
            continue
        if current is None:
            continue
        m = LINE.match(line)
        if not m:
            continue
        address = int(m.group(1), 16)
        mnemonic = m.group(2)
        operands = m.group(3).strip()
        current.append((address, mnemonic, operands))
    return functions


BRANCH_X86 = re.compile(r"^(j[a-z]+|loop\w*|jrcxz)$")
BRANCH_A64 = re.compile(r"^(b|b\.\w+|cbz|cbnz|tbz|tbnz)$")


def targets_of(function, abi):
    out = set()
    for _, mnemonic, operands in function:
        branch = BRANCH_A64.match(mnemonic) if abi == "arm64" else BRANCH_X86.match(mnemonic)
        if branch:
            m = re.search(r"0x([0-9a-f]+)", operands)
            if m:
                out.add(int(m.group(1), 16))
    return out


def ends_region(mnemonic, abi):
    if abi == "arm64":
        return bool(BRANCH_A64.match(mnemonic)) or mnemonic in ("ret", "br", "blr", "braa", "brab", "retaa", "retab")
    return bool(BRANCH_X86.match(mnemonic)) or mnemonic in ("jmp", "ret", "int3", "ud2", "hlt")


def is_call(mnemonic, abi):
    return mnemonic == "bl" if abi == "arm64" else mnemonic == "call"


def first_operand(operands):
    return operands.split(",")[0].strip()


def comment_address(operands):
    m = re.search(r"#\s*0x([0-9a-f]+)", operands)
    return int(m.group(1), 16) if m else None


def x86_writes(mnemonic, operands, names):
    """True when the instruction may write one of `names` (Intel syntax)."""
    if mnemonic.startswith(("rep", "stos", "movs", "scas", "cmps", "lods")) and any(
        n in ("rdi", "rsi", "rcx", "edi", "esi", "ecx") for n in names
    ):
        return True
    if mnemonic in ("push", "cmp", "test", "nop", "endbr64") or mnemonic.startswith(("cmp", "test", "nop", "prefetch")):
        return False
    if mnemonic in ("cpuid", "rdtsc", "syscall", "cqo", "cdq", "cdqe", "cwd", "mul", "div", "idiv"):
        return any(n.startswith(("rdx", "edx", "rcx", "ecx", "rax", "eax")) for n in names) or mnemonic in ("syscall", "cpuid")
    dest = first_operand(operands)
    if dest in names:
        return True
    if mnemonic == "xchg" and any(n in [o.strip() for o in operands.split(",")] for n in names):
        return True
    return False


def a64_reg_index(name):
    m = re.match(r"^[xw](\d+)$", name)
    return int(m.group(1)) if m else None


def a64_writes(mnemonic, operands, names):
    if mnemonic.startswith(("str", "stp", "stur", "cmp", "cmn", "tst", "nop", "prfm", "st1", "st2", "st3", "st4")) or mnemonic in ("b", "br", "ret", "hint", "dmb", "dsb", "isb"):
        return False
    regs = [r.strip().strip("[]!") for r in operands.split(",")]
    if not regs or not regs[0]:
        return False
    dest = regs[0]
    if dest in names:
        return True
    # Pair loads write two registers.
    if mnemonic.startswith("ldp") and len(regs) > 1 and regs[1] in names:
        return True
    return False


CALL_TARGETS = set()


def expectation(function, index, abi, arg, targets):
    """Classify the definition of argument `arg` at the call function[index]."""
    names = ARG_REGS[abi][arg - 1]
    j = index - 1
    while j >= 0:
        address, mnemonic, operands = function[j]
        if function[j + 1][0] in targets:
            return None  # a join between the definition and the call
        if ends_region(mnemonic, abi) or mnemonic.startswith(("nop", "int3", "udf", "brk")):
            return None
        if is_call(mnemonic, abi) or mnemonic in ("call", "blr", "blraa", "blrab"):
            if abi == "arm64":
                if arg == 1 and is_call(mnemonic, abi):
                    return {"class": "call_result", "call_site": address, "defined_at": address}
                return None
            return {"class": "clobbered", "call_site": address, "defined_at": address}
        writes = a64_writes(mnemonic, operands, names) if abi == "arm64" else x86_writes(mnemonic, operands, names)
        if writes:
            break
        j -= 1
    else:
        return None
    address, mnemonic, operands = function[j]
    if abi == "arm64":
        regs = [r.strip() for r in operands.split(",")]
        if mnemonic in ("mov", "movz") and len(regs) == 2 and regs[1].startswith("#"):
            value = int(regs[1].lstrip("#").split()[0], 0)
            if value < 0:
                return None
            return {"class": "constant", "value": value, "defined_at": address}
        if mnemonic == "add" and len(regs) == 3 and regs[0] == regs[1] and regs[2].startswith("#"):
            # adrp + add of the same register, nothing between writes it.
            k = j - 1
            while k >= 0:
                a2, m2, o2 = function[k]
                if function[k + 1][0] in targets or ends_region(m2, abi) or is_call(m2, abi):
                    return None
                if a64_writes(m2, o2, [regs[0]]):
                    if m2 == "adrp":
                        page = int(re.search(r"0x([0-9a-f]+)", o2).group(1), 16)
                        offset = int(regs[2].lstrip("#").split()[0], 0)
                        return {"class": "address", "value": page + offset, "defined_at": address}
                    return None
                k -= 1
            return None
        return None
    dest = first_operand(operands)
    rest = operands[len(dest) + 1:].strip() if "," in operands else ""
    if dest not in names[:2]:
        return None
    if mnemonic == "xor" and rest.split("#")[0].strip() == dest:
        return {"class": "constant", "value": 0, "defined_at": address}
    if mnemonic == "mov" and re.fullmatch(r"-?0x[0-9a-f]+|-?\d+", rest.split("#")[0].strip()):
        value = int(rest.split("#")[0].strip(), 0)
        if value < 0:
            return None
        return {"class": "constant", "value": value, "defined_at": address}
    if mnemonic == "lea" and "[rip" in rest:
        target = comment_address(operands)
        if target is not None:
            return {"class": "address", "value": target, "defined_at": address}
    if mnemonic == "mov" and dest in ("rdi", "rcx", "rsi", "rdx") and rest == "rax":
        # The previous instruction must be the call that set rax.
        if j >= 1 and function[j - 1][1] == "call" and function[j][0] not in targets:
            return {"class": "call_result", "call_site": function[j - 1][0], "defined_at": address}
        return None
    if mnemonic == "mov" and "qword ptr [rip" in rest and dest.startswith("r"):
        target = comment_address(operands)
        if target is not None:
            return {"class": "load", "address": target, "defined_at": address}
    return None


def run(args):
    started = time.monotonic()
    result = subprocess.run([ZWORD] + args, capture_output=True, text=True)
    elapsed = time.monotonic() - started
    if result.returncode != 0:
        return {"status": "error", "message": result.stderr[-400:]}, elapsed, 0
    return json.loads(result.stdout), elapsed, len(result.stdout)


def hexint(text):
    return int(text, 16) if isinstance(text, str) and text.startswith(("0x", "-0x")) else None


def judge(expected, answer):
    sources = answer.get("sources") or []
    kinds = sorted({s.get("kind") for s in sources})
    status = answer.get("status")
    c = expected["class"]
    if c in ("constant", "address"):
        values = [hexint(s.get("value")) for s in sources if s.get("kind") == "constant"]
        if kinds == ["constant"] and values == [expected["value"]]:
            return "agree" if status == "complete" else "agree_partial"
        return "differ"
    if c == "call_result":
        sites = [hexint(s.get("call_site")) for s in sources if s.get("kind") == "call_result"]
        if kinds == ["call_result"] and sites == [expected["call_site"]]:
            return "agree" if status == "complete" else "agree_partial"
        return "differ"
    if c == "load":
        loads = [hexint(s.get("address")) for s in sources if s.get("kind") == "load"]
        if expected["address"] in loads and kinds == ["load"]:
            return "agree" if status == "complete" else "agree_partial"
        return "differ"
    if c == "clobbered":
        if status != "complete" and "unknown" in kinds:
            return "agree"
        return "differ"
    return "differ"


def pick(candidates, per_class):
    """Deterministic sample: order by a hash of the address."""
    by_class = {}
    for row in candidates:
        by_class.setdefault(row["class"], []).append(row)
    out = []
    for c, rows in sorted(by_class.items()):
        rows.sort(key=lambda r: hashlib.sha256(f"{r['call']:x}:{r['arg']}".encode()).hexdigest())
        out.extend(rows[:per_class])
    return out


def main():
    report = {"binaries": [], "rows": []}
    for name, abi in BINARIES:
        path = CORPUS + name
        functions = disassemble(path, abi)
        # Direct call targets start functions: a scan never crosses one.
        CALL_TARGETS.clear()
        for function in functions:
            for _, mnemonic, operands in function:
                if is_call(mnemonic, abi):
                    m = re.match(r"0x([0-9a-f]+)", operands)
                    if m:
                        CALL_TARGETS.add(int(m.group(1), 16))
        candidates = []
        for function in functions:
            targets = targets_of(function, abi) | CALL_TARGETS
            for index, (address, mnemonic, operands) in enumerate(function):
                if not is_call(mnemonic, abi):
                    continue
                for arg in (1, 2):
                    expected = expectation(function, index, abi, arg, targets)
                    if expected:
                        expected.update({"call": address, "arg": arg})
                        candidates.append(expected)
        chosen = pick(candidates, PER_CLASS)
        first, cold_s, _ = run(["function-at", "--store", STORE, "--budget-ms", "600000", path, "0x0"])
        binary_id = first.get("binary_id") or (first.get("input") or {}).get("binary_id")
        counts = {}
        for row in candidates:
            counts[row["class"]] = counts.get(row["class"], 0) + 1
        report["binaries"].append({"name": name, "abi": abi, "binary_id": binary_id, "candidates": counts, "index_s": round(cold_s, 2)})
        for expected in chosen:
            answer, seconds, size = run([
                "value-origin", "--store", STORE, "--budget-ms", "600000", "--detail", "full",
                binary_id, f"0x{expected['call']:x}", "--what", f"arg:{expected['arg']}",
            ])
            verdict = judge(expected, answer)
            row = {
                "binary": name,
                "abi": abi,
                "call": f"0x{expected['call']:x}",
                "arg": expected["arg"],
                "class": expected["class"],
                "expected": {k: (f"0x{v:x}" if isinstance(v, int) else v) for k, v in expected.items() if k not in ("call", "arg", "class")},
                "status": answer.get("status"),
                "sources": [
                    {k: s.get(k) for k in ("kind", "value", "call_site", "address", "reason", "index", "string") if s.get(k) is not None}
                    for s in (answer.get("sources") or [])[:6]
                ],
                "partial_reasons": answer.get("partial_reasons"),
                "message": answer.get("message"),
                "verdict": verdict,
                "seconds": round(seconds, 3),
                "reply_bytes": size,
            }
            report["rows"].append(row)
            print(json.dumps(row), flush=True)
    summary = {}
    for row in report["rows"]:
        key = (row["abi"], row["class"])
        summary.setdefault(f"{key[0]}/{key[1]}", {}).setdefault(row["verdict"], 0)
        summary[f"{key[0]}/{key[1]}"][row["verdict"]] += 1
    report["summary"] = summary
    with open(OUT, "w") as handle:
        json.dump(report, handle, indent=1)
    print(json.dumps(summary, indent=1))


main()
