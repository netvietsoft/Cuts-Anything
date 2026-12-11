"""Native replay (gate metric 5) for the mainstream tools: additive per-tool preludes.

native-replay's `replay_texts` runs every tool's text through the same sample, image,
input vectors, patches and comparison. cuts and Borer keep their own dialect rules; every
other tool's text goes through `translate.generic_unit` (one rule set for every other tool,
compiled against shims/generic.h). This module adds, for each mainstream tool, only the
exact definitions of that tool's own helper conventions, without editing native-replay:

1. a C prelude header (prelude/<name>.h, included after generic.h), whose names are also
   given to the translator as shim names, so a helper the prelude defines is compiled as
   that definition, never recorded as a call;
2. spelling rules that rewrite the tool's names for things that already have a generic
   rule (an import, a function at an address, memory at an address) into the spelling
   that rule reads. They change spelling only: what a name refers to stays what the
   tool printed.

The comparison itself (calls, arguments, return value, memory) is native-replay's and is
the same for every tool. Each rule is listed by `describe()` and in the README.
"""
import contextlib
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
PRELUDE_DIR = HERE / "prelude"

# r2/rizin flag names -> the names the generic rules read
_LIB = r"(?:[A-Za-z0-9_\-]+\.(?:dll|DLL|so(?:\.\d+)*|dylib)_)?"
_GO_RULES = [
    (r"(?<=\.)\(\*([A-Za-z_]\w*)\)(?=\.)", r"__\1_",
     "Go method receivers .(*T). -> .__T_. (the spelling native-replay's sanitize gives the symbol)"),
]
_SPELL_RULES = [
    (r"(?<![\w\"'.$])([A-Za-z_][\w$]*(?:[./][A-Za-z_$][\w$]*)+)(?=\s*\()",
     lambda m: re.sub(r"[^A-Za-z0-9_]", "_", m.group(1)),
     "a called name with . or / (Go, Objective-C, radare2 flags) spelled with native-replay's sanitize"),
]
_R2_RULES = [
    (r"\bsym\.go\.", "", "sym.go.<name> (rizin's Go prefix over the sanitized symbol) -> <name>"),
    (r"(?:\b(?:MSABI|SYSVABI|SYSV_ABI|__fastcall|__cdecl|__stdcall|__thiscall|__vectorcall)|\br2:\w+)\s+", "",
     "calling-convention annotations (MSABI, __fastcall, ...) dropped: the image's convention is used for every tool"),
    (r"\(\s*\*\s*_?(?:sym|loc)\.imp\." + _LIB + r"([A-Za-z_$][\w$@?]*)\s*\)", r"\1",
     "(*_sym.imp.<lib>_<name>) (a call through the import's IAT/GOT slot) -> <name>"),
    (r"(?<![\w.$])_?(?:sym|loc)\.imp\." + _LIB + r"([A-Za-z_$][\w$@?]*)", r"\1",
     "sym.imp.<lib>_<name> / sym.imp.<name> / loc.imp.<name> -> <name> (the import)"),
    (r"(?<![\w.$])_?global[._](?:[A-Za-z_]\w*?_)?0x([0-9a-fA-F]+)\b", r"DAT_\1",
     "_global.0x<hex> / _global.<name>_0x<hex> (r2ghidra's globals) -> DAT_<hex> (the memory at that address)"),
    (r"\bfcn\.([0-9a-fA-F]{4,})\b", r"fcn_\1", "fcn.<hex> -> fcn_<hex> (the function at that address)"),
    (r"\bsym\.func\.([0-9a-fA-F]{4,})\b", r"func_\1", "sym.func.<hex> -> func_<hex> (function at that address)"),
    (r"\b(?:sym|dbg|obj)\.(?!imp\.)([A-Za-z_$][\w$]*(?:\.[\w$]+)*)", r"\1",
     "sym.<name> / dbg.<name> / obj.<name> -> <name> (the symbol)"),
    (r"\breloc\.([A-Za-z_$][\w$]*)\s*\(", r"\1(", "reloc.<name>( -> <name>( (a call through the GOT slot of the import)"),
    (r"(?<![\w.$])_?data\.([0-9a-fA-F]{4,})\b", r"DAT_\1",
     "data.<hex> / _data.<hex> (rizin's unnamed global) -> DAT_<hex> (the memory at that address)"),
]
# angr's C type names (its SimTypes on AMD64/AArch64: long is 64 bits) -> fixed-width names
_ANGR_RULES = [
    (r"\bunsigned\s+long\s+long\b", "uint64_t", "unsigned long long -> uint64_t"),
    (r"\bunsigned\s+long\b", "uint64_t", "unsigned long -> uint64_t (angr's long is 64 bits)"),
    (r"\blong\s+long\b", "int64_t", "long long -> int64_t"),
    (r"\bunsigned\s+int\b", "uint32_t", "unsigned int -> uint32_t"),
    (r"\bunsigned\s+short\b", "uint16_t", "unsigned short -> uint16_t"),
    (r"\bunsigned\s+char\b", "uint8_t", "unsigned char -> uint8_t"),
    (r"(?<![\w*])long\b(?!\s+double)", "int64_t", "long -> int64_t (angr's long is 64 bits)"),
    (r"\bg_([0-9a-fA-F]{4,})\b", r"DAT_\1", "g_<hex> (angr's global) -> DAT_<hex> (the memory at that address)"),
]
_GHIDRA_RULES = [
    (r"(?<![\w$])_(DAT|PTR|BYTE|WORD|DWORD|QWORD)_([0-9a-fA-F]{4,})\b", r"\1_\2",
     "_DAT_<hex> (Ghidra's re-typed DAT_) -> DAT_<hex>"),
    (r"\bthunk_FUN_([0-9a-fA-F]{4,})\b", r"FUN_\1", "thunk_FUN_<hex> -> FUN_<hex>"),
    (r"^\s*[A-Za-z_][\w\s\*]*\b(?:in_FS_OFFSET|in_GS_OFFSET)\s*;\s*$", "",
     "Ghidra's local declaration of in_FS_OFFSET / in_GS_OFFSET dropped (the prelude gives the thread pointer)"),
    (r"\bregister0x00000008\b", "in_sp",
     "register0x00000008 (Ghidra AARCH64's register space offset 0x8, the stack pointer) -> in_sp (entry sp)"),
    (r"\bPTR_[A-Za-z_]\w*?_([0-9a-fA-F]{6,16})\b", r"PTR_\1",
     "PTR_<target>_<hex> (Ghidra's label of a pointer cell) -> PTR_<hex> (the 64-bit cell at that address)"),
    (r"&\s*(?!FUN_|DAT_|PTR_|LAB_)[A-Z][A-Za-z0-9]*(?:_[A-Za-z][A-Za-z0-9]*)*_([0-9a-fA-F]{8,16})\b", r"&DAT_\1",
     "&<Type>_<hex> (address of a typed data label) -> &DAT_<hex> (that address)"),
    (r"&\s*(?:FUN|fcn|sub)_([0-9a-fA-F]{5,})\b", r"((code *)0x\1ULL)",
     "&FUN_<hex> -> the function's address"),
    (r"\b(?:FUN|fcn)_([0-9a-fA-F]{5,})\b(?!\s*\()", r"((code *)0x\1ULL)",
     "FUN_<hex> / fcn_<hex> used as a value (not called) -> the function's address"),
    (r"\b([A-Za-z_]\w*)\._(\d+)_([1248])_",
     lambda m: f"(*(uint{int(m.group(3)) * 8}_t *)((uint8_t *)&{m.group(1)} + {m.group(2)}))",
     "Ghidra's piece of a variable, v._<off>_<size>_ -> the <size> bytes at byte <off> of v"),
]


def _ghidra_mcp_bias(binary):
    """GhidraMCP loads ET_DYN ELF at Ghidra's default base; its FUN_/DAT_ names carry the
    biased address. Subtract the same bias the adapter uses for every answer."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("ghidra_mcp_for_bias", HERE / "adapters" / "ghidra-mcp.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.bias(binary)


def _unbias(bias):
    def fix(text):
        if not bias:
            return text

        def sub(m):
            return f"{m.group(1)}_{int(m.group(2), 16) - bias:x}"
        return re.sub(r"\b(FUN|DAT|PTR|BYTE|WORD|DWORD|QWORD|UNK|LAB|thunk_FUN)_([0-9a-fA-F]{5,})\b", sub, text)
    return fix


def _retdec_globals(binary):
    """RetDec names globals g<N> and gives each one's address in the whole-binary C:
    `int32_t g12 = 0; // 0x14002c010`. Rewrite g<N> to the width-named memory at that
    address (DWORD_<hex> for a 32-bit global, ...), which the generic rule reads."""
    path = Path("/root/cuts-bench/mainstream/retdec/out/state") / binary / f"{binary}.c"
    table = {}
    if not path.exists():
        return table
    width = {"int8_t": "BYTE", "uint8_t": "BYTE", "char": "BYTE", "bool": "BYTE", "int16_t": "WORD",
             "uint16_t": "WORD", "int32_t": "DWORD", "uint32_t": "DWORD", "float": "DWORD", "int64_t": "QWORD",
             "uint64_t": "QWORD", "double": "QWORD"}
    decl = re.compile(r"^(?:static\s+)?([\w\s\*]+?)\s*\b(g\d+)\b(\[[^\]]*\])?\s*(?:=.*)?;\s*//\s*0x([0-9a-fA-F]+)")
    bare = re.compile(r"^(?:static\s+)?[\w\s\*]+?\s*\b(g\d+)\b(\[[^\]]*\])?\s*;\s*$")
    section, structs, unbacked = None, [], []
    with open(path, errors="replace") as f:
        for line in f:
            if line.startswith("// ------------------------ Functions"):
                break
            if line.startswith("// ----"):
                section = line.strip("/- \n")
                continue
            if section == "Structures":
                structs.append(line.rstrip("\n"))
                continue
            m = decl.match(line.strip())
            if m:
                t = m.group(1).strip()
                kind = "QWORD" if "*" in t else width.get(t.split()[-1], "DAT")
                if m.group(3):
                    kind = "DAT"
                table[m.group(2)] = f"{kind}_{m.group(4).lower()}"
            elif section == "Global Variables" and bare.match(line.strip()):
                # a global RetDec created with no image address: its own declaration
                unbacked.append(line.strip())
    # RetDec's own struct definitions, except the tags the shared shims already define
    # (the same SDK structure; a second definition would not compile).
    shim_text = "".join(p.read_text(errors="replace") for p in
                        [HERE.parent / "native-replay" / "shims" / "borer.h",
                         HERE.parent / "native-replay" / "shims" / "generic.h", PRELUDE_DIR / "windows_extra.h"]
                        if p.exists())
    taken = set(re.findall(r"\bstruct\s+(\w+)\s*\{", shim_text))
    blocks = re.findall(r"struct\s+(\w+)\s*\{[^{}]*\};", "\n".join(structs), re.S)
    seen, keep = set(taken), []
    for m in re.finditer(r"struct\s+(\w+)\s*\{[^{}]*\};", "\n".join(structs), re.S):
        if m.group(1) not in seen:  # RetDec prints some structures twice; one definition is kept
            seen.add(m.group(1))
            keep.append(m.group(0))
    text = "\n".join(keep)
    names = set(blocks) - taken
    table["__structs__"] = (names, text + "\n" + "\n".join(unbacked) + "\n")
    return table


RULES = {
    "radare2": {"header": "ghidra_family.h", "rename": _GO_RULES + _R2_RULES + _GHIDRA_RULES + _SPELL_RULES,
                "about": "r2ghidra (Ghidra's decompiler inside radare2) with radare2 flag names"},
    "rizin": {"header": "ghidra_family.h", "rename": _GO_RULES + _R2_RULES + _GHIDRA_RULES + _SPELL_RULES,
              "about": "rz-ghidra (Ghidra's decompiler inside rizin) with rizin flag names"},
    "ghidra-mcp": {"header": "ghidra_family.h", "rename": _GO_RULES + _GHIDRA_RULES + _SPELL_RULES, "bias": True,
                   "about": "Ghidra 12.1.4's decompiler through GhidraMCP"},
    "radare2-pdd": {"header": "r2dec.h", "rename": _R2_RULES + _SPELL_RULES, "about": "r2dec pseudo-C with radare2 flag names"},
    "angr": {"header": "angr.h", "rename": _GO_RULES + _ANGR_RULES + _SPELL_RULES, "types": True, "about": "angr's structured C"},
    "retdec": {"header": "retdec.h", "rename": _GO_RULES + _SPELL_RULES, "globals": True, "about": "RetDec's llvmir2hll C"},
}
COMMON = ["a function header printed over several lines (return type on its own line, parameters wrapped) "
          "is joined into one line (whitespace only)",
          "a statement that begins with an address-named global (`DAT_<hex> = ...`) gets the name parenthesised, so "
          "generic_unit's declaration check reads it as a use, not a declaration"]
_LEADING_DATA = re.compile(r"^(\s*)((?:DAT|PTR|BYTE|WORD|DWORD|QWORD|UNK)_[0-9a-fA-F]{4,})(\s*(?:=(?!=)|\[))")


def describe():
    out = {}
    for tool, r in RULES.items():
        rules = list(COMMON) + [d for _p, _r, d in r["rename"]]
        if r.get("bias"):
            rules.append("ELF PIE: FUN_/DAT_/... hex minus GhidraMCP's load bias (the adapter's bias())")
        if r.get("globals"):
            rules.append("g<N> -> BYTE_/WORD_/DWORD_/QWORD_/DAT_<hex> from the RetDec C file's global table")
        if r.get("types"):
            rules.append("the struct typedefs angr prints before the function are compiled with it, and `extern T "
                         "g_<hex>;` gives that global's width")
        out[tool] = {"prelude": f"prelude/{r['header']}", "spelling_rules": rules, "about": r["about"]}
    return out


_TYPE_ONLY = re.compile(r"^\s*(?:(?:static|extern|inline|const|unsigned|signed|struct|enum)\s+)*[A-Za-z_]\w*(?:\s+\w+)*[\s\*]*$")
_CALLISH = re.compile(r"^\s*[A-Za-z_$][\w$.:@]*\s*\(")
_KEYWORDS = {"return", "if", "while", "for", "switch", "do", "else", "goto", "case", "break", "continue"}


def join_header(lines):
    """Join the first function header when the tool wrapped it over several lines."""
    out = list(lines)
    for i, l in enumerate(out):
        s = l.strip()
        if not s or s.startswith(("//", "/*", "*", "#", "typedef", "}")):
            continue
        if "{" in s and "(" not in s:
            break
        j = i
        if _TYPE_ONLY.match(s) and len(s.split()) >= 2 and s.split()[0] not in _KEYWORDS:
            k = i + 1
            while k < len(out) and not out[k].strip():
                k += 1
            if k < len(out) and out[k].lstrip().startswith("("):
                out[i] = s + out[k].strip()
                del out[i + 1:k + 1]
                s = out[i].strip()
        if _TYPE_ONLY.match(s) and s.split()[0] not in _KEYWORDS:
            k = i + 1
            while k < len(out) and not out[k].strip():
                k += 1
            if k < len(out) and _CALLISH.match(out[k]):
                out[i] = s + " " + out[k].strip()
                del out[i + 1:k + 1]
            else:
                continue
        if "(" in out[j] and out[j].count("(") > out[j].count(")"):
            k = j + 1
            while k < len(out) and out[j].count("(") > out[j].count(")") and k - j < 12:
                out[j] = out[j].rstrip() + " " + out[k].strip()
                del out[k]
        if "(" in out[j]:
            break
    return out


_WIDTH = {"uint8_t": "BYTE", "int8_t": "BYTE", "char": "BYTE", "bool": "BYTE", "uint16_t": "WORD", "int16_t": "WORD",
          "short": "WORD", "uint32_t": "DWORD", "int32_t": "DWORD", "int": "DWORD", "float": "DWORD",
          "uint64_t": "QWORD", "int64_t": "QWORD", "double": "QWORD"}
_STRUCT = re.compile(r"typedef\s+struct\s+(\w+)\s*\{[^{}]*\}\s*(\w+)\s*;", re.S)
_EXTERN = re.compile(r"^\s*extern\s+([\w\s\*]+?)\s*\b(DAT_[0-9a-fA-F]+)\s*(\[[^\]]*\])?\s*;", re.M)


def angr_types(lines):
    """(lines without the typedef blocks, type names, C text of the blocks, global widths)."""
    text = "\n".join(lines)
    blocks = [m.group(0) for m in _STRUCT.finditer(text)]
    names = set()
    for m in _STRUCT.finditer(text):
        names |= {m.group(1), m.group(2)}
    widths = {}
    for m in _EXTERN.finditer(text):
        t = m.group(1).split()[-1]
        widths[m.group(2)] = "DAT" if m.group(3) else ("QWORD" if "*" in m.group(1) else _WIDTH.get(t, "DAT"))
    text = _STRUCT.sub("", text)
    text = _EXTERN.sub("", text)
    fwd = "".join(f"typedef struct {m.group(1)} {m.group(2)};\n" for m in _STRUCT.finditer("\n".join(blocks)))
    body = "\n".join(re.sub(r"^typedef\s+", "", b).rsplit("}", 1)[0] + "};" for b in blocks)
    return text.split("\n"), names, (fwd + body + "\n") if blocks else "", widths


@contextlib.contextmanager
def preludes(tc, texts, binary):
    import replay as R
    T = R.T
    owner = {}
    for tool, by_addr in texts.items():
        for lines in by_addr.values():
            if lines is not None:
                owner[id(lines)] = tool
    cache = {}

    def fixers(tool):
        if tool not in cache:
            r = RULES[tool]
            steps = [lambda s, p=re.compile(p), rep=rep: p.sub(rep, s) for p, rep, _d in r["rename"]]
            if r.get("bias"):
                steps.append(_unbias(_ghidra_mcp_bias(binary)))
            own = (set(), "")
            if r.get("globals"):
                table = _retdec_globals(binary)
                own = table.pop("__structs__", own)
                if table:
                    pat = re.compile(r"\b(g\d+)\b")
                    steps.append(lambda s, t=table, p=pat: p.sub(lambda m: t.get(m.group(1), m.group(1)), s))
            a = T.shim_names(PRELUDE_DIR / r["header"])
            b = T.shim_names(PRELUDE_DIR / "windows_extra.h")
            cache[tool] = (steps, tuple(x | y for x, y in zip(a, b)), own)
        return cache[tool]

    real = T.generic_unit

    def generic_unit(lines, abi, resolve, exits, shim, address_of):
        tool = owner.get(id(lines))
        if tool not in RULES:
            return real(lines, abi, resolve, exits, shim, address_of)
        steps, pshim, own = fixers(tool)
        new = []
        for line in lines:
            for f in steps:
                line = f(line)
            new.append(line)
        extra_types, extra_src = set(own[0]), own[1]
        if RULES[tool].get("types"):
            new, extra_types, extra_src, widths = angr_types(new)
            if widths:
                new = [re.sub(r"\b(DAT_)([0-9a-fA-F]+)\b",
                              lambda m: widths.get(m.group(0), "DAT") + "_" + m.group(2), l) for l in new]
        new = join_header(new)
        new = [_LEADING_DATA.sub(r"\1(\2)\3", l) for l in new]
        merged = tuple(a | b for a, b in zip(shim, pshim))
        merged = (merged[0] | extra_types, merged[1], merged[2] | extra_types)
        unit = real(new, abi, resolve, exits, merged, address_of)
        header = RULES[tool]["header"]
        unit.source = unit.source.replace('#include "generic.h"\n',
                                          f'#include "generic.h"\n#include "{header}"\n{extra_src}', 1)
        unit.notes = sorted(set(unit.notes) | {f"{tool} prelude {header}"})
        return unit

    T.generic_unit = generic_unit
    added = ["-I", str(PRELUDE_DIR)]
    tc.includes += added
    try:
        yield
    finally:
        T.generic_unit = real
        for _ in added:
            tc.includes.pop()
