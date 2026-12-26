"""Readability metrics of one decompiled C function, the same rules for Cuts Anything and Ghidra text.

Every count is lexical (no C parser): comments are removed and string literals emptied first, so
an address shown only in a comment (`"text" /* 0x35ccad */`) or text inside a string never counts.
The rules are documented in README.md; changing one changes every scorecard, so bump METRICS_VERSION.
"""
import re

METRICS_VERSION = 5

KEYWORDS = {"if", "else", "while", "for", "do", "switch", "case", "default", "return", "goto", "break",
            "continue", "sizeof", "struct", "union", "enum", "typedef", "const", "volatile", "unsigned", "signed"}
# Types that state only a width: Cuts Anything's uintN_t/intN_t, Ghidra's undefinedN and its width-only
# integer names, and C's own integer names in any combination (`char`, `short`, `int`, `long`,
# `signed`/`unsigned` with them, `long long`; Ghidra joins DWARF's words with `_`, `unsigned_int`).
# A pointer to one of these is counted as untyped too, except `char *`: C's string type (see
# is_untyped). A plain `char` is the one-byte integer, as `short` is the two-byte one.
_INT_WORD = r"(?:(?:un)?signed|char|short|int|long)"
UNTYPED_RE = re.compile(r"^(?:u?int(?:8|16|32|64|128)_t|undefined\d*|uint|ulong|ulonglong|longlong|ushort|"
                        r"byte|uchar|word|dword|qword|" + _INT_WORD + r"(?:[\s_]+" + _INT_WORD + r")*)$")
GENERIC_TYPE_RE = re.compile(r"^(?:u?int(?:8|16|32|64|128)_t|bool|_Bool|void|char|short|int|long|float|double|"
                             r"unsigned|signed|uint|ulong|ulonglong|longlong|ushort|uchar|byte|undefined\d*|"
                             r"size_t|ssize_t|code|wchar_t|wchar16|float10|[A-Z][A-Z0-9_]+|[A-Za-z_]\w*_t)$")
# Helper idioms: calls that stand for an operation C cannot say directly.
HELPER_RE = re.compile(r"\b(?:__aarch64_\w+|__a64_\w+|__shift_\w+|__x86_\w+|__rotate_\w+|__u128|__bit_\w+|"
                       r"__count_\w+|__byte_swap\w*|__sign_\w+|__carry\w*|__overflow\w*|__flags\w*|"
                       r"SUB\d+|ZEXT\d+|SEXT\d+|CONCAT\d+|CARRY\d*|SCARRY\d*|SBORROW\d*|POPCOUNT|LZCOUNT|"
                       r"TRUNC\d*|FLOAT\d*|ROUND\d*|NAN|ABS|SQRT)\s*\(")
UNKNOWN_RE = re.compile(r"\b(?:unknown_\w+|__unknown_\w+|in_\w+|unaff_\w+|extraout_\w+|"
                        r"UNRECOVERED_JUMPTABLE\w*|halt_baddata|uRam\w+|_DAT_UNKNOWN)\b|\?\?")
ANON_CALLEE_RE = re.compile(r"^(?:sub_[0-9a-fA-F]+|FUN_[0-9a-fA-F]+|thunk_FUN_[0-9a-fA-F]+|LAB_[0-9a-fA-F]+|"
                            r"func_0x[0-9a-fA-F]+|code_0x[0-9a-fA-F]+)$")
# Not a structure tag: Cuts Anything's `struct s_<entry>_<n>` is a type, not Ghidra's string name `s_<text>_<addr>`.
ANON_DATA_RE = re.compile(r"(?<!struct )\b(?:DAT_|PTR_DAT_|PTR_LAB_|PTR_FUN_|s_\w*_)[0-9a-fA-F]+\b")
HEX_RE = re.compile(r"(?<![\w.])0x([0-9a-fA-F]+)\b")
CALL_RE = re.compile(r"(?<![\w.>])([A-Za-z_][\w$@?]*)\s*\(")
DECL_RE = re.compile(r"^\s*((?:(?:const|struct|unsigned|signed|volatile|enum|union|extern|static)\s+)*[A-Za-z_]\w*)"
                     r"(?:\s*(\*[\s*]*)|\s+)([A-Za-z_]\w*)\s*(\[[^\]]*\])?\s*(=|;|,)")
CAST_RE = re.compile(r"\(\s*((?:(?:const|struct|unsigned|signed|volatile)\s+)*[A-Za-z_]\w*(?:\s+[A-Za-z_]\w*)?)"
                     r"\s*(\*[\s*]*)?\)\s*(?=[\w(*&~!\-\"'])")
# Locals that name a stack-frame slot or a global at a fixed address: Cuts Anything's local_<hex> and g_<hex>,
# Ghidra's local_<hex>, local_res<hex> and <prefix>Stack_<hex>. Both tools declare them with the
# slot's width, so they are counted apart (untyped_frame_locals) as well as in untyped.
FRAME_NAME_RE = re.compile(r"^(?:local_\w+|[A-Za-z]*Stack_\w+|g_[0-9a-fA-F]+)$")
LABEL_RE = re.compile(r"^\s*([A-Za-z_]\w*)\s*:\s*(?:;|$)", re.M)
# A structure or union defined before the function (Cuts Anything's recovered structures, `struct s_1 { ... };`):
# a type definition, not part of the function's text. Ghidra keeps its structures in the data type
# manager and prints none; both tools' function text is what is measured.
TYPE_DEFINITION_RE = re.compile(r"\A\s*(?:struct|union)\s+[A-Za-z_]\w*\s*\{[^{}]*\}\s*;[ \t]*\n?")


def strip_code(text):
    """Remove comments, empty string and char literals. Keeps line structure."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append("\n" * text.count("\n", i, j))
            i = j
        elif c in "\"'":
            j = i + 1
            while j < n and text[j] != c and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            out.append(c + c)
            i = j + 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def string_literals(text):
    return len(re.findall(r'"(?:[^"\\\n]|\\.)*"', re.sub(r"/\*.*?\*/|//[^\n]*", "", text, flags=re.S)))


def split_definitions(code):
    """(type definitions before the function, the rest). Lines are kept in the rest only."""
    definitions = []
    while True:
        m = TYPE_DEFINITION_RE.match(code)
        if not m:
            return definitions, code
        definitions.append(m.group(0))
        code = code[m.end():]


def split_signature(code):
    """(header text before '{', body text). The header is the first line that opens a parameter list."""
    at = code.find("{")
    if at < 0:
        return code, ""
    return code[:at], code[at:]


def declared(type_text, stars):
    t = re.sub(r"\b(?:const|volatile|struct|union|enum)\s+", "", type_text).strip()
    return t, bool(stars and stars.strip())


def params_and_return(header):
    """-> (return type, [param types]). Header like 'uint64_t sub_x(uint64_t rdi, const char *rsi)'."""
    header = " ".join(l for l in header.splitlines() if l.strip())
    m = re.search(r"([^()]*?)\b([A-Za-z_][\w$@?]*)\s*\((.*)\)\s*$", header, re.S)
    if not m:
        return None, []
    ret = m.group(1).strip().split()
    ret_type = " ".join(w for w in ret if w not in ("static", "__cdecl", "__fastcall", "__stdcall", "__thiscall",
                                                    "inline", "noreturn", "__noreturn"))
    params = []
    plist = m.group(3).strip()
    if plist and plist != "void":
        for p in plist.split(","):
            p = p.strip()
            if p == "...":
                continue
            pm = re.match(r"^(.*?)(\*[\s*]*)?\s*([A-Za-z_]\w*)?\s*$", p)
            params.append((pm.group(1) + (pm.group(2) or "")).strip() if pm else p)
    return ret_type, params


def is_untyped(type_text):
    t = re.sub(r"\b(?:const|volatile)\b", "", type_text)
    pointer = "*" in t
    t = re.sub(r"\s+", " ", t.replace("*", " ")).strip()
    if t == "char":
        # `char` alone is a one-byte integer: Ghidra's name for the signed byte Cuts Anything prints as
        # `int8_t`, as `short` is the two-byte one. `char *` is C's string type for both tools.
        return not pointer
    return bool(UNTYPED_RE.match(t))


class Image:
    """Address knowledge of one input: mapped ranges, string addresses, symbol addresses."""

    def __init__(self, ranges, symbols, read):
        self.ranges, self.symbols, self._read = ranges, symbols, read

    def mapped(self, va):
        return any(lo <= va < hi for lo, hi in self.ranges)

    def string_at(self, va):
        data = self._read(va, 128)
        if not data:
            return False
        end = data.find(b"\0")
        if end < 4:
            return False
        s = data[:end]
        return all(32 <= b < 127 or b in (9, 10, 13) for b in s)

    def named(self, va):
        return va in self.symbols or self.string_at(va)


def measure(text, image=None, delta=0):
    """All per-function metrics of one text. delta: subtract from literals (Ghidra's rebased PIE)."""
    code = strip_code(text or "")
    definitions, code = split_definitions(code)
    header, body = split_signature(code)
    lines = [l for l in code.splitlines() if l.strip()]
    semis = body.count(";") - 2 * len(re.findall(r"\bfor\s*\(", body))
    decl_only = 0
    locals_total = locals_untyped = frame_untyped = 0
    for line in body.splitlines():
        m = DECL_RE.match(line)
        if not m or m.group(1).split()[-1] in KEYWORDS or m.group(3) in KEYWORDS:
            continue
        if m.group(1).split()[0] in ("return", "goto", "case", "else"):
            continue
        type_text = re.sub(r"\b(?:extern|static)\s+", "", m.group(1)) + (m.group(2) or "")
        declared_names = [m.group(3)]
        if "=" in line:
            names = 1
        else:
            names = line.count(",") + 1
            decl_only += 1
            declared_names += re.findall(r",\s*\**\s*([A-Za-z_]\w*)", line)
        locals_total += names
        if is_untyped(type_text):
            locals_untyped += names
            frame_untyped += sum(1 for name in declared_names if FRAME_NAME_RE.match(name))
    control = len(re.findall(r"\b(?:if|while|for|switch|do)\b", body))
    depth = max_depth = 0
    for ch in body:
        if ch == "{":
            depth += 1
            max_depth = max(max_depth, depth)
        elif ch == "}":
            depth -= 1
    ret_type, params = params_and_return(header)
    untyped_params = sum(1 for p in params if is_untyped(p))
    untyped_return = 1 if ret_type and is_untyped(ret_type) else 0
    casts = 0
    for m in CAST_RE.finditer(body):
        t = m.group(1).strip()
        last = t.split()[-1]
        if last in KEYWORDS or t.split()[0] in ("return", "if", "while", "sizeof", "case"):
            continue
        if m.group(2) or GENERIC_TYPE_RE.match(last):
            casts += 1
    calls = named = anon = helpers = 0
    for m in CALL_RE.finditer(body):
        name = m.group(1)
        if name in KEYWORDS:
            continue
        # a cast written as a call-looking token is excluded by CAST_RE's own shape; type names never call
        if GENERIC_TYPE_RE.match(name) and not name.isupper():
            continue
        if HELPER_RE.match(name + "("):
            helpers += 1
            continue
        calls += 1
        if ANON_CALLEE_RE.match(name):
            anon += 1
        else:
            named += 1
    raw_addr = raw_named = 0
    if image is not None:
        for m in HEX_RE.finditer(body):
            v = int(m.group(1), 16)
            if v < 0x1000:
                continue
            va = v - delta if delta and v >= delta else v
            if image.mapped(va):
                raw_addr += 1
                if image.named(va):
                    raw_named += 1
    return {
        "lines": len(lines),
        "statements": max(0, semis - decl_only) + control,
        "max_nesting": max(0, max_depth - 1),
        "gotos": len(re.findall(r"\bgoto\b", body)),
        "labels": sum(1 for m in LABEL_RE.finditer(body) if m.group(1) not in ("default",)),
        "casts": casts,
        "untyped_params": untyped_params,
        "untyped_return": untyped_return,
        "untyped_locals": locals_untyped,
        "params": len(params),
        "locals": locals_total,
        "untyped": untyped_params + untyped_return + locals_untyped,
        "untyped_frame_locals": frame_untyped,
        "raw_addresses": raw_addr,
        "raw_named_addresses": raw_named,
        "anonymous_data_names": len(ANON_DATA_RE.findall(body)),
        "unknowns": len(UNKNOWN_RE.findall(body)),
        "helper_calls": helpers,
        "calls": calls,
        "named_callees": named,
        "anonymous_callees": anon,
        "string_literals": string_literals(text or ""),
        "type_definitions": len(definitions),
        "type_definition_lines": sum(1 for d in definitions for l in d.splitlines() if l.strip()),
    }


# The composite: per metric, the tool with the smaller value wins it; lines need a 10% margin.
# anonymous_callees (version 5): a call shown as sub_<hex> or FUN_<hex> names nothing a reader knows.
COMPOSITE = ("lines", "gotos", "casts", "untyped", "raw_named_addresses", "unknowns", "anonymous_callees")
LINES_MARGIN = 0.10


def compare(z, g):
    """-> (score in -7..7, {metric: +1 Cuts Anything better / 0 / -1 Ghidra better}, deficit)."""
    per = {}
    deficit = 0.0
    for k in COMPOSITE:
        a, b = z[k], g[k]
        if k == "lines":
            better = a < b * (1 - LINES_MARGIN)
            worse = a > b * (1 + LINES_MARGIN)
        else:
            better, worse = a < b, a > b
        per[k] = 1 if better else -1 if worse else 0
        if worse:
            deficit += (a - b) / max(1, b)
    return sum(per.values()), per, deficit
