"""Metric 4: mechanical output-quality proxy on the fixed random sample, plus matched
side-by-side samples for human review."""
import collections
import re

from common import Config, loadavg, read_json, write_json
from mcpclient import McpError
from tools import Cuts Anything, borer_has_body

CONTROL = re.compile(r"\b(if|while|for|switch|do)\b")
GOTO = re.compile(r"\bgoto\b")
COMMENT = re.compile(r"/\*.*?\*/")
CUTS_FALLBACK = re.compile(r"\b(unknown_effects|unknown_continuation|unsupported\w*|opaque\w*)\b")
BORER_FALLBACK = re.compile(r"/\*\s*asm\b|\b__asm\b|\bhalt_baddata\b")
CUTS_OPS = re.compile(r"^(load\d+|store\d+|wrap\d+|u\d+|i\d+|zext\d+|sext\d+|select|extract_bits|insert_bits|d\d+|0x[0-9a-f]+|phi)$")
C_KEYWORDS = {"if", "while", "for", "switch", "return", "sizeof", "do", "else", "case"}
AUDIT = re.compile(r"\b(unknown\w*|unsupported\w*|opaque\w*|undefined\w*|halt\w*|asm|__\w+)\b")


LISTING_HEADER = re.compile(r"^function \w+\(.*\) \{\s*$")
DECLARATION = re.compile(r"\s*(u?int\d+_t|float|double|void|char|bool|struct \w+)\b[^=(]*;\s*$")
TYPE_NAME = re.compile(r"u?int\d+_t|float|double|void|char|bool")
DEFINITION = re.compile(r"^\w[\w ]*\*?\s*\b[\w:~]+\(.*\)\s*\{$")
ANONYMOUS = re.compile(r"(sub|fn|loc|func|j)_[0-9a-f]+")
# Ghidra (benchmarks/replay/ghidra-compare). Its address-derived placeholder names:
# FUN_<hex>, thunk_FUN_<hex> and func_0x<hex> (a call to an address with no function).
# They are Ghidra's only spellings; cuts's and Borer's vocabulary is unchanged.
GHIDRA_ANONYMOUS = re.compile(r"(sub|fn|loc|func|j|FUN|thunk_FUN)_(0x)?[0-9a-fA-F]+")
GHIDRA_PLACEHOLDER = re.compile(r"(?:thunk_)?FUN_[0-9a-fA-F]+|func_0x[0-9a-fA-F]+")
# Ghidra's p-code helpers printed with call syntax (PIECE, SUBPIECE, extensions, flag
# and float operations): operations, not calls. Its user-defined p-code operations
# (CALLOTHER: LOCK, cpuid_*, AVX intrinsics, ...) are operations too; the sidecar lists
# them per function (`userops`).
GHIDRA_HELPER = re.compile(r"(?:CONCAT|SUB|ZEXT|SEXT|CARRY|SCARRY|SBORROW)\d+|POPCOUNT|LZCOUNT|NAN|ABS|SQRT"
                           r"|ROUND|TRUNC|FLOOR|CEIL|halt_baddata|halt_unimplemented")
# Ghidra's built-in type names, as its C prints them in casts and declarations.
GHIDRA_TYPE = re.compile(r"undefined\d*|u?int\d*|u?long(?:long)?|u?short|uchar|s?byte|s?word|s?dword|s?qword"
                         r"|code|bool|char|wchar\d*|wchar_t|float\d*|double|longdouble|void|unsigned_int"
                         r"|unkbyte\d+|unkuint\d+|unkint\d+|unkfloat\d+|pointer\d*|addr|string")
# A parenthesised type: `(uint)`, `(undefined8 *)`, `(code **)`, `(undefined1 [16])`,
# `(struct foo *)`, not preceded by a callee or another group (that is an argument list).
GHIDRA_CAST = re.compile(r"(?<![\w\])])\(\s*(?:(?:const|volatile|struct|union|enum|unsigned|signed)\s+)*"
                         r"([A-Za-z_][\w:]*)\s*((?:\*\s*)*)((?:\[\s*\d+\s*\]\s*)*)\)")
GHIDRA_FALLBACK = re.compile(r"\b(halt_baddata|halt_unimplemented|UNRECOVERED_JUMPTABLE)\b")


CALL_RULE = 2
# Rule 2 for calls (README, "Named call targets and call arguments"). One
# parser and one vocabulary for both tools.
STRING_LITERAL = re.compile(r'(?:\bu8|\b[LuU])?"(?:[^"\\\n]|\\.)*"|(?:\b[LuU])?\'(?:[^\'\\\n]|\\.)+\'')
ATTRIBUTE = re.compile(r"\b__attribute__\s*\(")
IDENT_BEFORE_PAREN = re.compile(r"(?<![\w$])([A-Za-z_$][\w:$]*)\s*$")
NUMBER_BEFORE_PAREN = re.compile(r"(?<![\w$])(?:0[xX][0-9a-fA-F]+|\d+)[uUlL]*\s*$")
# Spellings without a '__' prefix that stand for one machine operation, a
# compiler builtin, or a header macro or inline accessor (NtCurrentTeb reads
# gs:[0x30]) rather than a call instruction. The match is exact apart from a
# width suffix, so a real function such as Go's atomic_casPointer is not
# caught. A name that is a symbol of the binary is never an operation.
OPERATION = re.compile(
    r"(?:NtCurrentTeb|NtCurrentPeb|syscall|HRESULT_FROM_WIN32|isunordered|align_up|min|max"
    r"|(?:lzcnt|tzcnt|popcnt|popcount|bsr|bsf|rbit|bswap|rotl|rotr|cmpxchg|xadd|mulhi|smulhi|umulhi"
    r"|uaddo|saddo|usubo|ssubo|umulo|smulo|fcvtzs|fcvtzu|umin|umax)\d*b?"
    r"|atomic_(?:add|sub|and|or|xor|xchg|inc|dec)\d*|rdtsc|rdtscp|rdtsc_hi|rdrand|rdseed|cpuid|xgetbv"
    r"|stmxcsr|ldmxcsr|movhps|movlps|movhlps|movlhps|pextrw|pinsrw|pshufd)")
# Address-, variable- and register-derived callee spellings of either tool:
# a call through one of them is a call without a name.
PLACEHOLDER = re.compile(
    r"(?:sub|fn|loc|func|j|nullsub|thunk|unk|code)_[0-9a-fA-F]+(?:__\w+)?|g\d+_[0-9a-f]+|data_[0-9a-f]+"
    r"|(?:a|v|var|arg|param_?)\d+|(?:local|home|stack|field)_\w+"
    r"|r(?:ax|bx|cx|dx|si|di|bp|sp|\d+[dwb]?)|e(?:ax|bx|cx|dx|si|di|bp|sp)|[xw]\d+|lr|fp|sp")
# A CFG or XFG dispatcher forwards to a target held in a register: the name
# printed is the dispatcher's, not the call target's.
DISPATCHER = re.compile(r"_?_guard_(?:xfg_)?dispatch_icall(?:_fptr)?")
NOT_CALLEE = {"if", "while", "for", "switch", "sizeof", "catch", "alignof", "_Alignof", "typeof",
              "__typeof__", "defined", "static_assert", "_Static_assert"}
PASS_THROUGH = {"return", "else", "do", "case"}  # may precede a parenthesised callee
TYPE_WORD = r"(?:u?int\d+_t|u?intptr_t|s?size_t|ptrdiff_t|float|double|void|char|bool|_Bool|short|int|long|\w+_t)"
CAST_TYPE = re.compile(
    r"\s*(?:(?:const|volatile|signed|unsigned|struct|union|enum)\s+)*"
    r"(?:" + TYPE_WORD + r"|[A-Z][A-Z0-9_]*)"
    r"(?:\s+(?:long|int|const))*\s*(?:\*\s*(?:const\s*)?)*"
    r"(?:\(\s*\*+\s*\w*\s*\)\s*\(.*\))?\s*")
DEFINITION_PREFIX = re.compile(
    r"\s*(?:(?:static|inline|extern|const|unsigned|signed|struct|union|enum)\s+)*"
    r"(?:" + TYPE_WORD + r"|[A-Za-z_]\w*\s*\*)(?:\s*\*)*\s*")
# What DEFINITION_PREFIX reads as `<type> *` but is code: a statement keyword
# before a dereference (`return *f(x)`); a variable placeholder before a
# multiplication (`v3 * f(x)`) is caught with PLACEHOLDER.
NOT_A_TYPE_STAR = re.compile(r"\s*(?:return|case|else|do|goto)\b.*")
# A C type spelled directly before `(`: only the language's own type words
# (`uint64_t (*)(...)`, `sizeof`-like uses). A name that merely looks like a
# typedef (`PyLong_FromSsize_t`, `OUTLINED_FUNCTION_0`) is a type only when a
# function-pointer declarator follows it (`DWORD (*)(...)`, `PFN (*name)(...)`).
BUILTIN_TYPE = re.compile(
    r"u?int\d+_t|u?intptr_t|s?size_t|ptrdiff_t|float|double|void|char|bool|_Bool|short|int|long"
    r"|signed|unsigned|const|volatile|struct|union|enum")
POINTER_DECLARATOR = re.compile(r"\s*\*+\s*(?:const\s*)?\w*\s*")
# A qualified callee: a Go function or method spelled with its package path,
# as Borer prints them (`go/printer.(*printer).print`,
# `math/rand.(*Rand).Seed`), or an import qualified by its DLL
# (`Windows.Storage_ordinal_850`). It is a name unless its first part is a
# variable placeholder (`var1.fn(` is a call through a field); a spelling
# after `->`, `.` or `]` is never one. After a cast, `(T)a.b(` can only be a
# qualified name or a field access, so `)` does not stop it.
GO_QUALIFIED = re.compile(
    r"(?<![\w$.>\]])((?:[A-Za-z_][\w\-]*(?:\.[A-Za-z_][\w\-]*)*/)*[A-Za-z_]\w*"
    r"(?:\.\(\*[A-Za-z_][\w.]*\)|\.[A-Za-z_]\w*)+)\s*$")
TYPEDEF = re.compile(r"\s*typedef\b.*?\b([A-Za-z_]\w*)\s*;\s*$")
# Objective-C compile-time expressions with call syntax.
OBJC_AT = re.compile(r"@(?:selector|protocol|encode)\s*\(")
# A structured exception filter, `__except (F::__filter_0())`: the exception
# dispatcher runs the filter funclet through the unwind data
# (__C_specific_handler); the function itself makes no such call.
EXCEPT_FILTER = re.compile(r"\b__except\s*\(")
# The operand of an unresolved jump through a table indexed by a scaled
# value (`*(uint64_t*)(v3 * 8 + 0x10023d7a0)`, `*(uint32_t*)(v5 * 4 +
# 0x180025f14) + 0x180000000`): an unrecovered switch, not a call.
TABLE_JUMP = re.compile(r"\*\s*\((?:u?int\d+_t)\s*\*\)\s*\(.*\*\s*[248]\s*\+\s*0x[0-9a-fA-F]+\s*\)")
# Routines of the MSVC run-time library that the compiler calls by name and
# links statically, so a PE image lists no symbol for them; a call to one is
# a call to a named target for either tool. (Their ELF and Mach-O
# counterparts, `__stack_chk_fail` and the like, are imports and so symbols
# of the binary. Everything else spelled with a leading '__' and not a
# symbol of the binary is an operation, point 4.)
RUNTIME_ROUTINE = {"__chkstk", "__security_check_cookie", "__report_gsfailure", "__GSHandlerCheck",
                   "__GSHandlerCheck_SEH", "__C_specific_handler", "__CxxFrameHandler3", "__CxxFrameHandler4"}


def _masked(line):
    """Two copies of `line` with every character at its place. In the first
    (the code) the text that can look like a call but is not code is
    blanked: string and character literals (their quotes stay), comments,
    GCC attribute lists (vector_size, aligned), Objective-C
    `@selector(...)`-style expressions and `__except (...)` filters. The second keeps the literals, so
    argument text can be shown as the tool printed it."""
    code, shown = list(line), list(line)
    for m in STRING_LITERAL.finditer(line):
        quote = m.group(0)[-1]
        first = m.start() + m.group(0).index(quote) + 1
        for k in range(first, m.end() - 1):
            code[k] = " "
    text = "".join(code)
    spans = [(m.start(), m.end()) for m in COMMENT.finditer(text)]
    for pattern in (ATTRIBUTE, OBJC_AT, EXCEPT_FILTER):
        for m in pattern.finditer(text):
            close = _matching(text, m.end() - 1)
            spans.append((m.start(), len(text) if close is None else close + 1))
    for a, b in spans:
        for k in range(a, b):
            code[k] = shown[k] = " "
    return "".join(code), "".join(shown)


def _strip_noise(line):
    return _masked(line)[0]


def _matching(text, open_index):
    depth = 0
    for i in range(open_index, len(text)):
        depth += text[i] == "("
        depth -= text[i] == ")"
        if depth == 0:
            return i
    return None


def _normalized(name):
    return name[2:] if name.startswith("::") else name


ABI_TAG_END = re.compile(r"\[abi:\w+\]$")
NAME_END = re.compile(r"(?<![\w$])[A-Za-z_~]\w*$")


def _cxx_qualified(head):
    """(name, start) for a C++ qualified name that ends `head` and carries
    template arguments or an ABI tag, which IDENT_BEFORE_PAREN cannot read as
    one name: `std::vector<T, A>::at`, `f[abi:cxx11]`. None for any other
    text."""
    end = len(head.rstrip())
    pos, tagged, templated = end, False, False
    while (m := ABI_TAG_END.search(head, 0, pos)):
        pos, tagged = m.start(), True
    while True:
        m = NAME_END.search(head, 0, pos)
        if not m:
            return None
        pos = m.start()
        if not head.endswith("::", 0, pos):
            break
        pos -= 2
        if head.endswith(">", 0, pos):
            depth, k = 0, pos - 1
            while k >= 0:
                ch = head[k]
                if ch == ">":
                    depth += 1
                elif ch == "<":
                    depth -= 1
                    if depth == 0:
                        break
                elif not (ch.isalnum() or ch in "_ ,:*&\t"):
                    return None
                k -= 1
            if k < 0:
                return None
            pos, templated = k, True
    if not (tagged or templated):
        return None
    return head[pos:end], pos


def classify_callee(callee, known=frozenset()):
    """'operation' (not a call), 'unnamed' or 'named' for a direct callee
    spelling. `known` holds the binary's own symbol names (imports, exports,
    symbol tables); a known symbol is a call target even with a '__' prefix."""
    if DISPATCHER.fullmatch(callee):
        return "unnamed"
    if callee in known or callee in RUNTIME_ROUTINE:
        return "named"
    if PLACEHOLDER.fullmatch(callee):
        return "unnamed"
    if callee.startswith("__") or OPERATION.fullmatch(callee):
        return "operation"
    return "named"


def _calls(line, typedefs=(), known=frozenset()):
    """Every call in one line of C-like text, as (callee, how, shown, code).
    callee is the spelling of a direct callee and None for a call through an
    expression; how is "unnamed" for a call through a field, an array element,
    a number or an expression, "named" for a qualified name, and None when
    classify_callee decides; shown and code are the argument text as printed
    and with literals blanked."""
    # Prototypes, typedefs and the helper definitions a text carries for its
    # operations or callees (Borer's `static inline uint64_t smulhi64(...)
    # { ... }`) are not the function's code.
    if line.lstrip().startswith(("extern ", "typedef ", "#", "static inline ")):
        return
    line, shown = _masked(line)
    for i, ch in enumerate(line):
        if ch != "(":
            continue
        end = _matching(line, i)
        if end is None:
            break
        inner = line[i + 1:end].strip()
        head = line[:i]
        cxx = _cxx_qualified(head)
        if cxx:
            callee, at = cxx
        else:
            ident = IDENT_BEFORE_PAREN.search(head)
            callee, at = (_normalized(ident.group(1)), ident.start()) if ident else (None, i)
        if callee in NOT_CALLEE:
            continue
        if callee and callee not in PASS_THROUGH:
            before = head[:at]
            if callee not in known and (
                    BUILTIN_TYPE.fullmatch(callee) or TYPE_NAME.fullmatch(callee)
                    or (CAST_TYPE.fullmatch(callee) and POINTER_DECLARATOR.fullmatch(inner)
                        and line[end + 1:].lstrip().startswith("("))):
                continue  # `uint64_t (*)(...)`, `DWORD (*)(...)`: a type
            if before.strip() and DEFINITION_PREFIX.fullmatch(before) \
                    and not NOT_A_TYPE_STAR.fullmatch(before) \
                    and not PLACEHOLDER.fullmatch(before.strip().rstrip("* ")):
                continue  # `static inline uint64_t name(` declares, it does not call
            qualified = GO_QUALIFIED.search(head)
            spelled = qualified.group(1) if qualified else ""
            if qualified and not PLACEHOLDER.fullmatch(re.split(r"[./]", spelled, maxsplit=1)[0]):
                how = "named"
            elif before.rstrip().endswith(("->", ".")):
                how = "unnamed"  # `p->f(x)`, `var1.fn(x)`: through a field
            else:
                how = None
            yield callee, how, shown[i + 1:end].strip(), inner
            continue
        if head.rstrip().endswith("]") or NUMBER_BEFORE_PAREN.search(head):
            # `table[n](args)`, `p->vtable[3](args)`: a call through a
            # pointer read from an array; `0x1234(args)`: a call to a
            # number, which names nothing.
            yield None, "unnamed", shown[i + 1:end].strip(), inner
            continue
        # (expr)(args): a call through a pointer unless the group is a
        # cast type. The argument group itself is skipped by the scan
        # because an identifier does not precede it.
        j = end + 1
        while j < len(line) and line[j] in " \t":
            j += 1
        if j >= len(line) or line[j] != "(" or not inner or CAST_TYPE.fullmatch(inner) \
                or inner.rstrip("* ").strip() in typedefs:
            continue
        close = _matching(line, j)
        if close is None:
            continue
        yield None, "unnamed", shown[j + 1:close].strip(), line[j + 1:close].strip()


def call_sites(line, types=(), known=frozenset()):
    """Yields (callee, arguments) for every call in one line of C-like text,
    with parentheses balanced to any depth, as c_calls reads it. callee is
    the spelling of a direct call (operations spelled as calls included;
    c_calls drops them) and None for a call through an expression or a
    field: `(*f)(x)`, `(**(uint64_t*)(p + 0x30))(x)`, `((T (*)(U))(e))(x)`,
    `a->f(x)`, `t[i](x)`. Casts (with any function-pointer parameter list
    inside), control conditions, prototypes, definitions and typedefs are
    never calls; a type name in `types` casts like a built-in one."""
    for callee, how, shown, _ in _calls(line, types, known):
        yield (None if how == "unnamed" else callee), shown


JUMP_INDIRECT = "__jump_indirect"


def code_text(line):
    """`line` without its comments, `//` to the end of the line and `/* */`,
    found after string and character literals are blanked: a literal that
    holds `//` or `/*` (a URL, a format) is code and is kept whole."""
    blanked = list(line)
    for m in STRING_LITERAL.finditer(line):
        for k in range(m.start() + 1, m.end() - 1):
            blanked[k] = "a"
    blanked = "".join(blanked)
    cut = blanked.find("//")
    end = len(line) if cut < 0 else cut
    kept, at = [], 0
    for m in COMMENT.finditer(blanked, 0, end):
        kept.append(line[at:m.start()])
        at = m.end()
    kept.append(line[at:end])
    return "".join(kept)


def c_calls(body, known=frozenset()):
    """Counts (calls, named calls, calls with arguments) in C-like text, rule 2.

    A call is an identifier followed by a balanced argument list, a call
    through a field (`p->f(...)`, unnamed), or a parenthesised callee
    expression followed by an argument list (a call through a pointer,
    unnamed). Casts, control conditions, declarations and definitions are not
    calls; operations spelled as calls (classify_callee) are not calls."""
    calls = named = args = 0
    # Type names the text itself declares (Borer's vector types `u64x2`,
    # `u8x16`): `(u64x2)(x)` is a cast, not a call through a pointer.
    typedefs = set()
    for line in body:
        m = TYPEDEF.match(_strip_noise(line))
        if m:
            typedefs.add(m.group(1))
    for line in body:
        if DECLARATION.match(line):
            continue  # local declarations
        for callee, how, _, inner in _calls(line, typedefs, known):
            kind = "unnamed" if callee is None else how or classify_callee(callee, known)
            if callee == JUMP_INDIRECT and callee not in known:
                # cuts's tail jump through a register or memory transfers
                # control to a target the text does not name, as Borer's
                # `return var1();` does; an unrecovered switch is not a call.
                kind = "operation" if TABLE_JUMP.search(inner) else "unnamed"
            if kind == "operation":
                continue
            calls += 1
            named += kind == "named"
            args += bool(inner) and inner != "void"
    return calls, named, args


def ghidra_statements(body):
    """Ghidra wraps a long statement over several lines, a call's argument list
    included (`uVar3 = _UARPSuperBinaryGetInternalPayloadMetaData` and then
    `(param_1,param_3,...);` on the next line). cuts's and Borer's texts keep a
    statement on one line, which is what the line-based call parser expects, so
    Ghidra's lines are joined back into statements: a line continues until one ends
    with `;`, `{`, `}` or `:`."""
    out, cur = [], None
    for line in body:
        s = line.strip()
        cur = line if cur is None else cur + ("" if s.startswith("(") else " ") + s
        if s.endswith((";", "{", "}", ":")) or s.startswith("#"):
            out.append(cur)
            cur = None
    if cur is not None:
        out.append(cur)
    return out


def ghidra_uncast(line, types=frozenset()):
    """`line` with Ghidra's casts removed. cuts's and Borer's casts spell C's own
    type words (`(uint64_t)(x)`), which the parser already reads as casts; Ghidra's
    spell its own type names (`(uint)(x)`, `(undefined8 *)(p + 8)`, `(ulong)(ushort)a`,
    `(undefined1 [16])(v)`), which it would read as calls through an expression. A
    parenthesised type name is a cast when the name is one of Ghidra's built-in types
    or declared in the function or its sidecar (`types`), or when a pointer or array
    declarator follows it."""
    def repl(m):
        name, stars, dims = m.group(1), m.group(2).strip(), m.group(3).strip()
        if stars or dims or name in types or GHIDRA_TYPE.fullmatch(name):
            return " "
        return m.group(0)
    for _ in range(8):  # `(ulong)(ushort)a`: the inner cast follows the outer one
        done = GHIDRA_CAST.sub(repl, line)
        if done == line:
            break
        line = done
    return line


def ghidra_type_names(lines, types_text=None):
    """Type names a Ghidra text declares: the types of its prototype's parameters and
    of its local declarations, and the typedef, struct, union and enum names of the
    sidecar's type export (`types_text`)."""
    names = set()
    for line in lines:
        m = re.match(r"^\s*(?:(?:const|struct|union|enum|unsigned|signed)\s+)*([A-Za-z_][\w:]*)\s*\**\s*"
                     r"[A-Za-z_~]\w*\s*(\[\s*\d+\s*\]\s*)*;\s*$", line)
        if m:
            names.add(m.group(1))
    head = "\n".join(lines)
    brace = head.find("\n{")
    if brace > 0:
        proto = head[:brace]
        open_ = proto.find("(")
        if open_ >= 0:
            for part in proto[open_ + 1:].rstrip(") \n").split(","):
                m = re.match(r"\s*(?:(?:const|struct|union|enum|unsigned|signed)\s+)*([A-Za-z_][\w:]*)", part)
                if m:
                    names.add(m.group(1))
    for m in re.finditer(r"typedef\b[^;]*?\b([A-Za-z_]\w*)\s*;|\b(?:struct|union|enum)\s+([A-Za-z_]\w*)",
                         types_text or ""):
        names.add(m.group(1) or m.group(2))
    return frozenset(names)


def c_calls_ghidra(body, known=frozenset(), userops=frozenset(), types=frozenset()):
    """c_calls (rule 2) for Ghidra's C: the same parser and vocabulary, plus Ghidra's
    own spellings. A callee Ghidra prints for a p-code helper (GHIDRA_HELPER) or a
    user-defined p-code operation (`userops`, from the same decompilation) is an
    operation, and FUN_/thunk_FUN_/func_0x names are calls without a name, as
    sub_<hex> is for cuts and Borer. A symbol of the binary is always a name.
    Statements Ghidra wraps over several lines are joined (ghidra_statements) and its
    casts are removed (ghidra_uncast, with the function's declared `types`) first."""
    calls = named = args = 0
    typedefs = set()
    body = [ghidra_uncast(line, types) for line in ghidra_statements(body)]
    for line in body:
        m = TYPEDEF.match(_strip_noise(line))
        if m:
            typedefs.add(m.group(1))
    for line in body:
        if DECLARATION.match(line):
            continue
        for callee, how, _, inner in _calls(line, typedefs, known):
            if callee is not None and callee not in known and how is None and (
                    callee in userops or GHIDRA_HELPER.fullmatch(callee)):
                continue  # an operation
            if callee is not None and how is None and GHIDRA_PLACEHOLDER.fullmatch(callee):
                kind = "unnamed"
            else:
                kind = "unnamed" if callee is None else how or classify_callee(callee, known)
            if kind == "operation":
                continue
            calls += 1
            named += kind == "named"
            args += bool(inner) and inner != "void"
    return calls, named, args


def c_calls_rule1(body, anonymous=ANONYMOUS):
    """Rule 1, used up to batch 5: kept so earlier numbers can be reproduced.
    A callee is named unless it is an address-derived placeholder;
    compiler-style helpers spelled with a leading double underscore are not
    call targets. Ghidra's rule 1 (ghidra-compare-1) passes GHIDRA_ANONYMOUS."""
    calls = named = args = 0
    for line in body:
        if DECLARATION.match(line):
            continue  # local declarations
        for m in re.finditer(r"(?<![\w.>])([A-Za-z_][\w:]*)\s*\(([^()]*(?:\([^()]*\)[^()]*)*)\)", line):
            callee = m.group(1)
            if callee in C_KEYWORDS or TYPE_NAME.fullmatch(callee) or callee.startswith("__"):
                continue
            calls += 1
            named += not anonymous.fullmatch(callee)
            args += bool(m.group(2).strip())
        for m in re.finditer(r"\(\*[^()]*\)\s*\(([^()]*)\)", line):
            calls += 1
            args += bool(m.group(1).strip())
    return calls, named, args


def analyze_cuts(lines, meta, entry, known=frozenset()):
    if not lines:
        return {"has_output": False}
    if not any(LISTING_HEADER.match(l) for l in lines):
        return analyze_cuts_c(lines, meta, known)
    raw = "\n".join(lines)
    code = [COMMENT.sub("", l).rstrip() for l in lines]
    code = [l for l in code if l.strip()]
    body = [l for l in code if not re.match(r"\s*(function \w+\(.*\) \{|\}|d\d+ = live_in\(.*\);)\s*$", l)]
    text = "\n".join(body)
    gotos = len(GOTO.findall(text))
    entry_goto = 1 if re.search(r"goto L_%s;" % entry[2:], "\n".join(body[:2])) else 0
    calls = [l for l in lines if re.search(r"\bcall\(", l)]
    named = args = 0
    for line in calls:
        target = re.search(r"\bcall\(\s*([^,()\s]+)", line)
        head = target.group(1) if target else ""
        if 'import "' in line or (head and not CUTS_OPS.match(head)):
            named += 1
        inner = COMMENT.sub("", line)
        inner = inner[inner.find("call(") + 5:inner.rfind(")")]
        depth, commas = 0, 0
        for ch in inner:
            depth += ch == "("
            depth -= ch == ")"
            commas += ch == "," and depth == 0
        args += commas > 0
    instrs = meta.get("instruction_count") or 0
    fallback = bool(CUTS_FALLBACK.search(text))
    control = bool(CONTROL.search(text))
    return {
        "has_output": bool(body), "status": meta.get("status"), "instrs": instrs,
        "lines": len(code), "body_lines": len(body),
        "lines_per_instr": (len(code) / instrs) if instrs else None,
        "control": control, "gotos": gotos, "gotos_beyond_entry_jump": gotos - entry_goto,
        "fallback": fallback, "unknown_values": raw.count("unknown_value()"),
        "phis": raw.count("= phi("),
        "structured": control and gotos == 0 and not fallback,
        "structured_ignoring_entry_jump": control and gotos - entry_goto == 0 and not fallback,
        "goto_free": gotos == 0 and not fallback,
        "goto_free_ignoring_entry_jump": gotos - entry_goto == 0 and not fallback,
        "calls": len(calls), "named_calls": named, "calls_with_args": args,
        "calls_rule1": len(calls), "named_calls_rule1": named, "calls_with_args_rule1": args,
    }


def analyze_cuts_c(lines, meta, known=frozenset()):
    """cuts's C-like output (semantic profile 36 and later), parsed exactly as
    Borer's is. Its raw-fallback markers are cuts's own."""
    raw = "\n".join(lines)
    raw_body = [l for l in lines if l.strip() and not l.lstrip().startswith(("//", "#"))]
    code = [code_text(l).rstrip() for l in raw_body]
    code = [l for l in code if l.strip()]
    # Rule 1 cut comments without regard to literals, as up to batch 5.
    code1 = [COMMENT.sub("", l).split("//")[0].rstrip() for l in raw_body]
    code1 = [l for l in code1 if l.strip()]
    # Borer prints its signature as a `//` comment, which is skipped above.
    # cuts's is the C definition line; skip it too so the function's own
    # name and parameters never count as a call.
    for listing in (code, code1):
        for i, l in enumerate(listing):
            if DEFINITION.match(l.strip()):
                del listing[i]
            break
    text = "\n".join(code)
    calls, named, args = c_calls(code, known)
    calls1, named1, args1 = c_calls_rule1(code1)
    gotos = len(GOTO.findall(text))
    instrs = meta.get("instruction_count") or 0
    fallback = bool(CUTS_FALLBACK.search(text))
    control = bool(CONTROL.search(text))
    return {
        "has_output": bool(code), "status": meta.get("status"), "instrs": instrs,
        "lines": len(code), "body_lines": len(code),
        "lines_per_instr": (len(code) / instrs) if instrs else None,
        "control": control, "gotos": gotos, "gotos_beyond_entry_jump": gotos,
        "fallback": fallback, "unknown_values": raw.count("unknown_value()"),
        "phis": raw.count("= phi("),
        "structured": control and gotos == 0 and not fallback,
        "structured_ignoring_entry_jump": control and gotos == 0 and not fallback,
        "goto_free": gotos == 0 and not fallback,
        "goto_free_ignoring_entry_jump": gotos == 0 and not fallback,
        "calls": calls, "named_calls": named, "calls_with_args": args,
        "calls_rule1": calls1, "named_calls_rule1": named1, "calls_with_args_rule1": args1,
    }


def analyze_borer(lines, known=frozenset()):
    if not borer_has_body(lines):
        return {"has_output": False}
    header = next((l for l in lines if l.startswith("//") and " instructions, " in l), "")
    m = re.search(r"(\d+) instructions, (\d+) blocks", header)
    instrs = int(m.group(1)) if m else 0
    raw_body = [l for l in lines if l.strip() and not l.startswith(("//", "#"))]
    fallback = any(BORER_FALLBACK.search(l) for l in raw_body)
    code = [code_text(l).rstrip() for l in raw_body]
    code = [l for l in code if l.strip()]
    code1 = [COMMENT.sub("", l).split("//")[0].rstrip() for l in raw_body]
    code1 = [l for l in code1 if l.strip()]
    # `extern` prototypes and `static inline` definitions of callees (Borer
    # inlines small callees' bodies above the function; its CLI listing marks
    # them as declarations) are not the function's own body: their control
    # keywords and gotos are the callee's.
    body = [l for l in code if not l.startswith(("extern ", "static inline "))]
    text = "\n".join(body)
    calls, named, args = c_calls(body, known)
    # Rule 1 read the body as it was up to batch 5, with the `static inline`
    # lines, so that its numbers reproduce the earlier batches.
    calls1, named1, args1 = c_calls_rule1([l for l in code1 if not l.startswith("extern ")])
    gotos = len(GOTO.findall(text))
    control = bool(CONTROL.search(text))
    return {
        "has_output": True, "instrs": instrs, "lines": len(code), "body_lines": len(body),
        "lines_per_instr": (len(code) / instrs) if instrs else None,
        "control": control, "gotos": gotos, "fallback": fallback,
        "structured": control and gotos == 0 and not fallback,
        "goto_free": gotos == 0 and not fallback,
        "warns": sum(l.startswith("// warn:") for l in lines),
        "calls": calls, "named_calls": named, "calls_with_args": args,
        "calls_rule1": calls1, "named_calls_rule1": named1, "calls_with_args_rule1": args1,
    }


def analyze_ghidra(lines, instructions=None, known=frozenset(), userops=frozenset(), types_text=None):
    """Ghidra's C, parsed exactly as Borer's is: comments dropped, the definition line
    (Ghidra prints the prototype, possibly wrapped, before the line holding `{`) and the
    local declarations at the top left out of the call count. Raw-fallback markers are
    Ghidra's own: halt_baddata(), halt_unimplemented() and UNRECOVERED_JUMPTABLE.
    `instructions` is Ghidra's instruction count for the function's body. Calls follow
    rule 2 (c_calls_ghidra, with the binary's symbols `known`, the sidecar's `userops`
    and the type names the text and the sidecar's `types_text` declare); the rule 1
    fields reproduce ghidra-compare-1's call shares."""
    text = "\n".join(lines)
    if not text.strip():
        return {"has_output": False}
    stripped = COMMENT.sub("", re.sub(r"/\*.*?\*/", "", text, flags=re.S))
    raw = [l.split("//")[0].rstrip() for l in stripped.splitlines()]
    raw = [l for l in raw if l.strip()]
    try:
        open_i = next(i for i, l in enumerate(raw) if l.strip() == "{")
    except StopIteration:
        return {"has_output": False}
    # Counted like cuts's C: every code line after the definition (whose `{` Ghidra
    # prints on a line of its own), declarations and the closing brace included.
    code = raw[open_i + 1:]
    body = code[:-1]
    decls = 0
    for l in body:
        if re.match(r"^\s*[A-Za-z_][\w\s\*]*?\s\**[A-Za-z_]\w*\s*(\[\s*\d+\s*\])*\s*;\s*$", l) and \
                not re.match(r"^\s*(return|goto|break|continue)\b", l):
            decls += 1
            continue
        break
    stmts = body[decls:]
    text_body = "\n".join(stmts)
    calls, named, args = c_calls_ghidra(stmts, known, frozenset(userops), ghidra_type_names(raw, types_text))
    calls1, named1, args1 = c_calls_rule1(stmts, GHIDRA_ANONYMOUS)
    gotos = len(GOTO.findall(text_body))
    fallback = bool(GHIDRA_FALLBACK.search(text_body))
    control = bool(CONTROL.search(text_body))
    instrs = instructions or 0
    return {
        "has_output": bool(stmts) or bool(body), "instrs": instrs, "lines": len(code), "body_lines": len(stmts),
        "lines_per_instr": (len(code) / instrs) if instrs else None,
        "control": control, "gotos": gotos, "fallback": fallback,
        "structured": control and gotos == 0 and not fallback,
        "goto_free": gotos == 0 and not fallback,
        "calls": calls, "named_calls": named, "calls_with_args": args,
        "calls_rule1": calls1, "named_calls_rule1": named1, "calls_with_args_rule1": args1,
    }


def share(rows, key, among=None):
    pool = [r for r in rows if (among(r) if among else True)]
    return (sum(bool(r.get(key)) for r in pool) / len(pool)) if pool else None


def aggregate(rows, total):
    out = [r for r in rows if r.get("has_output")]
    ratios = sorted(r["lines_per_instr"] for r in out if r.get("lines_per_instr"))
    has_calls = lambda r: r.get("calls", 0) > 0
    result = {
        "sampled": total,
        "share_with_output": len(out) / total if total else None,
        "share_structured": sum(bool(r.get("structured")) for r in out) / total if total else None,
        "share_goto_free_no_fallback": sum(bool(r.get("goto_free")) for r in out) / total if total else None,
        "share_with_goto": share(out, "gotos"),
        "share_with_raw_fallback": share(out, "fallback"),
        "share_with_control_keywords": share(out, "control"),
        "median_lines_per_instruction": ratios[len(ratios) // 2] if ratios else None,
        "mean_lines_per_instruction": (sum(ratios) / len(ratios)) if ratios else None,
        "total_lines": sum(r["lines"] for r in out),
        "total_instructions": sum(r["instrs"] for r in out),
        "functions_with_calls": sum(1 for r in out if has_calls(r)),
        "share_named_call_targets_among_functions_with_calls": share(out, "named_calls", has_calls),
        "share_call_arguments_among_functions_with_calls": share(out, "calls_with_args", has_calls),
        "share_named_call_targets_of_sample": sum(bool(r.get("named_calls")) for r in out) / total if total else None,
        "share_call_arguments_of_sample": sum(bool(r.get("calls_with_args")) for r in out) / total if total else None,
        "call_rule": CALL_RULE,
        # The same shares under rule 1 (batch 5 and earlier), for comparison.
        "functions_with_calls_rule1": sum(1 for r in out if r.get("calls_rule1", 0) > 0),
        "share_named_call_targets_among_functions_with_calls_rule1": share(
            out, "named_calls_rule1", lambda r: r.get("calls_rule1", 0) > 0),
        "share_call_arguments_among_functions_with_calls_rule1": share(
            out, "calls_with_args_rule1", lambda r: r.get("calls_rule1", 0) > 0),
    }
    if any("structured_ignoring_entry_jump" in r for r in out):
        result["share_structured_ignoring_entry_jump"] = sum(
            bool(r.get("structured_ignoring_entry_jump")) for r in out) / total
        result["share_goto_free_ignoring_entry_jump"] = sum(
            bool(r.get("goto_free_ignoring_entry_jump")) for r in out) / total
        result["statuses"] = dict(collections.Counter(r.get("status") for r in out))
    return result


def binary_symbols(path):
    """Names the binary itself carries: PE imports (including delay-load) and
    exports, ELF dynamic and static symbols, Mach-O symbols (one leading
    underscore removed as well). Read with the LLVM tools metric 5 already
    needs; an empty set when they are missing (then every '__' name and
    every OPERATION spelling is an operation). Tool-independent ground truth
    for 'a symbol of the binary'."""
    import shutil
    import subprocess
    names, sources = set(), []

    def run(argv):
        if not shutil.which(argv[0]):
            return ""
        try:
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=300)
        except (OSError, subprocess.TimeoutExpired):
            return ""
        sources.append(" ".join(argv[:-1]))
        return proc.stdout

    with open(path, "rb") as f:
        magic = f.read(4)
    if magic[:2] == b"MZ":
        text = run(["llvm-readobj", "--coff-imports", "--coff-exports", str(path)])
        for line in text.splitlines():
            m = re.match(r"\s*(?:Symbol|Name):\s*([^\s(]+)", line)
            if m and not m.group(1).lower().endswith((".dll", ".exe", ".sys", ".drv", ".ocx")):
                names.add(m.group(1))
    else:
        flags = [["-D", "-j"], ["-j"]] if magic == b"\x7fELF" else [["-j"]]
        for extra in flags:
            for line in run(["llvm-nm", *extra, str(path)]).splitlines():
                name = line.strip().split("@")[0]
                if name:
                    names.add(name)
                    if magic != b"\x7fELF" and name.startswith("_"):
                        names.add(name[1:])
    return {"names": sorted(names), "sources": sources}


def rescore(results_dir, out_path=None):
    """Recomputes metric 4 from a finished run's stored texts under both call
    rules, without running either tool. Uses raw/m4-quality/*.symbols.json.gz
    when the run stored one, else reads the corpus file named in
    manifest.json (BENCH_CORPUS) when it exists."""
    import os
    from pathlib import Path
    results_dir = Path(results_dir)
    manifest = read_json(results_dir / "manifest.json")
    corpus = Path(os.path.expanduser(os.environ.get("BENCH_CORPUS", "~/cuts-bench/corpus")))
    report = {"results": str(results_dir), "call_rule": CALL_RULE, "binaries": {}}
    for row in manifest["corpus"]:
        name = row["name"]
        texts_path = results_dir / "raw" / "m4-quality" / f"{name}.texts.json.gz"
        if not texts_path.exists():
            continue
        texts = read_json(texts_path)
        sym_path = results_dir / "raw" / "m4-quality" / f"{name}.symbols.json.gz"
        if sym_path.exists():
            symbols = read_json(sym_path)
        elif Path(row.get("path", "")).is_file() or (corpus / name).exists():
            symbols = binary_symbols(row["path"] if Path(row.get("path", "")).is_file() else corpus / name)
        else:
            symbols = {"names": [], "sources": []}
        known = frozenset(symbols["names"])
        zrows = [analyze_cuts(t["cuts"], t.get("cuts_meta") or {}, a, known) for a, t in texts.items()]
        brows = [analyze_borer(t["borer"], known) for t in texts.values()]
        entry = {"symbols": len(known), "symbol_sources": symbols["sources"]}
        for tool, rows in (("cuts", zrows), ("borer", brows)):
            agg = aggregate(rows, len(texts))
            entry[tool] = {k: agg[k] for k in (
                "functions_with_calls", "share_named_call_targets_among_functions_with_calls",
                "share_call_arguments_among_functions_with_calls", "functions_with_calls_rule1",
                "share_named_call_targets_among_functions_with_calls_rule1",
                "share_call_arguments_among_functions_with_calls_rule1")}
        report["binaries"][name] = entry
        z, b = entry["cuts"], entry["borer"]
        pct = lambda v: "  n/a" if v is None else f"{100 * v:5.1f}"
        print(f"{name:30} named rule1 z={pct(z['share_named_call_targets_among_functions_with_calls_rule1'])}"
              f" b={pct(b['share_named_call_targets_among_functions_with_calls_rule1'])}"
              f" | rule2 z={pct(z['share_named_call_targets_among_functions_with_calls'])}"
              f" b={pct(b['share_named_call_targets_among_functions_with_calls'])}"
              f" || args rule1 z={pct(z['share_call_arguments_among_functions_with_calls_rule1'])}"
              f" b={pct(b['share_call_arguments_among_functions_with_calls_rule1'])}"
              f" | rule2 z={pct(z['share_call_arguments_among_functions_with_calls'])}"
              f" b={pct(b['share_call_arguments_among_functions_with_calls'])}"
              f" || with calls r1 {z['functions_with_calls_rule1']}/{b['functions_with_calls_rule1']}"
              f" r2 {z['functions_with_calls']}/{b['functions_with_calls']} symbols={len(known)}", flush=True)
    if out_path:
        write_json(out_path, report)
    return report


def side_by_side(name, address, brow, zlines, blines, zmeta):
    head = [f"binary: {name}", f"function: {address}",
            f"borer listing: {brow}",
            f"cuts: status={zmeta.get('status')} instructions={zmeta.get('instruction_count')} lines={len(zlines)}",
            "", "=" * 30 + " cuts " + "=" * 30, *zlines, "",
            "=" * 30 + " borer " + "=" * 30, *blines, ""]
    return "\n".join(head)


def main():
    import borer_cache
    cfg = Config()
    targets = read_json(cfg.out / "targets.json")
    for row in cfg.binaries():
        name = row["name"]
        work = cfg.work / name
        info = targets[name]
        sample = info["sample"]
        inventory = read_json(cfg.out / "raw" / "inventory" / f"{name}.json.gz")
        bmap = {r["address"]: r for r in inventory["borer"]}
        sweep = read_json(cfg.out / "raw" / "m1-sweep" / f"{name}.cuts.json")
        symbols = binary_symbols(row["path"])
        write_json(cfg.out / "raw" / "m4-quality" / f"{name}.symbols.json.gz", symbols)
        known = frozenset(symbols["names"])
        result = {"binary": name, "seed": cfg.seed, "sample_size": len(sample),
                  "load_average_1m": loadavg(), "problems": list(info["problems"]),
                  "call_rule": CALL_RULE, "symbols": len(known), "symbol_sources": symbols["sources"]}
        texts, zrows, brows, errors = {}, [], [], {"cuts": [], "borer": []}
        audit = {"cuts": collections.Counter(), "borer": collections.Counter()}
        z = b = None
        binary_id = sweep.get("binary_id")
        for address in sample:
            zlines, zmeta, blines = [], {}, []
            try:
                z = z or Cuts Anything(cfg, sweep["store"], stderr_path=work / "quality-cuts.err")
                binary_id = binary_id or z.import_artifact(name)
                zlines, zmeta = z.decompile(binary_id, address)
            except McpError as error:
                errors["cuts"].append({"address": address, "error": str(error)[:300]})
                zmeta = {"error": str(error)[:300]}
                if z and z.mcp.proc.poll() is not None:
                    z.close()
                    z = None
            try:
                b = b or borer_cache.borer(cfg, "m4_quality", work / "borer-state", row["path"],
                                           stderr_path=work / "quality-borer.err")
                blines = b.decompile(address)
            except McpError as error:
                errors["borer"].append({"address": address, "error": str(error)[:300]})
                if b and b.mcp.proc.poll() is not None:
                    b.close()
                    b = None
            zr = analyze_cuts(zlines, zmeta, address, known)
            br = analyze_borer(blines, known)
            zr["address"] = br["address"] = address
            br["listing_instrs"] = bmap[address]["instrs"]
            br["listing_blocks"] = bmap[address]["blocks"]
            zrows.append(zr)
            brows.append(br)
            audit["cuts"].update(AUDIT.findall("\n".join(zlines)))
            audit["borer"].update(AUDIT.findall("\n".join(l for l in blines if not l.startswith("//"))))
            texts[address] = {"cuts": zlines, "cuts_meta": zmeta, "borer": blines}
        for server in (z, b):
            if server:
                server.close()
        branching = {a for a in sample if bmap[a]["blocks"] >= 4}
        result["cuts"] = aggregate(zrows, len(sample))
        result["borer"] = aggregate(brows, len(sample))
        result["branching_subset"] = {
            "definition": "sampled functions with at least 4 basic blocks in Borer's listing",
            "size": len(branching),
            "cuts": aggregate([r for r in zrows if r["address"] in branching], len(branching)),
            "borer": aggregate([r for r in brows if r["address"] in branching], len(branching)),
        }
        result["errors"] = errors
        result["token_audit"] = {k: dict(v.most_common(15)) for k, v in audit.items()}
        result["per_function"] = {"cuts": zrows, "borer": brows}
        write_json(cfg.out / "raw" / "m4-quality" / f"{name}.json", result)
        write_json(cfg.out / "raw" / "m4-quality" / f"{name}.texts.json.gz", texts)
        both = [a for a in sample if texts[a]["cuts"] and borer_has_body(texts[a]["borer"])]
        readable = [a for a in both if 15 <= bmap[a]["instrs"] <= 80 and bmap[a]["blocks"] >= 3]
        chosen = (readable + [a for a in both if a not in readable])[:5]
        for index, address in enumerate(chosen, 1):
            path = cfg.out / "samples" / name / f"{index:02d}-{address}.txt"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(side_by_side(name, address, bmap[address], texts[address]["cuts"],
                                         texts[address]["borer"], texts[address]["cuts_meta"]))
        zq, bq = result["cuts"], result["borer"]
        fmt = lambda v: "   n/a" if v is None else f"{v:6.3f}"
        print(f"m4 {name:30} n={len(sample)} samples={len(chosen)} errors z={len(errors['cuts'])} b={len(errors['borer'])}")
        for key in ("share_with_output", "share_structured", "share_goto_free_no_fallback",
                    "median_lines_per_instruction",
                    "share_named_call_targets_among_functions_with_calls",
                    "share_call_arguments_among_functions_with_calls"):
            print(f"   {key:55} cuts={fmt(zq[key])} borer={fmt(bq[key])}", flush=True)


if __name__ == "__main__":
    import sys
    if len(sys.argv) >= 3 and sys.argv[1] == "--rescore":
        rescore(sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else None)
    else:
        main()
