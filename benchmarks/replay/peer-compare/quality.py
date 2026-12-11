"""Metric 4 for every tool alike: the borer-compare mechanical quality proxy (m4_quality.py)
with ONE parser and ONE fallback-marker list for every tool's text, so cuts, Borer and
each peer are scored by the same rules.

- output: at least one code line after comments, `//` and `#` lines are dropped.
- structured: a control keyword (if/while/for/switch/do), no `goto`, no raw fallback.
- fallback markers (union of every dialect's): cuts `unknown_effects`,
  `unknown_continuation`, `unsupported*`, `opaque*`; Borer `/* asm`, `__asm`,
  `halt_baddata`; inline assembly (`asm(`, `__asm__`), univdreams `@asm`/`@raw`,
  Ghidra `halt_baddata`/`halt_unimplemented`, Ghidrust `/* unimplemented: <insn> */`
  (an instruction it did not lift; added by the fairness review).
- lines per instruction: code lines divided by Borer's instruction count for that entry
  (the batch-3 inventory), one denominator for every tool.
- named call targets / call arguments: borer-compare's c_calls() parser, with the
  binary's own symbol names as `known` when the caller passes them (as the gate's metric 4
  does: an import spelled `__errno_location` is then a named target for every tool alike).
"""
import re
import statistics
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "borer-compare"))
from m4_quality import COMMENT, CONTROL, DEFINITION, GOTO, c_calls  # noqa: E402

FALLBACK = re.compile(r"/\*\s*asm\b|\b__asm\b|\b__asm__\b|\basm\s*\(|@asm\b|@raw\b|\bhalt_baddata\b|"
                      r"\bhalt_unimplemented\b|/\*\s*unimplemented\b|"
                      r"\b(unknown_effects|unknown_continuation|unsupported\w*|opaque\w*)\b")


def analyze(text, instrs=None, known=frozenset()):
    if text is None:
        return {"has_output": False}
    lines = text.splitlines() if isinstance(text, str) else list(text)
    raw = [l for l in lines if l.strip() and not l.lstrip().startswith(("//", "#", ";"))]
    joined = COMMENT.sub(" ", "\n".join(raw))
    # Drop multi-line /* */ comments too.
    joined = re.sub(r"/\*.*?\*/", " ", joined, flags=re.S)
    code = [l.split("//")[0].rstrip() for l in joined.splitlines()]
    code = [l for l in code if l.strip()]
    fallback = bool(FALLBACK.search("\n".join(raw)))
    for i, l in enumerate(code):
        if DEFINITION.match(l.strip()) or re.match(r"^\s*[\w\s\*]+\b[\w:.$@]+\s*\([^;]*\)\s*$", l):
            del code[i]
        break
    text = "\n".join(code)
    calls, named, args = c_calls(code, known)
    gotos = len(GOTO.findall(text))
    control = bool(CONTROL.search(text))
    return {"has_output": bool(code), "lines": len(code),
            "lines_per_instr": (len(code) / instrs) if instrs else None,
            "control": control, "gotos": gotos, "fallback": fallback,
            "structured": bool(code) and control and gotos == 0 and not fallback,
            "goto_free": bool(code) and gotos == 0 and not fallback,
            "calls": calls, "named_calls": named, "calls_with_args": args}


def structured_of(text):
    row = analyze(text)
    return bool(row.get("structured")), bool(row.get("has_output"))


def summarize(rows):
    n = len(rows)
    out = [r for r in rows if r.get("has_output")]
    with_calls = [r for r in out if r.get("calls")]
    lpi = [r["lines_per_instr"] for r in out if r.get("lines_per_instr")]
    share = lambda part, whole: (part / whole) if whole else None  # noqa: E731
    return {"n": n, "with_output": len(out),
            "share_output": share(len(out), n),
            "share_structured": share(sum(r["structured"] for r in out), n),
            "share_goto_free": share(sum(r["goto_free"] for r in out), n),
            "median_lines_per_instr": statistics.median(lpi) if lpi else None,
            "share_named_calls": share(sum(1 for r in with_calls if r["named_calls"]), len(with_calls)),
            "share_call_args": share(sum(1 for r in with_calls if r["calls_with_args"]), len(with_calls)),
            "functions_with_calls": len(with_calls)}
