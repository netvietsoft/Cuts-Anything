"""The call sites of one function's text, as `m4_quality.c_calls` (rule 2)
reads them, with each callee's kind: used by diff_calls.py and
unnamed_callees.py to list, per binary, the call sites zword leaves
unnamed and the winner names. Run from benchmarks/results/names-batch7/scripts."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "replay" / "borer-compare"))
import m4_quality as m  # noqa: E402


def callees(lines, known, zword):
    if zword:
        raw_body = [l for l in lines if l.strip() and not l.lstrip().startswith(("//", "#"))]
    else:
        raw_body = [l for l in lines if l.strip() and not l.startswith(("//", "#"))]
    code = [m.code_text(l).rstrip() for l in raw_body]
    code = [l for l in code if l.strip()]
    if zword:
        for i, l in enumerate(code):
            if m.DEFINITION.match(l.strip()):
                del code[i]
            break
    else:
        code = [l for l in code if not l.startswith(("extern ", "static inline "))]
    out = []
    for line in code:
        if m.DECLARATION.match(line):
            continue
        for callee, how, _, inner in m._calls(line, set(), known):
            kind = "unnamed" if callee is None else how or m.classify_callee(callee, known)
            if callee == m.JUMP_INDIRECT and callee not in known:
                kind = "operation" if m.TABLE_JUMP.search(inner) else "unnamed"
            if kind == "operation":
                continue
            out.append((kind, callee, line.strip()[:160]))
    return out
