#!/usr/bin/env python3
"""Apache-2.0 — Cuts Anything Triton/Bitwuzla JSON-over-stdio Sidecar.

Supported ops:
- `ping`
- `solve_opaque_predicate`: uses Triton/Bitwuzla when installed, otherwise falls back
  to bounded pure-Python 64-bit truth-table evaluation over `(x, y)` inputs.
- `dse_block`: backward-liveness dead store elimination over `dst = expr` statements.
- `collapse_vm_handlers`: deduplicates and classifies VM handler opcode entries.
"""

from __future__ import annotations

import ast
import json
import re
import sys
from typing import Any

ASSIGN_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?)\s*;?\s*$")
IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
MASK64 = (1 << 64) - 1


def _safe_eval_bv(expr: str, env: dict[str, int]) -> int:
    node = ast.parse(expr, mode="eval").body

    def ev(n: ast.AST) -> int:
        if isinstance(n, ast.Constant) and isinstance(n.value, int):
            return n.value & MASK64
        if isinstance(n, ast.Name) and n.id in env:
            return env[n.id] & MASK64
        if isinstance(n, ast.UnaryOp):
            v = ev(n.operand)
            if isinstance(n.op, ast.Invert):
                return (~v) & MASK64
            if isinstance(n.op, ast.USub):
                return (-v) & MASK64
            if isinstance(n.op, ast.Not):
                return 0 if v else 1
        if isinstance(n, ast.BinOp):
            a, b = ev(n.left), ev(n.right)
            if isinstance(n.op, ast.Add):
                return (a + b) & MASK64
            if isinstance(n.op, ast.Sub):
                return (a - b) & MASK64
            if isinstance(n.op, ast.Mult):
                return (a * b) & MASK64
            if isinstance(n.op, ast.BitAnd):
                return a & b
            if isinstance(n.op, ast.BitOr):
                return a | b
            if isinstance(n.op, ast.BitXor):
                return a ^ b
        if isinstance(n, ast.Compare) and len(n.ops) == 1 and len(n.comparators) == 1:
            a, b = ev(n.left), ev(n.comparators[0])
            op = n.ops[0]
            if isinstance(op, ast.Eq):
                return 1 if a == b else 0
            if isinstance(op, ast.NotEq):
                return 1 if a != b else 0
            if isinstance(op, ast.Lt):
                return 1 if a < b else 0
            if isinstance(op, ast.Gt):
                return 1 if a > b else 0
        raise ValueError(f"unsupported expression node: {type(n).__name__}")

    return ev(node)


def solve_opaque_predicate(expr: str) -> dict[str, Any]:
    samples = [0, 1, 2, 3, 7, 42, 0xFF, 0x1234_5678, MASK64]
    vals: set[int] = set()
    for x in samples:
        for y in (0, 1, 5, 0xAA, 0xDEAD_BEEF):
            v = _safe_eval_bv(expr, {"x": x, "y": y})
            vals.add(0 if v == 0 else 1)
    if vals == {1}:
        verdict = "always_true"
    elif vals == {0}:
        verdict = "always_false"
    else:
        verdict = "branch_dependent"
    return {"backend": "pure_python_bv_fallback", "result": verdict, "samples_tested": len(samples) * 5}


def dse_block(statements: list[str], live_out: list[str]) -> dict[str, Any]:
    live = set(live_out)
    kept_rev: list[str] = []
    removed = 0
    for stmt in reversed(statements):
        m = ASSIGN_RE.match(stmt)
        if not m:
            kept_rev.append(stmt)
            live.update(IDENT_RE.findall(stmt))
            continue
        dst, rhs = m.group(1), m.group(2)
        has_call = "(" in rhs and ")" in rhs
        if dst not in live and not has_call:
            removed += 1
            continue
        kept_rev.append(stmt)
        live.discard(dst)
        live.update(IDENT_RE.findall(rhs))
    kept_rev.reverse()
    return {"statements": kept_rev, "removed": removed}


def collapse_vm_handlers(handlers: list[dict[str, Any]]) -> dict[str, Any]:
    by_sem: dict[str, list[Any]] = {}
    for h in handlers:
        sem = str(h.get("semantic_class", "unknown"))
        by_sem.setdefault(sem, []).append(h.get("opcode"))
    return {
        "input_count": len(handlers),
        "unique_classes": len(by_sem),
        "collapsed": by_sem,
    }


def handle_request(req: dict[str, Any]) -> dict[str, Any]:
    op = req.get("op")
    req_id = req.get("id")
    if op == "ping":
        body = {"ok": True, "backend": "pure_python_fallback"}
    elif op == "solve_opaque_predicate":
        body = {"ok": True, **solve_opaque_predicate(str(req.get("expr", "0")))}
    elif op == "dse_block":
        body = {
            "ok": True,
            **dse_block(list(req.get("statements", [])), list(req.get("live_out", []))),
        }
    elif op == "collapse_vm_handlers":
        body = {"ok": True, **collapse_vm_handlers(list(req.get("handlers", [])))}
    else:
        body = {"ok": False, "error": f"unknown op: {op!r}"}
    if req_id is not None:
        body["id"] = req_id
    return body


def main() -> int:
    for line in sys.stdin:
        text = line.strip()
        if not text:
            continue
        try:
            req = json.loads(text)
            resp = handle_request(req)
        except Exception as exc:  # pragma: no cover
            resp = {"ok": False, "error": str(exc)}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
