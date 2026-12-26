//! Symbolic stack & structured Python pseudocode generator for `.pyc` code objects.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::{
    pyc::{
        CO_ASYNC_GENERATOR, CO_COROUTINE, PycCodeObject, PycStatus, format_python_string,
        format_signature,
    },
    pyc_ops::{
        OpKind, PycDecodedInstruction, UnaryOp, binary_op_symbol, decode_instructions,
        free_or_cell_name, local_name,
    },
};

const MAX_PSEUDOCODE_LINES: usize = 16_384;
const MAX_STACK_ITEMS: usize = 256;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PycPseudocodeLine {
    pub offset: usize,
    pub bytes: String,
    pub text: String,
}

pub(crate) struct PycPseudocodeResult {
    pub status: PycStatus,
    pub lines: Vec<PycPseudocodeLine>,
    pub diagnostics: Vec<String>,
    pub decoded_bytes: usize,
}

#[derive(Debug, Clone)]
enum PyExpr {
    Null,
    BoundSelf,
    BuildClassFn,
    Raw(String),
    Name(String),
    Literal(String),
    Attr(Box<PyExpr>, String),
    Subscr(Box<PyExpr>, Box<PyExpr>),
    Binary {
        op: &'static str,
        lhs: Box<PyExpr>,
        rhs: Box<PyExpr>,
    },
    Unary {
        op: &'static str,
        operand: Box<PyExpr>,
    },
    Call(String),
    FuncObj {
        qualname: String,
        code_index: Option<usize>,
        defaults: Option<Box<PyExpr>>,
        kwdefaults: Option<Box<PyExpr>>,
        annotations: Option<Box<PyExpr>>,
    },
    FormatPart {
        expr: Box<PyExpr>,
        conv: Option<char>,
        spec: Option<Box<PyExpr>>,
    },
    WithCtx(Box<PyExpr>),
    ExceptionObj(Option<String>),
}

impl PyExpr {
    fn render(&self) -> String {
        match self {
            Self::Null => "None".to_owned(),
            Self::BoundSelf => "<self>".to_owned(),
            Self::BuildClassFn => "__build_class__".to_owned(),
            Self::Raw(s) | Self::Name(s) | Self::Literal(s) | Self::Call(s) => s.clone(),
            Self::Attr(base, attr) => format!("{}.{attr}", base.render_atom()),
            Self::Subscr(base, idx) => format!("{}[{}]", base.render_atom(), idx.render()),
            Self::Binary { op, lhs, rhs } => {
                format!("{} {op} {}", lhs.render_paren(), rhs.render_paren())
            }
            Self::Unary { op, operand } => {
                if *op == "not" {
                    format!("not {}", operand.render_paren())
                } else {
                    format!("{op}{}", operand.render_atom())
                }
            }
            Self::FuncObj {
                qualname,
                code_index,
                ..
            } => match code_index {
                Some(idx) => format!("<function {qualname} @ code#{idx}>"),
                None => format!("<function {qualname}>"),
            },
            Self::FormatPart { expr, conv, spec } => {
                let mut s = String::from("{");
                s.push_str(&expr.render());
                if let Some(c) = conv {
                    s.push('!');
                    s.push(*c);
                }
                if let Some(sp) = spec {
                    let rendered = sp.render();
                    let trimmed = rendered.trim_matches('\'');
                    s.push(':');
                    s.push_str(trimmed);
                }
                s.push('}');
                s
            }
            Self::WithCtx(ctx) => ctx.render(),
            Self::ExceptionObj(Some(exc)) => format!("<exception {exc}>"),
            Self::ExceptionObj(None) => "<exception>".to_owned(),
        }
    }

    fn render_atom(&self) -> String {
        match self {
            Self::Binary { .. } | Self::Unary { .. } => format!("({})", self.render()),
            _ => self.render(),
        }
    }

    fn render_paren(&self) -> String {
        match self {
            Self::Binary { .. } => format!("({})", self.render()),
            _ => self.render(),
        }
    }

    fn is_sentinel(&self) -> bool {
        matches!(self, Self::Null | Self::BoundSelf)
    }

    fn as_str_literal(&self) -> Option<String> {
        match self {
            Self::Literal(s) if s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2 => {
                Some(s[1..s.len() - 1].to_owned())
            }
            _ => None,
        }
    }
}

pub(crate) fn render(
    version: (u8, u8),
    co: &PycCodeObject,
    child_indices: &[Option<usize>],
) -> PycPseudocodeResult {
    let decoded = decode_instructions(version, co);
    let mut diagnostics = decoded.diagnostics;
    let mut status = if decoded.unsupported > 0 {
        PycStatus::Partial
    } else {
        PycStatus::Complete
    };

    let mut lines = Vec::new();
    let header_sig = if co.name == "<module>" {
        format!(
            "# <module> file={} line={} (Python {}.{})",
            format_python_string(&co.filename),
            co.firstlineno,
            version.0,
            version.1
        )
    } else {
        format!("{}:  # line {}", format_signature(co), co.firstlineno)
    };
    lines.push(PycPseudocodeLine {
        offset: 0,
        bytes: String::new(),
        text: header_sig,
    });

    if version < (3, 6) {
        status = PycStatus::Unsupported;
        return PycPseudocodeResult {
            status,
            lines,
            diagnostics,
            decoded_bytes: 0,
        };
    }

    let insns = &decoded.instructions;
    if insns.is_empty() {
        return PycPseudocodeResult {
            status,
            lines,
            diagnostics,
            decoded_bytes: decoded.decoded_bytes,
        };
    }

    // Collect label offsets: explicit jump targets + non-cleanup exception handler entry targets.
    let mut labels = BTreeSet::new();
    let mut handler_starts: BTreeMap<usize, &crate::pyc::PycExceptionEntry> = BTreeMap::new();
    for entry in &co.exception_table {
        if !entry.lasti {
            labels.insert(entry.target);
            handler_starts.entry(entry.target).or_insert(entry);
        }
    }
    for ins in insns {
        if let Some(target) = ins.jump_target {
            labels.insert(target);
        }
    }

    // Identify `for` loops: `FOR_ITER` at `head` -> `exit` where a backward jump near `exit` jumps to `head`.
    let mut for_headers: BTreeMap<usize, usize> = BTreeMap::new();
    let mut loop_back_jumps: BTreeMap<usize, usize> = BTreeMap::new();
    for ins in insns {
        if let OpKind::ForIter(exit) = ins.kind {
            for_headers.insert(ins.offset, exit);
        }
        if let Some(target) = ins.jump_target
            && target <= ins.offset
        {
            loop_back_jumps.insert(ins.offset, target);
            labels.insert(target);
        }
    }

    // Identify structured `try` starts from 3.11+ exception table entries with `lasti == false`.
    let mut try_starts: BTreeMap<usize, usize> = BTreeMap::new();
    for entry in &co.exception_table {
        if !entry.lasti {
            try_starts
                .entry(entry.start)
                .and_modify(|prev_target| *prev_target = (*prev_target).min(entry.target))
                .or_insert(entry.target);
        }
    }

    // Offset -> index map to inspect lookahead instructions cleanly.
    let mut off_to_idx: BTreeMap<usize, usize> = BTreeMap::new();
    for (idx, ins) in insns.iter().enumerate() {
        off_to_idx.insert(ins.offset, idx);
    }

    let mut stack: Vec<PyExpr> = Vec::new();
    let mut saved_stacks: BTreeMap<usize, Vec<PyExpr>> = BTreeMap::new();
    let mut short_circuit_joins: BTreeMap<usize, (&'static str, PyExpr)> = BTreeMap::new();
    let mut ternary_joins: BTreeMap<usize, (String, PyExpr)> = BTreeMap::new();
    let mut indent: usize = if co.name == "<module>" { 0 } else { 1 };
    let base_indent = indent;
    let mut block_stack: Vec<BlockFrame> = Vec::new();
    let mut active_exc_target: Option<usize> = None;
    let mut partial_ops = 0usize;
    let mut skip_cleanup_until: Option<usize> = None;
    let mut pending_kwnames: Option<Vec<String>> = None;

    let mut idx = 0usize;
    while idx < insns.len() {
        if lines.len() >= MAX_PSEUDOCODE_LINES {
            diagnostics.push(format!(
                "pseudocode truncated at {MAX_PSEUDOCODE_LINES} lines"
            ));
            status = PycStatus::Partial;
            break;
        }

        let ins = &insns[idx];
        let off = ins.offset;

        // Close any structured `if`/`else`/`for`/`try`/`with` blocks ending at this offset.
        while let Some(top) = block_stack.last() {
            if off >= top.end_offset {
                block_stack.pop();
                indent = indent.saturating_sub(1).max(base_indent);
            } else {
                break;
            }
        }

        if let Some(end_off) = skip_cleanup_until {
            if off < end_off {
                idx += 1;
                continue;
            }
            skip_cleanup_until = None;
        }

        // Skip interpreter-generated internal exception unwind trampolines (`COPY 3; POP_EXCEPT; RERAISE`).
        if handler_starts.get(&off).is_none()
            && is_internal_reraise_trampoline(insns, idx, &co.exception_table)
        {
            idx += 1;
            continue;
        }

        // Skip CPython's automatic `except ... as var:` cleanup (`LOAD_CONST None; STORE_* var; DELETE_* var`).
        if let Some(skip) = except_var_cleanup_len(insns, idx, co) {
            idx += skip;
            continue;
        }

        if let Some((sc_op, sc_lhs)) = short_circuit_joins.remove(&off) {
            if let Some(sc_rhs) = stack.pop() {
                push_bounded(
                    &mut stack,
                    PyExpr::Binary {
                        op: sc_op,
                        lhs: Box::new(sc_lhs),
                        rhs: Box::new(sc_rhs),
                    },
                );
            } else {
                push_bounded(&mut stack, sc_lhs);
            }
        }
        if let Some((tern_cond, tern_then)) = ternary_joins.remove(&off) {
            if let Some(tern_else) = stack.pop() {
                push_bounded(
                    &mut stack,
                    PyExpr::Raw(format!(
                        "({} if {tern_cond} else {})",
                        tern_then.render(),
                        tern_else.render()
                    )),
                );
            } else {
                push_bounded(&mut stack, tern_then);
            }
        }

        if let Some(saved) = saved_stacks.remove(&off) {
            if stack.is_empty() || handler_starts.contains_key(&off) {
                stack = saved;
            }
        }

        // Open `try:` header if this offset begins an exception region.
        if try_starts.contains_key(&off) && !in_for_setup(&block_stack) {
            emit_line(&mut lines, indent, off, "", "try:");
            indent += 1;
            if let Some(&handler_target) = try_starts.get(&off) {
                block_stack.push(BlockFrame {
                    kind: BlockKind::Try,
                    end_offset: handler_target,
                });
                saved_stacks
                    .entry(handler_target)
                    .or_insert_with(|| vec![PyExpr::ExceptionObj(None)]);
            }
        }

        if let Some(entry) = handler_starts.get(&off) {
            // Re-sync stack to single active exception when entering an `except:` target.
            active_exc_target = Some(entry.target);
            if !stack.iter().any(|e| matches!(e, PyExpr::ExceptionObj(_))) {
                stack.clear();
                stack.push(PyExpr::ExceptionObj(None));
            }
        }

        let suppress_loc = for_headers.contains_key(&off)
            || for_headers.values().any(|&ex| ex == off)
            || handler_starts.contains_key(&off)
            || suppress_label(&block_stack, off);
        if labels.contains(&off) && !suppress_loc {
            if !lines
                .last()
                .is_some_and(|l| l.offset == off && l.text.trim_start().starts_with('#'))
            {
                emit_line(&mut lines, indent, off, "", &format!("# loc_0x{off:04x}:"));
            }
        }

        match ins.kind {
            OpKind::Nop
            | OpKind::Resume
            | OpKind::Cache
            | OpKind::SetupAnnotations
            | OpKind::LoadLocals => {}
            OpKind::PushNull => {
                push_bounded(&mut stack, PyExpr::Null);
            }
            OpKind::PopTop => {
                if let Some(val) = stack.pop() {
                    if matches!(val, PyExpr::Call(_)) {
                        emit_line(&mut lines, indent, off, &ins.bytes, &val.render());
                    }
                }
            }
            OpKind::DupTop => {
                if let Some(top) = stack.last().cloned() {
                    push_bounded(&mut stack, top);
                }
            }
            OpKind::DupTopTwo => {
                if stack.len() >= 2 {
                    let a = stack[stack.len() - 2].clone();
                    let b = stack[stack.len() - 1].clone();
                    push_bounded(&mut stack, a);
                    push_bounded(&mut stack, b);
                }
            }
            OpKind::RotTwo => {
                let len = stack.len();
                if len >= 2 {
                    stack.swap(len - 1, len - 2);
                }
            }
            OpKind::RotThree => {
                let len = stack.len();
                if len >= 3 {
                    let top = stack.pop().unwrap();
                    stack.insert(len - 3, top);
                }
            }
            OpKind::RotFour => {
                let len = stack.len();
                if len >= 4 {
                    let top = stack.pop().unwrap();
                    stack.insert(len - 4, top);
                }
            }
            OpKind::Copy(n) => {
                let depth = (n as usize).max(1);
                if stack.len() >= depth {
                    let v = stack[stack.len() - depth].clone();
                    push_bounded(&mut stack, v);
                } else {
                    push_bounded(&mut stack, PyExpr::Raw(format!("__stack_{depth}")));
                }
            }
            OpKind::Swap(n) => {
                let depth = (n as usize).max(1);
                let len = stack.len();
                if len >= depth {
                    stack.swap(len - 1, len - depth);
                }
            }
            OpKind::LoadConst(cidx) => {
                push_bounded(&mut stack, expr_for_const(co, child_indices, cidx));
            }
            OpKind::ReturnConst(cidx) => {
                let val = expr_for_const(co, child_indices, cidx);
                if co.name != "<module>" || val.render() != "None" {
                    emit_line(
                        &mut lines,
                        indent,
                        off,
                        &ins.bytes,
                        &format!("return {}", val.render()),
                    );
                }
                stack.clear();
            }
            OpKind::ReturnValue => {
                let val = pop_expr(&mut stack, &mut partial_ops, "RETURN_VALUE");
                if !(co.name == "<module>" && val.render() == "None") {
                    emit_line(
                        &mut lines,
                        indent,
                        off,
                        &ins.bytes,
                        &format!("return {}", val.render()),
                    );
                }
                stack.clear();
            }
            OpKind::ReturnGenerator => {
                // Python 3.11+ generator/async frame prologue; emit comment only if function has no other lines.
            }
            OpKind::YieldValue | OpKind::YieldFrom => {
                let val = pop_expr(&mut stack, &mut partial_ops, ins.opname);
                let text = if matches!(ins.kind, OpKind::YieldFrom) {
                    format!("yield from {}", val.render())
                } else {
                    format!("yield {}", val.render())
                };
                emit_line(&mut lines, indent, off, &ins.bytes, &text);
                push_bounded(&mut stack, PyExpr::Raw(format!("({text})")));
            }
            OpKind::LoadName(nidx) => {
                push_bounded(&mut stack, PyExpr::Name(name_at(co, nidx)));
            }
            OpKind::LoadFromDictOrGlobals(nidx) => {
                let _dict = stack.pop();
                push_bounded(&mut stack, PyExpr::Name(name_at(co, nidx)));
            }
            OpKind::LoadFromDictOrDeref(nidx) => {
                let _dict = stack.pop();
                push_bounded(&mut stack, PyExpr::Name(free_or_cell_name(co, nidx)));
            }
            OpKind::LoadGlobal { index, push_null } => {
                let name = PyExpr::Name(name_at(co, index));
                if push_null {
                    if version >= (3, 13) {
                        push_bounded(&mut stack, name);
                        push_bounded(&mut stack, PyExpr::Null);
                    } else {
                        push_bounded(&mut stack, PyExpr::Null);
                        push_bounded(&mut stack, name);
                    }
                } else {
                    push_bounded(&mut stack, name);
                }
            }
            OpKind::LoadFast(lidx) => {
                push_bounded(&mut stack, PyExpr::Name(local_name(co, lidx)));
            }
            OpKind::LoadFastPair { first, second } => {
                push_bounded(&mut stack, PyExpr::Name(local_name(co, first)));
                push_bounded(&mut stack, PyExpr::Name(local_name(co, second)));
            }
            OpKind::StoreFastLoadFast { store, load } => {
                let val = pop_expr(&mut stack, &mut partial_ops, "STORE_FAST_LOAD_FAST");
                let target = local_name(co, store);
                emit_assignment(&mut lines, indent, off, &ins.bytes, &target, &val);
                push_bounded(&mut stack, PyExpr::Name(local_name(co, load)));
            }
            OpKind::StoreFastPair { first, second } => {
                let b = pop_expr(&mut stack, &mut partial_ops, "STORE_FAST_STORE_FAST");
                let a = pop_expr(&mut stack, &mut partial_ops, "STORE_FAST_STORE_FAST");
                emit_assignment(
                    &mut lines,
                    indent,
                    off,
                    &ins.bytes,
                    &local_name(co, first),
                    &b,
                );
                emit_assignment(&mut lines, indent, off, "", &local_name(co, second), &a);
            }
            OpKind::LoadDeref(didx) => {
                push_bounded(&mut stack, PyExpr::Name(free_or_cell_name(co, didx)));
            }
            OpKind::MakeCell(_) | OpKind::CopyFreeVars(_) => {}
            OpKind::StoreName(nidx) => {
                let val = pop_expr(&mut stack, &mut partial_ops, ins.opname);
                let target = name_at(co, nidx);
                emit_store_statement(
                    &mut lines,
                    &mut indent,
                    &mut block_stack,
                    off,
                    &ins.bytes,
                    &target,
                    &val,
                    &mut skip_cleanup_until,
                    active_exc_target,
                    insns,
                    idx,
                );
            }
            OpKind::StoreFast(lidx) => {
                let val = pop_expr(&mut stack, &mut partial_ops, "STORE_FAST");
                let target = local_name(co, lidx);
                emit_store_statement(
                    &mut lines,
                    &mut indent,
                    &mut block_stack,
                    off,
                    &ins.bytes,
                    &target,
                    &val,
                    &mut skip_cleanup_until,
                    active_exc_target,
                    insns,
                    idx,
                );
            }
            OpKind::StoreDeref(didx) => {
                let val = pop_expr(&mut stack, &mut partial_ops, "STORE_DEREF");
                let target = free_or_cell_name(co, didx);
                emit_assignment(&mut lines, indent, off, &ins.bytes, &target, &val);
            }
            OpKind::DeleteName(nidx) => {
                emit_line(
                    &mut lines,
                    indent,
                    off,
                    &ins.bytes,
                    &format!("del {}", name_at(co, nidx)),
                );
            }
            OpKind::DeleteFast(lidx) => {
                emit_line(
                    &mut lines,
                    indent,
                    off,
                    &ins.bytes,
                    &format!("del {}", local_name(co, lidx)),
                );
            }
            OpKind::DeleteDeref(didx) => {
                emit_line(
                    &mut lines,
                    indent,
                    off,
                    &ins.bytes,
                    &format!("del {}", free_or_cell_name(co, didx)),
                );
            }
            OpKind::LoadAttr {
                index,
                self_or_null,
            } => {
                let base = pop_expr(&mut stack, &mut partial_ops, "LOAD_ATTR");
                let attr = name_at(co, index);
                let expr = PyExpr::Attr(Box::new(base), attr);
                if self_or_null {
                    if version >= (3, 13) {
                        push_bounded(&mut stack, expr);
                        push_bounded(&mut stack, PyExpr::BoundSelf);
                    } else {
                        push_bounded(&mut stack, PyExpr::BoundSelf);
                        push_bounded(&mut stack, expr);
                    }
                } else {
                    push_bounded(&mut stack, expr);
                }
            }
            OpKind::LoadMethod(index) => {
                let base = pop_expr(&mut stack, &mut partial_ops, "LOAD_METHOD");
                let expr = PyExpr::Attr(Box::new(base), name_at(co, index));
                push_bounded(&mut stack, PyExpr::BoundSelf);
                push_bounded(&mut stack, expr);
            }
            OpKind::LoadSuperAttr { index, push_null } => {
                let self_obj = pop_expr(&mut stack, &mut partial_ops, "LOAD_SUPER_ATTR");
                let cls = pop_expr(&mut stack, &mut partial_ops, "LOAD_SUPER_ATTR");
                let global_super = pop_expr(&mut stack, &mut partial_ops, "LOAD_SUPER_ATTR");
                let _ = (cls, self_obj, global_super);
                let attr = name_at(co, index);
                let expr = PyExpr::Attr(Box::new(PyExpr::Raw("super()".to_owned())), attr);
                if push_null {
                    if version >= (3, 13) {
                        push_bounded(&mut stack, expr);
                        push_bounded(&mut stack, PyExpr::BoundSelf);
                    } else {
                        push_bounded(&mut stack, PyExpr::BoundSelf);
                        push_bounded(&mut stack, expr);
                    }
                } else {
                    push_bounded(&mut stack, expr);
                }
            }
            OpKind::StoreAttr(nidx) => {
                let base = pop_expr(&mut stack, &mut partial_ops, "STORE_ATTR");
                let val = pop_expr(&mut stack, &mut partial_ops, "STORE_ATTR");
                let lhs = format!("{}.{}", base.render_atom(), name_at(co, nidx));
                emit_assignment(&mut lines, indent, off, &ins.bytes, &lhs, &val);
            }
            OpKind::DeleteAttr(nidx) => {
                let base = pop_expr(&mut stack, &mut partial_ops, "DELETE_ATTR");
                emit_line(
                    &mut lines,
                    indent,
                    off,
                    &ins.bytes,
                    &format!("del {}.{}", base.render_atom(), name_at(co, nidx)),
                );
            }
            OpKind::LoadBuildClass => {
                push_bounded(&mut stack, PyExpr::BuildClassFn);
            }
            OpKind::LoadAssertionError => {
                push_bounded(&mut stack, PyExpr::Name("AssertionError".to_owned()));
            }
            OpKind::BinarySubscr => {
                let sub = pop_expr(&mut stack, &mut partial_ops, "BINARY_SUBSCR");
                let container = pop_expr(&mut stack, &mut partial_ops, "BINARY_SUBSCR");
                push_bounded(
                    &mut stack,
                    PyExpr::Subscr(Box::new(container), Box::new(sub)),
                );
            }
            OpKind::StoreSubscr => {
                let sub = pop_expr(&mut stack, &mut partial_ops, "STORE_SUBSCR");
                let container = pop_expr(&mut stack, &mut partial_ops, "STORE_SUBSCR");
                let val = pop_expr(&mut stack, &mut partial_ops, "STORE_SUBSCR");
                let lhs = format!("{}[{}]", container.render_atom(), sub.render());
                emit_assignment(&mut lines, indent, off, &ins.bytes, &lhs, &val);
            }
            OpKind::DeleteSubscr => {
                let sub = pop_expr(&mut stack, &mut partial_ops, "DELETE_SUBSCR");
                let container = pop_expr(&mut stack, &mut partial_ops, "DELETE_SUBSCR");
                emit_line(
                    &mut lines,
                    indent,
                    off,
                    &ins.bytes,
                    &format!("del {}[{}]", container.render_atom(), sub.render()),
                );
            }
            OpKind::BinarySlice => {
                let stop = pop_expr(&mut stack, &mut partial_ops, "BINARY_SLICE");
                let start = pop_expr(&mut stack, &mut partial_ops, "BINARY_SLICE");
                let container = pop_expr(&mut stack, &mut partial_ops, "BINARY_SLICE");
                let slice = format_slice(Some(start), Some(stop), None);
                push_bounded(
                    &mut stack,
                    PyExpr::Subscr(Box::new(container), Box::new(PyExpr::Raw(slice))),
                );
            }
            OpKind::StoreSlice => {
                let stop = pop_expr(&mut stack, &mut partial_ops, "STORE_SLICE");
                let start = pop_expr(&mut stack, &mut partial_ops, "STORE_SLICE");
                let container = pop_expr(&mut stack, &mut partial_ops, "STORE_SLICE");
                let val = pop_expr(&mut stack, &mut partial_ops, "STORE_SLICE");
                let slice = format_slice(Some(start), Some(stop), None);
                emit_assignment(
                    &mut lines,
                    indent,
                    off,
                    &ins.bytes,
                    &format!("{}[{slice}]", container.render_atom()),
                    &val,
                );
            }
            OpKind::BuildSlice(argc) => {
                let step = if argc >= 3 {
                    Some(pop_expr(&mut stack, &mut partial_ops, "BUILD_SLICE"))
                } else {
                    None
                };
                let stop = pop_expr(&mut stack, &mut partial_ops, "BUILD_SLICE");
                let start = pop_expr(&mut stack, &mut partial_ops, "BUILD_SLICE");
                push_bounded(
                    &mut stack,
                    PyExpr::Raw(format_slice(Some(start), Some(stop), step)),
                );
            }
            OpKind::Unary(uop) => {
                let operand = pop_expr(&mut stack, &mut partial_ops, ins.opname);
                let sym = match uop {
                    UnaryOp::Positive => "+",
                    UnaryOp::Negative => "-",
                    UnaryOp::Not => "not",
                    UnaryOp::Invert => "~",
                };
                push_bounded(
                    &mut stack,
                    PyExpr::Unary {
                        op: sym,
                        operand: Box::new(operand),
                    },
                );
            }
            OpKind::BinaryOp(op) => {
                let rhs = pop_expr(&mut stack, &mut partial_ops, "BINARY_OP");
                let lhs = pop_expr(&mut stack, &mut partial_ops, "BINARY_OP");
                let sym = binary_op_symbol(op);
                push_bounded(
                    &mut stack,
                    PyExpr::Binary {
                        op: sym,
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                    },
                );
            }
            OpKind::ClassicBinary(sym) => {
                let rhs = pop_expr(&mut stack, &mut partial_ops, ins.opname);
                let lhs = pop_expr(&mut stack, &mut partial_ops, ins.opname);
                push_bounded(
                    &mut stack,
                    PyExpr::Binary {
                        op: sym,
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                    },
                );
            }
            OpKind::Compare(cmp) => {
                let rhs = pop_expr(&mut stack, &mut partial_ops, "COMPARE_OP");
                let lhs = pop_expr(&mut stack, &mut partial_ops, "COMPARE_OP");
                push_bounded(
                    &mut stack,
                    PyExpr::Binary {
                        op: cmp.symbol(),
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                    },
                );
            }
            OpKind::IsOp(neg) => {
                let rhs = pop_expr(&mut stack, &mut partial_ops, "IS_OP");
                let lhs = pop_expr(&mut stack, &mut partial_ops, "IS_OP");
                push_bounded(
                    &mut stack,
                    PyExpr::Binary {
                        op: if neg { "is not" } else { "is" },
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                    },
                );
            }
            OpKind::ContainsOp(neg) => {
                let rhs = pop_expr(&mut stack, &mut partial_ops, "CONTAINS_OP");
                let lhs = pop_expr(&mut stack, &mut partial_ops, "CONTAINS_OP");
                push_bounded(
                    &mut stack,
                    PyExpr::Binary {
                        op: if neg { "not in" } else { "in" },
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                    },
                );
            }
            OpKind::ToBool | OpKind::GetAwaitable | OpKind::GetYieldFromIter | OpKind::GetLen => {
                match ins.kind {
                    OpKind::GetAwaitable => {
                        let inner = pop_expr(&mut stack, &mut partial_ops, "GET_AWAITABLE");
                        push_bounded(
                            &mut stack,
                            PyExpr::Raw(format!("await {}", inner.render_atom())),
                        );
                    }
                    OpKind::GetLen => {
                        let inner = stack
                            .last()
                            .cloned()
                            .unwrap_or_else(|| PyExpr::Raw("_".to_owned()));
                        push_bounded(&mut stack, PyExpr::Call(format!("len({})", inner.render())));
                    }
                    _ => {}
                }
            }
            OpKind::GetIter | OpKind::GetAiter => {}
            OpKind::GetAnext => {
                let aiter = stack
                    .last()
                    .cloned()
                    .unwrap_or_else(|| PyExpr::Raw("_".to_owned()));
                push_bounded(
                    &mut stack,
                    PyExpr::Call(format!("await anext({})", aiter.render())),
                );
            }
            OpKind::BuildTuple(n) => {
                let items = pop_n(&mut stack, n as usize, &mut partial_ops, "BUILD_TUPLE");
                let rendered = if items.is_empty() {
                    "()".to_owned()
                } else if items.len() == 1 {
                    format!("({},)", items[0].render())
                } else {
                    format!(
                        "({})",
                        items
                            .iter()
                            .map(PyExpr::render)
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                };
                push_bounded(&mut stack, PyExpr::Raw(rendered));
            }
            OpKind::BuildList(n) => {
                let items = pop_n(&mut stack, n as usize, &mut partial_ops, "BUILD_LIST");
                let rendered = format!(
                    "[{}]",
                    items
                        .iter()
                        .map(PyExpr::render)
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                push_bounded(&mut stack, PyExpr::Raw(rendered));
            }
            OpKind::BuildSet(n) => {
                let items = pop_n(&mut stack, n as usize, &mut partial_ops, "BUILD_SET");
                let rendered = if items.is_empty() {
                    "set()".to_owned()
                } else {
                    format!(
                        "{{{}}}",
                        items
                            .iter()
                            .map(PyExpr::render)
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                };
                push_bounded(&mut stack, PyExpr::Raw(rendered));
            }
            OpKind::BuildMap(n) => {
                let count = (n as usize).min(128);
                let items = pop_n(&mut stack, count * 2, &mut partial_ops, "BUILD_MAP");
                let mut pairs = Vec::with_capacity(count);
                for pair in items.chunks_exact(2) {
                    pairs.push(format!("{}: {}", pair[0].render(), pair[1].render()));
                }
                push_bounded(&mut stack, PyExpr::Raw(format!("{{{}}}", pairs.join(", "))));
            }
            OpKind::BuildConstKeyMap(n) => {
                let keys_expr = pop_expr(&mut stack, &mut partial_ops, "BUILD_CONST_KEY_MAP");
                let vals = pop_n(
                    &mut stack,
                    n as usize,
                    &mut partial_ops,
                    "BUILD_CONST_KEY_MAP",
                );
                let key_text = keys_expr.render();
                let raw_keys = parse_tuple_keys(&key_text);
                let mut pairs = Vec::with_capacity(vals.len());
                for (i, v) in vals.into_iter().enumerate() {
                    let k = raw_keys
                        .get(i)
                        .cloned()
                        .unwrap_or_else(|| format!("key_{i}"));
                    pairs.push(format!("{k}: {}", v.render()));
                }
                push_bounded(&mut stack, PyExpr::Raw(format!("{{{}}}", pairs.join(", "))));
            }
            OpKind::BuildString(n) => {
                let parts = pop_n(&mut stack, n as usize, &mut partial_ops, "BUILD_STRING");
                let mut out = String::from("f'");
                for p in parts {
                    match &p {
                        PyExpr::FormatPart { .. } => out.push_str(&p.render()),
                        PyExpr::Literal(lit) if lit.starts_with('\'') && lit.ends_with('\'') => {
                            out.push_str(
                                &lit[1..lit.len() - 1].replace('{', "{{").replace('}', "}}"),
                            );
                        }
                        _ => {
                            out.push('{');
                            out.push_str(&p.render());
                            out.push('}');
                        }
                    }
                }
                out.push('\'');
                push_bounded(&mut stack, PyExpr::Raw(out));
            }
            OpKind::ConvertValue(conv) => {
                let expr = pop_expr(&mut stack, &mut partial_ops, "CONVERT_VALUE");
                let ch = match conv {
                    1 => Some('s'),
                    2 => Some('r'),
                    3 => Some('a'),
                    _ => None,
                };
                push_bounded(
                    &mut stack,
                    PyExpr::FormatPart {
                        expr: Box::new(expr),
                        conv: ch,
                        spec: None,
                    },
                );
            }
            OpKind::FormatSimple => {
                let expr = pop_expr(&mut stack, &mut partial_ops, "FORMAT_SIMPLE");
                push_bounded(
                    &mut stack,
                    PyExpr::FormatPart {
                        expr: Box::new(expr),
                        conv: None,
                        spec: None,
                    },
                );
            }
            OpKind::FormatWithSpec => {
                let spec = pop_expr(&mut stack, &mut partial_ops, "FORMAT_WITH_SPEC");
                let expr = pop_expr(&mut stack, &mut partial_ops, "FORMAT_WITH_SPEC");
                let (inner, conv) = match expr {
                    PyExpr::FormatPart { expr, conv, .. } => (*expr, conv),
                    other => (other, None),
                };
                push_bounded(
                    &mut stack,
                    PyExpr::FormatPart {
                        expr: Box::new(inner),
                        conv,
                        spec: Some(Box::new(spec)),
                    },
                );
            }
            OpKind::FormatValue(flags) => {
                let spec = if (flags & 0x04) != 0 {
                    Some(Box::new(pop_expr(
                        &mut stack,
                        &mut partial_ops,
                        "FORMAT_VALUE",
                    )))
                } else {
                    None
                };
                let expr = pop_expr(&mut stack, &mut partial_ops, "FORMAT_VALUE");
                let conv = match flags & 0x03 {
                    1 => Some('s'),
                    2 => Some('r'),
                    3 => Some('a'),
                    _ => None,
                };
                push_bounded(
                    &mut stack,
                    PyExpr::FormatPart {
                        expr: Box::new(expr),
                        conv,
                        spec,
                    },
                );
            }
            OpKind::ListAppend(_) => {
                let item = pop_expr(&mut stack, &mut partial_ops, "LIST_APPEND");
                let list_name = stack
                    .last()
                    .map(PyExpr::render)
                    .unwrap_or_else(|| "_list".to_owned());
                emit_line(
                    &mut lines,
                    indent,
                    off,
                    &ins.bytes,
                    &format!("{list_name}.append({})", item.render()),
                );
            }
            OpKind::ListExtend(_) => {
                let seq = pop_expr(&mut stack, &mut partial_ops, "LIST_EXTEND");
                if let Some(last) = stack.pop() {
                    let lr = last.render();
                    let sr = seq.render();
                    if lr == "[]" && sr.starts_with('(') && sr.ends_with(')') {
                        let inner = sr[1..sr.len() - 1].trim_end_matches(',');
                        push_bounded(&mut stack, PyExpr::Raw(format!("[{inner}]")));
                    } else if lr == "[]" {
                        push_bounded(&mut stack, PyExpr::Raw(format!("list({sr})")));
                    } else {
                        push_bounded(&mut stack, PyExpr::Raw(format!("{lr} + list({sr})")));
                    }
                }
            }
            OpKind::SetAdd(_) => {
                let item = pop_expr(&mut stack, &mut partial_ops, "SET_ADD");
                let set_name = stack
                    .last()
                    .map(PyExpr::render)
                    .unwrap_or_else(|| "_set".to_owned());
                emit_line(
                    &mut lines,
                    indent,
                    off,
                    &ins.bytes,
                    &format!("{set_name}.add({})", item.render()),
                );
            }
            OpKind::SetUpdate(_) => {
                let seq = pop_expr(&mut stack, &mut partial_ops, "SET_UPDATE");
                if let Some(last) = stack.pop() {
                    push_bounded(
                        &mut stack,
                        PyExpr::Raw(format!("{{*{}, *{}}}", last.render(), seq.render())),
                    );
                }
            }
            OpKind::MapAdd(_) => {
                let val = pop_expr(&mut stack, &mut partial_ops, "MAP_ADD");
                let key = pop_expr(&mut stack, &mut partial_ops, "MAP_ADD");
                let dict_name = stack
                    .last()
                    .map(PyExpr::render)
                    .unwrap_or_else(|| "_dict".to_owned());
                emit_line(
                    &mut lines,
                    indent,
                    off,
                    &ins.bytes,
                    &format!("{dict_name}[{}] = {}", key.render(), val.render()),
                );
            }
            OpKind::DictUpdate(_) | OpKind::DictMerge(_) => {
                let extra = pop_expr(&mut stack, &mut partial_ops, ins.opname);
                if let Some(last) = stack.pop() {
                    let lhs = last.render();
                    let rhs = extra.render();
                    if lhs == "{}" {
                        push_bounded(&mut stack, PyExpr::Raw(format!("dict({rhs})")));
                    } else {
                        push_bounded(&mut stack, PyExpr::Raw(format!("{{**{lhs}, **{rhs}}}")));
                    }
                }
            }
            OpKind::UnpackSequence(n) => {
                let rhs = pop_expr(&mut stack, &mut partial_ops, "UNPACK_SEQUENCE");
                let count = (n as usize).clamp(1, 32);
                let targets = collect_unpack_targets(insns, idx + 1, count, co);
                if let Some((names, consumed_ins)) = targets {
                    emit_line(
                        &mut lines,
                        indent,
                        off,
                        &ins.bytes,
                        &format!("{} = {}", names.join(", "), rhs.render()),
                    );
                    idx += consumed_ins;
                } else {
                    for i in (0..count).rev() {
                        push_bounded(
                            &mut stack,
                            PyExpr::Subscr(
                                Box::new(rhs.clone()),
                                Box::new(PyExpr::Literal(i.to_string())),
                            ),
                        );
                    }
                }
            }
            OpKind::UnpackEx(arg) => {
                let before = (arg & 0xff) as usize;
                let after = ((arg >> 8) & 0xff) as usize;
                let total = before + 1 + after;
                let rhs = pop_expr(&mut stack, &mut partial_ops, "UNPACK_EX");
                let mut vars = Vec::with_capacity(total);
                for i in 0..total {
                    if i == before {
                        vars.push(format!("*{}_star_{i}", rhs.render_atom()));
                    } else {
                        vars.push(format!("{}[{i}]", rhs.render_atom()));
                    }
                }
                for v in vars.into_iter().rev() {
                    push_bounded(&mut stack, PyExpr::Raw(v));
                }
            }
            OpKind::ImportName(nidx) => {
                let fromlist = pop_expr(&mut stack, &mut partial_ops, "IMPORT_NAME");
                let level = pop_expr(&mut stack, &mut partial_ops, "IMPORT_NAME");
                let mod_name = name_at(co, nidx);
                let _ = level;
                // Check if immediately followed by `STORE_NAME` (simple `import x`) or `IMPORT_FROM` (`from x import ...`).
                let from_text = fromlist.render();
                if from_text != "None" && !from_text.is_empty() {
                    push_bounded(
                        &mut stack,
                        PyExpr::Raw(format!(
                            "__import__({}, fromlist={from_text})",
                            format_python_string(&mod_name)
                        )),
                    );
                } else {
                    push_bounded(
                        &mut stack,
                        PyExpr::Raw(format!("__import__({})", format_python_string(&mod_name))),
                    );
                }
            }
            OpKind::ImportFrom(nidx) => {
                let sym = name_at(co, nidx);
                let base_mod = stack
                    .last()
                    .map(|e| extract_import_module(&e.render()))
                    .unwrap_or_else(|| "module".to_owned());
                push_bounded(&mut stack, PyExpr::Raw(format!("{base_mod}.{sym}")));
            }
            OpKind::ImportStar => {
                let module = pop_expr(&mut stack, &mut partial_ops, "IMPORT_STAR");
                let mod_name = extract_import_module(&module.render());
                emit_line(
                    &mut lines,
                    indent,
                    off,
                    &ins.bytes,
                    &format!("from {mod_name} import *"),
                );
            }
            OpKind::MakeFunction { has_qualname, arg } => {
                let _qn = if has_qualname {
                    Some(pop_expr(&mut stack, &mut partial_ops, "MAKE_FUNCTION"))
                } else {
                    None
                };
                let code_expr = pop_expr(&mut stack, &mut partial_ops, "MAKE_FUNCTION");
                let (qualname, code_index) = match &code_expr {
                    PyExpr::FuncObj {
                        qualname,
                        code_index,
                        ..
                    } => (qualname.clone(), *code_index),
                    other => (other.render(), None),
                };
                let _closure = ((arg & 0x08) != 0).then(|| stack.pop());
                let annotations = ((arg & 0x04) != 0)
                    .then(|| Box::new(pop_expr(&mut stack, &mut partial_ops, "MAKE_FUNCTION")));
                let kwdefaults = ((arg & 0x02) != 0)
                    .then(|| Box::new(pop_expr(&mut stack, &mut partial_ops, "MAKE_FUNCTION")));
                let defaults = ((arg & 0x01) != 0)
                    .then(|| Box::new(pop_expr(&mut stack, &mut partial_ops, "MAKE_FUNCTION")));
                push_bounded(
                    &mut stack,
                    PyExpr::FuncObj {
                        qualname,
                        code_index,
                        defaults,
                        kwdefaults,
                        annotations,
                    },
                );
            }
            OpKind::SetFunctionAttribute(flags) => {
                let func = pop_expr(&mut stack, &mut partial_ops, "SET_FUNCTION_ATTRIBUTE");
                let attr_val = pop_expr(&mut stack, &mut partial_ops, "SET_FUNCTION_ATTRIBUTE");
                if let PyExpr::FuncObj {
                    qualname,
                    code_index,
                    mut defaults,
                    mut kwdefaults,
                    mut annotations,
                } = func
                {
                    if (flags & 0x01) != 0 {
                        defaults = Some(Box::new(attr_val));
                    } else if (flags & 0x02) != 0 {
                        kwdefaults = Some(Box::new(attr_val));
                    } else if (flags & 0x04) != 0 {
                        annotations = Some(Box::new(attr_val));
                    }
                    push_bounded(
                        &mut stack,
                        PyExpr::FuncObj {
                            qualname,
                            code_index,
                            defaults,
                            kwdefaults,
                            annotations,
                        },
                    );
                } else {
                    push_bounded(&mut stack, func);
                }
            }
            OpKind::Precall(_) => {}
            OpKind::KwNames(cidx) => {
                let kw = expr_for_const(co, child_indices, cidx);
                pending_kwnames = Some(parse_tuple_keys(&kw.render()));
            }
            OpKind::Call(argc) | OpKind::CallMethod(argc) => {
                let kwnames = pending_kwnames.take().unwrap_or_default();
                let args = pop_n(&mut stack, argc as usize, &mut partial_ops, ins.opname);
                let callee = pop_callable(&mut stack, &mut partial_ops, ins.opname);
                let call = render_call(&callee, &args, &kwnames);
                push_bounded(&mut stack, call);
            }
            OpKind::CallKw(argc) => {
                let kw_tuple = pop_expr(&mut stack, &mut partial_ops, "CALL_KW");
                let kw_list = parse_tuple_keys(&kw_tuple.render());
                let args = pop_n(&mut stack, argc as usize, &mut partial_ops, "CALL_KW");
                let callee = pop_callable(&mut stack, &mut partial_ops, "CALL_KW");
                let call = render_call(&callee, &args, &kw_list);
                push_bounded(&mut stack, call);
            }
            OpKind::CallFunctionEx(flags) => {
                let kwargs = ((flags & 0x01) != 0)
                    .then(|| pop_expr(&mut stack, &mut partial_ops, "CALL_FUNCTION_EX"));
                let posargs = pop_expr(&mut stack, &mut partial_ops, "CALL_FUNCTION_EX");
                let callee = pop_callable(&mut stack, &mut partial_ops, "CALL_FUNCTION_EX");
                let mut parts = vec![format!("*{}", posargs.render())];
                if let Some(kw) = kwargs {
                    parts.push(format!("**{}", kw.render()));
                }
                push_bounded(
                    &mut stack,
                    PyExpr::Call(format!("{}({})", callee.render_atom(), parts.join(", "))),
                );
            }
            OpKind::CallIntrinsic1(id) => {
                let arg = pop_expr(&mut stack, &mut partial_ops, "CALL_INTRINSIC_1");
                let text = match id {
                    1 => {
                        emit_line(
                            &mut lines,
                            indent,
                            off,
                            &ins.bytes,
                            &format!("print({})", arg.render()),
                        );
                        "None".to_owned()
                    }
                    5 => format!("+{}", arg.render_atom()),
                    6 => format!("tuple({})", arg.render()),
                    _ => format!("__intrinsic_1({id}, {})", arg.render()),
                };
                push_bounded(&mut stack, PyExpr::Raw(text));
            }
            OpKind::CallIntrinsic2(id) => {
                let a = pop_expr(&mut stack, &mut partial_ops, "CALL_INTRINSIC_2");
                let b = pop_expr(&mut stack, &mut partial_ops, "CALL_INTRINSIC_2");
                push_bounded(
                    &mut stack,
                    PyExpr::Raw(format!(
                        "__intrinsic_2({id}, {}, {})",
                        b.render(),
                        a.render()
                    )),
                );
            }
            OpKind::ForIter(end_off) => {
                let iter_expr = stack
                    .pop()
                    .unwrap_or_else(|| PyExpr::Raw("_iter".to_owned()));
                // Look ahead for target variable store (`STORE_FAST`/`STORE_NAME`/`STORE_DEREF`).
                let (target, extra_skip) = lookahead_for_target(insns, idx + 1, co);
                emit_line(
                    &mut lines,
                    indent,
                    off,
                    &ins.bytes,
                    &format!("for {target} in {}:", iter_expr.render()),
                );
                indent += 1;
                block_stack.push(BlockFrame {
                    kind: BlockKind::For { header: off },
                    end_offset: end_off,
                });
                saved_stacks.insert(end_off, stack.clone());
                idx += extra_skip;
            }
            OpKind::EndFor | OpKind::EndSend => {
                if !stack.is_empty() {
                    stack.pop();
                }
            }
            OpKind::PopJumpIfFalse(target)
            | OpKind::PopJumpIfNone(target)
            | OpKind::PopJumpIfTrue(target)
            | OpKind::PopJumpIfNotNone(target) => {
                let cond = pop_expr(&mut stack, &mut partial_ops, ins.opname);
                let cond_str = match ins.kind {
                    OpKind::PopJumpIfFalse(_) => cond.render(),
                    OpKind::PopJumpIfTrue(_) => format!("not ({})", cond.render()),
                    OpKind::PopJumpIfNone(_) => format!("{} is not None", cond.render_paren()),
                    OpKind::PopJumpIfNotNone(_) => format!("{} is None", cond.render_paren()),
                    _ => unreachable!(),
                };
                if target <= off {
                    emit_line(
                        &mut lines,
                        indent,
                        off,
                        &ins.bytes,
                        &format!("if {cond_str}: continue  # back to 0x{target:04x}"),
                    );
                } else {
                    let line_idx = lines.len();
                    emit_line(
                        &mut lines,
                        indent,
                        off,
                        &ins.bytes,
                        &format!("if {cond_str}:"),
                    );
                    saved_stacks.entry(target).or_insert_with(|| stack.clone());
                    indent += 1;
                    block_stack.push(BlockFrame {
                        kind: BlockKind::If {
                            cond: cond_str,
                            header_line_idx: line_idx,
                            entry_stack_len: stack.len(),
                        },
                        end_offset: target,
                    });
                }
            }
            OpKind::JumpIfFalseOrPop(target) | OpKind::JumpIfTrueOrPop(target) => {
                let lhs = pop_expr(&mut stack, &mut partial_ops, ins.opname);
                let op = if matches!(ins.kind, OpKind::JumpIfFalseOrPop(_)) {
                    "and"
                } else {
                    "or"
                };
                if target > off {
                    short_circuit_joins.insert(target, (op, lhs));
                } else {
                    push_bounded(&mut stack, lhs);
                }
            }
            OpKind::JumpIfNotExcMatch(target) => {
                let exc_type = pop_expr(&mut stack, &mut partial_ops, "JUMP_IF_NOT_EXC_MATCH");
                let _ = pop_expr(&mut stack, &mut partial_ops, "JUMP_IF_NOT_EXC_MATCH");
                if indent > base_indent
                    && block_stack.last().is_some_and(|b| b.kind == BlockKind::Try)
                {
                    block_stack.pop();
                    indent -= 1;
                }
                emit_line(
                    &mut lines,
                    indent,
                    off,
                    &ins.bytes,
                    &format!("except {}:", exc_type.render()),
                );
                indent += 1;
                block_stack.push(BlockFrame {
                    kind: BlockKind::Except,
                    end_offset: target,
                });
            }
            OpKind::Jump(target) => {
                if target <= off {
                    // Loop back edge (for-loop continuation or while-loop back jump).
                    let for_exit = block_stack.iter().find_map(|b| match b.kind {
                        BlockKind::For { header } if header == target => Some(b.end_offset),
                        _ => None,
                    });
                    if let Some(exit_off) = for_exit {
                        let in_branch = block_stack
                            .iter()
                            .any(|b| matches!(b.kind, BlockKind::If { .. } | BlockKind::Else));
                        if in_branch && ins.end_offset < exit_off {
                            emit_line(&mut lines, indent, off, &ins.bytes, "continue");
                        }
                    } else {
                        emit_line(
                            &mut lines,
                            indent,
                            off,
                            &ins.bytes,
                            &format!("# loop -> 0x{target:04x}"),
                        );
                    }
                } else if target > off {
                    // Check if closing an `if` right into an `else:` at the next instruction!
                    if let Some(top) = block_stack.last().cloned()
                        && let BlockKind::If {
                            ref cond,
                            header_line_idx,
                            entry_stack_len,
                        } = top.kind
                        && ins.end_offset == top.end_offset
                        && target > ins.end_offset
                    {
                        block_stack.pop();
                        indent = indent.saturating_sub(1).max(base_indent);
                        // Detect pure ternary expression `(then_val if cond else else_val)`:
                        // nothing emitted inside `if` and exactly 1 value pushed onto stack!
                        if lines.len() == header_line_idx + 1
                            && stack.len() == entry_stack_len + 1
                            && let Some(then_val) = stack.pop()
                        {
                            lines.pop();
                            ternary_joins.insert(target, (cond.clone(), then_val));
                            saved_stacks.remove(&top.end_offset);
                        } else {
                            emit_line(&mut lines, indent, off, &ins.bytes, "else:");
                            indent += 1;
                            block_stack.push(BlockFrame {
                                kind: BlockKind::Else,
                                end_offset: target,
                            });
                            saved_stacks.entry(target).or_insert_with(|| stack.clone());
                        }
                    } else if active_exc_target.is_some()
                        && off + 4 < target
                        && matches!(insns.get(idx + 1).map(|n| n.kind), Some(OpKind::Nop))
                    {
                        emit_line(
                            &mut lines,
                            indent,
                            off,
                            &ins.bytes,
                            &format!("# leave except -> 0x{target:04x}"),
                        );
                    } else {
                        emit_line(
                            &mut lines,
                            indent,
                            off,
                            &ins.bytes,
                            &format!("# goto 0x{target:04x}"),
                        );
                        saved_stacks.entry(target).or_insert_with(|| stack.clone());
                    }
                }
            }
            OpKind::RaiseVarargs(argc) => {
                let text = match argc {
                    0 => "raise".to_owned(),
                    1 => {
                        let exc = pop_expr(&mut stack, &mut partial_ops, "RAISE_VARARGS");
                        format!("raise {}", exc.render())
                    }
                    _ => {
                        let cause = pop_expr(&mut stack, &mut partial_ops, "RAISE_VARARGS");
                        let exc = pop_expr(&mut stack, &mut partial_ops, "RAISE_VARARGS");
                        format!("raise {} from {}", exc.render(), cause.render())
                    }
                };
                emit_line(&mut lines, indent, off, &ins.bytes, &text);
            }
            OpKind::Reraise(_) => {
                let _ = stack.pop();
                // Omit noisy compiler-emitted cleanup RERAISE lines when already empty or inside generated cleanup.
            }
            OpKind::PushExcInfo => {
                let exc = stack.pop().unwrap_or_else(|| PyExpr::ExceptionObj(None));
                push_bounded(&mut stack, exc.clone());
                push_bounded(&mut stack, exc);
            }
            OpKind::CheckExcMatch | OpKind::CheckEgMatch => {
                let exc_cls = pop_expr(&mut stack, &mut partial_ops, ins.opname);
                let _active = stack.last().cloned();
                // Look ahead: POP_JUMP_IF_FALSE -> except block!
                if let Some(next) = insns.get(idx + 1)
                    && let OpKind::PopJumpIfFalse(end_exc) = next.kind
                {
                    if indent > base_indent
                        && block_stack
                            .last()
                            .is_some_and(|b| matches!(b.kind, BlockKind::Try | BlockKind::Except))
                    {
                        block_stack.pop();
                        indent = indent.saturating_sub(1).max(base_indent);
                    }
                    let (as_name, consumed) = lookahead_except_var(insns, idx + 2, co);
                    let hdr = match as_name {
                        Some(var) => format!("except {} as {var}:", exc_cls.render()),
                        None => format!("except {}:", exc_cls.render()),
                    };
                    emit_line(&mut lines, indent, off, &ins.bytes, &hdr);
                    indent += 1;
                    block_stack.push(BlockFrame {
                        kind: BlockKind::Except,
                        end_offset: end_exc,
                    });
                    // Clear exc from stack cleanly before entering body.
                    stack.clear();
                    idx += 1 + consumed;
                    idx += 1;
                    continue;
                }
                push_bounded(
                    &mut stack,
                    PyExpr::Raw(format!("isinstance(_exc, {})", exc_cls.render())),
                );
            }
            OpKind::PopExcept | OpKind::PopBlock => {}
            OpKind::SetupFinally(target) => {
                emit_line(&mut lines, indent, off, &ins.bytes, "try:");
                indent += 1;
                block_stack.push(BlockFrame {
                    kind: BlockKind::Try,
                    end_offset: target,
                });
            }
            OpKind::SetupWith(target) => {
                let ctx = pop_expr(&mut stack, &mut partial_ops, "SETUP_WITH");
                let (var, consumed) = lookahead_except_var(insns, idx + 1, co);
                let line = match var {
                    Some(v) => format!("with {} as {v}:", ctx.render()),
                    None => format!("with {}:", ctx.render()),
                };
                emit_line(&mut lines, indent, off, &ins.bytes, &line);
                indent += 1;
                block_stack.push(BlockFrame {
                    kind: BlockKind::With,
                    end_offset: target,
                });
                idx += consumed;
            }
            OpKind::BeforeWith => {
                let ctx = pop_expr(&mut stack, &mut partial_ops, "BEFORE_WITH");
                push_bounded(&mut stack, PyExpr::Raw("__with_exit__".to_owned()));
                push_bounded(&mut stack, PyExpr::WithCtx(Box::new(ctx)));
            }
            OpKind::WithExceptStart => {
                // Skip compiler-generated `__exit__(exc_type, exc_val, exc_tb)` tail inside `with` cleanup.
                let _ = stack.pop();
                push_bounded(&mut stack, PyExpr::Raw("__with_suppressed".to_owned()));
            }
            OpKind::Send(target) => {
                let sent = pop_expr(&mut stack, &mut partial_ops, "SEND");
                push_bounded(&mut stack, sent);
                saved_stacks.entry(target).or_insert_with(|| stack.clone());
            }
            OpKind::MatchMapping
            | OpKind::MatchSequence
            | OpKind::MatchKeys
            | OpKind::MatchClass(_) => {
                emit_line(
                    &mut lines,
                    indent,
                    off,
                    &ins.bytes,
                    &format!("# match pattern ({})", ins.opname),
                );
                push_bounded(&mut stack, PyExpr::Literal("True".to_owned()));
            }
            OpKind::Unsupported => {
                partial_ops += 1;
                emit_line(
                    &mut lines,
                    indent,
                    off,
                    &ins.bytes,
                    &format!("__py_op(\"{}\", {})", ins.opname, ins.arg),
                );
            }
        }
        idx += 1;
    }

    if partial_ops > 0 {
        status = PycStatus::Partial;
        diagnostics.push(format!(
            "pseudocode encountered {partial_ops} unmodeled or stack-incomplete operation(s)"
        ));
    }

    if (co.flags & (CO_COROUTINE | CO_ASYNC_GENERATOR)) != 0 {
        // Already annotated in header signature.
    }

    PycPseudocodeResult {
        status,
        lines,
        diagnostics,
        decoded_bytes: decoded.decoded_bytes,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum BlockKind {
    If {
        cond: String,
        header_line_idx: usize,
        entry_stack_len: usize,
    },
    Else,
    For { header: usize },
    Try,
    Except,
    With,
}

#[derive(Debug, Clone)]
struct BlockFrame {
    kind: BlockKind,
    end_offset: usize,
}

fn in_for_setup(frames: &[BlockFrame]) -> bool {
    frames
        .last()
        .is_some_and(|f| matches!(f.kind, BlockKind::For { .. }))
}

fn suppress_label(frames: &[BlockFrame], off: usize) -> bool {
    frames
        .iter()
        .any(|f| f.end_offset == off && matches!(f.kind, BlockKind::If { .. } | BlockKind::Else))
}

fn emit_line(
    lines: &mut Vec<PycPseudocodeLine>,
    indent: usize,
    offset: usize,
    bytes: &str,
    body: &str,
) {
    let pad = "    ".repeat(indent.min(12));
    lines.push(PycPseudocodeLine {
        offset,
        bytes: bytes.to_owned(),
        text: format!("{pad}{body}"),
    });
}

#[allow(clippy::too_many_arguments)]
fn emit_store_statement(
    lines: &mut Vec<PycPseudocodeLine>,
    indent: &mut usize,
    block_stack: &mut Vec<BlockFrame>,
    off: usize,
    bytes: &str,
    target: &str,
    val: &PyExpr,
    skip_cleanup_until: &mut Option<usize>,
    _active_exc_target: Option<usize>,
    insns: &[PycDecodedInstruction],
    idx: usize,
) {
    match val {
        PyExpr::WithCtx(inner) => {
            emit_line(
                lines,
                *indent,
                off,
                bytes,
                &format!("with {} as {target}:", inner.render()),
            );
            *indent += 1;
            let end_offset = find_with_cleanup_end(insns, idx + 1).unwrap_or(usize::MAX);
            block_stack.push(BlockFrame {
                kind: BlockKind::With,
                end_offset,
            });
            let _ = skip_cleanup_until;
        }
        PyExpr::Raw(s) if s.starts_with("__import__(") => {
            let mod_name = extract_import_module(s);
            let stmt = if mod_name.split('.').next() == Some(target) {
                format!("import {mod_name}")
            } else {
                format!("{target} = {s}")
            };
            emit_line(lines, *indent, off, bytes, &stmt);
        }
        PyExpr::Raw(s) if s.contains('.') && s.ends_with(&format!(".{target}")) => {
            let mod_path = s.trim_end_matches(&format!(".{target}"));
            emit_line(
                lines,
                *indent,
                off,
                bytes,
                &format!("from {mod_path} import {target}"),
            );
        }
        PyExpr::Call(s) if s.starts_with("class ") => {
            emit_line(lines, *indent, off, bytes, s);
        }
        PyExpr::FuncObj {
            qualname,
            code_index,
            ..
        } => {
            let ref_note = code_index
                .map(|ci| format!("  # -> code_index {ci}"))
                .unwrap_or_default();
            if target != qualname {
                emit_line(
                    lines,
                    *indent,
                    off,
                    bytes,
                    &format!("{target} = def {qualname}(...){ref_note}"),
                );
            } else {
                emit_line(
                    lines,
                    *indent,
                    off,
                    bytes,
                    &format!("def {target}(...): ...{ref_note}"),
                );
            }
        }
        _ => emit_assignment(lines, *indent, off, bytes, target, val),
    }
}

fn find_with_cleanup_end(insns: &[PycDecodedInstruction], start_idx: usize) -> Option<usize> {
    for ins in &insns[start_idx..] {
        if matches!(ins.kind, OpKind::WithExceptStart) {
            return Some(ins.offset);
        }
    }
    None
}

fn emit_assignment(
    lines: &mut Vec<PycPseudocodeLine>,
    indent: usize,
    off: usize,
    bytes: &str,
    target: &str,
    val: &PyExpr,
) {
    // Detect augmented assignment shape `x += y` encoded cleanly inside `Binary { op: "+=", .. }`.
    if let PyExpr::Binary { op, lhs, rhs } = val
        && op.ends_with('=')
        && !matches!(*op, "==" | "!=" | "<=" | ">=")
        && lhs.render() == target
    {
        emit_line(
            lines,
            indent,
            off,
            bytes,
            &format!("{target} {op} {}", rhs.render()),
        );
        return;
    }
    emit_line(
        lines,
        indent,
        off,
        bytes,
        &format!("{target} = {}", val.render()),
    );
}

fn expr_for_const(co: &PycCodeObject, child_indices: &[Option<usize>], cidx: u32) -> PyExpr {
    let i = cidx as usize;
    let Some(constant) = co.consts.get(i) else {
        return PyExpr::Raw(format!("const_{i}"));
    };
    match constant {
        crate::pyc::MarshalValue::Code(child) => PyExpr::FuncObj {
            qualname: child.qualname.clone(),
            code_index: child_indices.get(i).copied().flatten(),
            defaults: None,
            kwdefaults: None,
            annotations: None,
        },
        other => PyExpr::Literal(other.display_python()),
    }
}

fn name_at(co: &PycCodeObject, idx: u32) -> String {
    co.names
        .get(idx as usize)
        .cloned()
        .unwrap_or_else(|| format!("name_{idx}"))
}

fn push_bounded(stack: &mut Vec<PyExpr>, expr: PyExpr) {
    if stack.len() >= MAX_STACK_ITEMS {
        stack.remove(0);
    }
    stack.push(expr);
}

fn pop_expr(stack: &mut Vec<PyExpr>, partial_ops: &mut usize, _opname: &str) -> PyExpr {
    if let Some(val) = stack.pop() {
        val
    } else {
        *partial_ops += 1;
        PyExpr::Raw("__stack_underflow".to_owned())
    }
}

fn pop_n(stack: &mut Vec<PyExpr>, n: usize, partial_ops: &mut usize, opname: &str) -> Vec<PyExpr> {
    let mut items = Vec::with_capacity(n.min(64));
    for _ in 0..n {
        items.push(pop_expr(stack, partial_ops, opname));
    }
    items.reverse();
    items
}

fn pop_callable(stack: &mut Vec<PyExpr>, partial_ops: &mut usize, opname: &str) -> PyExpr {
    let first = pop_expr(stack, partial_ops, opname);
    if first.is_sentinel() {
        return pop_expr(stack, partial_ops, opname);
    }
    if let Some(below) = stack.last()
        && below.is_sentinel()
    {
        stack.pop();
    }
    first
}

fn render_call(callee: &PyExpr, args: &[PyExpr], kw_names: &[String]) -> PyExpr {
    if matches!(callee, PyExpr::BuildClassFn) && args.len() >= 2 {
        let cls_name = args[1].as_str_literal().unwrap_or_else(|| args[1].render());
        let code_note = match &args[0] {
            PyExpr::FuncObj {
                code_index: Some(ci),
                ..
            } => format!("  # body -> code_index {ci}"),
            _ => String::new(),
        };
        let bases: Vec<String> = args.iter().skip(2).map(PyExpr::render).collect();
        let base_str = if bases.is_empty() {
            String::new()
        } else {
            format!("({})", bases.join(", "))
        };
        return PyExpr::Call(format!("class {cls_name}{base_str}: ...{code_note}"));
    }

    let pos_count = args.len().saturating_sub(kw_names.len());
    let mut rendered = Vec::with_capacity(args.len());
    for (i, arg) in args.iter().enumerate() {
        if i >= pos_count {
            let k = kw_names
                .get(i - pos_count)
                .map(String::as_str)
                .unwrap_or("kw");
            let clean_k = k.trim_matches('\'');
            rendered.push(format!("{clean_k}={}", arg.render()));
        } else {
            rendered.push(arg.render());
        }
    }
    PyExpr::Call(format!("{}({})", callee.render_atom(), rendered.join(", ")))
}

fn parse_tuple_keys(rendered: &str) -> Vec<String> {
    let trimmed = rendered.trim();
    let inner = trimmed
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or(trimmed);
    inner
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn extract_import_module(s: &str) -> String {
    if let Some(rest) = s.strip_prefix("__import__('") {
        if let Some(end) = rest.find('\'') {
            return rest[..end].to_owned();
        }
    }
    s.to_owned()
}

fn format_slice(start: Option<PyExpr>, stop: Option<PyExpr>, step: Option<PyExpr>) -> String {
    let fmt = |opt: Option<PyExpr>| -> String {
        match opt {
            Some(e) => {
                let s = e.render();
                if s == "None" { String::new() } else { s }
            }
            None => String::new(),
        }
    };
    let a = fmt(start);
    let b = fmt(stop);
    match step {
        Some(c) => {
            let cs = fmt(Some(c));
            if cs.is_empty() {
                format!("{a}:{b}")
            } else {
                format!("{a}:{b}:{cs}")
            }
        }
        None => format!("{a}:{b}"),
    }
}

fn lookahead_for_target(
    insns: &[PycDecodedInstruction],
    start: usize,
    co: &PycCodeObject,
) -> (String, usize) {
    let Some(next) = insns.get(start) else {
        return ("_".to_owned(), 0);
    };
    match next.kind {
        OpKind::StoreFast(idx) | OpKind::StoreFastLoadFast { store: idx, .. } => {
            if matches!(next.kind, OpKind::StoreFast(_)) {
                (local_name(co, idx), 1)
            } else {
                ("_".to_owned(), 0)
            }
        }
        OpKind::StoreName(idx) => (name_at(co, idx), 1),
        OpKind::StoreDeref(idx) => (free_or_cell_name(co, idx), 1),
        OpKind::UnpackSequence(n) => {
            let count = (n as usize).clamp(1, 16);
            if let Some((names, consumed)) = collect_unpack_targets(insns, start + 1, count, co) {
                (names.join(", "), 1 + consumed)
            } else {
                ("_".to_owned(), 0)
            }
        }
        _ => ("_".to_owned(), 0),
    }
}

fn collect_unpack_targets(
    insns: &[PycDecodedInstruction],
    start: usize,
    count: usize,
    co: &PycCodeObject,
) -> Option<(Vec<String>, usize)> {
    let mut names = Vec::with_capacity(count);
    let mut i = start;
    let mut consumed = 0usize;
    while names.len() < count {
        let ins = insns.get(i)?;
        match ins.kind {
            OpKind::StoreFast(lidx) => {
                names.push(local_name(co, lidx));
            }
            OpKind::StoreFastPair { first, second } => {
                names.push(local_name(co, first));
                names.push(local_name(co, second));
            }
            OpKind::StoreName(nidx) => {
                names.push(name_at(co, nidx));
            }
            OpKind::StoreDeref(didx) => {
                names.push(free_or_cell_name(co, didx));
            }
            _ => return None,
        }
        i += 1;
        consumed += 1;
    }
    if names.len() == count {
        Some((names, consumed))
    } else {
        None
    }
}

fn lookahead_except_var(
    insns: &[PycDecodedInstruction],
    start: usize,
    co: &PycCodeObject,
) -> (Option<String>, usize) {
    let Some(ins) = insns.get(start) else {
        return (None, 0);
    };
    match ins.kind {
        OpKind::StoreFast(idx) => (Some(local_name(co, idx)), 1),
        OpKind::StoreName(idx) => (Some(name_at(co, idx)), 1),
        OpKind::StoreDeref(idx) => (Some(free_or_cell_name(co, idx)), 1),
        OpKind::PopTop => (None, 1),
        _ => (None, 0),
    }
}

fn except_var_cleanup_len(
    insns: &[PycDecodedInstruction],
    idx: usize,
    co: &PycCodeObject,
) -> Option<usize> {
    let i0 = insns.get(idx)?;
    let i1 = insns.get(idx + 1)?;
    let i2 = insns.get(idx + 2)?;
    let OpKind::LoadConst(cidx) = i0.kind else {
        return None;
    };
    if !matches!(
        co.consts.get(cidx as usize),
        Some(crate::pyc::MarshalValue::None)
    ) {
        return None;
    }
    let matched = matches!(
        (i1.kind, i2.kind),
        (OpKind::StoreFast(a), OpKind::DeleteFast(b)) if a == b
    ) || matches!(
        (i1.kind, i2.kind),
        (OpKind::StoreName(a), OpKind::DeleteName(b)) if a == b
    ) || matches!(
        (i1.kind, i2.kind),
        (OpKind::StoreDeref(a), OpKind::DeleteDeref(b)) if a == b
    );
    matched.then_some(3)
}

fn is_internal_reraise_trampoline(
    insns: &[PycDecodedInstruction],
    idx: usize,
    table: &[crate::pyc::PycExceptionEntry],
) -> bool {
    let off = insns[idx].offset;
    let is_lasti_target = table.iter().any(|e| e.lasti && e.target == off);
    if !is_lasti_target {
        return false;
    }
    matches!(
        insns.get(idx).map(|i| i.kind),
        Some(OpKind::Copy(3) | OpKind::Swap(2))
    ) && insns
        .get(idx..idx + 3)
        .is_some_and(|w| w.iter().any(|i| matches!(i.kind, OpKind::Reraise(_))))
}

/// Reconstruct a standalone, human-readable `.py` source file from a `.pyc` code-object list
/// by recursively embedding child `def`/`class` bodies directly at their `# -> code_index N`
/// / `# body -> code_index N` definition sites and stripping unreferenced `# loc_0x...:` labels.
pub fn render_standalone_python_file(codes: &[(usize, Vec<PycPseudocodeLine>)]) -> String {
    let by_idx: BTreeMap<usize, &[PycPseudocodeLine]> =
        codes.iter().map(|(i, ls)| (*i, ls.as_slice())).collect();
    let mut visited = BTreeSet::new();
    let mut out = Vec::new();
    if let Some(root) = by_idx.get(&0) {
        visited.insert(0);
        inline_code_object(root, 0, &by_idx, &mut visited, &mut out);
    }
    // Append any unreferenced nested code objects at the end so zero functions are lost.
    for (ci, lines) in codes {
        if visited.insert(*ci) {
            out.push(String::new());
            inline_code_object(lines, 0, &by_idx, &mut visited, &mut out);
        }
    }
    // Strip unreferenced `# loc_0xXXXX:` comments so output reads like hand-written Python.
    let joined_all = out.join("\n");
    let cleaned: Vec<String> = out
        .into_iter()
        .filter(|line| {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("# loc_0x")
                && let Some(hex_tag) = rest.strip_suffix(':')
            {
                let target_needle = format!("0x{hex_tag}");
                // Keep label only if referenced by a `# goto` / `# loop` / `back to` elsewhere.
                let refs = joined_all.matches(&target_needle).count();
                return refs > 1;
            }
            true
        })
        .collect();
    let mut res = cleaned.join("\n");
    if !res.ends_with('\n') {
        res.push('\n');
    }
    res
}

fn inline_code_object(
    lines: &[PycPseudocodeLine],
    extra_indent: usize,
    by_idx: &BTreeMap<usize, &[PycPseudocodeLine]>,
    visited: &mut BTreeSet<usize>,
    out: &mut Vec<String>,
) {
    if extra_indent > 16 {
        return;
    }
    let pad = "    ".repeat(extra_indent);
    for line in lines {
        let text = &line.text;
        let trimmed = text.trim();
        let line_indent = text.len() - text.trim_start().len();
        let sub_pad = " ".repeat(line_indent);

        if let Some(pos) = trimmed.find("# -> code_index ") {
            let idx_str = trimmed[pos + "# -> code_index ".len()..].trim();
            if let Ok(ci) = idx_str.parse::<usize>()
                && let Some(child_lines) = by_idx.get(&ci)
                && visited.insert(ci)
            {
                out.push(String::new());
                for (li, cl) in child_lines.iter().enumerate() {
                    if li == 0 {
                        out.push(format!("{pad}{sub_pad}{}", cl.text.trim_start()));
                    } else {
                        inline_code_object(
                            std::slice::from_ref(cl),
                            extra_indent + line_indent / 4,
                            by_idx,
                            visited,
                            out,
                        );
                    }
                }
                continue;
            }
        }
        if let Some(pos) = trimmed.find("# body -> code_index ") {
            let idx_str = trimmed[pos + "# body -> code_index ".len()..].trim();
            if let Ok(ci) = idx_str.parse::<usize>()
                && let Some(child_lines) = by_idx.get(&ci)
                && visited.insert(ci)
            {
                let class_hdr = trimmed[..pos].trim_end().trim_end_matches("...").trim_end();
                out.push(String::new());
                out.push(format!("{pad}{sub_pad}{class_hdr}"));
                inline_code_object(
                    &child_lines[1.min(child_lines.len())..],
                    extra_indent + line_indent / 4 + 1,
                    by_idx,
                    visited,
                    out,
                );
                continue;
            }
        }
        out.push(format!("{pad}{text}"));
    }
}
