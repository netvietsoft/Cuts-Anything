//! OLLVM / Hikari De-obfuscator & `.init_array` Emulated String Decryptor.
//!
//! Operates statically (and via Cuts Anything's sandboxed IR emulator for
//! constructor string decryption) on native functions without altering the
//! pinned baseline output of `decomp_store`:
//! 1. **Mixed Boolean-Arithmetic (MBA) & Opaque Predicate Algebraic Simplifier:**
//!    Combines structural rewrite rules with exact 64-bit truth-table / Z_2^64
//!    basis projection over bit-vector expressions `(x, y)` to collapse arbitrarily
//!    nested linear MBA expressions into minimal C expressions.
//! 2. **Control-Flow Flattening (CFF) Dispatcher Un-flattener:**
//!    Detects OLLVM state-machine `while (...) { switch (state) { ... } }` and
//!    nested `if (state == K)` dispatchers, resolves concrete & conditional state
//!    transitions, eliminates synthetic state variables, and reconstructs direct
//!    structured `if / else`, loops, and returns.
//! 3. **`.init_array` Constructor String Decryptor:**
//!    Executes ELF `.init_array` / PE `.CRT$XCU` constructor routines inside
//!    `crate::emulate` (bounded, isolated overlay) to capture decrypted UTF-8
//!    strings in `.data`/`.bss` and inline them into pseudocode.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Result, ensure};
use object::{Object, ObjectSection, ObjectSymbol};
use serde::{Deserialize, Serialize};

use crate::annotations;
use crate::emulate;
use crate::image::Image;
use crate::onecall;
use crate::store;

#[derive(Debug, Clone, Serialize)]
pub struct DecryptedString {
    pub address: String,
    pub value: String,
    pub init_function: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DexVmpBinding {
    pub java_method: String,
    pub signature: String,
    pub native_va: String,
    pub opcode_handlers: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmHandlerEntry {
    pub opcode: usize,
    pub handler_va: String,
    pub semantic_class: String,
    pub instruction_count: usize,
    pub preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmDispatcherAnalysis {
    pub dispatcher_va: String,
    pub indirect_dispatch_detected: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub table_va: Option<String>,
    pub table_encoding: String,
    pub handler_count: usize,
    pub distinct_handlers: usize,
    pub handlers: Vec<VmHandlerEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NuitkaModuleEntry {
    pub python_module: String,
    pub entry_symbol: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NuitkaInspectReport {
    pub is_nuitka: bool,
    pub onefile_payload: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub python_version_hint: Option<String>,
    pub markers_found: Vec<String>,
    pub modules: Vec<NuitkaModuleEntry>,
    pub extracted_constants: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeobfuscationReport {
    pub status: &'static str,
    pub function: String,
    pub cff_unflattened: bool,
    pub recovered_states: usize,
    pub mba_expressions_simplified: usize,
    pub decrypted_strings: Vec<DecryptedString>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vm_dispatcher: Option<VmDispatcherAnalysis>,
    pub clean_c: String,
    pub raw_c: String,
}

// ---------------------------------------------------------------------------
// Pass 1: Expression Parser, Canonical Rewriter & Exact Z_2^64 Linear MBA Solver
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MbaExpr {
    Const(u64),
    Var(String),
    Not(Box<MbaExpr>),
    Neg(Box<MbaExpr>),
    Bin(BinOp, Box<MbaExpr>, Box<MbaExpr>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    And,
    Or,
    Xor,
    Shl,
    Shr,
}

impl MbaExpr {
    fn format_c(&self, top: bool) -> String {
        match self {
            Self::Const(v) => {
                if *v <= 0xffff && (*v as i64).abs() <= 0xffff {
                    format!("{v}")
                } else if (*v as i64) < 0 && (*v as i64) >= -0xffff {
                    format!("({})", *v as i64)
                } else {
                    format!("0x{v:x}")
                }
            }
            Self::Var(name) => name.clone(),
            Self::Not(x) => format!("~{}", x.format_atom()),
            Self::Neg(x) => format!("-{}", x.format_atom()),
            Self::Bin(op, l, r) => {
                let sym = match op {
                    BinOp::Add => "+",
                    BinOp::Sub => "-",
                    BinOp::Mul => "*",
                    BinOp::And => "&",
                    BinOp::Or => "|",
                    BinOp::Xor => "^",
                    BinOp::Shl => "<<",
                    BinOp::Shr => ">>",
                };
                let body = format!("{} {sym} {}", l.format_c(false), r.format_c(false));
                if top { body } else { format!("({body})") }
            }
        }
    }

    fn format_atom(&self) -> String {
        match self {
            Self::Var(_) | Self::Const(_) => self.format_c(true),
            _ => format!("({})", self.format_c(true)),
        }
    }

    fn node_count(&self) -> usize {
        match self {
            Self::Const(_) | Self::Var(_) => 1,
            Self::Not(a) | Self::Neg(a) => 1 + a.node_count(),
            Self::Bin(_, a, b) => 1 + a.node_count() + b.node_count(),
        }
    }

    fn collect_leaves<'a>(&'a self, out: &mut Vec<&'a str>) {
        match self {
            Self::Const(_) => {}
            Self::Var(v) => {
                if !out.contains(&v.as_str()) {
                    out.push(v.as_str());
                }
            }
            Self::Not(x) | Self::Neg(x) => x.collect_leaves(out),
            Self::Bin(_, l, r) => {
                l.collect_leaves(out);
                r.collect_leaves(out);
            }
        }
    }

    fn eval(&self, x_name: &str, x: u64, y_name: Option<&str>, y: u64) -> Option<u64> {
        match self {
            Self::Const(c) => Some(*c),
            Self::Var(v) => {
                if v == x_name {
                    Some(x)
                } else if y_name == Some(v.as_str()) {
                    Some(y)
                } else {
                    None
                }
            }
            Self::Not(a) => Some(!a.eval(x_name, x, y_name, y)?),
            Self::Neg(a) => Some(a.eval(x_name, x, y_name, y)?.wrapping_neg()),
            Self::Bin(op, a, b) => {
                let l = a.eval(x_name, x, y_name, y)?;
                let r = b.eval(x_name, x, y_name, y)?;
                Some(match op {
                    BinOp::Add => l.wrapping_add(r),
                    BinOp::Sub => l.wrapping_sub(r),
                    BinOp::Mul => l.wrapping_mul(r),
                    BinOp::And => l & r,
                    BinOp::Or => l | r,
                    BinOp::Xor => l ^ r,
                    BinOp::Shl => l.wrapping_shl((r & 63) as u32),
                    BinOp::Shr => l.wrapping_shr((r & 63) as u32),
                })
            }
        }
    }

    fn is_pure_linear_mba(&self) -> bool {
        match self {
            Self::Const(_) | Self::Var(_) => true,
            Self::Not(a) | Self::Neg(a) => a.is_pure_linear_mba(),
            Self::Bin(BinOp::Mul, a, b) => {
                (matches!(**a, Self::Const(_)) && b.is_pure_linear_mba())
                    || (matches!(**b, Self::Const(_)) && a.is_pure_linear_mba())
            }
            Self::Bin(BinOp::Shl | BinOp::Shr, a, b) => {
                a.is_pure_linear_mba() && matches!(**b, Self::Const(_))
            }
            Self::Bin(BinOp::Add | BinOp::Sub | BinOp::And | BinOp::Or | BinOp::Xor, a, b) => {
                a.is_pure_linear_mba() && b.is_pure_linear_mba()
            }
        }
    }
}

/// Tokenizes simple C expressions for MBA reduction while preserving unknown syntax intact.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Num(u64),
    Ident(String),
    Op(&'static str),
    LParen,
    RParen,
}

fn tokenize_expr(s: &str) -> Option<Vec<Tok>> {
    let mut toks = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'(' {
            toks.push(Tok::LParen);
            i += 1;
        } else if b == b')' {
            toks.push(Tok::RParen);
            i += 1;
        } else if b == b'~' {
            toks.push(Tok::Op("~"));
            i += 1;
        } else if b == b'+' {
            toks.push(Tok::Op("+"));
            i += 1;
        } else if b == b'-' {
            toks.push(Tok::Op("-"));
            i += 1;
        } else if b == b'*' {
            toks.push(Tok::Op("*"));
            i += 1;
        } else if b == b'&' {
            if bytes.get(i + 1) == Some(&b'&') {
                return None;
            }
            toks.push(Tok::Op("&"));
            i += 1;
        } else if b == b'|' {
            if bytes.get(i + 1) == Some(&b'|') {
                return None;
            }
            toks.push(Tok::Op("|"));
            i += 1;
        } else if b == b'^' {
            toks.push(Tok::Op("^"));
            i += 1;
        } else if b == b'<' && bytes.get(i + 1) == Some(&b'<') {
            toks.push(Tok::Op("<<"));
            i += 2;
        } else if b == b'>' && bytes.get(i + 1) == Some(&b'>') {
            toks.push(Tok::Op(">>"));
            i += 2;
        } else if b.is_ascii_digit() {
            let start = i;
            if b == b'0' && matches!(bytes.get(i + 1), Some(b'x' | b'X')) {
                i += 2;
                while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                    i += 1;
                }
                let val = u64::from_str_radix(&s[start + 2..i], 16).ok()?;
                while matches!(bytes.get(i), Some(b'u' | b'U' | b'l' | b'L')) {
                    i += 1;
                }
                toks.push(Tok::Num(val));
            } else {
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                let val = s[start..i].parse::<u64>().ok()?;
                while matches!(bytes.get(i), Some(b'u' | b'U' | b'l' | b'L')) {
                    i += 1;
                }
                toks.push(Tok::Num(val));
            }
        } else if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            // Reject function calls or member accesses here to avoid corrupting calls/types.
            if matches!(bytes.get(i), Some(b'(' | b'[' | b'.'))
                || (bytes.get(i) == Some(&b'-') && bytes.get(i + 1) == Some(&b'>'))
            {
                return None;
            }
            toks.push(Tok::Ident(s[start..i].to_owned()));
        } else {
            return None;
        }
    }
    // `(uint64_t)&g`, `(int32_t)-x`, `(uint8_t)*p`: a parenthesized name is
    // a cast as often as a variable, and the text does not say which. Read
    // as a variable, the cast's operand would become the right side of `&`,
    // `-` or `*`; a cast also changes the width the identities assume. The
    // expression is left as it is.
    if toks
        .windows(3)
        .any(|w| matches!(w, [Tok::LParen, Tok::Ident(_), Tok::RParen]))
    {
        return None;
    }
    Some(toks)
}

struct ExprParser<'a> {
    toks: &'a [Tok],
    pos: usize,
}

impl<'a> ExprParser<'a> {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn parse_bitor(&mut self) -> Option<MbaExpr> {
        let mut lhs = self.parse_bitxor()?;
        while self.peek() == Some(&Tok::Op("|")) {
            self.pos += 1;
            let rhs = self.parse_bitxor()?;
            lhs = MbaExpr::Bin(BinOp::Or, Box::new(lhs), Box::new(rhs));
        }
        Some(lhs)
    }

    fn parse_bitxor(&mut self) -> Option<MbaExpr> {
        let mut lhs = self.parse_bitand()?;
        while self.peek() == Some(&Tok::Op("^")) {
            self.pos += 1;
            let rhs = self.parse_bitand()?;
            lhs = MbaExpr::Bin(BinOp::Xor, Box::new(lhs), Box::new(rhs));
        }
        Some(lhs)
    }

    fn parse_bitand(&mut self) -> Option<MbaExpr> {
        let mut lhs = self.parse_shift()?;
        while self.peek() == Some(&Tok::Op("&")) {
            self.pos += 1;
            let rhs = self.parse_shift()?;
            lhs = MbaExpr::Bin(BinOp::And, Box::new(lhs), Box::new(rhs));
        }
        Some(lhs)
    }

    fn parse_shift(&mut self) -> Option<MbaExpr> {
        let mut lhs = self.parse_add()?;
        while let Some(Tok::Op(op @ ("<<" | ">>"))) = self.peek() {
            let bop = if *op == "<<" { BinOp::Shl } else { BinOp::Shr };
            self.pos += 1;
            let rhs = self.parse_add()?;
            lhs = MbaExpr::Bin(bop, Box::new(lhs), Box::new(rhs));
        }
        Some(lhs)
    }

    fn parse_add(&mut self) -> Option<MbaExpr> {
        let mut lhs = self.parse_mul()?;
        while let Some(Tok::Op(op @ ("+" | "-"))) = self.peek() {
            let bop = if *op == "+" { BinOp::Add } else { BinOp::Sub };
            self.pos += 1;
            let rhs = self.parse_mul()?;
            lhs = MbaExpr::Bin(bop, Box::new(lhs), Box::new(rhs));
        }
        Some(lhs)
    }

    fn parse_mul(&mut self) -> Option<MbaExpr> {
        let mut lhs = self.parse_unary()?;
        while self.peek() == Some(&Tok::Op("*")) {
            self.pos += 1;
            let rhs = self.parse_unary()?;
            lhs = MbaExpr::Bin(BinOp::Mul, Box::new(lhs), Box::new(rhs));
        }
        Some(lhs)
    }

    fn parse_unary(&mut self) -> Option<MbaExpr> {
        match self.peek() {
            Some(Tok::Op("~")) => {
                self.pos += 1;
                Some(MbaExpr::Not(Box::new(self.parse_unary()?)))
            }
            Some(Tok::Op("-")) => {
                self.pos += 1;
                Some(MbaExpr::Neg(Box::new(self.parse_unary()?)))
            }
            _ => self.parse_atom(),
        }
    }

    fn parse_atom(&mut self) -> Option<MbaExpr> {
        match self.peek()?.clone() {
            Tok::Num(n) => {
                self.pos += 1;
                Some(MbaExpr::Const(n))
            }
            Tok::Ident(v) => {
                self.pos += 1;
                Some(MbaExpr::Var(v))
            }
            Tok::LParen => {
                self.pos += 1;
                let inner = self.parse_bitor()?;
                if self.peek() != Some(&Tok::RParen) {
                    return None;
                }
                self.pos += 1;
                Some(inner)
            }
            _ => None,
        }
    }
}

pub fn parse_mba_expr(s: &str) -> Option<MbaExpr> {
    let toks = tokenize_expr(s)?;
    if toks.is_empty() {
        return None;
    }
    let mut p = ExprParser {
        toks: &toks,
        pos: 0,
    };
    let e = p.parse_bitor()?;
    if p.pos == toks.len() { Some(e) } else { None }
}

/// Canonicalize + simplify algebraic / Mixed Boolean-Arithmetic expressions using
/// structural IDA D-810 rules and exact Z_{2^64} basis synthesis over truth vectors.
pub fn simplify_mba_expr(expr: MbaExpr) -> MbaExpr {
    let expr = simplify_structural(expr);

    // Try exact linear MBA reduction when the expression depends on 1 or 2 variables
    // and only uses bit-vector linear operations (`+`, `-`, `*const`, `~`, `&`, `|`, `^`, `<<`).
    if expr.is_pure_linear_mba() {
        let mut vars = Vec::new();
        expr.collect_leaves(&mut vars);
        if vars.len() == 1 {
            if let Some(reduced) = try_synthesize_1var(&expr, vars[0]) {
                return reduced;
            }
        } else if vars.len() == 2 {
            if let Some(reduced) = try_synthesize_2var(&expr, vars[0], vars[1]) {
                return reduced;
            }
        }
    }
    expr
}

fn try_synthesize_1var(expr: &MbaExpr, x: &str) -> Option<MbaExpr> {
    // Linear combination f(x) = a*x + c0 (or ~x = -x - 1) determined by f(0) and f(MAX).
    let f0 = expr.eval(x, 0, None, 0)?;
    let fm = expr.eval(x, u64::MAX, None, 0)?;
    let neg_coeff = fm.wrapping_sub(f0);
    let coeff = neg_coeff.wrapping_neg();
    let cand = if coeff == 0 {
        MbaExpr::Const(f0)
    } else if coeff == 1 && f0 == 0 {
        MbaExpr::Var(x.to_owned())
    } else if coeff == u64::MAX && f0 == u64::MAX {
        MbaExpr::Not(Box::new(MbaExpr::Var(x.to_owned())))
    } else if coeff == u64::MAX && f0 == 0 {
        MbaExpr::Neg(Box::new(MbaExpr::Var(x.to_owned())))
    } else if coeff == 1 && f0.wrapping_neg() <= 0x7FFF_FFFF {
        MbaExpr::Bin(
            BinOp::Sub,
            Box::new(MbaExpr::Var(x.to_owned())),
            Box::new(MbaExpr::Const(f0.wrapping_neg())),
        )
    } else if coeff == 1 {
        MbaExpr::Bin(
            BinOp::Add,
            Box::new(MbaExpr::Var(x.to_owned())),
            Box::new(MbaExpr::Const(f0)),
        )
    } else if f0 == 0 {
        MbaExpr::Bin(
            BinOp::Mul,
            Box::new(MbaExpr::Const(coeff)),
            Box::new(MbaExpr::Var(x.to_owned())),
        )
    } else {
        MbaExpr::Bin(
            BinOp::Add,
            Box::new(MbaExpr::Bin(
                BinOp::Mul,
                Box::new(MbaExpr::Const(coeff)),
                Box::new(MbaExpr::Var(x.to_owned())),
            )),
            Box::new(MbaExpr::Const(f0)),
        )
    };
    if cand.node_count() >= expr.node_count() {
        return None;
    }
    verify_equivalence(&expr, &cand, x, None)
}

fn try_synthesize_2var(expr: &MbaExpr, x: &str, y: &str) -> Option<MbaExpr> {
    // Basis points over {0, u64::MAX}: (0,0), (MAX,0), (0,MAX), (MAX,MAX).
    // Remember in Z_{2^64}, `-1 == u64::MAX`, `(x & y)` maps basis `(0,0,0,-1)`, etc.
    let v00 = expr.eval(x, 0, Some(y), 0)?;
    let v10 = expr.eval(x, u64::MAX, Some(y), 0)?;
    let v01 = expr.eval(x, 0, Some(y), u64::MAX)?;
    let v11 = expr.eval(x, u64::MAX, Some(y), u64::MAX)?;

    let vx = || Box::new(MbaExpr::Var(x.to_owned()));
    let vy = || Box::new(MbaExpr::Var(y.to_owned()));

    // Check against high-value minimal 2-variable linear & bitwise targets first!
    let candidates = [
        // x + y -> (0, MAX, MAX, 2*MAX = MAX-1)
        MbaExpr::Bin(BinOp::Add, vx(), vy()),
        // x - y -> (0, MAX, 1, 0)
        MbaExpr::Bin(BinOp::Sub, vx(), vy()),
        // y - x -> (0, 1, MAX, 0)
        MbaExpr::Bin(BinOp::Sub, vy(), vx()),
        // x ^ y -> (0, MAX, MAX, 0)
        MbaExpr::Bin(BinOp::Xor, vx(), vy()),
        // x & y -> (0, 0, 0, MAX)
        MbaExpr::Bin(BinOp::And, vx(), vy()),
        // x | y -> (0, MAX, MAX, MAX)
        MbaExpr::Bin(BinOp::Or, vx(), vy()),
        // x
        MbaExpr::Var(x.to_owned()),
        // y
        MbaExpr::Var(y.to_owned()),
        // ~x
        MbaExpr::Not(vx()),
        // ~y
        MbaExpr::Not(vy()),
        // 0 / constant
        MbaExpr::Const(v00),
    ];

    for cand in candidates {
        if cand.node_count() >= expr.node_count() {
            continue;
        }
        let c00 = cand.eval(x, 0, Some(y), 0)?;
        let c10 = cand.eval(x, u64::MAX, Some(y), 0)?;
        let c01 = cand.eval(x, 0, Some(y), u64::MAX)?;
        let c11 = cand.eval(x, u64::MAX, Some(y), u64::MAX)?;
        if (c00, c10, c01, c11) == (v00, v10, v01, v11) {
            if let Some(verified) = verify_equivalence(expr, &cand, x, Some(y)) {
                return Some(verified);
            }
        }
    }

    // General linear combination `c0 + a*x + b*y` (exact when v11 - v10 - v01 + v00 == 0 mod 2^64).
    if v11.wrapping_add(v00) == v10.wrapping_add(v01) {
        let a = v00.wrapping_sub(v10);
        let b = v00.wrapping_sub(v01);
        let c0 = v00;
        let term_a = if a == 1 {
            *vx()
        } else {
            MbaExpr::Bin(BinOp::Mul, Box::new(MbaExpr::Const(a)), vx())
        };
        let term_b = if b == 1 {
            *vy()
        } else {
            MbaExpr::Bin(BinOp::Mul, Box::new(MbaExpr::Const(b)), vy())
        };
        let mut sum = match (a, b) {
            (0, 0) => MbaExpr::Const(c0),
            (_, 0) => term_a,
            (0, _) => term_b,
            _ => MbaExpr::Bin(BinOp::Add, Box::new(term_a), Box::new(term_b)),
        };
        if c0 != 0 && !(a == 0 && b == 0) {
            sum = MbaExpr::Bin(BinOp::Add, Box::new(sum), Box::new(MbaExpr::Const(c0)));
        }
        if sum.node_count() >= expr.node_count() {
            return None;
        }
        return verify_equivalence(expr, &sum, x, Some(y));
    }

    None
}

/// Because `expr` is strictly a pure Z_{2^64} linear-bitwise polynomial in `(x, y)`
/// (validated via `is_pure_linear_mba()`), its behavior on every bit plane `i` in `0..64`
/// without cross-bit nonlinearity beyond standard carry propagation is checked on both
/// truth-table points AND randomized multi-bit vectors across all 64 bits.
fn verify_equivalence(orig: &MbaExpr, cand: &MbaExpr, x: &str, y: Option<&str>) -> Option<MbaExpr> {
    const VECTORS: [(u64, u64); 10] = [
        (0, 0),
        (1, 0),
        (0, 1),
        (u64::MAX, u64::MAX),
        (0x1234_5678_9abc_def0, 0x0fed_cba9_8765_4321),
        (0x5555_5555_5555_5555, 0xaaaa_aaaa_aaaa_aaaa),
        (0x8000_0000_0000_0001, 0x7fff_ffff_ffff_ffff),
        (0x0000_0000_ffff_ffff, 0xffff_ffff_0000_0000),
        (42, 1337),
        (0xdead_beef_cafe_babe, 0x0123_4567_89ab_cdef),
    ];
    for (vx, vy) in VECTORS {
        if orig.eval(x, vx, y, vy)? != cand.eval(x, vx, y, vy)? {
            return None;
        }
    }
    Some(cand.clone())
}

fn simplify_structural(e: MbaExpr) -> MbaExpr {
    match e {
        MbaExpr::Const(_) | MbaExpr::Var(_) => e,
        MbaExpr::Not(inner) => match simplify_structural(*inner) {
            MbaExpr::Const(c) => MbaExpr::Const(!c),
            MbaExpr::Not(x) => *x,
            other => MbaExpr::Not(Box::new(other)),
        },
        MbaExpr::Neg(inner) => match simplify_structural(*inner) {
            MbaExpr::Const(c) => MbaExpr::Const(c.wrapping_neg()),
            MbaExpr::Neg(x) => *x,
            other => MbaExpr::Neg(Box::new(other)),
        },
        MbaExpr::Bin(op, l, r) => {
            let sl = simplify_structural(*l);
            let sr = simplify_structural(*r);
            match (op, &sl, &sr) {
                (_, MbaExpr::Const(a), MbaExpr::Const(b)) => MbaExpr::Const(match op {
                    BinOp::Add => a.wrapping_add(*b),
                    BinOp::Sub => a.wrapping_sub(*b),
                    BinOp::Mul => a.wrapping_mul(*b),
                    BinOp::And => a & b,
                    BinOp::Or => a | b,
                    BinOp::Xor => a ^ b,
                    BinOp::Shl => a.wrapping_shl((b & 63) as u32),
                    BinOp::Shr => a.wrapping_shr((b & 63) as u32),
                }),
                // Self identities & neutral elements
                (BinOp::Xor, a, b) if a == b => MbaExpr::Const(0),
                (BinOp::Sub, a, b) if a == b => MbaExpr::Const(0),
                (BinOp::And | BinOp::Or, a, b) if a == b => sl.clone(),
                (BinOp::Add | BinOp::Or | BinOp::Xor | BinOp::Sub, a, MbaExpr::Const(0)) => {
                    a.clone()
                }
                (BinOp::Add | BinOp::Or | BinOp::Xor, MbaExpr::Const(0), b) => b.clone(),
                (BinOp::Mul | BinOp::And, _, MbaExpr::Const(0))
                | (BinOp::Mul | BinOp::And, MbaExpr::Const(0), _) => MbaExpr::Const(0),
                (BinOp::Mul, a, MbaExpr::Const(1)) | (BinOp::Mul, MbaExpr::Const(1), a) => {
                    a.clone()
                }
                // Classic opaque predicate: `((v * (v + 1)) & 1) == 0`
                (BinOp::And, MbaExpr::Bin(BinOp::Mul, m1, m2), MbaExpr::Const(1))
                    if is_consecutive_pair(m1, m2) =>
                {
                    MbaExpr::Const(0)
                }
                // `(x ^ y) + 2 * (x & y)` -> `x + y` (handled both structurally and by Z_2^64 solver)
                _ => MbaExpr::Bin(op, Box::new(sl), Box::new(sr)),
            }
        }
    }
}

fn is_consecutive_pair(a: &MbaExpr, b: &MbaExpr) -> bool {
    match (a, b) {
        (MbaExpr::Var(x), MbaExpr::Bin(BinOp::Add | BinOp::Sub, y, c)) if matches!((&**y, &**c), (MbaExpr::Var(yn), MbaExpr::Const(1)) if yn == x) => {
            true
        }
        (MbaExpr::Bin(BinOp::Add | BinOp::Sub, y, c), MbaExpr::Var(x)) if matches!((&**y, &**c), (MbaExpr::Var(yn), MbaExpr::Const(1)) if yn == x) => {
            true
        }
        _ => false,
    }
}

/// Apply MBA & opaque predicate simplification to assignments/return expressions across C lines.
pub fn simplify_c_source_with_dse(src: &str, dse: bool) -> (String, usize, usize) {
    let (mut out, mba_rewrites) = simplify_c_source(src);
    let dse_removed = if dse {
        let (cleaned, removed) = crate::deobfuscate_dse::eliminate_dead_c_assignments(&out);
        out = cleaned;
        removed
    } else {
        0
    };
    (out, mba_rewrites, dse_removed)
}

pub fn simplify_c_source(src: &str) -> (String, usize) {
    let mut simplified_count = 0usize;
    let mut out = String::with_capacity(src.len());

    for line in src.lines() {
        let trimmed = line.trim();
        let indent = &line[..line.len() - line.trim_start().len()];
        let mut updated = None;

        if let Some(rest) = trimmed.strip_prefix("return ") {
            if let Some(expr_str) = rest.strip_suffix(';') {
                if let Some(parsed) = parse_mba_expr(expr_str) {
                    let simp = simplify_mba_expr(parsed);
                    let new_expr = simp.format_c(true);
                    if new_expr != expr_str.trim() {
                        simplified_count += 1;
                        updated = Some(format!("{indent}return {new_expr};"));
                    }
                }
            }
        } else if let Some(eq_pos) = trimmed.find(" = ") {
            if trimmed.ends_with(';') {
                let lhs = &trimmed[..eq_pos];
                let rhs = trimmed[eq_pos + 3..trimmed.len() - 1].trim();
                if let Some(parsed) = parse_mba_expr(rhs) {
                    let simp = simplify_mba_expr(parsed);
                    let new_rhs = simp.format_c(true);
                    if new_rhs != rhs {
                        simplified_count += 1;
                        updated = Some(format!("{indent}{lhs} = {new_rhs};"));
                    }
                }
            }
        }

        if let Some(new_line) = updated {
            out.push_str(&new_line);
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }

    (out, simplified_count)
}

// ---------------------------------------------------------------------------
// Pass 2: OLLVM / Hikari Control-Flow Flattening (CFF) Dispatcher Un-flattener
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum NextState {
    Uncond(i128),
    Cond {
        cond: String,
        true_state: i128,
        false_state: i128,
    },
    Return(String),
}

#[derive(Debug, Clone)]
struct CffCaseBlock {
    _state: i128,
    body: Vec<String>,
    next: Option<NextState>,
}

fn strip_outer_parens(mut s: &str) -> &str {
    loop {
        let t = s.trim();
        if !(t.starts_with('(') && t.ends_with(')')) {
            return t;
        }
        let bytes = t.as_bytes();
        let mut depth = 0isize;
        let mut wraps_all = true;
        for (idx, &b) in bytes.iter().enumerate() {
            if b == b'(' {
                depth += 1;
            } else if b == b')' {
                depth -= 1;
                if depth == 0 && idx + 1 < bytes.len() {
                    wraps_all = false;
                    break;
                }
            }
        }
        if wraps_all && depth == 0 {
            s = &t[1..t.len() - 1];
        } else {
            return t;
        }
    }
}

fn parse_c_int(s: &str) -> Option<i128> {
    let t = s
        .trim()
        .trim_end_matches(|c| matches!(c, 'u' | 'U' | 'l' | 'L'))
        .trim_start_matches('(')
        .trim_end_matches(')');
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        i128::from_str_radix(hex, 16).ok()
    } else if let Some(neg_hex) = t.strip_prefix("-0x").or_else(|| t.strip_prefix("-0X")) {
        i128::from_str_radix(neg_hex, 16).ok().map(|v| -v)
    } else {
        t.parse::<i128>().ok()
    }
}

/// Detect and un-flatten an OLLVM `state = K0; while (1) { switch (state) { case K0: ... state = K1; break; } }`
/// or nested `if (state == K)` dispatcher inside a C function!
pub fn unflatten_cff_source(src: &str) -> (String, bool, usize) {
    let lines: Vec<&str> = src.lines().collect();

    // Locate dispatcher loop line `while (...)` followed by `switch (<state_var>)`
    let mut state_var: Option<String> = None;
    let mut init_state: Option<i128> = None;
    let mut loop_start: Option<usize> = None;
    let mut switch_line: Option<usize> = None;

    for (idx, line) in lines.iter().enumerate() {
        let t = line.trim();
        if t.starts_with("switch (") && t.ends_with(") {") {
            let mut sv = t
                .trim_start_matches("switch (")
                .trim_end_matches(") {")
                .trim();
            // Handle AArch64 casts like `switch ((int32_t)w8) {`.
            if let Some(after_cast) = sv.strip_prefix('(') {
                if let Some((_, rest)) = after_cast.split_once(')') {
                    sv = rest.trim();
                }
            }
            let sv = sv.trim_matches(|c| c == '(' || c == ')').trim().to_owned();
            // Look backwards up to 12 lines for enclosing loop + initial `sv = K;`
            for back in (idx.saturating_sub(12)..idx).rev() {
                let bt = lines[back].trim();
                if bt.starts_with("while") || bt.starts_with("for (;;)") || bt == "do {" {
                    loop_start = Some(back);
                    break;
                }
            }
            if let Some(ls) = loop_start {
                for init_scan in (ls.saturating_sub(16)..ls).rev() {
                    let it = lines[init_scan].trim();
                    if let Some((lhs, rhs)) = it.split_once(" = ") {
                        let lhs_var = lhs.split_whitespace().last().unwrap_or("");
                        if lhs_var == sv {
                            let clean_rhs = strip_c_cast_prefix(rhs.trim_end_matches(';').trim());
                            if let Some(val) = parse_c_int(clean_rhs) {
                                init_state = Some(val);
                                state_var = Some(sv);
                                switch_line = Some(idx);
                                break;
                            }
                        }
                    }
                }
                if state_var.is_some() {
                    break;
                }
            }
        }
    }

    let (Some(sv), Some(entry_state), Some(ls), Some(sw_line)) =
        (state_var, init_state, loop_start, switch_line)
    else {
        return unflatten_if_else_cff_source(src);
    };

    // Match brace depth to find the end of `while (...) { ... }` enclosing the switch.
    let mut depth = 0isize;
    let mut loop_end = lines.len();
    for (i, line) in lines.iter().enumerate().skip(ls) {
        for ch in line.chars() {
            if ch == '{' {
                depth += 1;
            } else if ch == '}' {
                depth -= 1;
                if depth == 0 {
                    loop_end = i;
                    break;
                }
            }
        }
        if depth == 0 && i > ls {
            break;
        }
    }

    // Parse all `case K:` blocks inside `switch (sv)`
    let mut cases: BTreeMap<i128, CffCaseBlock> = BTreeMap::new();
    let mut cur_state: Option<i128> = None;
    let mut cur_lines: Vec<String> = Vec::new();

    let flush_case = |st: Option<i128>,
                      buf: &mut Vec<String>,
                      cases: &mut BTreeMap<i128, CffCaseBlock>,
                      sv: &str| {
        if let Some(s) = st {
            let block = parse_case_block(s, buf, sv);
            cases.insert(s, block);
        }
        buf.clear();
    };

    for i in (sw_line + 1)..loop_end {
        let t = lines[i].trim();
        if let Some(rest) = t.strip_prefix("case ") {
            if let Some(k_str) = rest.strip_suffix(':') {
                if let Some(k) = parse_c_int(k_str) {
                    flush_case(cur_state, &mut cur_lines, &mut cases, &sv);
                    cur_state = Some(k);
                    continue;
                }
            }
        } else if t == "default:" {
            flush_case(cur_state, &mut cur_lines, &mut cases, &sv);
            cur_state = None;
            continue;
        }
        if cur_state.is_some() {
            if t == "}" || t == "break;" {
                continue;
            }
            cur_lines.push(t.to_owned());
        }
    }
    flush_case(cur_state, &mut cur_lines, &mut cases, &sv);

    if cases.is_empty() || !cases.contains_key(&entry_state) {
        return (src.to_owned(), false, 0);
    }

    // Reconstruct structured control flow starting from `entry_state`.
    let mut structured_body = Vec::new();
    let mut active_chain = BTreeSet::new();
    reconstruct_cff_path(
        &cases,
        entry_state,
        &mut active_chain,
        1,
        &mut structured_body,
    );

    let mut result = String::new();
    for (idx, line) in lines.iter().enumerate() {
        if idx == ls {
            for sline in &structured_body {
                result.push_str(sline);
                result.push('\n');
            }
            continue;
        }
        if idx > ls && idx <= loop_end {
            continue;
        }
        // Drop the `sv = entry_state;` initialization line immediately before loop.
        let t = line.trim();
        if idx < ls {
            if let Some((lhs, _)) = t.split_once(" = ") {
                if lhs.split_whitespace().last() == Some(sv.as_str()) {
                    continue;
                }
            }
        }
        result.push_str(line);
        result.push('\n');
    }

    (result, true, cases.len())
}

/// Collapse OLLVM ARM64 binary-search `while (...) { if (state == K1) { ... state = K2; } else if (state == K3) { ... } }`
/// dispatcher loops when `>= 3` integer state branches mutate a single state variable.
fn unflatten_if_else_cff_source(src: &str) -> (String, bool, usize) {
    let lines: Vec<&str> = src.lines().collect();
    let mut found_loop: Option<(usize, usize, String, i128)> = None;
    for (idx, line) in lines.iter().enumerate() {
        let t = line.trim();
        if !t.starts_with("while") && !t.starts_with("for (;;)") && t != "do {" {
            continue;
        }
        let mut depth = 0isize;
        let mut loop_end = lines.len();
        for (i, l) in lines.iter().enumerate().skip(idx) {
            for ch in l.chars() {
                if ch == '{' {
                    depth += 1;
                } else if ch == '}' {
                    depth -= 1;
                    if depth == 0 {
                        loop_end = i;
                        break;
                    }
                }
            }
            if depth == 0 && i > idx {
                break;
            }
        }
        if loop_end <= idx + 3 || loop_end >= lines.len() {
            continue;
        }
        // Detect `if (<sv> == <K>) {` or `} else if (<sv> == <K>) {`.
        let mut sv_cand: Option<String> = None;
        let mut branch_count = 0usize;
        for l in &lines[idx + 1..loop_end] {
            let lt = l.trim();
            let cond_opt = lt
                .strip_prefix("if (")
                .or_else(|| lt.strip_prefix("} else if ("))
                .or_else(|| lt.strip_prefix("else if ("))
                .and_then(|r| r.split_once(") {").map(|(c, _)| c.trim()));
            if let Some(cond) = cond_opt
                && let Some((lhs, rhs)) = cond.split_once("==")
            {
                let lv = strip_c_cast_prefix(lhs.trim())
                    .trim_matches(|c| c == '(' || c == ')')
                    .trim();
                let rv = strip_c_cast_prefix(rhs.trim())
                    .trim_matches(|c| c == '(' || c == ')')
                    .trim();
                if parse_c_int(rv).is_some()
                    && !lv.is_empty()
                    && lv.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    if sv_cand.as_deref() == Some(lv) {
                        branch_count += 1;
                    } else if sv_cand.is_none() {
                        sv_cand = Some(lv.to_owned());
                        branch_count = 1;
                    }
                }
            }
        }
        if branch_count >= 3
            && let Some(sv) = sv_cand
        {
            for init_scan in (idx.saturating_sub(16)..idx).rev() {
                let it = lines[init_scan].trim();
                if let Some((lhs, rhs)) = it.split_once(" = ")
                    && lhs.split_whitespace().last() == Some(sv.as_str())
                    && let Some(val) =
                        parse_c_int(strip_c_cast_prefix(rhs.trim_end_matches(';').trim()))
                {
                    found_loop = Some((idx, loop_end, sv, val));
                    break;
                }
            }
            if found_loop.is_some() {
                break;
            }
        }
    }
    let Some((ls, loop_end, sv, entry_state)) = found_loop else {
        return (src.to_owned(), false, 0);
    };
    let mut cases: BTreeMap<i128, CffCaseBlock> = BTreeMap::new();
    let mut cur_state: Option<i128> = None;
    let mut cur_lines: Vec<String> = Vec::new();
    let mut flush = |st: Option<i128>, buf: &mut Vec<String>| {
        if let Some(s) = st {
            cases.insert(s, parse_case_block(s, buf, &sv));
        }
        buf.clear();
    };
    for l in &lines[ls + 1..loop_end] {
        let lt = l.trim();
        let cond_opt = lt
            .strip_prefix("if (")
            .or_else(|| lt.strip_prefix("} else if ("))
            .or_else(|| lt.strip_prefix("else if ("))
            .and_then(|r| r.split_once(") {").map(|(c, _)| c.trim()));
        if let Some(cond) = cond_opt
            && let Some((lhs, rhs)) = cond.split_once("==")
        {
            let lv = strip_c_cast_prefix(lhs.trim())
                .trim_matches(|c| c == '(' || c == ')')
                .trim();
            let rv = strip_c_cast_prefix(rhs.trim())
                .trim_matches(|c| c == '(' || c == ')')
                .trim();
            if lv == sv
                && let Some(k) = parse_c_int(rv)
            {
                flush(cur_state, &mut cur_lines);
                cur_state = Some(k);
                continue;
            }
        }
        if cur_state.is_some() && lt != "}" && lt != "continue;" && lt != "break;" {
            cur_lines.push(lt.to_owned());
        }
    }
    flush(cur_state, &mut cur_lines);
    if cases.len() < 3 || !cases.contains_key(&entry_state) {
        return (src.to_owned(), false, 0);
    }
    let mut structured_body = Vec::new();
    let mut active_chain = BTreeSet::new();
    reconstruct_cff_path(
        &cases,
        entry_state,
        &mut active_chain,
        1,
        &mut structured_body,
    );
    let mut result = String::new();
    for (idx, line) in lines.iter().enumerate() {
        if idx == ls {
            for sline in &structured_body {
                result.push_str(sline);
                result.push('\n');
            }
            continue;
        }
        if idx > ls && idx <= loop_end {
            continue;
        }
        let t = line.trim();
        if idx < ls
            && let Some((lhs, _)) = t.split_once(" = ")
            && lhs.split_whitespace().last() == Some(sv.as_str())
        {
            continue;
        }
        result.push_str(line);
        result.push('\n');
    }
    (result, true, cases.len())
}

fn parse_case_block(state: i128, raw_lines: &[String], sv: &str) -> CffCaseBlock {
    let mut body = Vec::new();
    let mut next = None;

    let mut i = 0usize;
    while i < raw_lines.len() {
        let t = raw_lines[i].trim();
        if t.starts_with("if (") && t.ends_with(") {") && i + 4 < raw_lines.len() {
            let cond =
                strip_outer_parens(t.trim_start_matches("if (").trim_end_matches(") {")).to_owned();
            // Pattern:
            // if (cond) {
            //   sv = Kt;
            // } else {
            //   sv = Kf;
            // }
            if let (Some(kt), Some(kf)) = (
                extract_state_assign(&raw_lines[i + 1], sv),
                if raw_lines[i + 2].trim() == "} else {" {
                    extract_state_assign(&raw_lines[i + 3], sv)
                } else {
                    None
                },
            ) {
                next = Some(NextState::Cond {
                    cond,
                    true_state: kt,
                    false_state: kf,
                });
                break;
            }
        }
        // Single-line `if (cond) { sv = Kt; } else { sv = Kf; }` or `if (cond) sv = Kt; else sv = Kf;`
        if let Some(rest) = t.strip_prefix("if (") {
            if let Some((cond, after)) = rest.split_once(") ") {
                if let Some((true_part, false_part)) = after.split_once(" else ") {
                    let tp = true_part
                        .trim()
                        .trim_matches(|c| c == '{' || c == '}')
                        .trim();
                    let fp = false_part
                        .trim()
                        .trim_matches(|c| c == '{' || c == '}')
                        .trim();
                    if let (Some(kt), Some(kf)) =
                        (extract_state_assign(tp, sv), extract_state_assign(fp, sv))
                    {
                        next = Some(NextState::Cond {
                            cond: strip_outer_parens(cond.trim()).to_owned(),
                            true_state: kt,
                            false_state: kf,
                        });
                        break;
                    }
                } else {
                    let tp = after.trim().trim_matches(|c| c == '{' || c == '}').trim();
                    if let Some(kt) = extract_state_assign(tp, sv) {
                        if let Some(kf) = raw_lines
                            .get(i + 1)
                            .and_then(|l| extract_state_assign(l, sv))
                        {
                            next = Some(NextState::Cond {
                                cond: strip_outer_parens(cond.trim()).to_owned(),
                                true_state: kt,
                                false_state: kf,
                            });
                            break;
                        }
                    }
                }
            }
        }
        // Ternary `sv = cond ? Kt : Kf;`
        if let Some(rhs) = extract_state_rhs(t, sv) {
            let rhs = strip_c_cast_prefix(rhs);
            if let Some((cond, branches)) = rhs.split_once(" ? ") {
                if let Some((kt_s, kf_s)) = branches.split_once(" : ") {
                    if let (Some(kt), Some(kf)) = (
                        parse_c_int(strip_c_cast_prefix(kt_s)),
                        parse_c_int(strip_c_cast_prefix(kf_s)),
                    ) {
                        next = Some(NextState::Cond {
                            cond: strip_outer_parens(cond).to_owned(),
                            true_state: kt,
                            false_state: kf,
                        });
                        break;
                    }
                }
            } else if let Some(k) = parse_c_int(rhs) {
                next = Some(NextState::Uncond(k));
                i += 1;
                continue;
            }
        }
        if t.starts_with("return") {
            next = Some(NextState::Return(t.to_owned()));
            break;
        }
        body.push(t.to_owned());
        i += 1;
    }

    CffCaseBlock {
        _state: state,
        body,
        next,
    }
}

fn strip_c_cast_prefix(s: &str) -> &str {
    let mut cur = s.trim();
    while let Some(after) = cur.strip_prefix('(') {
        let Some((inside, rest)) = after.split_once(')') else {
            break;
        };
        if inside.contains("_t") || matches!(inside.trim(), "int" | "unsigned" | "long" | "short") {
            cur = rest.trim();
        } else {
            break;
        }
    }
    cur
}

fn extract_state_rhs<'a>(line: &'a str, sv: &str) -> Option<&'a str> {
    let t = line.trim().trim_end_matches(';');
    let (lhs, rhs) = t.split_once(" = ")?;
    if lhs.trim() == sv {
        Some(strip_c_cast_prefix(rhs.trim()))
    } else {
        None
    }
}

fn extract_state_assign(line: &str, sv: &str) -> Option<i128> {
    extract_state_rhs(line, sv).and_then(parse_c_int)
}

fn reconstruct_cff_path(
    cases: &BTreeMap<i128, CffCaseBlock>,
    state: i128,
    active: &mut BTreeSet<i128>,
    indent: usize,
    out: &mut Vec<String>,
) {
    let pad = "  ".repeat(indent);
    if !active.insert(state) {
        out.push(format!(
            "{pad}continue; /* back-edge to state 0x{state:x} */"
        ));
        return;
    }

    if let Some(block) = cases.get(&state) {
        let mut cursor_block = block;
        loop {
            for stmt in &cursor_block.body {
                out.push(format!("{pad}{stmt}"));
            }
            match &cursor_block.next {
                Some(NextState::Return(ret)) => {
                    out.push(format!("{pad}{ret}"));
                    break;
                }
                Some(NextState::Uncond(next_st)) => {
                    if *next_st == state || active.contains(next_st) {
                        out.push(format!("{pad}continue; /* loop state 0x{next_st:x} */"));
                        break;
                    }
                    if let Some(nb) = cases.get(next_st) {
                        active.insert(*next_st);
                        cursor_block = nb;
                        continue;
                    }
                    break;
                }
                Some(NextState::Cond {
                    cond,
                    true_state,
                    false_state,
                }) => {
                    // Detect natural `while (cond)` if one branch immediately cycles back to `state`!
                    if active.contains(false_state) && !active.contains(true_state) {
                        out.push(format!("{pad}if ({cond}) {{"));
                        reconstruct_cff_path(cases, *true_state, active, indent + 1, out);
                        out.push(format!("{pad}}}"));
                    } else {
                        out.push(format!("{pad}if ({cond}) {{"));
                        reconstruct_cff_path(cases, *true_state, active, indent + 1, out);
                        out.push(format!("{pad}}} else {{"));
                        reconstruct_cff_path(cases, *false_state, active, indent + 1, out);
                        out.push(format!("{pad}}}"));
                    }
                    break;
                }
                None => break,
            }
        }
    } else {
        out.push(format!("{pad}/* missing state 0x{state:x} */"));
    }

    active.remove(&state);
}

// ---------------------------------------------------------------------------
// Pass 3: `.init_array` Constructor Sandboxed Emulated String Decryptor
// ---------------------------------------------------------------------------

/// Discover ELF `.init_array` / PE `.CRT$XCU` constructor functions, emulate each in
/// `crate::emulate` with bounded steps, extract mutated writable UTF-8 strings, and return
/// both the decoded strings and substituted source code.
pub fn decrypt_init_array_strings(
    image: &Image,
    binary_path: &Path,
) -> Result<Vec<DecryptedString>> {
    let bytes = std::fs::read(binary_path)?;
    let Ok(obj) = object::File::parse(&*bytes) else {
        return Ok(Vec::new());
    };
    let ptr_size = match image.info.architecture.as_str() {
        "aarch64" | "x86_64" | "riscv64" => 8usize,
        _ => 4usize,
    };

    let mut init_vas = Vec::new();
    for sec in obj.sections() {
        let Ok(name) = sec.name() else {
            continue;
        };
        if matches!(
            name,
            ".init_array" | ".ctors" | ".CRT$XCU" | "__mod_init_func"
        ) {
            let mapped = image
                .read_mapped_prefix(sec.address(), (sec.size() as usize).min(64 * 1024))
                .map(|mb| mb.bytes)
                .unwrap_or_else(|_| sec.data().unwrap_or(&[]).to_vec());
            for chunk in mapped.chunks_exact(ptr_size) {
                let va = if ptr_size == 8 {
                    u64::from_le_bytes(chunk.try_into().unwrap())
                } else {
                    u64::from(u32::from_le_bytes(chunk.try_into().unwrap()))
                };
                if va != 0 && va != u64::MAX && !init_vas.contains(&va) {
                    init_vas.push(va);
                }
            }
        }
    }
    if let Some(hdr) = crate::apple_bundle::inspect_macho_headers(&bytes) {
        for va in hdr.mod_init_vas {
            if va != 0 && !init_vas.contains(&va) {
                init_vas.push(va);
            }
        }
    }

    let mut results = Vec::new();
    let mut seen_addrs = BTreeSet::new();

    let env = emulate::Environment {
        image,
        callee_name: &|_| None,
        function_start: &|_| false,
        slot_name: &|_| None,
        import_stub: &|_| false,
        defined: &|_| None,
    };

    for init_va in init_vas.into_iter().take(16) {
        let mut req = emulate::Request::default();
        req.entry = init_va;
        req.builtin_stubs = true;
        req.unknown_calls = Some(emulate::UnknownCalls::Return(0));
        req.limits.max_instructions = 250_000;
        req.limits.max_written = 1024 * 1024;
        let render = emulate::Render {
            full: true,
            offset: 0,
            limit: 64,
            include_stack: false,
        };
        let Ok(Ok(report)) = emulate::run(&env, &req, render) else {
            continue;
        };

        if let Some(ranges) = report
            .body
            .get("memory_written")
            .and_then(|mw| mw.get("ranges"))
            .and_then(|v| v.as_array())
        {
            for r in ranges {
                let Some(addr_str) = r.get("address").and_then(|v| v.as_str()) else {
                    continue;
                };
                let Ok(base) = u64::from_str_radix(addr_str.trim_start_matches("0x"), 16) else {
                    continue;
                };
                let text_opt = r
                    .get("text")
                    .and_then(|v| v.as_str())
                    .map(str::to_owned)
                    .or_else(|| {
                        let hex = r.get("bytes").and_then(|v| v.as_str())?;
                        let raw: Vec<u8> = (0..hex.len() / 2)
                            .filter_map(|k| u8::from_str_radix(&hex[k * 2..k * 2 + 2], 16).ok())
                            .collect();
                        extract_c_string_from_written(&raw)
                    });
                if let Some(s) = text_opt {
                    if s.len() >= 4 && seen_addrs.insert(base) {
                        results.push(DecryptedString {
                            address: format!("0x{base:x}"),
                            value: s,
                            init_function: format!("0x{init_va:x}"),
                        });
                    }
                }
            }
        }
    }

    Ok(results)
}

fn read_mapped_cstr(image: &Image, va: u64, cap: usize) -> Option<String> {
    if va == 0 {
        return None;
    }
    let bytes = image.read_mapped_prefix(va, cap).ok()?.bytes;
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let s = std::str::from_utf8(&bytes[..end]).ok()?.trim().to_owned();
    (!s.is_empty()).then_some(s)
}

fn read_mapped_ptr(image: &Image, va: u64, ptr_size: usize) -> Option<u64> {
    let mb = image.read_mapped_prefix(va, ptr_size).ok()?;
    let b = mb.bytes.get(..ptr_size)?;
    Some(if ptr_size == 8 {
        u64::from_le_bytes(b.try_into().ok()?)
    } else {
        u64::from(u32::from_le_bytes(b.try_into().ok()?))
    })
}

/// Emulate `JNI_OnLoad` with the smart JNIEnv*/JavaVM* arena to intercept `RegisterNatives`
/// (`JNINativeInterface` slot 215) and recover dynamic `DEX-VMP` / obfuscated JNI bindings.
pub fn recover_dex_vmp_bindings(image: &Image, binary_path: &Path) -> Vec<DexVmpBinding> {
    let Ok(bytes) = std::fs::read(binary_path) else {
        return Vec::new();
    };
    let Ok(obj) = object::File::parse(&*bytes) else {
        return Vec::new();
    };
    let mut jni_onload_va = None;
    for sym in obj.dynamic_symbols().chain(obj.symbols()) {
        if let Ok(nm) = sym.name()
            && (nm == "JNI_OnLoad" || nm == "_JNI_OnLoad")
            && sym.address() != 0
        {
            jni_onload_va = Some(sym.address());
            break;
        }
    }
    if jni_onload_va.is_none()
        && let Ok(exps) = obj.exports()
    {
        for e in exps.flatten() {
            if let Ok(nm) = std::str::from_utf8(match e.name() {
                object::NameOrOrdinal::Name(b) => b,
                _ => continue,
            }) && (nm == "JNI_OnLoad" || nm == "_JNI_OnLoad")
                && let object::ExportTarget::Address { address } = e.target()
            {
                jni_onload_va = Some(address);
                break;
            }
        }
    }
    let Some(onload_va) = jni_onload_va else {
        return Vec::new();
    };

    let ptr_size = match image.info.architecture.as_str() {
        "aarch64" | "x86_64" | "riscv64" => 8usize,
        _ => 4usize,
    };
    let env = emulate::Environment {
        image,
        callee_name: &|_| None,
        function_start: &|_| false,
        slot_name: &|_| None,
        import_stub: &|_| false,
        defined: &|_| None,
    };
    let req = emulate::build_smart_probe_request(image, onload_va, "JNI_OnLoad", 120_000, 12);
    let Ok(Ok(rep)) = emulate::run(
        &env,
        &req,
        emulate::Render {
            full: false,
            offset: 0,
            limit: 16,
            include_stack: false,
        },
    ) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    let Some(rows) = rep
        .body
        .get("calls")
        .and_then(|c| c.get("rows"))
        .and_then(|r| r.as_array())
    else {
        return out;
    };

    for row in rows {
        if row.get("kind").and_then(|k| k.as_str()) != Some("smart_jni_register_natives") {
            continue;
        }
        let Some(args) = row.get("arguments").and_then(|a| a.as_array()) else {
            continue;
        };
        let methods_ptr = args
            .get(2)
            .and_then(|v| v.as_str())
            .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            .unwrap_or(0);
        let count = args
            .get(3)
            .and_then(|v| v.as_str())
            .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            .unwrap_or(0)
            .min(64) as usize;
        let stride = (ptr_size * 3) as u64;
        for i in 0..count {
            let entry_va = methods_ptr + (i as u64) * stride;
            let name_ptr = read_mapped_ptr(image, entry_va, ptr_size).unwrap_or(0);
            let sig_ptr = read_mapped_ptr(image, entry_va + ptr_size as u64, ptr_size).unwrap_or(0);
            let fn_ptr =
                read_mapped_ptr(image, entry_va + (ptr_size * 2) as u64, ptr_size).unwrap_or(0);
            if fn_ptr == 0 {
                continue;
            }
            let java_method =
                read_mapped_cstr(image, name_ptr, 128).unwrap_or_else(|| format!("vmp_method_{i}"));
            let signature = read_mapped_cstr(image, sig_ptr, 128).unwrap_or_else(|| "()V".into());
            let opcode_handlers =
                crate::instruction_window::decode_window(image, fn_ptr, 64, false)
                    .map(|w| {
                        w.instructions
                            .iter()
                            .filter(|ins| {
                                let d = ins.instruction.to_ascii_lowercase();
                                d.starts_with("br ") || d.starts_with("jmp ") || d.starts_with("b.")
                            })
                            .count()
                    })
                    .unwrap_or(0);
            out.push(DexVmpBinding {
                java_method,
                signature,
                native_va: format!("0x{fn_ptr:x}"),
                opcode_handlers,
            });
        }
    }
    for static_b in scan_static_jni_native_method_tables(image) {
        if !out
            .iter()
            .any(|e| e.java_method == static_b.java_method && e.native_va == static_b.native_va)
        {
            out.push(static_b);
        }
    }
    out
}

fn is_valid_java_ident_name(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (1..=128).contains(&s.len())
        && (first.is_ascii_alphabetic() || first == b'_' || first == b'$')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
}

fn is_valid_jni_signature(s: &str) -> bool {
    if !(3..=256).contains(&s.len()) || !s.starts_with('(') {
        return false;
    }
    let Some((params, ret)) = s[1..].split_once(')') else {
        return false;
    };
    if !params
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'[' | b'/' | b';' | b'_' | b'$'))
    {
        return false;
    }
    if matches!(ret, "V" | "Z" | "B" | "C" | "S" | "I" | "J" | "F" | "D") {
        return true;
    }
    let trimmed = ret.trim_start_matches('[');
    if trimmed.len() == 1
        && matches!(
            trimmed.as_bytes()[0],
            b'Z' | b'B' | b'C' | b'S' | b'I' | b'J' | b'F' | b'D'
        )
    {
        return true;
    }
    trimmed.starts_with('L')
        && trimmed.ends_with(';')
        && trimmed.len() >= 3
        && trimmed[1..trimmed.len() - 1]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'$'))
}

/// Statically scan non-executable mapped data segments of an `Image` (bounded to `16 MiB`)
/// for pointer-aligned `JNINativeMethod` `(name_ptr, sig_ptr, fn_ptr)` triples.
pub fn scan_static_jni_native_method_tables(image: &Image) -> Vec<DexVmpBinding> {
    let ptr_size = match image.info.architecture.as_str() {
        "aarch64" | "x86_64" | "riscv64" => 8usize,
        _ => 4usize,
    };
    let is_arm32 = image.info.architecture == "arm";
    let exec_ranges: Vec<(u64, u64)> = image
        .info
        .segments
        .iter()
        .filter(|s| s.executable)
        .map(|s| {
            let sz = s.memory_size.max(s.file_size);
            (s.address, s.address.saturating_add(sz))
        })
        .collect();
    let in_exec = |va: u64| {
        let m = if is_arm32 { va & !1 } else { va };
        exec_ranges.iter().any(|&(s, e)| m >= s && m < e)
    };
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut scanned = 0usize;
    const MAX_DATA_SCAN: usize = 16 * 1024 * 1024;
    for seg in &image.info.segments {
        if seg.executable || scanned >= MAX_DATA_SCAN {
            continue;
        }
        let seg_len = usize::try_from(seg.file_size)
            .unwrap_or(0)
            .min(MAX_DATA_SCAN - scanned);
        if seg_len < ptr_size * 3 {
            continue;
        }
        let mut buf = Vec::with_capacity(seg_len.min(64 * 1024));
        let mut cur = seg.address;
        let mut rem = seg_len;
        while rem > 0 {
            let step = rem.min(4096);
            let Ok(chunk) = image.read_mapped_prefix(cur, step) else {
                break;
            };
            if chunk.bytes.is_empty() {
                break;
            }
            let got = chunk.bytes.len();
            buf.extend_from_slice(&chunk.bytes);
            cur = cur.saturating_add(got as u64);
            rem = rem.saturating_sub(got);
            if got < step {
                break;
            }
        }
        if buf.len() < ptr_size * 3 {
            continue;
        }
        scanned += buf.len();
        let mut off = 0usize;
        while off + ptr_size * 3 <= buf.len() && out.len() < 128 {
            let rd_p = |o: usize| -> u64 {
                if ptr_size == 8 {
                    u64::from_le_bytes(buf[o..o + 8].try_into().unwrap())
                } else {
                    u64::from(u32::from_le_bytes(buf[o..o + 4].try_into().unwrap()))
                }
            };
            let name_ptr = rd_p(off);
            let sig_ptr = rd_p(off + ptr_size);
            let fn_ptr = rd_p(off + ptr_size * 2);
            if name_ptr != 0
                && sig_ptr != 0
                && in_exec(fn_ptr)
                && let Some(sig) = read_mapped_cstr(image, sig_ptr, 256)
                && is_valid_jni_signature(&sig)
                && let Some(name) = read_mapped_cstr(image, name_ptr, 128)
                && is_valid_java_ident_name(&name)
            {
                let masked = if is_arm32 { fn_ptr & !1 } else { fn_ptr };
                if seen.insert((name.clone(), masked)) {
                    out.push(DexVmpBinding {
                        java_method: name,
                        signature: sig,
                        native_va: format!("0x{masked:x}"),
                        opcode_handlers: 0,
                    });
                }
                off += ptr_size * 3;
                continue;
            }
            off += ptr_size;
        }
    }
    out
}

/// Statically scan raw ELF `.so` bytes (applying `dynamic_relocations` addends for `.data.rel.ro`)
/// for `JNINativeMethod` `(name_ptr, sig_ptr, fn_ptr)` triples.
pub fn scan_static_jni_native_method_tables_bytes(so_bytes: &[u8]) -> Vec<DexVmpBinding> {
    use object::ObjectSection;
    let Ok(obj) = object::File::parse(so_bytes) else {
        return Vec::new();
    };
    let ptr_size = if obj.is_64() { 8usize } else { 4usize };
    let is_arm32 = matches!(obj.architecture(), object::Architecture::Arm);
    let mut exec_ranges = Vec::new();
    let mut va_slices: Vec<(u64, &[u8])> = Vec::new();
    for sec in obj.sections() {
        let addr = sec.address();
        let sz = sec.size();
        if addr == 0 || sz == 0 {
            continue;
        }
        if matches!(sec.kind(), object::SectionKind::Text) {
            exec_ranges.push((addr, addr.saturating_add(sz)));
        }
        if let Ok(data) = sec.data()
            && !data.is_empty()
        {
            va_slices.push((addr, data));
        }
    }
    let in_exec = |va: u64| {
        let m = if is_arm32 { va & !1 } else { va };
        exec_ranges.iter().any(|&(s, e)| m >= s && m < e)
    };
    let read_cstr_va = |va: u64, cap: usize| -> Option<String> {
        for &(base, data) in &va_slices {
            if va >= base && (va - base) < data.len() as u64 {
                let start = (va - base) as usize;
                let end = data.len().min(start + cap);
                let slice = &data[start..end];
                let nul = slice.iter().position(|&b| b == 0)?;
                let raw = &slice[..nul];
                if raw.iter().all(|&b| (0x20..=0x7E).contains(&b)) {
                    return std::str::from_utf8(raw).ok().map(str::to_owned);
                }
                return None;
            }
        }
        None
    };
    let mut relocs = std::collections::HashMap::<u64, u64>::new();
    for (addr, rel) in obj.dynamic_relocations().into_iter().flatten() {
        let add = rel.addend();
        if add > 0 {
            relocs.insert(addr, add as u64);
        }
    }

    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut scanned = 0usize;
    const MAX_DATA_SCAN: usize = 16 * 1024 * 1024;
    for sec in obj.sections() {
        if scanned >= MAX_DATA_SCAN
            || !matches!(
                sec.kind(),
                object::SectionKind::Data
                    | object::SectionKind::ReadOnlyData
                    | object::SectionKind::ReadOnlyDataWithRel
            )
        {
            continue;
        }
        let base = sec.address();
        let Ok(data) = sec.data() else {
            continue;
        };
        let limit = data.len().min(MAX_DATA_SCAN - scanned);
        scanned += limit;
        let mut off = 0usize;
        while off + ptr_size * 3 <= limit && out.len() < 128 {
            let rd_p = |o: usize| -> u64 {
                let va = base.saturating_add(o as u64);
                if let Some(&rel_v) = relocs.get(&va) {
                    return rel_v;
                }
                if ptr_size == 8 {
                    u64::from_le_bytes(data[o..o + 8].try_into().unwrap())
                } else {
                    u64::from(u32::from_le_bytes(data[o..o + 4].try_into().unwrap()))
                }
            };
            let name_ptr = rd_p(off);
            let sig_ptr = rd_p(off + ptr_size);
            let fn_ptr = rd_p(off + ptr_size * 2);
            if name_ptr != 0
                && sig_ptr != 0
                && in_exec(fn_ptr)
                && let Some(sig) = read_cstr_va(sig_ptr, 256)
                && is_valid_jni_signature(&sig)
                && let Some(name) = read_cstr_va(name_ptr, 128)
                && is_valid_java_ident_name(&name)
            {
                let masked = if is_arm32 { fn_ptr & !1 } else { fn_ptr };
                if seen.insert((name.clone(), masked)) {
                    out.push(DexVmpBinding {
                        java_method: name,
                        signature: sig,
                        native_va: format!("0x{masked:x}"),
                        opcode_handlers: 0,
                    });
                }
                off += ptr_size * 3;
                continue;
            }
            off += ptr_size;
        }
    }
    out
}

fn extract_c_string_from_written(buf: &[u8]) -> Option<String> {
    let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let slice = &buf[..nul];
    if slice.len() < 4 {
        return None;
    }
    if slice.iter().all(|&b| b.is_ascii_graphic() || b == b' ') {
        std::str::from_utf8(slice).ok().map(str::to_owned)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Pass 4: Static VM Dispatcher & Indirect Handler Table Analyzer
// ---------------------------------------------------------------------------

fn classify_vm_handler_instructions(mnemonics: &[String]) -> &'static str {
    let joined = mnemonics.join(" ; ").to_ascii_lowercase();
    let has_indirect_jump = mnemonics.iter().any(|m| {
        let l = m.to_ascii_lowercase();
        l.starts_with("br ")
            || (l.starts_with("jmp ") && !l.contains("0x"))
            || l.starts_with("bx ")
            || l.starts_with("jr ")
    });
    let ends_with_ret = mnemonics
        .last()
        .is_some_and(|m| m.to_ascii_lowercase().starts_with("ret"));
    if ends_with_ret && !has_indirect_jump {
        return "vm_exit";
    }
    if mnemonics.iter().any(|m| {
        let l = m.to_ascii_lowercase();
        l.starts_with("bl ")
            || l.starts_with("blr ")
            || l.starts_with("call ")
            || l.starts_with("jal ")
            || l.starts_with("jalr ")
    }) {
        return "call_bridge";
    }
    if mnemonics.iter().any(|m| {
        let l = m.to_ascii_lowercase();
        l.starts_with("eor ")
            || l.starts_with("xor ")
            || l.starts_with("bic ")
            || l.starts_with("orn ")
            || l.starts_with("and ")
            || l.starts_with("orr ")
            || l.starts_with("or ")
            || l.starts_with("lsl ")
            || l.starts_with("lsr ")
            || l.starts_with("shl ")
            || l.starts_with("shr ")
            || l.starts_with("ror ")
    }) {
        return "alu_xor_bit";
    }
    if mnemonics.iter().any(|m| {
        let l = m.to_ascii_lowercase();
        l.starts_with("b.")
            || l.starts_with("cbz ")
            || l.starts_with("cbnz ")
            || l.starts_with("tbz ")
            || l.starts_with("tbnz ")
            || l.starts_with("csel ")
            || l.starts_with("cmov")
            || l.starts_with("je ")
            || l.starts_with("jne ")
            || l.starts_with("jg ")
            || l.starts_with("jl ")
            || l.starts_with("ja ")
            || l.starts_with("jb ")
    }) {
        return "branch_cond";
    }
    if mnemonics.iter().any(|m| {
        let l = m.to_ascii_lowercase();
        ((l.starts_with("add ") || l.starts_with("sub ")) && !l.contains("sp,"))
            || l.starts_with("mul ")
            || l.starts_with("madd ")
            || l.starts_with("msub ")
            || l.starts_with("imul ")
            || l.starts_with("neg ")
    }) {
        return "alu_add_sub";
    }
    if joined.contains("str")
        || joined.contains("stp")
        || joined.contains("push ")
        || joined.contains("], ")
    {
        return "stack_store";
    }
    if joined.contains("ldr")
        || joined.contains("ldp")
        || joined.contains("pop ")
        || joined.contains(", [")
    {
        return "stack_load";
    }
    "vm_dispatch_step"
}

pub fn analyze_vm_dispatcher_in_image(
    image: &Image,
    bytes: &[u8],
    target_va: u64,
) -> VmDispatcherAnalysis {
    let arch = image.info.architecture.as_str();
    let ptr_size = match arch {
        "aarch64" | "x86_64" | "riscv64" => 8usize,
        _ => 4usize,
    };
    let code_align_mask = match arch {
        "aarch64" => 3u64,
        "riscv64" | "riscv32" => 1u64,
        _ => 0u64,
    };

    let mut indirect_dispatch_detected = false;
    let mut hinted_vas = BTreeSet::new();
    if let Ok(win) = crate::instruction_window::decode_window(image, target_va, 64, false) {
        for ins in &win.instructions {
            let low = ins.instruction.to_ascii_lowercase();
            if low.starts_with("br ")
                || (low.starts_with("jmp ") && !low.starts_with("jmp 0x"))
                || low.starts_with("bx ")
                || low.starts_with("jr ")
            {
                indirect_dispatch_detected = true;
            }
            for tok in low.split(|c: char| !c.is_ascii_hexdigit() && c != 'x') {
                if let Some(hex_s) = tok.strip_prefix("0x")
                    && let Ok(v) = u64::from_str_radix(hex_s, 16)
                    && v >= 0x100
                {
                    hinted_vas.insert(v);
                }
            }
        }
    }

    let mut exec_ranges: Vec<(u64, u64)> = Vec::new();
    let mut table_sections: Vec<(u64, Vec<u8>)> = Vec::new();
    if let Ok(obj) = object::File::parse(bytes) {
        for sec in obj.sections() {
            let sz = sec.size();
            if sz == 0 {
                continue;
            }
            let addr = sec.address();
            if sec.kind() == object::SectionKind::Text {
                exec_ranges.push((addr, addr.saturating_add(sz)));
            }
            let sec_name = sec.name().unwrap_or("");
            let is_candidate_data = matches!(
                sec.kind(),
                object::SectionKind::ReadOnlyData
                    | object::SectionKind::ReadOnlyDataWithRel
                    | object::SectionKind::Data
                    | object::SectionKind::Text
            ) || sec_name.contains("rodata")
                || sec_name.contains("rdata")
                || sec_name.contains("const")
                || sec_name.contains("data");
            if is_candidate_data
                && let Ok(raw) = sec.data()
                && !raw.is_empty()
            {
                let cap = raw.len().min(512 * 1024);
                table_sections.push((addr, raw[..cap].to_vec()));
            }
        }
    }

    let in_exec = |va: u64| -> bool {
        if va == 0 || (va & code_align_mask) != 0 {
            return false;
        }
        exec_ranges.iter().any(|&(lo, hi)| va >= lo && va < hi)
    };

    // Search for the highest-scoring handler table (direct pointer table or 32-bit PC-relative offset table).
    let mut best_table: Option<(i64, u64, &'static str, Vec<u64>)> = None;

    for (sec_va, data) in &table_sections {
        // Mode A: Direct pointer table (`u64` or `u32` aligned)
        let mut idx = 0usize;
        while idx + ptr_size * 4 <= data.len() {
            let mut entries = Vec::new();
            let mut cur = idx;
            while cur + ptr_size <= data.len() && entries.len() < 256 {
                let val = if ptr_size == 8 {
                    u64::from_le_bytes(data[cur..cur + 8].try_into().unwrap())
                } else {
                    u64::from(u32::from_le_bytes(data[cur..cur + 4].try_into().unwrap()))
                };
                if in_exec(val) {
                    entries.push(val);
                    cur += ptr_size;
                } else {
                    break;
                }
            }
            if entries.len() >= 4 {
                let distinct: BTreeSet<u64> = entries.iter().copied().collect();
                if distinct.len() >= 2 {
                    let t_va = sec_va.saturating_add(idx as u64);
                    let proximity_bonus = if hinted_vas.contains(&t_va) {
                        10_000i64
                    } else if t_va >= target_va.saturating_sub(0x10_0000)
                        && t_va <= target_va.saturating_add(0x10_0000)
                    {
                        500i64
                    } else {
                        0i64
                    };
                    let score = (entries.len() as i64) * 10
                        + (distinct.len() as i64) * 25
                        + proximity_bonus;
                    if best_table.as_ref().is_none_or(|b| score > b.0) {
                        best_table = Some((score, t_va, "direct_ptr", entries));
                    }
                }
                idx = cur;
            } else {
                idx += ptr_size;
            }
        }

        // Mode B: 32-bit signed relative offset table (`table_va + rel32`)
        let mut r_idx = 0usize;
        while r_idx + 16 <= data.len() {
            let t_va = sec_va.saturating_add(r_idx as u64);
            let mut entries = Vec::new();
            let mut cur = r_idx;
            while cur + 4 <= data.len() && entries.len() < 256 {
                let rel = i32::from_le_bytes(data[cur..cur + 4].try_into().unwrap());
                if rel == 0 || rel.unsigned_abs() > 0x0100_0000 {
                    break;
                }
                let target = t_va.wrapping_add_signed(i64::from(rel));
                if in_exec(target) {
                    entries.push(target);
                    cur += 4;
                } else {
                    break;
                }
            }
            if entries.len() >= 4 {
                let distinct: BTreeSet<u64> = entries.iter().copied().collect();
                if distinct.len() >= 3 {
                    let proximity_bonus = if hinted_vas.contains(&t_va) {
                        10_000i64
                    } else {
                        0
                    };
                    let score =
                        (entries.len() as i64) * 8 + (distinct.len() as i64) * 20 + proximity_bonus;
                    if best_table.as_ref().is_none_or(|b| score > b.0) {
                        best_table = Some((score, t_va, "rel32_offset", entries));
                    }
                }
                r_idx = cur;
            } else {
                r_idx += 4;
            }
        }
    }

    let Some((_, table_va, encoding, handler_vas)) = best_table else {
        return VmDispatcherAnalysis {
            dispatcher_va: format!("0x{target_va:x}"),
            indirect_dispatch_detected,
            table_va: None,
            table_encoding: "none".into(),
            handler_count: 0,
            distinct_handlers: 0,
            handlers: Vec::new(),
        };
    };

    let distinct_handlers = handler_vas.iter().copied().collect::<BTreeSet<_>>().len();
    let mut handlers = Vec::new();
    for (opcode, &h_va) in handler_vas.iter().take(64).enumerate() {
        let (semantic_class, instruction_count, preview) = if let Ok(win) =
            crate::instruction_window::decode_window(image, h_va, 16, false)
            && !win.instructions.is_empty()
        {
            let mut mnems: Vec<String> = Vec::new();
            for ins in &win.instructions {
                let txt = ins.instruction.clone();
                let low = txt.to_ascii_lowercase();
                let is_term = low == "ret"
                    || low.starts_with("ret ")
                    || low == "retn"
                    || low.starts_with("br ")
                    || low.starts_with("jmp ")
                    || low.starts_with("bx ")
                    || low.starts_with("jr ");
                mnems.push(txt);
                if is_term {
                    break;
                }
            }
            let cls = classify_vm_handler_instructions(&mnems).to_owned();
            let prev = mnems.iter().take(4).cloned().collect::<Vec<_>>().join("; ");
            (cls, mnems.len(), prev)
        } else {
            ("undecoded_handler".to_owned(), 0, String::new())
        };
        handlers.push(VmHandlerEntry {
            opcode,
            handler_va: format!("0x{h_va:x}"),
            semantic_class,
            instruction_count,
            preview,
        });
    }

    VmDispatcherAnalysis {
        dispatcher_va: format!("0x{target_va:x}"),
        indirect_dispatch_detected,
        table_va: Some(format!("0x{table_va:x}")),
        table_encoding: encoding.to_owned(),
        handler_count: handler_vas.len(),
        distinct_handlers,
        handlers,
    }
}

pub fn analyze_vm_dispatcher(binary_path: &Path, target_va: u64) -> Result<VmDispatcherAnalysis> {
    let bytes = std::fs::read(binary_path)?;
    let image = Image::open(binary_path)?;
    Ok(analyze_vm_dispatcher_in_image(&image, &bytes, target_va))
}

// ---------------------------------------------------------------------------
// Pass 5: Nuitka C-Compiled Python Binary Detector & Constant Pool Inspector
// ---------------------------------------------------------------------------

fn demangle_nuitka_module_symbol(raw_after_prefix: &str) -> String {
    let mut out = String::new();
    let bytes = raw_after_prefix.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            if bytes.get(i + 1) == Some(&b'$') {
                // Nuitka escapes non-ident char as `$$<hex_or_dec>$`, e.g. `$$45$` -> `-`
                let mut end = i + 2;
                while end < bytes.len() && bytes[end].is_ascii_digit() {
                    end += 1;
                }
                if end > i + 2 && bytes.get(end) == Some(&b'$') {
                    if let Ok(code) = raw_after_prefix[i + 2..end].parse::<u8>()
                        && (code as char).is_ascii_graphic()
                    {
                        out.push(code as char);
                        i = end + 1;
                        continue;
                    }
                }
            }
            out.push('.');
            i += 1;
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out.trim_matches('.').to_owned()
}

fn is_valid_nuitka_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$')
}

pub fn inspect_nuitka_bytes(bytes: &[u8]) -> NuitkaInspectReport {
    const MARKERS: [&str; 8] = [
        "__constants_data",
        "Nuitka_FunctionObject",
        "Nuitka_Function_New",
        "Nuitka_FrameObject",
        "modulecode_",
        "const_str_plain_",
        "NUITKA_ONEFILE_PARENT",
        "__nuitka_version__",
    ];

    let mut markers_found = BTreeSet::new();
    let mut modules_map: BTreeMap<String, NuitkaModuleEntry> = BTreeMap::new();
    let mut constants_set: BTreeSet<String> = BTreeSet::new();
    let mut python_version_hint: Option<String> = None;

    // 1. Symbol table + section scan via `object` when valid ELF/PE/Mach-O
    let mut ro_chunks: Vec<&[u8]> = Vec::new();
    if let Ok(obj) = object::File::parse(bytes) {
        for sym in obj.symbols().chain(obj.dynamic_symbols()) {
            let Ok(raw_name) = sym.name() else {
                continue;
            };
            let clean = raw_name.trim_start_matches('_');
            for mk in MARKERS {
                let mk_trim = mk.trim_start_matches('_');
                if clean.contains(mk_trim) {
                    markers_found.insert(mk.to_owned());
                }
            }
            if let Some(rest) = clean.strip_prefix("modulecode_")
                && !rest.is_empty()
            {
                markers_found.insert("modulecode_".into());
                let py_mod = if raw_name.contains("modulecode___main__") {
                    "__main__".to_owned()
                } else {
                    demangle_nuitka_module_symbol(rest)
                };
                if !py_mod.is_empty() {
                    let addr = (sym.address() != 0).then(|| format!("0x{:x}", sym.address()));
                    modules_map
                        .entry(py_mod.clone())
                        .or_insert(NuitkaModuleEntry {
                            python_module: py_mod,
                            entry_symbol: raw_name.to_owned(),
                            address: addr,
                        });
                }
            } else if let Some(c_ident) = clean.strip_prefix("const_str_plain_")
                && c_ident.len() >= 2
                && constants_set.len() < 128
            {
                markers_found.insert("const_str_plain_".into());
                constants_set.insert(c_ident.to_owned());
            }
        }
        for sec in obj.sections() {
            if matches!(
                sec.kind(),
                object::SectionKind::ReadOnlyData
                    | object::SectionKind::ReadOnlyString
                    | object::SectionKind::Data
            ) && let Ok(d) = sec.data()
                && !d.is_empty()
            {
                ro_chunks.push(&d[..d.len().min(2 * 1024 * 1024)]);
            }
        }
    }

    // 2. Bounded raw byte scan for stripped binaries / PE exports / onefile bootstrap
    let scan_cap = bytes.len().min(8 * 1024 * 1024);
    let head = &bytes[..scan_cap];
    let lossy = String::from_utf8_lossy(head);
    for mk in MARKERS {
        if lossy.contains(mk) {
            markers_found.insert(mk.to_owned());
        }
    }

    // Detect `python3.XX` / `python3XX` version hints
    for minor in (8..=14).rev() {
        let dotted = format!("python3.{minor}");
        let compact = format!("python3{minor}");
        if lossy.to_ascii_lowercase().contains(&dotted)
            || lossy.to_ascii_lowercase().contains(&compact)
        {
            python_version_hint = Some(format!("3.{minor}"));
            break;
        }
    }

    // Recover `modulecode_<ident>` and `const_str_plain_<ident>` from raw bytes even if stripped
    let needle_mod = b"modulecode_";
    let mut pos = 0usize;
    while pos + needle_mod.len() < head.len() {
        let Some(rel) = head[pos..]
            .windows(needle_mod.len())
            .position(|w| w == needle_mod)
        else {
            break;
        };
        let start = pos + rel;
        let ident_start = start + needle_mod.len();
        let mut end = ident_start;
        while end < head.len() && end - ident_start < 128 && is_valid_nuitka_ident_byte(head[end]) {
            end += 1;
        }
        if end > ident_start {
            let raw_ident = std::str::from_utf8(&head[ident_start..end]).unwrap_or("");
            let full_sym = format!("modulecode_{raw_ident}");
            let py_mod = if raw_ident == "__main__" {
                "__main__".to_owned()
            } else {
                demangle_nuitka_module_symbol(raw_ident)
            };
            if !py_mod.is_empty() {
                modules_map
                    .entry(py_mod.clone())
                    .or_insert(NuitkaModuleEntry {
                        python_module: py_mod,
                        entry_symbol: full_sym,
                        address: None,
                    });
            }
        }
        pos = end.max(start + 1);
    }

    let needle_const = b"const_str_plain_";
    let mut cpos = 0usize;
    while cpos + needle_const.len() < head.len() && constants_set.len() < 128 {
        let Some(rel) = head[cpos..]
            .windows(needle_const.len())
            .position(|w| w == needle_const)
        else {
            break;
        };
        let start = cpos + rel;
        let id_start = start + needle_const.len();
        let mut end = id_start;
        while end < head.len() && end - id_start < 96 && is_valid_nuitka_ident_byte(head[end]) {
            end += 1;
        }
        if end > id_start + 1
            && let Ok(s) = std::str::from_utf8(&head[id_start..end])
        {
            constants_set.insert(s.to_owned());
        }
        cpos = end.max(start + 1);
    }

    // Detect Nuitka Onefile `KA` payload magic or `NUITKA_ONEFILE_PARENT`
    let tail_window = &bytes[bytes.len().saturating_sub(4096)..];
    let onefile_payload = markers_found.contains("NUITKA_ONEFILE_PARENT")
        || tail_window.windows(2).any(|w| w == b"KA") && markers_found.len() >= 1;

    let is_nuitka = !modules_map.is_empty()
        || markers_found.contains("__constants_data")
        || markers_found.contains("Nuitka_FunctionObject")
        || markers_found.contains("Nuitka_Function_New")
        || markers_found.contains("NUITKA_ONEFILE_PARENT")
        || markers_found.contains("__nuitka_version__");

    // Extract printable string constants from read-only sections when Nuitka is confirmed
    if is_nuitka {
        if ro_chunks.is_empty() {
            ro_chunks.push(head);
        }
        for chunk in ro_chunks {
            let mut i = 0usize;
            while i < chunk.len() && constants_set.len() < 128 {
                if chunk[i].is_ascii_graphic() || chunk[i] == b' ' {
                    let s_start = i;
                    while i < chunk.len()
                        && i - s_start < 96
                        && (chunk[i].is_ascii_graphic() || chunk[i] == b' ')
                    {
                        i += 1;
                    }
                    let len = i - s_start;
                    if len >= 4
                        && chunk.get(i) == Some(&0)
                        && let Ok(txt) = std::str::from_utf8(&chunk[s_start..i])
                    {
                        let trimmed = txt.trim();
                        let noisy = trimmed.starts_with("GLIBC_")
                            || trimmed.starts_with("GCC:")
                            || trimmed.starts_with("/lib")
                            || trimmed.starts_with("modulecode_")
                            || trimmed.starts_with("const_str_plain_")
                            || trimmed.starts_with(".rodata")
                            || trimmed.starts_with(".symtab")
                            || trimmed.starts_with(".strtab");
                        if !noisy && trimmed.len() >= 4 {
                            constants_set.insert(trimmed.to_owned());
                        }
                    }
                } else {
                    i += 1;
                }
            }
        }
    }

    NuitkaInspectReport {
        is_nuitka,
        onefile_payload,
        python_version_hint,
        markers_found: markers_found.into_iter().collect(),
        modules: modules_map.into_values().collect(),
        extracted_constants: constants_set.into_iter().take(128).collect(),
    }
}

pub fn inspect_nuitka_binary(binary_path: &Path) -> Result<NuitkaInspectReport> {
    let bytes = std::fs::read(binary_path)?;
    Ok(inspect_nuitka_bytes(&bytes))
}

/// Full end-to-end OLLVM / Hikari / `.init_array` de-obfuscation pipeline on a function
/// inside `binary_path`.
pub fn deobfuscate_function(
    store_root: &Path,
    binary_path: &Path,
    target_va: u64,
    emulate_init: bool,
) -> Result<DeobfuscationReport> {
    let binary_id = store::snapshot_input(binary_path, store_root, 512 * 1024 * 1024)?.binary_id;
    let open = || {
        let p = store::open_snapshot(store_root, &binary_id)?;
        let opened = crate::lookup::open_image_in_store(store_root, &binary_id)?;
        Ok((p, opened))
    };
    let session = onecall::Session::new(store_root, &binary_id, &open);
    let raw_answer = onecall::decompile(
        &session,
        &onecall::Subject::Address(target_va),
        onecall::DecompileOptions {
            offset: 0,
            max_bytes: 65_536,
            with_evidence: false,
            compact_evidence: false,
            assume_entry: true,
            tables_first: true,
        },
    )?;
    let decomp = annotations::present::finish_in(&session, raw_answer, Some(65_536), true, |v| v);
    let func_name = decomp
        .get("function")
        .and_then(|f| f.get("name"))
        .and_then(|v| v.as_str())
        .unwrap_or("sub")
        .to_owned();

    let mut raw_lines = Vec::new();
    if let Some(code) = decomp.get("pseudocode").and_then(|v| v.as_str()) {
        for line in code.lines() {
            raw_lines.push(line.to_owned());
        }
    } else if let Some(arr) = decomp
        .get("lines")
        .or_else(|| decomp.get("pseudocode").and_then(|p| p.get("lines")))
        .and_then(|v| v.as_array())
    {
        for l in arr {
            if let Some(t) = l
                .as_str()
                .or_else(|| l.get("text").and_then(|v| v.as_str()))
            {
                raw_lines.push(t.to_owned());
            }
        }
    }
    let func_name = if func_name == "sub" {
        raw_lines
            .iter()
            .find_map(|line| {
                let t = line.trim();
                if t.starts_with("//") || !t.contains('(') || !t.ends_with('{') {
                    return None;
                }
                let head = t.split('(').next()?.trim();
                head.split_whitespace().last().map(str::to_owned)
            })
            .unwrap_or(func_name)
    } else {
        func_name
    };
    let raw_c = raw_lines.join("\n");

    let (unflat, cff_unflattened, recovered_states) = unflatten_cff_source(&raw_c);
    let (mut clean_c, mba_simplified) = simplify_c_source(&unflat);

    let mut decrypted_strings = Vec::new();
    let mut vm_dispatcher = None;
    if let Ok(raw_bytes) = std::fs::read(binary_path)
        && let Ok(img) = Image::open(binary_path)
    {
        if raw_c.contains("__jump_indirect") {
            let vm = analyze_vm_dispatcher_in_image(&img, &raw_bytes, target_va);
            if vm.handler_count >= 4 {
                let summary: Vec<String> = vm
                    .handlers
                    .iter()
                    .take(8)
                    .map(|h| format!("op#{}:{}@{}", h.opcode, h.semantic_class, h.handler_va))
                    .collect();
                clean_c = format!(
                    "/* [CUTS-VM-DISPATCH] table={} ({}, {} handlers, {} distinct) => {} */\n{clean_c}",
                    vm.table_va.as_deref().unwrap_or("none"),
                    vm.table_encoding,
                    vm.handler_count,
                    vm.distinct_handlers,
                    summary.join(", ")
                );
                vm_dispatcher = Some(vm);
            }
        }
        if emulate_init && let Ok(found) = decrypt_init_array_strings(&img, binary_path) {
            if !found.is_empty() {
                let mut edits = Vec::new();
                for item in &found {
                    let hex_short = item.address.trim_start_matches("0x");
                    let dat_pattern = format!("DAT_{hex_short}");
                    if clean_c.contains(&dat_pattern) {
                        clean_c = clean_c.replace(
                            &dat_pattern,
                            &format!(
                                "\"{}\" /* {dat_pattern} */",
                                item.value.replace('"', "\\\"")
                            ),
                        );
                    }
                    if clean_c.contains(&item.address) {
                        clean_c = clean_c.replace(
                            &item.address,
                            &format!(
                                "{} /* \"{}\" */",
                                item.address,
                                item.value.replace('"', "\\\"")
                            ),
                        );
                    }
                    edits.push(annotations::Edit::set(
                        annotations::ADDRESS_COMMENT,
                        item.address.clone(),
                        format!("decrypted(.init_array): \"{}\"", item.value),
                    ));
                }
                let _ = annotations::apply(
                    store_root,
                    &binary_id,
                    &edits,
                    &annotations::WriteOptions {
                        by: annotations::Source::Agent,
                        author: Some("deobfuscate"),
                        expected_revision: None,
                    },
                );
            }
            decrypted_strings = found;
        }
    }

    ensure!(
        !clean_c.is_empty(),
        "decompilation produced no output lines"
    );
    Ok(DeobfuscationReport {
        status: "complete",
        function: func_name,
        cff_unflattened,
        recovered_states,
        mba_expressions_simplified: mba_simplified,
        decrypted_strings,
        vm_dispatcher,
        clean_c,
        raw_c,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linear_mba_and_opaque_predicate_collapse_cleanly() {
        // `(x ^ y) + 2 * (x & y)` -> `x + y`
        let e1 = parse_mba_expr("(x ^ y) + 2 * (x & y)").unwrap();
        assert_eq!(simplify_mba_expr(e1).format_c(true), "x + y");

        // `(a | b) - (a & b)` -> `a ^ b`
        let e2 = parse_mba_expr("(a | b) - (a & b)").unwrap();
        assert_eq!(simplify_mba_expr(e2).format_c(true), "a ^ b");

        // `((x | ~y) + y + 1)`? Wait: `((x ^ ~y) + 2 * (x | y) + 1)` in Z_{2^64}? Wait: `(x | ~y) + y` = `(x & y) - ~x - 1` -> test `~(~x + y)` -> `x - y`!
        let e3 = parse_mba_expr("~(~x + y)").unwrap();
        assert_eq!(simplify_mba_expr(e3).format_c(true), "x - y");

        // Multi-step C snippet simplification including opaque predicate `(k * (k + 1)) & 1`
        let c = "\
uint64_t f(uint64_t x, uint64_t y, uint64_t k) {
  uint64_t s = (x ^ y) + 2 * (x & y);
  uint64_t op = (k * (k + 1)) & 1;
  return s + op;
}";
        let (simp, count) = simplify_c_source(c);
        assert_eq!(count, 2);
        assert!(simp.contains("uint64_t s = x + y;"));
        assert!(simp.contains("uint64_t op = 0;"));
    }

    #[test]
    fn a_cast_is_not_read_as_a_variable() {
        // Read as variables, these casts became `uint64_t & g_1000`,
        // `int32_t - v3` and `uint8_t * v5`.
        let c = "  v1 = (uint64_t)&g_1000;\n  v2 = (int32_t)-v3;\n  v4 = (uint8_t)*v5;\n  return (uint64_t)&g_2000;\n";
        assert!(parse_mba_expr("(uint64_t)&g_1000").is_none());
        let (simp, count) = simplify_c_source(c);
        assert_eq!(count, 0);
        assert_eq!(simp, c);
    }

    #[test]
    fn ollvm_cff_dispatcher_unflattens_into_structured_if_else() {
        let obf = "\
int64_t secret_fn(int64_t a, int64_t b) {
  uint32_t state = 0x10;
  while (1) {
    switch (state) {
      case 0x10:
        acc = (a ^ b) + 2 * (a & b);
        state = (acc > 100) ? 0x20 : 0x30;
        break;
      case 0x20:
        acc = acc - 10;
        state = 0x40;
        break;
      case 0x30:
        acc = acc + 5;
        state = 0x40;
        break;
      case 0x40:
        return acc;
    }
  }
}";
        let (unflat, did_cff, states) = unflatten_cff_source(obf);
        assert!(did_cff);
        assert_eq!(states, 4);
        assert!(!unflat.contains("switch (state)"));
        assert!(!unflat.contains("while (1)"));
        let (clean, mba_cnt) = simplify_c_source(&unflat);
        assert_eq!(mba_cnt, 1);
        assert!(clean.contains("acc = a + b;"));
        assert!(clean.contains("if (acc > 100) {"));
        assert!(clean.contains("acc = acc - 10;"));
        assert!(clean.contains("acc = acc + 5;"));
        assert!(clean.contains("return acc;"));
    }

    #[test]
    fn aarch64_ollvm_cff_with_casts_unflattens() {
        let obf = "\
uint64_t sub_2e58(uint64_t x0, uint64_t x1) {
  uint32_t w8 = (uint32_t)0x100;
  uint64_t x2 = 0;
  while (1) {
    switch ((int32_t)w8) {
      case 0x100:
        x2 = x0 + 1;
        if ((int64_t)x0 > (int64_t)x1) w8 = (uint32_t)0x200; else w8 = 0x300;
        break;
      case 0x200:
        x2 = x2 * 2;
        w8 = 0x400;
        break;
      case 0x300:
        x2 = x2 + 3;
        w8 = 0x400;
        break;
      case 0x400:
        return x2;
    }
  }
}";
        let (unflat, did_cff, states) = unflatten_cff_source(obf);
        assert!(did_cff);
        assert_eq!(states, 4);
        assert!(!unflat.contains("switch ("));
        assert!(unflat.contains("if ((int64_t)x0 > (int64_t)x1) {"));
        assert!(unflat.contains("x2 = x2 * 2;"));
        assert!(unflat.contains("return x2;"));
    }

    #[test]
    fn nuitka_binary_detector_extracts_modules_and_constants() {
        let mut fake = Vec::new();
        fake.extend_from_slice(b"ELF_SYNTH\0__constants_data\0Nuitka_Function_New\0");
        fake.extend_from_slice(b"libpython3.12.so.1.0\0");
        fake.extend_from_slice(b"modulecode___main__\0modulecode_game$combat$damage\0");
        fake.extend_from_slice(b"const_str_plain_calculate_crit\0const_str_plain_secret_token\0");
        fake.extend_from_slice(b"https://api.example.invalid/v1/score\0NUITKA_ONEFILE_PARENT\0KA");

        let rep = inspect_nuitka_bytes(&fake);
        assert!(rep.is_nuitka);
        assert!(rep.onefile_payload);
        assert_eq!(rep.python_version_hint.as_deref(), Some("3.12"));
        assert!(rep.modules.iter().any(|m| m.python_module == "__main__"));
        assert!(
            rep.modules
                .iter()
                .any(|m| m.python_module == "game.combat.damage")
        );
        assert!(
            rep.extracted_constants
                .iter()
                .any(|c| c == "calculate_crit")
        );
        assert!(
            rep.extracted_constants
                .iter()
                .any(|c| c.contains("api.example.invalid"))
        );
    }

    #[test]
    fn vm_dispatcher_analyzer_classifies_aarch64_handler_table() {
        // Minimal ELF64 little-endian AArch64 image with `.text` @ 0x10000 and `.rodata` @ 0x20000
        let mut elf = vec![0u8; 0x300];
        // ELF header (64 bytes)
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // 64-bit
        elf[5] = 1; // LE
        elf[6] = 1; // version
        elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        elf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[24..32].copy_from_slice(&0x10000u64.to_le_bytes()); // e_entry
        elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        elf[40..48].copy_from_slice(&0x200u64.to_le_bytes()); // e_shoff
        elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        elf[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum = 2
        elf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        elf[60..62].copy_from_slice(&4u16.to_le_bytes()); // e_shnum = 4 (null, .text, .rodata, .shstrtab)
        elf[62..64].copy_from_slice(&3u16.to_le_bytes()); // e_shstrndx = 3

        // PHDR 0: PT_LOAD RX for .text (file 0x100 -> VA 0x10000, size 0x80)
        let ph0 = 64usize;
        elf[ph0..ph0 + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        elf[ph0 + 4..ph0 + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
        elf[ph0 + 8..ph0 + 16].copy_from_slice(&0x100u64.to_le_bytes());
        elf[ph0 + 16..ph0 + 24].copy_from_slice(&0x10000u64.to_le_bytes());
        elf[ph0 + 24..ph0 + 32].copy_from_slice(&0x10000u64.to_le_bytes());
        elf[ph0 + 32..ph0 + 40].copy_from_slice(&0x80u64.to_le_bytes());
        elf[ph0 + 40..ph0 + 48].copy_from_slice(&0x80u64.to_le_bytes());
        elf[ph0 + 48..ph0 + 56].copy_from_slice(&0x1000u64.to_le_bytes());

        // PHDR 1: PT_LOAD R for .rodata (file 0x180 -> VA 0x20000, size 0x40)
        let ph1 = 120usize;
        elf[ph1..ph1 + 4].copy_from_slice(&1u32.to_le_bytes());
        elf[ph1 + 4..ph1 + 8].copy_from_slice(&4u32.to_le_bytes()); // PF_R
        elf[ph1 + 8..ph1 + 16].copy_from_slice(&0x180u64.to_le_bytes());
        elf[ph1 + 16..ph1 + 24].copy_from_slice(&0x20000u64.to_le_bytes());
        elf[ph1 + 24..ph1 + 32].copy_from_slice(&0x20000u64.to_le_bytes());
        elf[ph1 + 32..ph1 + 40].copy_from_slice(&0x40u64.to_le_bytes());
        elf[ph1 + 40..ph1 + 48].copy_from_slice(&0x40u64.to_le_bytes());
        elf[ph1 + 48..ph1 + 56].copy_from_slice(&0x1000u64.to_le_bytes());

        // `.text` @ file 0x100 (VA 0x10000):
        // 0x10000: dispatcher `ldrb w8, [x19], #1` (0x38401668), `ldr x9, [x20, x8, lsl #3]` (0xf8687a89), `br x9` (0xd61f0120)
        // 0x10010: handler 0 (alu_add_sub): `add x0, x0, x1` (0x8b010000); `br x9` (0xd61f0120)
        // 0x10018: handler 1 (alu_xor_bit): `eor x0, x0, x2` (0xca020000); `br x9` (0xd61f0120)
        // 0x10020: handler 2 (stack_load):  `ldr x3, [x21]` (0xf94002a3); `br x9` (0xd61f0120)
        // 0x10028: handler 3 (vm_exit):     `ret` (0xd65f03c0)
        let write_u32 = |buf: &mut [u8], off: usize, v: u32| {
            buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
        };
        write_u32(&mut elf, 0x100, 0x3840_1668);
        write_u32(&mut elf, 0x104, 0xf868_7a89);
        write_u32(&mut elf, 0x108, 0xd61f_0120);
        write_u32(&mut elf, 0x110, 0x8b01_0000);
        write_u32(&mut elf, 0x114, 0xd61f_0120);
        write_u32(&mut elf, 0x118, 0xca02_0000);
        write_u32(&mut elf, 0x11c, 0xd61f_0120);
        write_u32(&mut elf, 0x120, 0xf940_02a3);
        write_u32(&mut elf, 0x124, 0xd61f_0120);
        write_u32(&mut elf, 0x128, 0xd65f_03c0);

        // `.rodata` @ file 0x180 (VA 0x20000): 4 handler pointers
        for (i, va) in [0x10010u64, 0x10018, 0x10020, 0x10028]
            .into_iter()
            .enumerate()
        {
            elf[0x180 + i * 8..0x188 + i * 8].copy_from_slice(&va.to_le_bytes());
        }

        // `.shstrtab` @ file 0x1c0
        let shstr = b"\0.text\0.rodata\0.shstrtab\0";
        elf[0x1c0..0x1c0 + shstr.len()].copy_from_slice(shstr);

        // Section headers @ 0x200 (4 * 64 = 256 bytes)
        let write_shdr = |buf: &mut [u8],
                          idx: usize,
                          name: u32,
                          ty: u32,
                          flags: u64,
                          addr: u64,
                          off: u64,
                          sz: u64| {
            let b = 0x200 + idx * 64;
            buf[b..b + 4].copy_from_slice(&name.to_le_bytes());
            buf[b + 4..b + 8].copy_from_slice(&ty.to_le_bytes());
            buf[b + 8..b + 16].copy_from_slice(&flags.to_le_bytes());
            buf[b + 16..b + 24].copy_from_slice(&addr.to_le_bytes());
            buf[b + 24..b + 32].copy_from_slice(&off.to_le_bytes());
            buf[b + 32..b + 40].copy_from_slice(&sz.to_le_bytes());
        };
        write_shdr(&mut elf, 1, 1, 1, 6, 0x10000, 0x100, 0x80); // .text (SHF_ALLOC | SHF_EXECINSTR)
        write_shdr(&mut elf, 2, 7, 1, 2, 0x20000, 0x180, 0x20); // .rodata (SHF_ALLOC)
        write_shdr(&mut elf, 3, 15, 3, 0, 0, 0x1c0, shstr.len() as u64); // .shstrtab

        let td = crate::oss_resolver::create_scoped_temp_dir("vm_dispatch_test").unwrap();
        let bin_p = td.path().join("vm_synth.elf");
        std::fs::write(&bin_p, &elf).unwrap();
        let vm = analyze_vm_dispatcher(&bin_p, 0x10000).unwrap();
        assert!(vm.indirect_dispatch_detected);
        assert_eq!(vm.table_va.as_deref(), Some("0x20000"));
        assert_eq!(vm.handler_count, 4);
        assert_eq!(vm.distinct_handlers, 4);
        assert_eq!(vm.handlers[0].semantic_class, "alu_add_sub");
        assert_eq!(vm.handlers[1].semantic_class, "alu_xor_bit");
        assert_eq!(vm.handlers[2].semantic_class, "stack_load");
        assert_eq!(vm.handlers[3].semantic_class, "vm_exit");
    }
}
