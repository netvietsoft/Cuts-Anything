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

#[derive(Debug, Clone, Serialize)]
pub struct DeobfuscationReport {
    pub status: &'static str,
    pub function: String,
    pub cff_unflattened: bool,
    pub recovered_states: usize,
    pub mba_expressions_simplified: usize,
    pub decrypted_strings: Vec<DecryptedString>,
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
        return (src.to_owned(), false, 0);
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
    if emulate_init {
        if let Ok(img) = Image::open(binary_path) {
            if let Ok(found) = decrypt_init_array_strings(&img, binary_path) {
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
}
