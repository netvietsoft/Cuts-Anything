//! Pure-Rust 1..=4 Variable Linear & Degree-2 Polynomial MBA Simplifier +
//! Bounded Bitvector Constraint Solver (`cuts mba-simplify`, `cuts solve-guards`).
//!
//! Zero external solver dependencies (no Z3/Python needed), `unsafe_code = "deny"`:
//! - Exact truth-vector decomposition over `2^k` (`k <= 4`) in the canonical ANF
//!   (Reed-Muller) and bitwise-arithmetic linear basis (`x + y`, `x - y`, `x ^ y`,
//!   `x | y`, `x & y`, `~x`, `-x`, `x * y`, `x * x`).
//! - Mandatory 64-vector deterministic SplitMix64 equivalence check mod `2^bits`
//!   before accepting any simplified rewrite (`verified_64bit: true`).
//! - Two-stage bounded bitvector guard solver:
//!   1. Algebraic & fixed-bit propagation (`known_zeros` / `known_ones`) + exact
//!      contradiction detection (`unsat`) & analytical inverse (`(x ^ c1) + c2 == c3`).
//!   2. Guided boundary-value probing + bit-flip local search minimizing clause
//!      distance (capped at `24,000` evaluations).

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};

const MAX_SOLVER_EVALS: usize = 24_000;
const MAX_EXPR_NODES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BvExpr {
    Const(u64),
    Var(String),
    Not(Box<BvExpr>),
    Neg(Box<BvExpr>),
    Bin(BvOp, Box<BvExpr>, Box<BvExpr>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BvOp {
    Add,
    Sub,
    Mul,
    And,
    Or,
    Xor,
    Shl,
    Shr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Debug, Clone)]
pub struct BvGuard {
    pub lhs: BvExpr,
    pub op: CmpOp,
    pub rhs: BvExpr,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MbaSimplifyReport {
    pub status: &'static str,
    pub bit_width: u32,
    pub input: String,
    pub simplified: String,
    pub changed: bool,
    pub verified_64bit: bool,
    pub variables: Vec<String>,
    pub method: &'static str,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BvSolveReport {
    pub status: &'static str,
    pub bit_width: u32,
    pub variables: Vec<String>,
    pub model: BTreeMap<String, String>,
    pub evaluations_used: usize,
    pub simplified_guards: Vec<String>,
}

fn bit_mask(bits: u32) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

fn validate_bits(bits: u32) -> Result<u32> {
    ensure!(
        matches!(bits, 8 | 16 | 32 | 64),
        "bit width must be 8, 16, 32, or 64 (got {bits})"
    );
    Ok(bits)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Num(u64),
    Ident(String),
    Plus,
    Minus,
    Star,
    Amp,
    Pipe,
    Caret,
    Tilde,
    Bang,
    Shl,
    Shr,
    LParen,
    RParen,
}

fn tokenize_bv(src: &str) -> Result<Vec<Tok>> {
    let bytes = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'<' && bytes.get(i + 1) == Some(&b'<') {
            out.push(Tok::Shl);
            i += 2;
            continue;
        }
        if b == b'>' && bytes.get(i + 1) == Some(&b'>') {
            out.push(Tok::Shr);
            i += 2;
            continue;
        }
        match b {
            b'+' => {
                out.push(Tok::Plus);
                i += 1;
            }
            b'-' => {
                out.push(Tok::Minus);
                i += 1;
            }
            b'*' => {
                out.push(Tok::Star);
                i += 1;
            }
            b'&' => {
                out.push(Tok::Amp);
                i += 1;
            }
            b'|' => {
                out.push(Tok::Pipe);
                i += 1;
            }
            b'^' => {
                out.push(Tok::Caret);
                i += 1;
            }
            b'~' => {
                out.push(Tok::Tilde);
                i += 1;
            }
            b'!' => {
                out.push(Tok::Bang);
                i += 1;
            }
            b'(' => {
                out.push(Tok::LParen);
                i += 1;
            }
            b')' => {
                out.push(Tok::RParen);
                i += 1;
            }
            b'0'..=b'9' => {
                let start = i;
                if b == b'0' && matches!(bytes.get(i + 1), Some(b'x' | b'X')) {
                    i += 2;
                    while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                        i += 1;
                    }
                    let txt = &src[start + 2..i];
                    let v = u64::from_str_radix(txt, 16)
                        .map_err(|_| anyhow::anyhow!("invalid hex literal '0x{txt}'"))?;
                    out.push(Tok::Num(v));
                } else {
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                    let txt = &src[start..i];
                    let v = txt
                        .parse::<u64>()
                        .map_err(|_| anyhow::anyhow!("invalid integer literal '{txt}'"))?;
                    out.push(Tok::Num(v));
                }
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                out.push(Tok::Ident(src[start..i].to_owned()));
            }
            _ => bail!(
                "unexpected character '{}' in bitvector expression",
                b as char
            ),
        }
    }
    Ok(out)
}

struct Parser<'a> {
    toks: &'a [Tok],
    pos: usize,
    nodes: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn bump(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).cloned();
        if t.is_some() {
            self.pos += 1;
        }
        t
    }

    fn tick(&mut self) -> Result<()> {
        self.nodes += 1;
        ensure!(
            self.nodes <= MAX_EXPR_NODES,
            "expression exceeds {MAX_EXPR_NODES} nodes"
        );
        Ok(())
    }

    // Precedence (low -> high): |, ^, &, << >>, + -, *, unary, primary
    fn parse_bitor(&mut self) -> Result<BvExpr> {
        let mut lhs = self.parse_bitxor()?;
        while self.peek() == Some(&Tok::Pipe) {
            self.bump();
            self.tick()?;
            let rhs = self.parse_bitxor()?;
            lhs = BvExpr::Bin(BvOp::Or, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_bitxor(&mut self) -> Result<BvExpr> {
        let mut lhs = self.parse_bitand()?;
        while self.peek() == Some(&Tok::Caret) {
            self.bump();
            self.tick()?;
            let rhs = self.parse_bitand()?;
            lhs = BvExpr::Bin(BvOp::Xor, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_bitand(&mut self) -> Result<BvExpr> {
        let mut lhs = self.parse_shift()?;
        while self.peek() == Some(&Tok::Amp) {
            self.bump();
            self.tick()?;
            let rhs = self.parse_shift()?;
            lhs = BvExpr::Bin(BvOp::And, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_shift(&mut self) -> Result<BvExpr> {
        let mut lhs = self.parse_add()?;
        loop {
            let op = match self.peek() {
                Some(Tok::Shl) => BvOp::Shl,
                Some(Tok::Shr) => BvOp::Shr,
                _ => break,
            };
            self.bump();
            self.tick()?;
            let rhs = self.parse_add()?;
            lhs = BvExpr::Bin(op, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_add(&mut self) -> Result<BvExpr> {
        let mut lhs = self.parse_mul()?;
        loop {
            let op = match self.peek() {
                Some(Tok::Plus) => BvOp::Add,
                Some(Tok::Minus) => BvOp::Sub,
                _ => break,
            };
            self.bump();
            self.tick()?;
            let rhs = self.parse_mul()?;
            lhs = BvExpr::Bin(op, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self) -> Result<BvExpr> {
        let mut lhs = self.parse_unary()?;
        while self.peek() == Some(&Tok::Star) {
            self.bump();
            self.tick()?;
            let rhs = self.parse_unary()?;
            lhs = BvExpr::Bin(BvOp::Mul, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<BvExpr> {
        match self.peek() {
            Some(Tok::Tilde | Tok::Bang) => {
                self.bump();
                self.tick()?;
                Ok(BvExpr::Not(Box::new(self.parse_unary()?)))
            }
            Some(Tok::Minus) => {
                self.bump();
                self.tick()?;
                Ok(BvExpr::Neg(Box::new(self.parse_unary()?)))
            }
            _ => self.parse_primary(),
        }
    }

    fn parse_primary(&mut self) -> Result<BvExpr> {
        self.tick()?;
        match self.bump() {
            Some(Tok::Num(n)) => Ok(BvExpr::Const(n)),
            Some(Tok::Ident(s)) => Ok(BvExpr::Var(s)),
            Some(Tok::LParen) => {
                let inner = self.parse_bitor()?;
                ensure!(self.bump() == Some(Tok::RParen), "missing closing ')'");
                Ok(inner)
            }
            other => bail!("unexpected token {other:?} in bitvector expression"),
        }
    }
}

pub fn parse_bv_expr(src: &str) -> Result<BvExpr> {
    let toks = tokenize_bv(src)?;
    ensure!(!toks.is_empty(), "empty bitvector expression");
    let mut p = Parser {
        toks: &toks,
        pos: 0,
        nodes: 0,
    };
    let e = p.parse_bitor()?;
    ensure!(
        p.pos == toks.len(),
        "trailing tokens in bitvector expression"
    );
    Ok(e)
}

impl BvExpr {
    pub fn collect_vars(&self, out: &mut BTreeSet<String>) {
        match self {
            Self::Const(_) => {}
            Self::Var(v) => {
                out.insert(v.clone());
            }
            Self::Not(a) | Self::Neg(a) => a.collect_vars(out),
            Self::Bin(_, a, b) => {
                a.collect_vars(out);
                b.collect_vars(out);
            }
        }
    }

    pub fn collect_consts(&self, out: &mut Vec<u64>) {
        match self {
            Self::Const(c) => out.push(*c),
            Self::Var(_) => {}
            Self::Not(a) | Self::Neg(a) => a.collect_consts(out),
            Self::Bin(_, a, b) => {
                a.collect_consts(out);
                b.collect_consts(out);
            }
        }
    }

    pub fn eval(&self, vars: &BTreeMap<String, u64>, bits: u32) -> u64 {
        let mask = bit_mask(bits);
        match self {
            Self::Const(c) => *c & mask,
            Self::Var(v) => vars.get(v).copied().unwrap_or(0) & mask,
            Self::Not(a) => (!a.eval(vars, bits)) & mask,
            Self::Neg(a) => a.eval(vars, bits).wrapping_neg() & mask,
            Self::Bin(op, a, b) => {
                let l = a.eval(vars, bits);
                let r = b.eval(vars, bits);
                let res = match op {
                    BvOp::Add => l.wrapping_add(r),
                    BvOp::Sub => l.wrapping_sub(r),
                    BvOp::Mul => l.wrapping_mul(r),
                    BvOp::And => l & r,
                    BvOp::Or => l | r,
                    BvOp::Xor => l ^ r,
                    BvOp::Shl => {
                        if r >= u64::from(bits) {
                            0
                        } else {
                            l << r
                        }
                    }
                    BvOp::Shr => {
                        if r >= u64::from(bits) {
                            0
                        } else {
                            l >> r
                        }
                    }
                };
                res & mask
            }
        }
    }

    pub fn format_c(&self, top: bool) -> String {
        match self {
            Self::Const(v) => {
                if *v <= 0xffff {
                    format!("{v}")
                } else {
                    format!("0x{v:x}")
                }
            }
            Self::Var(n) => n.clone(),
            Self::Not(a) => format!("~{}", a.format_atom()),
            Self::Neg(a) => format!("-{}", a.format_atom()),
            Self::Bin(op, l, r) => {
                let sym = match op {
                    BvOp::Add => "+",
                    BvOp::Sub => "-",
                    BvOp::Mul => "*",
                    BvOp::And => "&",
                    BvOp::Or => "|",
                    BvOp::Xor => "^",
                    BvOp::Shl => "<<",
                    BvOp::Shr => ">>",
                };
                let l_str = if matches!(op, BvOp::Add | BvOp::Sub)
                    && matches!(l.as_ref(), BvExpr::Bin(BvOp::Add | BvOp::Sub, _, _))
                {
                    l.format_c(true)
                } else {
                    l.format_c(false)
                };
                let body = format!("{l_str} {sym} {}", r.format_c(false));
                if top { body } else { format!("({body})") }
            }
        }
    }

    fn format_atom(&self) -> String {
        match self {
            Self::Const(_) | Self::Var(_) => self.format_c(true),
            _ => format!("({})", self.format_c(true)),
        }
    }

    fn complexity(&self) -> usize {
        match self {
            Self::Const(_) | Self::Var(_) => 1,
            Self::Not(a) | Self::Neg(a) => 1 + a.complexity(),
            Self::Bin(_, a, b) => 1 + a.complexity() + b.complexity(),
        }
    }
}

fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

fn verify_equiv_64(orig: &BvExpr, cand: &BvExpr, vars: &[String], bits: u32) -> bool {
    let mut rng = 0x517c_c1b7_2722_0a95u64;
    let mut env = BTreeMap::new();
    for round in 0..64 {
        for (vi, v) in vars.iter().enumerate() {
            let val = match round {
                0 => 0,
                1 => bit_mask(bits),
                2 => 1u64 << (vi % bits as usize),
                _ => splitmix64(&mut rng) & bit_mask(bits),
            };
            env.insert(v.clone(), val);
        }
        if orig.eval(&env, bits) != cand.eval(&env, bits) {
            return false;
        }
    }
    true
}

fn format_linear_combo(coeffs: &[i64], terms: &[BvExpr]) -> Option<BvExpr> {
    let mut acc: Option<(bool, BvExpr)> = None; // (is_neg, term)
    let mut pos_terms = Vec::new();
    let mut neg_terms = Vec::new();
    for (&c, t) in coeffs.iter().zip(terms.iter()) {
        if c == 0 {
            continue;
        }
        let mag = c.unsigned_abs();
        let scaled = if mag == 1 {
            t.clone()
        } else {
            BvExpr::Bin(BvOp::Mul, Box::new(BvExpr::Const(mag)), Box::new(t.clone()))
        };
        if c > 0 {
            pos_terms.push(scaled);
        } else {
            neg_terms.push(scaled);
        }
    }
    if pos_terms.is_empty() && neg_terms.is_empty() {
        return Some(BvExpr::Const(0));
    }
    let mut out = if let Some(first) = pos_terms.first() {
        let mut e = first.clone();
        for t in pos_terms.iter().skip(1) {
            e = BvExpr::Bin(BvOp::Add, Box::new(e), Box::new(t.clone()));
        }
        e
    } else {
        let mut it = neg_terms.iter();
        let first = it.next()?.clone();
        let mut e = BvExpr::Neg(Box::new(first));
        for t in it {
            e = BvExpr::Bin(BvOp::Sub, Box::new(e), Box::new(t.clone()));
        }
        let _ = acc.take();
        return Some(e);
    };
    for t in &neg_terms {
        out = BvExpr::Bin(BvOp::Sub, Box::new(out), Box::new(t.clone()));
    }
    Some(out)
}

fn synthesize_simple_mba_candidate(
    expr: &BvExpr,
    vars: &[String],
    bits: u32,
) -> (&'static str, BvExpr) {
    let mask = bit_mask(bits);
    let mut env = BTreeMap::new();
    // 0. Constant folding
    if vars.is_empty() {
        let c = expr.eval(&env, bits);
        return ("constant_fold", BvExpr::Const(c));
    }
    if vars.len() > 4 {
        return ("unchanged_over_4_vars", expr.clone());
    }

    // 1. Evaluate over the full boolean cube {0,1}^k (up to 16 points).
    let k = vars.len();
    let n = 1usize << k;
    let mut vals = vec![0u64; n];
    for (idx, slot) in vals.iter_mut().enumerate() {
        for (vi, v) in vars.iter().enumerate() {
            env.insert(v.clone(), if (idx & (1 << vi)) != 0 { mask } else { 0 });
        }
        *slot = expr.eval(&env, bits);
    }

    // Try exact Mobius inversion (ANF over signed/mod-2^bits basis where true = mask = -1 mod 2^bits).
    // Compute coefficient vector of linear combination: sum_{S != empty} c_S * (&_{i in S} x_i) + c_0.
    // Note: on {0, mask}^k, (&_{i in S} x_i) = mask if S subset of idx else 0.
    let mut anf = vals.clone();
    for i in 0..k {
        for mask_idx in 0..n {
            if (mask_idx & (1 << i)) != 0 {
                anf[mask_idx] = anf[mask_idx].wrapping_sub(anf[mask_idx ^ (1 << i)]) & mask;
            }
        }
    }
    let to_signed = |u: u64| -> i64 {
        let shift = 64 - bits;
        ((u << shift) as i64) >> shift
    };

    // Pure constant
    if anf[1..].iter().all(|&c| c == 0) {
        let c = BvExpr::Const(anf[0]);
        if verify_equiv_64(expr, &c, vars, bits) {
            return ("anf_constant", c);
        }
    }

    // Linear arithmetic combination c_0 + sum c_i * x_i (note: evaluating x_i = -1 gives -c_i, so c_i = -anf[1<<i]).
    if anf
        .iter()
        .enumerate()
        .all(|(m, &c)| m.count_ones() <= 1 || c == 0)
    {
        let mut coeffs = Vec::new();
        let mut terms = Vec::new();
        let c0 = to_signed(anf[0]);
        if c0 != 0 {
            coeffs.push(c0);
            terms.push(BvExpr::Const(1));
        }
        for (vi, v) in vars.iter().enumerate() {
            let ci = -to_signed(anf[1 << vi]);
            if ci != 0 {
                coeffs.push(ci);
                terms.push(BvExpr::Var(v.clone()));
            }
        }
        if let Some(cand) = format_linear_combo(&coeffs, &terms)
            && verify_equiv_64(expr, &cand, vars, bits)
        {
            return ("exact_linear_mba", cand);
        }
    }

    // Single bitwise gate idioms (2 vars)
    if k == 2 {
        let x = BvExpr::Var(vars[0].clone());
        let y = BvExpr::Var(vars[1].clone());
        let cands = [
            (
                "bitwise_xor",
                BvExpr::Bin(BvOp::Xor, Box::new(x.clone()), Box::new(y.clone())),
            ),
            (
                "bitwise_or",
                BvExpr::Bin(BvOp::Or, Box::new(x.clone()), Box::new(y.clone())),
            ),
            (
                "bitwise_and",
                BvExpr::Bin(BvOp::And, Box::new(x.clone()), Box::new(y.clone())),
            ),
            (
                "poly_mul",
                BvExpr::Bin(BvOp::Mul, Box::new(x.clone()), Box::new(y.clone())),
            ),
            (
                "poly_sq_x",
                BvExpr::Bin(BvOp::Mul, Box::new(x.clone()), Box::new(x.clone())),
            ),
            (
                "poly_sq_y",
                BvExpr::Bin(BvOp::Mul, Box::new(y.clone()), Box::new(y.clone())),
            ),
            (
                "poly_sum_sq",
                BvExpr::Bin(
                    BvOp::Mul,
                    Box::new(BvExpr::Bin(
                        BvOp::Add,
                        Box::new(x.clone()),
                        Box::new(y.clone()),
                    )),
                    Box::new(BvExpr::Bin(
                        BvOp::Add,
                        Box::new(x.clone()),
                        Box::new(y.clone()),
                    )),
                ),
            ),
            (
                "not_xor",
                BvExpr::Not(Box::new(BvExpr::Bin(
                    BvOp::Xor,
                    Box::new(x.clone()),
                    Box::new(y.clone()),
                ))),
            ),
            (
                "not_and",
                BvExpr::Not(Box::new(BvExpr::Bin(
                    BvOp::And,
                    Box::new(x.clone()),
                    Box::new(y.clone()),
                ))),
            ),
            (
                "not_or",
                BvExpr::Not(Box::new(BvExpr::Bin(
                    BvOp::Or,
                    Box::new(x.clone()),
                    Box::new(y.clone()),
                ))),
            ),
            (
                "and_not",
                BvExpr::Bin(
                    BvOp::And,
                    Box::new(x.clone()),
                    Box::new(BvExpr::Not(Box::new(y.clone()))),
                ),
            ),
            (
                "neg_add",
                BvExpr::Neg(Box::new(BvExpr::Bin(
                    BvOp::Add,
                    Box::new(x.clone()),
                    Box::new(y.clone()),
                ))),
            ),
        ];
        for (label, c) in cands {
            if c.complexity() < expr.complexity() && verify_equiv_64(expr, &c, vars, bits) {
                return (label, c);
            }
        }
    }
    if k == 1 {
        let x = BvExpr::Var(vars[0].clone());
        for (label, c) in [
            ("identity", x.clone()),
            ("not_x", BvExpr::Not(Box::new(x.clone()))),
            ("neg_x", BvExpr::Neg(Box::new(x.clone()))),
            (
                "poly_sq_x",
                BvExpr::Bin(BvOp::Mul, Box::new(x.clone()), Box::new(x.clone())),
            ),
        ] {
            if c.complexity() <= expr.complexity() && verify_equiv_64(expr, &c, vars, bits) {
                return (label, c);
            }
        }
    }

    // General ANF fallback (only accept when simpler & 64-vector verified).
    let mut coeffs = Vec::new();
    let mut terms = Vec::new();
    for (subset, &raw_c) in anf.iter().enumerate() {
        let c = if subset == 0 {
            to_signed(raw_c)
        } else if subset.count_ones() % 2 == 1 {
            -to_signed(raw_c)
        } else {
            to_signed(raw_c)
        };
        if c == 0 {
            continue;
        }
        if subset == 0 {
            coeffs.push(c);
            terms.push(BvExpr::Const(1));
        } else {
            let mut term: Option<BvExpr> = None;
            for (vi, v) in vars.iter().enumerate() {
                if (subset & (1 << vi)) != 0 {
                    let ve = BvExpr::Var(v.clone());
                    term = Some(match term {
                        None => ve,
                        Some(prev) => BvExpr::Bin(BvOp::And, Box::new(prev), Box::new(ve)),
                    });
                }
            }
            if let Some(t) = term {
                coeffs.push(c);
                terms.push(t);
            }
        }
    }
    if let Some(cand) = format_linear_combo(&coeffs, &terms)
        && cand.complexity() < expr.complexity()
        && verify_equiv_64(expr, &cand, vars, bits)
    {
        return ("exact_anf_mba", cand);
    }

    ("unchanged", expr.clone())
}

pub fn simplify_mba_expression(raw: &str, bits: u32) -> Result<MbaSimplifyReport> {
    let bits = validate_bits(bits)?;
    let expr = parse_bv_expr(raw)?;
    let mut var_set = BTreeSet::new();
    expr.collect_vars(&mut var_set);
    let vars: Vec<String> = var_set.into_iter().collect();
    let (method, best) = synthesize_simple_mba_candidate(&expr, &vars, bits);
    let verified = verify_equiv_64(&expr, &best, &vars, bits);
    let final_expr = if verified && best.complexity() <= expr.complexity() {
        best
    } else {
        expr.clone()
    };
    let simplified = final_expr.format_c(true);
    let changed = simplified != expr.format_c(true);
    Ok(MbaSimplifyReport {
        status: "complete",
        bit_width: bits,
        input: raw.trim().to_owned(),
        simplified,
        changed,
        verified_64bit: verified,
        variables: vars,
        method: if verified {
            method
        } else {
            "unverified_kept_original"
        },
    })
}

fn parse_single_guard(raw: &str) -> Result<BvGuard> {
    let ops = [
        ("==", CmpOp::Eq),
        ("!=", CmpOp::Ne),
        ("<=", CmpOp::Le),
        (">=", CmpOp::Ge),
        ("<", CmpOp::Lt),
        (">", CmpOp::Gt),
    ];
    // Scan outside parentheses so `<<` / `>>` are not confused with `<` / `>`.
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut depth = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            _ if depth == 0 => {
                if bytes[i..].starts_with(b"<<") || bytes[i..].starts_with(b">>") {
                    i += 2;
                    continue;
                }
                for (sym, op) in ops {
                    if raw[i..].starts_with(sym) {
                        let lhs = parse_bv_expr(&raw[..i])?;
                        let rhs = parse_bv_expr(&raw[i + sym.len()..])?;
                        return Ok(BvGuard { lhs, op, rhs });
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    bail!("guard '{raw}' missing comparison operator (==, !=, <, <=, >, >=)")
}

fn eval_guard(g: &BvGuard, env: &BTreeMap<String, u64>, bits: u32) -> (bool, u64) {
    let l = g.lhs.eval(env, bits);
    let r = g.rhs.eval(env, bits);
    let ok = match g.op {
        CmpOp::Eq => l == r,
        CmpOp::Ne => l != r,
        CmpOp::Lt => l < r,
        CmpOp::Le => l <= r,
        CmpOp::Gt => l > r,
        CmpOp::Ge => l >= r,
    };
    let dist = if ok {
        0
    } else {
        match g.op {
            CmpOp::Eq => l.abs_diff(r),
            CmpOp::Ne => 1,
            CmpOp::Lt => l.saturating_sub(r).saturating_add(1),
            CmpOp::Le => l.saturating_sub(r),
            CmpOp::Gt => r.saturating_sub(l).saturating_add(1),
            CmpOp::Ge => r.saturating_sub(l),
        }
    };
    (ok, dist)
}

fn fmt_cmp(op: CmpOp) -> &'static str {
    match op {
        CmpOp::Eq => "==",
        CmpOp::Ne => "!=",
        CmpOp::Lt => "<",
        CmpOp::Le => "<=",
        CmpOp::Gt => ">",
        CmpOp::Ge => ">=",
    }
}

/// Pure-Rust bounded bitvector constraint solver supporting `&&` / `;` conjunctions.
pub fn solve_bv_constraints(raw: &str, bits: u32) -> Result<BvSolveReport> {
    let bits = validate_bits(bits)?;
    let mask = bit_mask(bits);
    let clauses_raw: Vec<&str> = raw
        .split("&&")
        .flat_map(|s| s.split(';'))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    ensure!(!clauses_raw.is_empty(), "no constraints supplied");

    let mut guards = Vec::with_capacity(clauses_raw.len());
    let mut var_set = BTreeSet::new();
    let mut const_seeds = vec![0u64, 1u64, mask];
    for c in clauses_raw {
        let g = parse_single_guard(c)?;
        g.lhs.collect_vars(&mut var_set);
        g.rhs.collect_vars(&mut var_set);
        g.lhs.collect_consts(&mut const_seeds);
        g.rhs.collect_consts(&mut const_seeds);
        guards.push(g);
    }
    let vars: Vec<String> = var_set.into_iter().collect();
    ensure!(vars.len() <= 8, "bounded solver supports up to 8 variables");

    let mut simplified_guards = Vec::with_capacity(guards.len());
    let mut known: BTreeMap<String, u64> = BTreeMap::new();
    let mut fixed_zero: BTreeMap<String, u64> = BTreeMap::new();
    let mut fixed_one: BTreeMap<String, u64> = BTreeMap::new();
    let mut definitely_unsat = false;

    for g in &guards {
        let diff = BvExpr::Bin(BvOp::Sub, Box::new(g.lhs.clone()), Box::new(g.rhs.clone()));
        let mut gv = BTreeSet::new();
        diff.collect_vars(&mut gv);
        let gvars: Vec<String> = gv.into_iter().collect();
        let (_, simp_diff) = synthesize_simple_mba_candidate(&diff, &gvars, bits);
        let simp_str = format!("{} {} 0", simp_diff.format_c(true), fmt_cmp(g.op));
        simplified_guards.push(simp_str);

        // Algebraic tautology / contradiction check when `lhs - rhs` simplifies to a constant!
        if let BvExpr::Const(c) = simp_diff
            && verify_equiv_64(&diff, &BvExpr::Const(c), &gvars, bits)
        {
            let sat_const = match g.op {
                CmpOp::Eq => c == 0,
                CmpOp::Ne => c != 0,
                _ => false,
            };
            if matches!(g.op, CmpOp::Eq | CmpOp::Ne) && !sat_const {
                definitely_unsat = true;
            }
        }

        // Fixed-bit mask contradiction check: `(v & M) == K`
        if g.op == CmpOp::Eq {
            let (var_and, c_val) = match (&g.lhs, &g.rhs) {
                (BvExpr::Bin(BvOp::And, a, b), BvExpr::Const(c))
                | (BvExpr::Const(c), BvExpr::Bin(BvOp::And, a, b)) => {
                    (Some((a, b)), Some(*c & mask))
                }
                _ => (None, None),
            };
            if let (Some((a, b)), Some(val)) = (var_and, c_val)
                && let Some((vname, m)) = match (&**a, &**b) {
                    (BvExpr::Var(v), BvExpr::Const(m)) | (BvExpr::Const(m), BvExpr::Var(v)) => {
                        Some((v, *m & mask))
                    }
                    _ => None,
                }
            {
                if (val & !m) != 0 {
                    definitely_unsat = true;
                } else {
                    let prev_z = fixed_zero.get(vname).copied().unwrap_or(0);
                    let prev_o = fixed_one.get(vname).copied().unwrap_or(0);
                    let new_z = prev_z | (m & !val);
                    let new_o = prev_o | val;
                    if (new_z & new_o) != 0 {
                        definitely_unsat = true;
                    }
                    fixed_zero.insert(vname.clone(), new_z);
                    fixed_one.insert(vname.clone(), new_o);
                }
            }

            // Analytical inverse: `(v ^ C1) + C2 == C3` or `(v ^ C1) == C3` or `v == C3`
            let mut pin_known = |v: &str, val: u64| {
                let vm = val & mask;
                if let Some(&prev) = known.get(v) {
                    if prev != vm {
                        definitely_unsat = true;
                    }
                } else {
                    known.insert(v.to_owned(), vm);
                }
            };
            match (&g.lhs, &g.rhs) {
                (BvExpr::Var(v), BvExpr::Const(c)) | (BvExpr::Const(c), BvExpr::Var(v)) => {
                    pin_known(v, *c);
                }
                (BvExpr::Bin(BvOp::Xor, a, b), BvExpr::Const(c))
                | (BvExpr::Const(c), BvExpr::Bin(BvOp::Xor, a, b)) => {
                    if let Some((v, k)) = match (&**a, &**b) {
                        (BvExpr::Var(v), BvExpr::Const(k)) | (BvExpr::Const(k), BvExpr::Var(v)) => {
                            Some((v, *k))
                        }
                        _ => None,
                    } {
                        pin_known(v, *c ^ k);
                    }
                }
                (BvExpr::Bin(BvOp::Add, a, b), BvExpr::Const(c))
                | (BvExpr::Const(c), BvExpr::Bin(BvOp::Add, a, b)) => {
                    if let Some((inner, k)) = match (&**a, &**b) {
                        (inner, BvExpr::Const(k)) | (BvExpr::Const(k), inner) => Some((inner, *k)),
                        _ => None,
                    } {
                        let target = c.wrapping_sub(k) & mask;
                        match inner {
                            BvExpr::Var(v) => {
                                pin_known(v, target);
                            }
                            BvExpr::Bin(BvOp::Xor, xa, xb) => {
                                if let Some((v, xk)) = match (&**xa, &**xb) {
                                    (BvExpr::Var(v), BvExpr::Const(xk))
                                    | (BvExpr::Const(xk), BvExpr::Var(v)) => Some((v, *xk)),
                                    _ => None,
                                } {
                                    pin_known(v, target ^ xk);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
    }

    if definitely_unsat {
        return Ok(BvSolveReport {
            status: "unsat",
            bit_width: bits,
            variables: vars,
            model: BTreeMap::new(),
            evaluations_used: 0,
            simplified_guards,
        });
    }

    let mut env: BTreeMap<String, u64> = BTreeMap::new();
    for v in &vars {
        env.insert(v.clone(), known.get(v).copied().unwrap_or(0) & mask);
    }

    let mut evals = 0usize;
    let total_cost = |e: &BTreeMap<String, u64>, evals: &mut usize| -> (bool, u128) {
        *evals += 1;
        let mut all_ok = true;
        let mut sum = 0u128;
        for g in &guards {
            let (ok, d) = eval_guard(g, e, bits);
            if !ok {
                all_ok = false;
            }
            sum = sum.saturating_add(u128::from(d));
        }
        (all_ok, sum)
    };

    let (ok0, mut best_cost) = total_cost(&env, &mut evals);
    if ok0 {
        return Ok(BvSolveReport {
            status: "sat",
            bit_width: bits,
            variables: vars,
            model: env
                .into_iter()
                .map(|(k, v)| (k, format!("0x{v:x}")))
                .collect(),
            evaluations_used: evals,
            simplified_guards,
        });
    }
    if !vars.is_empty() && known.len() == vars.len() {
        return Ok(BvSolveReport {
            status: "unsat",
            bit_width: bits,
            variables: vars,
            model: BTreeMap::new(),
            evaluations_used: evals,
            simplified_guards,
        });
    }

    // Try direct analytical solve for single remaining variable in `lhs == rhs` (e.g. `y + x == target`)
    if vars.len() >= 2 {
        for g in &guards {
            if g.op == CmpOp::Eq
                && let (BvExpr::Bin(BvOp::Add, a, b), BvExpr::Const(c)) = (&g.lhs, &g.rhs)
            {
                match (&**a, &**b) {
                    (BvExpr::Var(vy), BvExpr::Var(vx)) if known.contains_key(vx) => {
                        let target = c.wrapping_sub(known[vx]) & mask;
                        env.insert(vy.clone(), target);
                    }
                    (BvExpr::Var(vx), BvExpr::Var(vy)) if known.contains_key(vx) => {
                        let target = c.wrapping_sub(known[vx]) & mask;
                        env.insert(vy.clone(), target);
                    }
                    _ => {}
                }
            }
        }
        let (ok_an, c_an) = total_cost(&env, &mut evals);
        if ok_an {
            return Ok(BvSolveReport {
                status: "sat",
                bit_width: bits,
                variables: vars,
                model: env
                    .into_iter()
                    .map(|(k, v)| (k, format!("0x{v:x}")))
                    .collect(),
                evaluations_used: evals,
                simplified_guards,
            });
        }
        best_cost = c_an;
    }

    // Stage 2: Guided boundary probing + single-bit flip local search.
    let mut best_env = env.clone();
    let mut rng = 0x243f_6a88_85a3_08d3u64;
    const_seeds.extend((0..bits.min(16)).map(|b| 1u64 << b));
    while evals < MAX_SOLVER_EVALS && !vars.is_empty() {
        for v in &vars {
            if evals >= MAX_SOLVER_EVALS {
                break;
            }
            let cur = env[v];
            // Single-bit flip hill climb
            let bit_idx = (splitmix64(&mut rng) % u64::from(bits)) as u32;
            let cand = match splitmix64(&mut rng) % 4 {
                0 => cur ^ (1u64 << bit_idx),
                1 => const_seeds[(splitmix64(&mut rng) as usize) % const_seeds.len()] & mask,
                2 => cur.wrapping_add(1) & mask,
                _ => splitmix64(&mut rng) & mask,
            };
            env.insert(v.clone(), cand);
            let (ok, cost) = total_cost(&env, &mut evals);
            if ok {
                return Ok(BvSolveReport {
                    status: "sat",
                    bit_width: bits,
                    variables: vars,
                    model: env
                        .into_iter()
                        .map(|(k, v)| (k, format!("0x{v:x}")))
                        .collect(),
                    evaluations_used: evals,
                    simplified_guards,
                });
            }
            if cost <= best_cost {
                best_cost = cost;
                best_env = env.clone();
            } else {
                env.insert(v.clone(), cur);
            }
        }
        if evals % 1024 == 0 {
            env = best_env.clone();
        }
    }

    Ok(BvSolveReport {
        status: "unknown_budget",
        bit_width: bits,
        variables: vars,
        model: BTreeMap::new(),
        evaluations_used: evals,
        simplified_guards,
    })
}
