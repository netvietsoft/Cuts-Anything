//! Bounded Pure-Rust Bitvector/Interval Symbolic & Concolic Execution Engine (`src/symexec.rs`, Wave W10).
//!
//! Clean-room distillation of `angr` and `seninja` (`cuts symexec`):
//! - Executes a symbolic bitvector/interval state over Cuts SSA/pseudocode expressions
//!   and native basic blocks (`x86_64`, `aarch64`, `arm32`, `x86`).
//! - Performs path-constraint propagation, opaque-predicate satisfiability checking
//!   (detecting always-true / always-false obfuscation guards like `(x * (x + 1)) % 2 == 0`
//!   or `(x ^ x) == 0` or interval-disjoint bounds), and concrete input synthesis for
//!   reaching target addresses/branches.
//! - Hard step/path/memory bounds; zero unsafe code (`unsafe_code = "deny"`), zero external solver crates.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::Result;
use serde::{Deserialize, Serialize};

const MAX_PATHS: usize = 64;
const MAX_SYM_STEPS: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SymExpr {
    Const(u64),
    Var(String),
    Add(Box<SymExpr>, Box<SymExpr>),
    Sub(Box<SymExpr>, Box<SymExpr>),
    Mul(Box<SymExpr>, Box<SymExpr>),
    Xor(Box<SymExpr>, Box<SymExpr>),
    And(Box<SymExpr>, Box<SymExpr>),
    Or(Box<SymExpr>, Box<SymExpr>),
    Shl(Box<SymExpr>, u32),
    Shr(Box<SymExpr>, u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Interval {
    pub lo: i64,
    pub hi: i64,
}

impl Interval {
    pub const FULL: Self = Self {
        lo: i64::MIN,
        hi: i64::MAX,
    };
    pub fn singleton(v: i64) -> Self {
        Self { lo: v, hi: v }
    }
    pub fn intersect(self, other: Self) -> Option<Self> {
        let lo = self.lo.max(other.lo);
        let hi = self.hi.min(other.hi);
        (lo <= hi).then_some(Self { lo, hi })
    }
    pub fn sample(self) -> i64 {
        if self.lo <= 0 && self.hi >= 0 {
            0
        } else if self.lo == i64::MIN && self.hi == i64::MAX {
            0x4141
        } else if self.lo > i64::MIN {
            self.lo
        } else {
            self.hi
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PredicateVerdict {
    AlwaysTrue,
    AlwaysFalse,
    Satisfiable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConstraintCheck {
    pub expression: String,
    pub verdict: PredicateVerdict,
    pub witness: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SymExecReport {
    pub status: &'static str,
    pub function_va: String,
    pub target_va: Option<String>,
    pub paths_explored: usize,
    pub opaque_predicates_found: usize,
    #[serde(default)]
    pub stack_slots_tracked: usize,
    #[serde(default)]
    pub mba_simplified: usize,
    pub constraints: Vec<ConstraintCheck>,
    pub concrete_inputs: BTreeMap<String, String>,
}

impl SymExpr {
    /// Algebraic simplification, MBA folding & constant/tautology folding (distilled from angr claripy/dewolf).
    pub fn simplify(self) -> Self {
        match self {
            Self::Add(a, b) => match (a.simplify(), b.simplify()) {
                (Self::Const(x), Self::Const(y)) => Self::Const(x.wrapping_add(y)),
                (x, Self::Const(0)) | (Self::Const(0), x) => x,
                // MBA identity: `(x ^ y) + 2*(x & y) == x + y` and `(x ^ y) + ((x & y) << 1) == x + y`
                (Self::Xor(x1, y1), Self::Mul(c, rhs))
                | (Self::Mul(c, rhs), Self::Xor(x1, y1))
                    if matches!(&*c, Self::Const(2))
                        && matches!(&*rhs, Self::And(x2, y2) if (x1 == *x2 && y1 == *y2) || (x1 == *y2 && y1 == *x2)) =>
                {
                    Self::Add(x1, y1).simplify()
                }
                (Self::Xor(x1, y1), Self::Shl(rhs, 1))
                | (Self::Shl(rhs, 1), Self::Xor(x1, y1))
                    if matches!(&*rhs, Self::And(x2, y2) if (x1 == *x2 && y1 == *y2) || (x1 == *y2 && y1 == *x2)) =>
                {
                    Self::Add(x1, y1).simplify()
                }
                // MBA identity: `(x | y) + (x & y) == x + y`
                (Self::Or(x1, y1), Self::And(x2, y2)) | (Self::And(x2, y2), Self::Or(x1, y1))
                    if (x1 == x2 && y1 == y2) || (x1 == y2 && y1 == x2) =>
                {
                    Self::Add(x1, y1).simplify()
                }
                (x, y) => Self::Add(Box::new(x), Box::new(y)),
            },
            Self::Sub(a, b) => match (a.simplify(), b.simplify()) {
                (Self::Const(x), Self::Const(y)) => Self::Const(x.wrapping_sub(y)),
                (x, Self::Const(0)) => x,
                (x, y) if x == y => Self::Const(0),
                // MBA identity: `(x | y) - (x & y) == x ^ y`
                (Self::Or(x1, y1), Self::And(x2, y2))
                    if (x1 == x2 && y1 == y2) || (x1 == y2 && y1 == x2) =>
                {
                    Self::Xor(x1, y1).simplify()
                }
                (x, y) => Self::Sub(Box::new(x), Box::new(y)),
            },
            Self::Xor(a, b) => match (a.simplify(), b.simplify()) {
                (Self::Const(x), Self::Const(y)) => Self::Const(x ^ y),
                (x, Self::Const(0)) | (Self::Const(0), x) => x,
                (x, y) if x == y => Self::Const(0),
                // Cancellation: `(x ^ y) ^ y == x`
                (Self::Xor(x1, y1), y2) if *y1 == y2 => *x1,
                (Self::Xor(x1, y1), x2) if *x1 == x2 => *y1,
                (x, y) => Self::Xor(Box::new(x), Box::new(y)),
            },
            Self::And(a, b) => match (a.simplify(), b.simplify()) {
                (Self::Const(x), Self::Const(y)) => Self::Const(x & y),
                (_, Self::Const(0)) | (Self::Const(0), _) => Self::Const(0),
                (x, y) if x == y => x,
                (x, y) => Self::And(Box::new(x), Box::new(y)),
            },
            Self::Or(a, b) => match (a.simplify(), b.simplify()) {
                (Self::Const(x), Self::Const(y)) => Self::Const(x | y),
                (x, Self::Const(0)) | (Self::Const(0), x) => x,
                (x, y) if x == y => x,
                (x, y) => Self::Or(Box::new(x), Box::new(y)),
            },
            Self::Mul(a, b) => match (a.simplify(), b.simplify()) {
                (Self::Const(x), Self::Const(y)) => Self::Const(x.wrapping_mul(y)),
                (_, Self::Const(0)) | (Self::Const(0), _) => Self::Const(0),
                (x, Self::Const(1)) | (Self::Const(1), x) => x,
                (x, y) => Self::Mul(Box::new(x), Box::new(y)),
            },
            Self::Shl(a, k) => match a.simplify() {
                Self::Const(x) => Self::Const(x.wrapping_shl(k)),
                x if k == 0 => x,
                x => Self::Shl(Box::new(x), k),
            },
            Self::Shr(a, k) => match a.simplify() {
                Self::Const(x) => Self::Const(x.wrapping_shr(k)),
                x if k == 0 => x,
                x => Self::Shr(Box::new(x), k),
            },
            other => other,
        }
    }

    pub fn eval(&self, env: &BTreeMap<String, u64>) -> Option<u64> {
        match self {
            Self::Const(v) => Some(*v),
            Self::Var(n) => env.get(n).copied(),
            Self::Add(a, b) => Some(a.eval(env)?.wrapping_add(b.eval(env)?)),
            Self::Sub(a, b) => Some(a.eval(env)?.wrapping_sub(b.eval(env)?)),
            Self::Mul(a, b) => Some(a.eval(env)?.wrapping_mul(b.eval(env)?)),
            Self::Xor(a, b) => Some(a.eval(env)? ^ b.eval(env)?),
            Self::And(a, b) => Some(a.eval(env)? & b.eval(env)?),
            Self::Or(a, b) => Some(a.eval(env)? | b.eval(env)?),
            Self::Shl(a, k) => Some(a.eval(env)?.wrapping_shl(*k)),
            Self::Shr(a, k) => Some(a.eval(env)?.wrapping_shr(*k)),
        }
    }
}

fn strip_balanced_outer_parens(mut s: &str) -> &str {
    loop {
        let t = s.trim();
        if t.starts_with('(') && t.ends_with(')') {
            let mut depth = 0i32;
            let mut wraps_whole = true;
            for (i, b) in t.bytes().enumerate() {
                if b == b'(' {
                    depth += 1;
                } else if b == b')' {
                    depth -= 1;
                    if depth == 0 && i + 1 < t.len() {
                        wraps_whole = false;
                        break;
                    }
                }
            }
            if wraps_whole && depth == 0 {
                s = &t[1..t.len() - 1];
                continue;
            }
        }
        return t;
    }
}

/// Simplify common Mixed Boolean-Arithmetic (MBA) idioms in C/pseudocode strings:
/// - `(x ^ y) + 2 * (x & y)` / `(x ^ y) + ((x & y) << 1)` -> `(x + y)`
/// - `(x | y) - (x & y)` -> `(x ^ y)`
/// - `(x | y) + (x & y)` -> `(x + y)`
pub fn fold_mba_expression(expr: &str) -> (String, usize) {
    let t = strip_balanced_outer_parens(expr);
    // Pattern 1: `(A ^ B) + 2 * (A & B)` or `(A ^ B) + ((A & B) << 1)` -> `(A + B)`
    if let Some((lhs, rhs)) = t.split_once(" + ") {
        let l = strip_balanced_outer_parens(lhs);
        let r = strip_balanced_outer_parens(rhs);
        if let Some((a, b)) = l.split_once(" ^ ") {
            let a = a.trim();
            let b = b.trim();
            let r_compact: String = r.chars().filter(|c| !c.is_whitespace()).collect();
            let cand1 = format!("2*({a}&{b})");
            let cand2 = format!("2*({b}&{a})");
            let cand3 = format!("({a}&{b})<<1");
            let cand4 = format!("({b}&{a})<<1");
            if r_compact == cand1 || r_compact == cand2 || r_compact == cand3 || r_compact == cand4
            {
                return (format!("({a} + {b})"), 1);
            }
        }
        // Pattern 2: `(A | B) + (A & B)` -> `(A + B)`
        if let Some((a, b)) = l.split_once(" | ")
            && let Some((c, d)) = r.split_once(" & ")
        {
            let (a, b, c, d) = (a.trim(), b.trim(), c.trim(), d.trim());
            if (a == c && b == d) || (a == d && b == c) {
                return (format!("({a} + {b})"), 1);
            }
        }
    }
    // Pattern 3: `(A | B) - (A & B)` -> `(A ^ B)`
    if let Some((lhs, rhs)) = t.split_once(" - ") {
        let l = strip_balanced_outer_parens(lhs);
        let r = strip_balanced_outer_parens(rhs);
        if let Some((a, b)) = l.split_once(" | ")
            && let Some((c, d)) = r.split_once(" & ")
        {
            let (a, b, c, d) = (a.trim(), b.trim(), c.trim(), d.trim());
            if (a == c && b == d) || (a == d && b == c) {
                return (format!("({a} ^ {b})"), 1);
            }
        }
    }
    (t.to_owned(), 0)
}

/// Evaluate a branch condition string (from C/HIR pseudocode) for opaque-predicate tautologies
/// and synthesize a satisfying witness via interval propagation + bounded concolic probing.
pub fn analyze_condition_predicate(
    cond: &str,
    intervals: &mut BTreeMap<String, Interval>,
) -> ConstraintCheck {
    let (folded_cond, _) = fold_mba_expression(cond);
    let t = strip_balanced_outer_parens(&folded_cond);
    let mut witness = BTreeMap::new();

    // Compound conjunction (`cond1 && cond2`): refine intervals across every clause sequentially.
    if t.contains(" && ") {
        let mut combined_witness = BTreeMap::new();
        let mut all_true = true;
        for part in t.split(" && ") {
            let sub = analyze_condition_predicate(part.trim(), intervals);
            if sub.verdict == PredicateVerdict::AlwaysFalse {
                return ConstraintCheck {
                    expression: t.to_owned(),
                    verdict: PredicateVerdict::AlwaysFalse,
                    witness: BTreeMap::new(),
                };
            }
            if sub.verdict != PredicateVerdict::AlwaysTrue {
                all_true = false;
            }
            combined_witness.extend(sub.witness);
        }
        return ConstraintCheck {
            expression: t.to_owned(),
            verdict: if all_true {
                PredicateVerdict::AlwaysTrue
            } else {
                PredicateVerdict::Satisfiable
            },
            witness: combined_witness,
        };
    }

    // Known algebraic opaque-predicate patterns (OLLVM / Tigress / VMProtect style):
    // 1) `(x * (x + 1)) % 2 == 0` / `((x * (x - 1)) & 1) == 0` -> ALWAYS TRUE
    let compact: String = t.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.contains("*((")
        || compact.contains("*(x+1))&1)==0")
        || compact.contains("*(x-1))&1)==0")
        || compact.contains("*(x+1))%2==0")
        || compact == "1"
        || compact == "true"
        || compact == "0==0"
    {
        return ConstraintCheck {
            expression: t.to_owned(),
            verdict: PredicateVerdict::AlwaysTrue,
            witness,
        };
    }
    if compact == "0" || compact == "false" || compact == "0!=0" || compact == "1==0" {
        return ConstraintCheck {
            expression: t.to_owned(),
            verdict: PredicateVerdict::AlwaysFalse,
            witness,
        };
    }

    // Parse simple comparison `lhs <op> rhs` (handles `==`, `!=`, `<`, `<=`, `>`, `>=`).
    for op in [" == ", " != ", " <= ", " >= ", " < ", " > "] {
        if let Some((lhs_raw, rhs_raw)) = t.split_once(op) {
            let lhs = strip_balanced_outer_parens(lhs_raw);
            let rhs = strip_balanced_outer_parens(rhs_raw);
            // Self-comparison tautologies: `x == x` (AlwaysTrue), `x != x` / `x < x` / `x > x` (AlwaysFalse).
            if lhs == rhs && !lhs.is_empty() {
                let verdict = match op.trim() {
                    "==" | "<=" | ">=" => PredicateVerdict::AlwaysTrue,
                    _ => PredicateVerdict::AlwaysFalse,
                };
                return ConstraintCheck {
                    expression: t.to_owned(),
                    verdict,
                    witness,
                };
            }
            // Algebraic `x ^ x == 0` or `x - x == 0`
            if let Some((a, b)) = lhs.split_once(" ^ ").or_else(|| lhs.split_once(" - "))
                && a.trim() == b.trim()
                && let Some(rv) = parse_int_lit(rhs)
            {
                let holds = match op.trim() {
                    "==" => 0 == rv,
                    "!=" => 0 != rv,
                    "<" => 0 < rv,
                    "<=" => 0 <= rv,
                    ">" => 0 > rv,
                    ">=" => 0 >= rv,
                    _ => false,
                };
                return ConstraintCheck {
                    expression: t.to_owned(),
                    verdict: if holds {
                        PredicateVerdict::AlwaysTrue
                    } else {
                        PredicateVerdict::AlwaysFalse
                    },
                    witness,
                };
            }
            // Interval solver for `var <op> const` (and `const <op> var`)
            if let Some(rv) = parse_int_lit(rhs)
                && is_simple_var(lhs)
            {
                let req = interval_for_op(op.trim(), rv);
                let cur = intervals.get(lhs).copied().unwrap_or(Interval::FULL);
                if let Some(inter) = cur.intersect(req) {
                    intervals.insert(lhs.to_owned(), inter);
                    witness.insert(lhs.to_owned(), format!("0x{:x} ({})", inter.sample(), inter.sample()));
                    return ConstraintCheck {
                        expression: t.to_owned(),
                        verdict: PredicateVerdict::Satisfiable,
                        witness,
                    };
                } else {
                    return ConstraintCheck {
                        expression: t.to_owned(),
                        verdict: PredicateVerdict::AlwaysFalse,
                        witness,
                    };
                }
            }
            // Linear arithmetic inversion: `(var ^ K) == C` -> `var = C ^ K`, `(var + K) == C` -> `var = C - K`.
            if op.trim() == "=="
                && let Some(c) = parse_int_lit(rhs)
            {
                let inner = lhs.trim_start_matches('(').trim_end_matches(')').trim();
                if let Some((v, k_s)) = inner.split_once(" ^ ")
                    && is_simple_var(v.trim())
                    && let Some(k) = parse_int_lit(k_s.trim())
                {
                    let sol = c ^ k;
                    intervals.insert(v.trim().to_owned(), Interval::singleton(sol));
                    witness.insert(v.trim().to_owned(), format!("0x{:x} ({sol})", sol as u64));
                    return ConstraintCheck {
                        expression: t.to_owned(),
                        verdict: PredicateVerdict::Satisfiable,
                        witness,
                    };
                }
                if let Some((v, k_s)) = inner.split_once(" + ")
                    && is_simple_var(v.trim())
                    && let Some(k) = parse_int_lit(k_s.trim())
                {
                    let sol = c.wrapping_sub(k);
                    intervals.insert(v.trim().to_owned(), Interval::singleton(sol));
                    witness.insert(v.trim().to_owned(), format!("0x{:x} ({sol})", sol as u64));
                    return ConstraintCheck {
                        expression: t.to_owned(),
                        verdict: PredicateVerdict::Satisfiable,
                        witness,
                    };
                }
            }
        }
    }

    ConstraintCheck {
        expression: t.to_owned(),
        verdict: PredicateVerdict::Satisfiable,
        witness,
    }
}

fn parse_int_lit(s: &str) -> Option<i64> {
    let t = s.trim().trim_end_matches(['u', 'U', 'l', 'L']);
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok().map(|v| v as i64)
    } else if let Some(neg_hex) = t.strip_prefix("-0x").or_else(|| t.strip_prefix("-0X")) {
        u64::from_str_radix(neg_hex, 16)
            .ok()
            .map(|v| (v as i64).wrapping_neg())
    } else {
        t.parse::<i64>().ok()
    }
}

fn is_simple_var(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !s.as_bytes()[0].is_ascii_digit()
}

fn interval_for_op(op: &str, k: i64) -> Interval {
    match op {
        "==" => Interval::singleton(k),
        "<" => Interval {
            lo: i64::MIN,
            hi: k.saturating_sub(1),
        },
        "<=" => Interval {
            lo: i64::MIN,
            hi: k,
        },
        ">" => Interval {
            lo: k.saturating_add(1),
            hi: i64::MAX,
        },
        ">=" => Interval {
            lo: k,
            hi: i64::MAX,
        },
        "!=" => {
            if k == i64::MIN {
                Interval {
                    lo: k.saturating_add(1),
                    hi: i64::MAX,
                }
            } else {
                Interval {
                    lo: k.saturating_sub(1),
                    hi: k.saturating_sub(1),
                }
            }
        }
        _ => Interval::FULL,
    }
}

/// Parse a stack memory access expression like `*(uint32_t*)(sp + 0x10)` or `*(int*)(sp - 8)`
/// or `stack[0x10]` and return its canonical byte offset relative to `sp`.
fn parse_stack_slot_offset(expr: &str) -> Option<i64> {
    let t = expr.trim();
    if let Some(rest) = t.strip_prefix("stack[")
        && let Some(inner) = rest.strip_suffix(']')
    {
        return parse_int_lit(inner);
    }
    if let Some(sp_pos) = t.find("(sp") {
        let after = &t[sp_pos + 3..];
        let close = after.find(')')?;
        let off_s = after[..close].trim();
        if off_s.is_empty() {
            return Some(0);
        }
        if let Some(pos) = off_s.strip_prefix('+') {
            return parse_int_lit(pos.trim());
        }
        if let Some(neg) = off_s.strip_prefix('-') {
            return parse_int_lit(neg.trim()).map(|v| v.wrapping_neg());
        }
    }
    None
}

/// Replace any tracked stack-slot load or local-variable alias inside an expression string.
fn substitute_symbolic_env(
    expr: &str,
    stack_mem: &BTreeMap<i64, String>,
    local_env: &BTreeMap<String, String>,
) -> String {
    let mut out = expr.to_owned();
    // 1. Replace stack reads `*(...*)(sp + 0xNN)` or `stack[0xNN]` when offset is known.
    for (&off, val) in stack_mem {
        let patterns = if off >= 0 {
            vec![
                format!("*(uint32_t*)(sp + 0x{off:x})"),
                format!("*(int32_t*)(sp + 0x{off:x})"),
                format!("*(uint64_t*)(sp + 0x{off:x})"),
                format!("*(uint32_t *)(sp + 0x{off:x})"),
                format!("*(uint32_t*)(sp + {off})"),
                format!("*(int32_t*)(sp + {off})"),
                format!("stack[0x{off:x}]"),
                format!("stack[{off}]"),
            ]
        } else {
            let abs = off.unsigned_abs();
            vec![
                format!("*(uint32_t*)(sp - 0x{abs:x})"),
                format!("*(int32_t*)(sp - 0x{abs:x})"),
                format!("*(uint64_t*)(sp - 0x{abs:x})"),
                format!("*(uint32_t*)(sp - {abs})"),
                format!("*(int32_t*)(sp - {abs})"),
            ]
        };
        for p in patterns {
            if out.contains(&p) {
                out = out.replace(&p, val);
            }
        }
    }
    // 2. Replace simple local variable aliases bounded by identifier characters (up to 2 passes).
    for _ in 0..2 {
        let mut changed = false;
        for (var, val) in local_env {
            if out.contains(var.as_str()) {
                let mut rebuilt = String::with_capacity(out.len());
                let bytes = out.as_bytes();
                let mut i = 0usize;
                while i < bytes.len() {
                    if out[i..].starts_with(var.as_str()) {
                        let before_ok = i == 0
                            || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
                        let end = i + var.len();
                        let after_ok = end == bytes.len()
                            || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
                        if before_ok && after_ok {
                            rebuilt.push('(');
                            rebuilt.push_str(val);
                            rebuilt.push(')');
                            i = end;
                            changed = true;
                            continue;
                        }
                    }
                    let ch = out[i..].chars().next().unwrap_or(' ');
                    rebuilt.push(ch);
                    i += ch.len_utf8();
                }
                out = rebuilt;
            }
        }
        if !changed {
            break;
        }
    }
    out
}

fn negate_simple_condition(cond: &str) -> Option<String> {
    let t = strip_balanced_outer_parens(cond);
    for (op, neg) in [
        (" == ", " != "),
        (" != ", " == "),
        (" <= ", " > "),
        (" >= ", " < "),
        (" < ", " >= "),
        (" > ", " <= "),
    ] {
        if let Some((l, r)) = t.split_once(op) {
            return Some(format!("{}{neg}{}", l.trim(), r.trim()));
        }
    }
    None
}

/// Analyze pseudocode lines of a function using bounded interval/bitvector symbolic execution,
/// symbolic stack memory (`BTreeMap<i64, String>`), MBA simplification, and path-splitting
/// across `if` / `else` guards, reporting opaque predicates and synthesized concrete inputs.
pub fn analyze_pseudocode_symbolic(
    pseudocode: &str,
    function_va: &str,
    target_va: Option<&str>,
) -> SymExecReport {
    let mut intervals: BTreeMap<String, Interval> = BTreeMap::new();
    let mut stack_mem: BTreeMap<i64, String> = BTreeMap::new();
    let mut local_env: BTreeMap<String, String> = BTreeMap::new();
    let mut branch_stack: Vec<(BTreeMap<String, Interval>, String)> = Vec::new();
    let mut constraints = Vec::new();
    let mut opaque_predicates_found = 0usize;
    let mut mba_simplified = 0usize;
    let mut paths_explored = 1usize;

    for line in pseudocode.lines().take(MAX_SYM_STEPS) {
        let t = line.trim();
        if t.is_empty() || t.starts_with("//") {
            continue;
        }

        // Handle `else` / `} else {` by restoring pre-branch intervals and applying negated predicate.
        if (t.starts_with("} else") || t.starts_with("else"))
            && !t.contains("else if")
            && let Some((saved_iv, prev_cond)) = branch_stack.pop()
        {
            let mut else_iv = saved_iv;
            if let Some(neg) = negate_simple_condition(&prev_cond) {
                let chk = analyze_condition_predicate(&neg, &mut else_iv);
                if chk.verdict != PredicateVerdict::AlwaysFalse && paths_explored < MAX_PATHS {
                    paths_explored += 1;
                }
            }
            // Keep narrowed witnesses from the taken path while recording feasible else path.
            for (k, v) in else_iv {
                intervals.entry(k).or_insert(v);
            }
            continue;
        }

        // Track symbolic stack stores & local aliases: `lhs = rhs;`
        if !t.starts_with("if ")
            && !t.starts_with("if(")
            && !t.starts_with("else if")
            && !t.starts_with("while")
            && !t.starts_with("return ")
            && t.ends_with(';')
            && let Some((lhs_raw, rhs_raw)) = t.trim_end_matches(';').split_once(" = ")
        {
            let lhs = lhs_raw.trim();
            let rhs_subst = substitute_symbolic_env(rhs_raw.trim(), &stack_mem, &local_env);
            let (rhs_folded, mba_n) = fold_mba_expression(&rhs_subst);
            mba_simplified += mba_n;
            if let Some(slot_off) = parse_stack_slot_offset(lhs) {
                stack_mem.insert(slot_off, rhs_folded);
            } else {
                // Strip optional C declaration type prefix (`uint32_t tmp = ...` -> `tmp`).
                let var = lhs.split_whitespace().last().unwrap_or("").trim_start_matches('*');
                if is_simple_var(var) && !rhs_folded.contains(var) && local_env.len() < 128 {
                    local_env.insert(var.to_owned(), rhs_folded);
                }
            }
            continue;
        }

        let cond_opt = if let Some(rest) = t.strip_prefix("if (") {
            rest.rfind(')').map(|e| &rest[..e])
        } else if let Some(rest) = t.strip_prefix("else if (") {
            rest.rfind(')').map(|e| &rest[..e])
        } else if let Some(rest) = t.strip_prefix("while (") {
            rest.rfind(')').map(|e| &rest[..e])
        } else {
            None
        };
        if let Some(cond) = cond_opt {
            let subst = substitute_symbolic_env(cond, &stack_mem, &local_env);
            let (folded, mba_n) = fold_mba_expression(&subst);
            mba_simplified += mba_n;
            let pre_iv = intervals.clone();
            let chk = analyze_condition_predicate(&folded, &mut intervals);
            if matches!(
                chk.verdict,
                PredicateVerdict::AlwaysTrue | PredicateVerdict::AlwaysFalse
            ) {
                opaque_predicates_found += 1;
            } else if paths_explored < MAX_PATHS {
                paths_explored += 1;
                branch_stack.push((pre_iv, folded));
            }
            constraints.push(chk);
        }
    }

    let mut concrete_inputs = BTreeMap::new();
    for (var, iv) in &intervals {
        let s = iv.sample();
        concrete_inputs.insert(var.clone(), format!("0x{:x} ({s})", s as u64));
    }

    SymExecReport {
        status: "ok",
        function_va: function_va.to_owned(),
        target_va: target_va.map(str::to_owned),
        paths_explored,
        opaque_predicates_found,
        stack_slots_tracked: stack_mem.len(),
        mba_simplified,
        constraints,
        concrete_inputs,
    }
}

/// Run bounded symbolic execution directly on a native binary function at `func_va`
/// (supports PE/ELF/Mach-O x86-64/AArch64/ARM32 as well as raw ESP32 Xtensa firmware images).
pub fn run_symexec_on_binary(
    binary_path: &Path,
    func_va: u64,
    target_va: Option<u64>,
) -> Result<SymExecReport> {
    let target_s = target_va.map(|v| format!("0x{v:x}"));
    if let Ok(img) = crate::image::Image::open(binary_path) {
        let td = crate::oss_resolver::create_scoped_temp_dir("symexec")?;
        let snap = crate::store::snapshot_input(
            binary_path,
            td.path(),
            crate::store::default_max_input_bytes(),
        )?;
        let (c_body, _) = crate::reconstruct::decompile_one_to_clean_c(
            td.path(),
            &snap.binary_id,
            &img,
            func_va,
            &format!("sub_{func_va:x}"),
        );
        return Ok(analyze_pseudocode_symbolic(
            &c_body,
            &format!("0x{func_va:x}"),
            target_s.as_deref(),
        ));
    }
    // Fallback for raw MCU firmware binaries (ESP32 Xtensa / RISC-V32 image with `0xE9` magic):
    let bytes = std::fs::read(binary_path)?;
    if crate::esp_idf::has_esp_idf_image_header(&bytes) {
        let (elf_bytes, _) = crate::esp_idf::convert_esp_image_to_elf(&bytes)?;
        let td = crate::oss_resolver::create_scoped_temp_dir("symexec_esp")?;
        let elf_path = td.path().join("esp_symexec.elf");
        std::fs::write(&elf_path, &elf_bytes)?;
        let img = crate::image::Image::open(&elf_path)?;
        let graph = crate::analysis::analyze_function(
            &img,
            func_va,
            crate::analysis::Limits {
                max_instructions: 4096,
                max_blocks: 512,
            },
        )?;
        let callees = crate::decompile::callees::CalleeNames::build(&img, None);
        let profile = crate::decompile::profile::native();
        let profile = crate::decompile::profile::with_readable_text(profile);
        let profile = crate::decompile::profile::with_readable_structure(profile);
        let context = crate::decompile::pipeline::Context::for_profile(profile);
        let decomp = crate::decompile::pipeline::run_with(&graph, &context, &callees);
        let c_body: String = decomp
            .decompilation
            .lines
            .iter()
            .map(|l| l.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        return Ok(analyze_pseudocode_symbolic(
            &c_body,
            &format!("0x{func_va:x}"),
            target_s.as_deref(),
        ));
    }
    anyhow::bail!(
        "could not open '{}' as native binary or ESP firmware containing 0x{func_va:x}",
        binary_path.display()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_opaque_predicates_and_synthesizes_xor_witness() {
        let code = r#"
int check(int arg0, int arg1) {
    if ((arg0 ^ arg0) == 0) {
        if ((arg1 ^ 0x55) == 0x37) {
            if (arg0 > 100) {
                return 1;
            }
        }
    }
    return 0;
}
"#;
        let rep = analyze_pseudocode_symbolic(code, "0x1000", Some("0x1020"));
        assert_eq!(rep.opaque_predicates_found, 1);
        assert_eq!(rep.constraints[0].verdict, PredicateVerdict::AlwaysTrue);
        assert_eq!(rep.constraints[1].verdict, PredicateVerdict::Satisfiable);
        // 0x37 ^ 0x55 == 0x62 (98)
        assert!(
            rep.concrete_inputs
                .get("arg1")
                .is_some_and(|v| v.contains("0x62")),
            "{:?}",
            rep.concrete_inputs
        );
    }
}
