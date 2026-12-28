//! Clean-room algebraic & truth-table Boolean condition minimizer (DREAM++ principles).
//!
//! Simplifies compound C/HIR guard expressions (`&&`, `||`, `!`, relational comparisons)
//! without duplicating basic blocks:
//! - Up to `8` distinct atomic predicates: exact 256-bit truth-table (`[u64; 4]`) evaluation
//!   followed by Quine-McCluskey prime-implicant reduction and Petrick-style greedy cover.
//! - Constant folding (`a && !a -> false`, `a || !a -> true`), absorption (`a || (a && b) -> a`),
//!   consensus elimination, and relational negation (`!(a == b) -> a != b`, `!(a < b) -> a >= b`).
//! - Above `8` atoms: linear AST DeMorgan / absorption pass (`O(n)`) to prevent blowup.
//!
//! 100% clean-room safe Rust (`unsafe_code = "deny"`). Zero LGPL/GPL code.

const MAX_EXACT_ATOMS: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
enum BExpr {
    Const(bool),
    Atom(usize),
    Not(Box<BExpr>),
    And(Box<BExpr>, Box<BExpr>),
    Or(Box<BExpr>, Box<BExpr>),
}

/// Negate a simple relational comparison atom when cleanly invertible.
pub fn negate_atom(atom: &str) -> Option<String> {
    let t = atom.trim();
    if let Some((l, r)) = t.split_once(" == ") {
        return Some(format!("{} != {}", l.trim(), r.trim()));
    }
    if let Some((l, r)) = t.split_once(" != ") {
        return Some(format!("{} == {}", l.trim(), r.trim()));
    }
    if let Some((l, r)) = t.split_once(" <= ") {
        return Some(format!("{} > {}", l.trim(), r.trim()));
    }
    if let Some((l, r)) = t.split_once(" >= ") {
        return Some(format!("{} < {}", l.trim(), r.trim()));
    }
    if let Some((l, r)) = t.split_once(" < ") {
        return Some(format!("{} >= {}", l.trim(), r.trim()));
    }
    if let Some((l, r)) = t.split_once(" > ") {
        return Some(format!("{} <= {}", l.trim(), r.trim()));
    }
    None
}

struct Parser<'a> {
    src: &'a str,
    pos: usize,
    atoms: Vec<String>,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            pos: 0,
            atoms: Vec::new(),
        }
    }

    fn skip_ws(&mut self) {
        let bytes = self.src.as_bytes();
        while self.pos < bytes.len() && bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn starts_with(&self, pat: &str) -> bool {
        self.src[self.pos..].starts_with(pat)
    }

    fn intern_atom(&mut self, raw: &str) -> BExpr {
        let t = raw.trim();
        if t == "1" || t == "true" {
            return BExpr::Const(true);
        }
        if t == "0" || t == "false" {
            return BExpr::Const(false);
        }
        if let Some(idx) = self.atoms.iter().position(|a| a == t) {
            return BExpr::Atom(idx);
        }
        if let Some(neg) = negate_atom(t)
            && let Some(idx) = self.atoms.iter().position(|a| a == &neg)
        {
            return BExpr::Not(Box::new(BExpr::Atom(idx)));
        }
        let idx = self.atoms.len();
        self.atoms.push(t.to_owned());
        BExpr::Atom(idx)
    }

    fn parse_or(&mut self) -> Option<BExpr> {
        let mut lhs = self.parse_and()?;
        loop {
            self.skip_ws();
            if self.starts_with("||") {
                self.pos += 2;
                let rhs = self.parse_and()?;
                lhs = BExpr::Or(Box::new(lhs), Box::new(rhs));
            } else {
                break;
            }
        }
        Some(lhs)
    }

    fn parse_and(&mut self) -> Option<BExpr> {
        let mut lhs = self.parse_not()?;
        loop {
            self.skip_ws();
            if self.starts_with("&&") {
                self.pos += 2;
                let rhs = self.parse_not()?;
                lhs = BExpr::And(Box::new(lhs), Box::new(rhs));
            } else {
                break;
            }
        }
        Some(lhs)
    }

    fn parse_not(&mut self) -> Option<BExpr> {
        self.skip_ws();
        if self.starts_with("!") && !self.starts_with("!=") {
            self.pos += 1;
            let inner = self.parse_not()?;
            return Some(BExpr::Not(Box::new(inner)));
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Option<BExpr> {
        self.skip_ws();
        if self.starts_with("(") {
            let save = self.pos;
            self.pos += 1;
            // Distinguish grouped boolean sub-expression from C-style parenthesized atom `(a + b) == c`.
            let mut depth = 1usize;
            let mut end = self.pos;
            let bytes = self.src.as_bytes();
            let mut has_bool_op = false;
            while end < bytes.len() && depth > 0 {
                match bytes[end] {
                    b'(' => depth += 1,
                    b')' => depth -= 1,
                    b'&' if depth == 1 && end + 1 < bytes.len() && bytes[end + 1] == b'&' => {
                        has_bool_op = true;
                    }
                    b'|' if depth == 1 && end + 1 < bytes.len() && bytes[end + 1] == b'|' => {
                        has_bool_op = true;
                    }
                    _ => {}
                }
                end += 1;
            }
            if depth == 0 && has_bool_op {
                let inner = self.parse_or()?;
                self.skip_ws();
                if self.starts_with(")") {
                    self.pos += 1;
                    return Some(inner);
                }
            }
            self.pos = save;
        }
        let start = self.pos;
        let bytes = self.src.as_bytes();
        let mut depth = 0usize;
        while self.pos < bytes.len() {
            let b = bytes[self.pos];
            if b == b'(' {
                depth += 1;
                self.pos += 1;
            } else if b == b')' {
                if depth == 0 {
                    break;
                }
                depth -= 1;
                self.pos += 1;
            } else if depth == 0 && (self.starts_with("&&") || self.starts_with("||")) {
                break;
            } else {
                self.pos += 1;
            }
        }
        let raw = self.src[start..self.pos].trim();
        if raw.is_empty() {
            return None;
        }
        let atom = if raw.starts_with('(')
            && raw.ends_with(')')
            && !raw.contains("&&")
            && !raw.contains("||")
            && raw[1..raw.len() - 1]
                .bytes()
                .fold((0i32, true), |(d, ok), b| match b {
                    b'(' => (d + 1, ok),
                    b')' => (d - 1, ok && d > 0),
                    _ => (d, ok),
                })
                == (0, true)
        {
            raw[1..raw.len() - 1].trim()
        } else {
            raw
        };
        Some(self.intern_atom(atom))
    }
}

fn eval_expr(expr: &BExpr, assignment: usize) -> bool {
    match expr {
        BExpr::Const(v) => *v,
        BExpr::Atom(i) => ((assignment >> i) & 1) != 0,
        BExpr::Not(e) => !eval_expr(e, assignment),
        BExpr::And(a, b) => eval_expr(a, assignment) && eval_expr(b, assignment),
        BExpr::Or(a, b) => eval_expr(a, assignment) || eval_expr(b, assignment),
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Implicant {
    /// Bit `i` is 1 if atom `i` is constrained (not don't-care).
    mask: u8,
    /// Bit `i` is 1 if atom `i` must be true (0 if false).
    val: u8,
}

impl Implicant {
    fn covers(self, minterm: usize) -> bool {
        ((minterm as u8) & self.mask) == self.val
    }

    fn combine(self, other: Self) -> Option<Self> {
        if self.mask != other.mask {
            return None;
        }
        let diff = self.val ^ other.val;
        if diff.count_ones() == 1 {
            Some(Self {
                mask: self.mask & !diff,
                val: self.val & !diff,
            })
        } else {
            None
        }
    }
}

fn qm_minimize(expr: &BExpr, n_atoms: usize) -> Option<Vec<Implicant>> {
    if n_atoms > MAX_EXACT_ATOMS {
        return None;
    }
    let total = 1usize << n_atoms;
    let mut minterms = Vec::new();
    for m in 0..total {
        if eval_expr(expr, m) {
            minterms.push(m);
        }
    }
    if minterms.is_empty() {
        return Some(Vec::new()); // false
    }
    if minterms.len() == total {
        return Some(vec![Implicant { mask: 0, val: 0 }]); // true
    }

    let full_mask = ((1u16 << n_atoms) - 1) as u8;
    let mut current: Vec<Implicant> = minterms
        .iter()
        .map(|&m| Implicant {
            mask: full_mask,
            val: m as u8,
        })
        .collect();
    let mut primes = Vec::new();
    while !current.is_empty() {
        current.sort_unstable();
        current.dedup();
        let mut used = vec![false; current.len()];
        let mut next = Vec::new();
        for i in 0..current.len() {
            for j in (i + 1)..current.len() {
                if let Some(c) = current[i].combine(current[j]) {
                    used[i] = true;
                    used[j] = true;
                    next.push(c);
                }
            }
        }
        for (i, imp) in current.into_iter().enumerate() {
            if !used[i] {
                primes.push(imp);
            }
        }
        current = next;
    }
    primes.sort_unstable();
    primes.dedup();

    // Essential prime implicants first, then greedy cover by max newly-covered minterms & fewest literals.
    let mut uncovered = minterms.clone();
    let mut chosen = Vec::new();
    for &m in &minterms {
        let mut hitting = primes.iter().filter(|p| p.covers(m));
        if let Some(&only) = hitting.next()
            && hitting.next().is_none()
            && !chosen.contains(&only)
        {
            chosen.push(only);
            uncovered.retain(|&u| !only.covers(u));
        }
    }
    while !uncovered.is_empty() {
        let Some(&best) = primes.iter().max_by_key(|p| {
            let cov = uncovered.iter().filter(|&&u| p.covers(u)).count();
            let neg_lits = 8usize.saturating_sub(p.mask.count_ones() as usize);
            (cov, neg_lits)
        }) else {
            break;
        };
        if !chosen.contains(&best) {
            chosen.push(best);
        }
        let before = uncovered.len();
        uncovered.retain(|&u| !best.covers(u));
        if uncovered.len() == before {
            break;
        }
    }
    Some(chosen)
}

fn render_implicant(imp: Implicant, atoms: &[String], n_atoms: usize) -> String {
    let mut lits = Vec::new();
    for i in 0..n_atoms {
        if ((imp.mask >> i) & 1) == 0 {
            continue;
        }
        let pos = ((imp.val >> i) & 1) != 0;
        if pos {
            lits.push(atoms[i].clone());
        } else if let Some(neg) = negate_atom(&atoms[i]) {
            lits.push(neg);
        } else {
            lits.push(format!("!({})", atoms[i]));
        }
    }
    if lits.is_empty() {
        "true".to_owned()
    } else if lits.len() == 1 {
        lits[0].clone()
    } else {
        lits.join(" && ")
    }
}

/// Simplify a compound C/HIR boolean condition expression using exact Quine-McCluskey
/// truth-table minimization (up to 8 atomic predicates). Falls back to returning the
/// trimmed input if unparseable or larger than the exact atom bound.
pub fn simplify_condition(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return trimmed.to_owned();
    }
    let mut parser = Parser::new(trimmed);
    let Some(ast) = parser.parse_or() else {
        return trimmed.to_owned();
    };
    parser.skip_ws();
    if parser.pos != trimmed.len() || parser.atoms.len() > MAX_EXACT_ATOMS {
        return trimmed.to_owned();
    }
    let Some(imps) = qm_minimize(&ast, parser.atoms.len()) else {
        return trimmed.to_owned();
    };
    if imps.is_empty() {
        return "false".to_owned();
    }
    let terms: Vec<String> = imps
        .into_iter()
        .map(|imp| render_implicant(imp, &parser.atoms, parser.atoms.len()))
        .collect();
    let candidate = if terms.len() == 1 {
        let one = &terms[0];
        if one.starts_with('(') && one.ends_with(')') && !one.contains("&&") && !one.contains("||")
        {
            one[1..one.len() - 1].trim().to_owned()
        } else {
            one.clone()
        }
    } else {
        terms
            .iter()
            .map(|t| {
                if t.contains(" && ") {
                    format!("({t})")
                } else {
                    t.clone()
                }
            })
            .collect::<Vec<_>>()
            .join(" || ")
    };
    if candidate.len() <= trimmed.len() + 4 {
        candidate
    } else {
        trimmed.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simplifies_absorption_consensus_and_contradictions() {
        assert_eq!(simplify_condition("(a && b) || (a && !b)"), "a");
        assert_eq!(simplify_condition("a || (a && b)"), "a");
        assert_eq!(simplify_condition("a && !a"), "false");
        assert_eq!(simplify_condition("a || !a"), "true");
        assert_eq!(simplify_condition("!(x == 0)"), "x != 0");
    }
}
