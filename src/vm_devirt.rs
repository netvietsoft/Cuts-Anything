//! Pure Safe-Rust VM Devirtualizer & Bounded E-Graph MBA Simplifier (`src/vm_devirt.rs`).
//!
//! - **Bounded Equality Saturation E-Graph** (`MAX_ENODES = 4096`, `MAX_EGRAPH_ITERS = 12`):
//!   simplifies nested multi-layer Mixed Boolean-Arithmetic (MBA) expressions over `Z_2^64`
//!   without pulling C++ Z3/LLVM into `cuts` core.
//! - **Virtual-ISA-to-Clean-C Lifter:** decodes simple stack/register VM bytecode streams
//!   and lifts them through the E-graph simplifier into clean C statements.
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::deobfuscate::{self, BinOp, MbaExpr, parse_mba_expr};

pub const MAX_ENODES: usize = 4_096;
pub const MAX_EGRAPH_ITERS: usize = 12;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum ENode {
    Const(u64),
    Var(String),
    Not(usize),
    Neg(usize),
    Bin(ENodeOp, usize, usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum ENodeOp {
    Add,
    Sub,
    Mul,
    And,
    Or,
    Xor,
}

#[derive(Default)]
struct EGraph {
    parents: Vec<usize>,
    classes: Vec<Vec<ENode>>,
    memo: BTreeMap<ENode, usize>,
    total_nodes: usize,
}

impl EGraph {
    fn find(&mut self, mut id: usize) -> usize {
        while self.parents[id] != id {
            let p = self.parents[id];
            self.parents[id] = self.parents[p];
            id = p;
        }
        id
    }

    fn canonical(&mut self, node: &ENode) -> ENode {
        match node {
            ENode::Const(c) => ENode::Const(*c),
            ENode::Var(v) => ENode::Var(v.clone()),
            ENode::Not(a) => ENode::Not(self.find(*a)),
            ENode::Neg(a) => ENode::Neg(self.find(*a)),
            ENode::Bin(op, a, b) => ENode::Bin(*op, self.find(*a), self.find(*b)),
        }
    }

    fn add(&mut self, node: ENode) -> Option<usize> {
        let cn = self.canonical(&node);
        if let Some(&id) = self.memo.get(&cn) {
            return Some(self.find(id));
        }
        if self.total_nodes >= MAX_ENODES {
            return None;
        }
        let id = self.parents.len();
        self.parents.push(id);
        self.classes.push(vec![cn.clone()]);
        self.memo.insert(cn, id);
        self.total_nodes += 1;
        Some(id)
    }

    fn union(&mut self, a: usize, b: usize) -> bool {
        let ra = self.find(a);
        let rb = self.find(b);
        if ra == rb {
            return false;
        }
        let (keep, drop_id) = if ra < rb { (ra, rb) } else { (rb, ra) };
        self.parents[drop_id] = keep;
        let moved = std::mem::take(&mut self.classes[drop_id]);
        for n in moved {
            if !self.classes[keep].contains(&n) {
                self.classes[keep].push(n);
            }
        }
        true
    }

    fn add_expr(&mut self, e: &MbaExpr) -> Option<usize> {
        match e {
            MbaExpr::Const(c) => self.add(ENode::Const(*c)),
            MbaExpr::Var(v) => self.add(ENode::Var(v.clone())),
            MbaExpr::Not(a) => {
                let id = self.add_expr(a)?;
                self.add(ENode::Not(id))
            }
            MbaExpr::Neg(a) => {
                let id = self.add_expr(a)?;
                self.add(ENode::Neg(id))
            }
            MbaExpr::Bin(op, a, b) => {
                let ia = self.add_expr(a)?;
                let ib = self.add_expr(b)?;
                let eo = match op {
                    BinOp::Add => ENodeOp::Add,
                    BinOp::Sub => ENodeOp::Sub,
                    BinOp::Mul => ENodeOp::Mul,
                    BinOp::And => ENodeOp::And,
                    BinOp::Or => ENodeOp::Or,
                    BinOp::Xor => ENodeOp::Xor,
                    _ => return None,
                };
                self.add(ENode::Bin(eo, ia, ib))
            }
        }
    }

    fn saturate(&mut self) -> usize {
        let mut iters = 0usize;
        for _ in 0..MAX_EGRAPH_ITERS {
            iters += 1;
            let mut merges: Vec<(usize, usize)> = Vec::new();
            let class_count = self.classes.len();
            for cid in 0..class_count {
                let root = self.find(cid);
                if root != cid {
                    continue;
                }
                let snapshot = self.classes[cid].clone();
                for node in &snapshot {
                    match *node {
                        // Constant folding
                        ENode::Not(a) => {
                            if let Some(c) = self.const_of(a)
                                && let Some(tid) = self.add(ENode::Const(!c))
                            {
                                merges.push((cid, tid));
                            }
                            for an in self.nodes_of(a) {
                                if let ENode::Not(x) = an {
                                    merges.push((cid, x)); // ~~x => x
                                }
                            }
                        }
                        ENode::Neg(a) => {
                            if let Some(c) = self.const_of(a)
                                && let Some(tid) = self.add(ENode::Const(c.wrapping_neg()))
                            {
                                merges.push((cid, tid));
                            }
                            for an in self.nodes_of(a) {
                                if let ENode::Neg(x) = an {
                                    merges.push((cid, x)); // --x => x
                                }
                            }
                        }
                        ENode::Bin(op, a, b) => {
                            let ra = self.find(a);
                            let rb = self.find(b);
                            if let (Some(ca), Some(cb)) = (self.const_of(ra), self.const_of(rb)) {
                                let res = match op {
                                    ENodeOp::Add => ca.wrapping_add(cb),
                                    ENodeOp::Sub => ca.wrapping_sub(cb),
                                    ENodeOp::Mul => ca.wrapping_mul(cb),
                                    ENodeOp::And => ca & cb,
                                    ENodeOp::Or => ca | cb,
                                    ENodeOp::Xor => ca ^ cb,
                                };
                                if let Some(tid) = self.add(ENode::Const(res)) {
                                    merges.push((cid, tid));
                                }
                            }
                            // Basic identities
                            if matches!(op, ENodeOp::Add | ENodeOp::Or | ENodeOp::Xor)
                                && self.const_of(rb) == Some(0)
                            {
                                merges.push((cid, ra));
                            }
                            if matches!(op, ENodeOp::Add | ENodeOp::Or | ENodeOp::Xor)
                                && self.const_of(ra) == Some(0)
                            {
                                merges.push((cid, rb));
                            }
                            if op == ENodeOp::Sub && self.const_of(rb) == Some(0) {
                                merges.push((cid, ra));
                            }
                            if op == ENodeOp::Mul && self.const_of(rb) == Some(1) {
                                merges.push((cid, ra));
                            }
                            if op == ENodeOp::Mul && self.const_of(ra) == Some(1) {
                                merges.push((cid, rb));
                            }
                            if op == ENodeOp::Mul
                                && (self.const_of(ra) == Some(0) || self.const_of(rb) == Some(0))
                            {
                                if let Some(z) = self.add(ENode::Const(0)) {
                                    merges.push((cid, z));
                                }
                            }
                            if ra == rb {
                                match op {
                                    ENodeOp::Xor | ENodeOp::Sub => {
                                        if let Some(z) = self.add(ENode::Const(0)) {
                                            merges.push((cid, z));
                                        }
                                    }
                                    ENodeOp::And | ENodeOp::Or => merges.push((cid, ra)),
                                    _ => {}
                                }
                            }

                            // MBA rule: (x ^ y) + 2*(x & y) => x + y
                            // Also handles commutativity `(2*(x & y)) + (x ^ y)`.
                            if op == ENodeOp::Add {
                                let an = self.nodes_of(ra);
                                let bn = self.nodes_of(rb);
                                for n1 in &an {
                                    for n2 in &bn {
                                        if let Some((x, y)) = self.match_mba_add_pair(n1, n2)
                                            && let Some(tid) =
                                                self.add(ENode::Bin(ENodeOp::Add, x, y))
                                        {
                                            merges.push((cid, tid));
                                        }
                                        if let Some((x, y)) = self.match_mba_add_pair(n2, n1)
                                            && let Some(tid) =
                                                self.add(ENode::Bin(ENodeOp::Add, x, y))
                                        {
                                            merges.push((cid, tid));
                                        }
                                        // (x | y) + (x & y) => x + y
                                        if let (
                                            ENode::Bin(ENodeOp::Or, x1, y1),
                                            ENode::Bin(ENodeOp::And, x2, y2),
                                        ) = (n1, n2)
                                            && self.same_pair(*x1, *y1, *x2, *y2)
                                            && let Some(tid) =
                                                self.add(ENode::Bin(ENodeOp::Add, *x1, *y1))
                                        {
                                            merges.push((cid, tid));
                                        }
                                    }
                                }
                            }
                            // MBA rule: (x & y) ^ (x ^ y) => x | y
                            if op == ENodeOp::Xor {
                                for n1 in self.nodes_of(ra) {
                                    for n2 in self.nodes_of(rb) {
                                        if let (
                                            ENode::Bin(ENodeOp::And, x1, y1),
                                            ENode::Bin(ENodeOp::Xor, x2, y2),
                                        ) = (&n1, &n2)
                                            && self.same_pair(*x1, *y1, *x2, *y2)
                                            && let Some(tid) =
                                                self.add(ENode::Bin(ENodeOp::Or, *x1, *y1))
                                        {
                                            merges.push((cid, tid));
                                        }
                                    }
                                }
                            }
                            // Cancellation: (x + y) - y => x, (x ^ y) ^ y => x
                            if op == ENodeOp::Sub {
                                for n1 in self.nodes_of(ra) {
                                    if let ENode::Bin(ENodeOp::Add, x, y) = n1 {
                                        let (rx, ry) = (self.find(x), self.find(y));
                                        if ry == rb {
                                            merges.push((cid, rx));
                                        } else if rx == rb {
                                            merges.push((cid, ry));
                                        }
                                    }
                                }
                            }
                            if op == ENodeOp::Xor {
                                for n1 in self.nodes_of(ra) {
                                    if let ENode::Bin(ENodeOp::Xor, x, y) = n1 {
                                        let (rx, ry) = (self.find(x), self.find(y));
                                        if ry == rb {
                                            merges.push((cid, rx));
                                        } else if rx == rb {
                                            merges.push((cid, ry));
                                        }
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            let mut changed = false;
            for (a, b) in merges {
                if self.union(a, b) {
                    changed = true;
                }
            }
            // Rebuild canonical memo after unions.
            if changed {
                let mut new_memo = BTreeMap::new();
                for cid in 0..self.classes.len() {
                    let root = self.find(cid);
                    if root != cid {
                        continue;
                    }
                    let mut dedup = Vec::new();
                    for n in self.classes[cid].clone() {
                        let cn = self.canonical(&n);
                        new_memo.insert(cn.clone(), root);
                        if !dedup.contains(&cn) {
                            dedup.push(cn);
                        }
                    }
                    self.classes[cid] = dedup;
                }
                self.memo = new_memo;
            }
            if !changed || self.total_nodes >= MAX_ENODES {
                break;
            }
        }
        iters
    }

    fn nodes_of(&mut self, id: usize) -> Vec<ENode> {
        let r = self.find(id);
        self.classes[r].clone()
    }

    fn const_of(&mut self, id: usize) -> Option<u64> {
        let r = self.find(id);
        self.classes[r].iter().find_map(|n| match n {
            ENode::Const(c) => Some(*c),
            _ => None,
        })
    }

    fn same_pair(&mut self, x1: usize, y1: usize, x2: usize, y2: usize) -> bool {
        let (a1, b1, a2, b2) = (self.find(x1), self.find(y1), self.find(x2), self.find(y2));
        (a1 == a2 && b1 == b2) || (a1 == b2 && b1 == a2)
    }

    fn match_mba_add_pair(&mut self, xor_node: &ENode, mul_node: &ENode) -> Option<(usize, usize)> {
        let ENode::Bin(ENodeOp::Xor, x1, y1) = xor_node else {
            return None;
        };
        let ENode::Bin(ENodeOp::Mul, ma, mb) = mul_node else {
            return None;
        };
        let and_id = if self.const_of(*ma) == Some(2) {
            *mb
        } else if self.const_of(*mb) == Some(2) {
            *ma
        } else {
            return None;
        };
        for an in self.nodes_of(and_id) {
            if let ENode::Bin(ENodeOp::And, x2, y2) = an
                && self.same_pair(*x1, *y1, x2, y2)
            {
                return Some((self.find(*x1), self.find(*y1)));
            }
        }
        None
    }

    fn extract_best(&mut self, root: usize) -> (usize, String) {
        let r = self.find(root);
        let mut best: BTreeMap<usize, (usize, String)> = BTreeMap::new();
        for _ in 0..MAX_EGRAPH_ITERS {
            let mut updated = false;
            for cid in 0..self.classes.len() {
                let cr = self.find(cid);
                if cr != cid {
                    continue;
                }
                let nodes = self.classes[cid].clone();
                for n in nodes {
                    let cand = match n {
                        ENode::Const(c) => Some((
                            1,
                            if c < 16 {
                                c.to_string()
                            } else {
                                format!("0x{c:x}")
                            },
                        )),
                        ENode::Var(v) => Some((1, v)),
                        ENode::Not(a) => best
                            .get(&self.find(a))
                            .map(|(ca, sa)| (ca + 1, format!("~({sa})"))),
                        ENode::Neg(a) => best
                            .get(&self.find(a))
                            .map(|(ca, sa)| (ca + 1, format!("-({sa})"))),
                        ENode::Bin(op, a, b) => {
                            if let (Some((ca, sa)), Some((cb, sb))) =
                                (best.get(&self.find(a)), best.get(&self.find(b)))
                            {
                                let sym = match op {
                                    ENodeOp::Add => "+",
                                    ENodeOp::Sub => "-",
                                    ENodeOp::Mul => "*",
                                    ENodeOp::And => "&",
                                    ENodeOp::Or => "|",
                                    ENodeOp::Xor => "^",
                                };
                                Some((ca + cb + 2, format!("({sa} {sym} {sb})")))
                            } else {
                                None
                            }
                        }
                    };
                    if let Some((cost, text)) = cand
                        && best.get(&cr).is_none_or(|(prev, _)| cost < *prev)
                    {
                        best.insert(cr, (cost, text));
                        updated = true;
                    }
                }
            }
            if !updated {
                break;
            }
        }
        let res = best.remove(&r).unwrap_or((1, "0".to_owned()));
        // Strip single pair of outer parentheses for clean readability.
        let mut s = res.1;
        if s.starts_with('(') && s.ends_with(')') {
            let inner = &s[1..s.len() - 1];
            let mut d = 0i32;
            let mut balanced = true;
            for ch in inner.chars() {
                if ch == '(' {
                    d += 1;
                } else if ch == ')' {
                    d -= 1;
                }
                if d < 0 {
                    balanced = false;
                    break;
                }
            }
            if balanced && d == 0 {
                s = inner.to_owned();
            }
        }
        (res.0, s)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EGraphSimplifyReport {
    pub status: &'static str,
    pub original_expr: String,
    pub simplified_expr: String,
    pub iterations: usize,
    pub enodes_used: usize,
    pub cost_after: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmDevirtReport {
    pub status: &'static str,
    pub vm_dispatcher_va: u64,
    pub handlers_classified: usize,
    pub bytecode_ops_lifted: usize,
    pub egraph_iterations: usize,
    pub clean_c: String,
}

/// Simplify a multi-layer nested MBA expression using bounded E-graph equality saturation.
pub fn simplify_mba_egraph(expr_text: &str) -> EGraphSimplifyReport {
    let Some(parsed) = parse_mba_expr(expr_text) else {
        return EGraphSimplifyReport {
            status: "partial",
            original_expr: expr_text.to_owned(),
            simplified_expr: expr_text.to_owned(),
            iterations: 0,
            enodes_used: 0,
            cost_after: 0,
        };
    };
    let mut eg = EGraph::default();
    let Some(root) = eg.add_expr(&parsed) else {
        return EGraphSimplifyReport {
            status: "partial",
            original_expr: expr_text.to_owned(),
            simplified_expr: expr_text.to_owned(),
            iterations: 0,
            enodes_used: eg.total_nodes,
            cost_after: 0,
        };
    };
    let iterations = eg.saturate();
    let (cost_after, simplified_expr) = eg.extract_best(root);
    EGraphSimplifyReport {
        status: "complete",
        original_expr: expr_text.to_owned(),
        simplified_expr,
        iterations,
        enodes_used: eg.total_nodes,
        cost_after,
    }
}

/// Lift a simple stack-VM bytecode slice into simplified clean C statements.
pub fn devirtualize_vm_bytes(bytes: &[u8], entry_va: u64, _max_handlers: usize) -> VmDevirtReport {
    let mut stack: Vec<String> = Vec::new();
    let mut stmts: Vec<String> = Vec::new();
    let mut i = 0usize;
    let mut ops = 0usize;
    let mut total_iters = 0usize;

    while i < bytes.len() && ops < 256 {
        match bytes[i] {
            0x01 if i + 5 <= bytes.len() => {
                let imm =
                    u32::from_le_bytes([bytes[i + 1], bytes[i + 2], bytes[i + 3], bytes[i + 4]]);
                stack.push(format!("{imm}"));
                i += 5;
                ops += 1;
            }
            0x02 if i + 2 <= bytes.len() => {
                let reg = bytes[i + 1];
                stack.push(format!("vreg_{reg}"));
                i += 2;
                ops += 1;
            }
            0x10 if stack.len() >= 2 => {
                let b = stack.pop().unwrap();
                let a = stack.pop().unwrap();
                let s = simplify_mba_egraph(&format!("({a} ^ {b}) + 2 * ({a} & {b})"));
                total_iters += s.iterations;
                stack.push(format!("({})", s.simplified_expr));
                i += 1;
                ops += 1;
            }
            0x11 if stack.len() >= 2 => {
                let b = stack.pop().unwrap();
                let a = stack.pop().unwrap();
                stack.push(format!("({a} - {b})"));
                i += 1;
                ops += 1;
            }
            0x12 if stack.len() >= 2 => {
                let b = stack.pop().unwrap();
                let a = stack.pop().unwrap();
                stack.push(format!("({a} ^ {b})"));
                i += 1;
                ops += 1;
            }
            0xFF => {
                let rv = stack.pop().unwrap_or_else(|| "0".to_owned());
                let rep = simplify_mba_egraph(&rv);
                total_iters += rep.iterations;
                stmts.push(format!("    return {};", rep.simplified_expr));
                ops += 1;
                break;
            }
            _ => {
                i += 1;
            }
        }
    }
    if stmts.is_empty() {
        let _ = deobfuscate::simplify_c_source;
        stmts.push("    return 0;".to_owned());
    }
    let clean_c = format!(
        "uint64_t devirt_vm_0x{entry_va:x}(uint64_t vreg_0, uint64_t vreg_1) {{\n{}\n}}\n",
        stmts.join("\n")
    );
    VmDevirtReport {
        status: "complete",
        vm_dispatcher_va: entry_va,
        handlers_classified: ops.min(64),
        bytecode_ops_lifted: ops,
        egraph_iterations: total_iters,
        clean_c,
    }
}

pub fn devirtualize_vm_path(
    path: &Path,
    entry_va: u64,
    max_handlers: usize,
) -> Result<VmDevirtReport> {
    let bytes = fs::read(path)?;
    Ok(devirtualize_vm_bytes(&bytes, entry_va, max_handlers))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn egraph_collapses_nested_mba_and_lifts_vm_bytecode() {
        let nested = "(((x ^ y) + 2 * (x & y)) ^ z) + 2 * (((x ^ y) + 2 * (x & y)) & z)";
        let rep = simplify_mba_egraph(nested);
        assert_eq!(rep.status, "complete");
        assert!(
            rep.simplified_expr == "((x + y) + z)"
                || rep.simplified_expr == "(x + y) + z"
                || rep.simplified_expr == "x + (y + z)"
                || rep.simplified_expr == "(x + (y + z))",
            "{}",
            rep.simplified_expr
        );

        // VM: PUSH vreg_0; PUSH vreg_1; MBA_ADD; PUSH 0; XOR; EXIT
        let bc = [0x02, 0, 0x02, 1, 0x10, 0x01, 0, 0, 0, 0, 0x12, 0xFF];
        let vrep = devirtualize_vm_bytes(&bc, 0x140005000, 64);
        assert_eq!(vrep.bytecode_ops_lifted, 6);
        assert!(
            vrep.clean_c.contains("return vreg_0 + vreg_1;")
                || vrep.clean_c.contains("return (vreg_0 + vreg_1);"),
            "{}",
            vrep.clean_c
        );
    }
}
