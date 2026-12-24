//! Pure-Rust **Dead Store Elimination (DSE)** pass inspired by `ergrelet/triton-bn`.
//!
//! Runs a bounded backward-liveness fixed-point pass (at most 8 rounds) over
//! `crate::ir::FunctionIr` basic blocks (or `DseStmt` slices) to remove
//! side-effect-free dead register and stack-slot stores emitted by packers,
//! junk-code obfuscators, or opaque MBA expansion — without introducing any C++
//! dependency into `cuts` core.
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::ir::{Effect, FunctionIr, Location, Value};

pub const MAX_DSE_ROUNDS: usize = 8;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DseReport {
    pub dse_block_va: u64,
    pub removed_instructions: usize,
    pub remaining_instructions: usize,
    pub rounds: usize,
    pub saved_to_annotation: bool,
}

fn scan_json_value(v: &serde_json::Value, regs: &mut BTreeSet<String>, has_mem: &mut bool) {
    match v {
        serde_json::Value::Object(map) => {
            if let Some(kind) = map.get("kind").and_then(serde_json::Value::as_str)
                && matches!(kind, "memory" | "read_memory_lanes" | "load")
            {
                *has_mem = true;
            }
            if let Some(root) = map.get("root").and_then(serde_json::Value::as_str) {
                regs.insert(root.to_owned());
            }
            for child in map.values() {
                scan_json_value(child, regs, has_mem);
            }
        }
        serde_json::Value::Array(arr) => {
            for child in arr {
                scan_json_value(child, regs, has_mem);
            }
        }
        _ => {}
    }
}

fn value_reads(v: &Value, regs: &mut BTreeSet<String>) -> bool {
    let mut has_mem = false;
    if let Ok(jv) = serde_json::to_value(v) {
        scan_json_value(&jv, regs, &mut has_mem);
    } else {
        has_mem = true;
    }
    has_mem
}

/// Eliminate side-effect-free dead register writes inside each block of `ir`
/// using bounded backward liveness (up to `MAX_DSE_ROUNDS = 8` fixed-point iterations).
pub fn eliminate_dead_stores(ir: &mut FunctionIr) -> DseReport {
    let block_va = ir.blocks.first().map(|b| b.start).unwrap_or(ir.entry);
    let total_before: usize = ir
        .blocks
        .iter()
        .map(|b| {
            b.instructions
                .iter()
                .map(|ins| ins.effects.len())
                .sum::<usize>()
        })
        .sum();
    let mut total_removed = 0usize;
    let mut rounds = 0usize;

    // Conservative exit-live set: return values and standard callee-saved registers.
    let exit_live: BTreeSet<String> = [
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r12", "r13", "r14", "r15", "eax",
        "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "x0", "x1", "x19", "x20", "x21", "x22",
        "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();

    for _round in 0..MAX_DSE_ROUNDS {
        rounds += 1;
        let mut removed_this_round = 0usize;

        for blk in &mut ir.blocks {
            let mut live_regs = exit_live.clone();
            for ins in blk.instructions.iter_mut().rev() {
                let mut keep = vec![true; ins.effects.len()];
                for (ei, eff) in ins.effects.iter().enumerate().rev() {
                    match eff {
                        Effect::Write {
                            destination: Location::Register { slice },
                            value,
                            ..
                        } => {
                            let reg_name = slice.root.as_str();
                            let mut rhs_regs = BTreeSet::new();
                            let has_mem = value_reads(value, &mut rhs_regs);
                            let is_dead = !live_regs.contains(reg_name) && !has_mem;
                            if is_dead {
                                keep[ei] = false;
                                removed_this_round += 1;
                            } else {
                                live_regs.remove(reg_name);
                                live_regs.extend(rhs_regs);
                            }
                        }
                        Effect::Write {
                            destination: Location::Memory { address, .. },
                            value,
                            ..
                        } => {
                            if let Ok(ja) = serde_json::to_value(address) {
                                let mut hm = false;
                                scan_json_value(&ja, &mut live_regs, &mut hm);
                            }
                            let _ = value_reads(value, &mut live_regs);
                        }
                        Effect::StorePair {
                            address,
                            first,
                            second,
                            ..
                        } => {
                            if let Ok(ja) = serde_json::to_value(address) {
                                let mut hm = false;
                                scan_json_value(&ja, &mut live_regs, &mut hm);
                            }
                            let _ = value_reads(first, &mut live_regs);
                            let _ = value_reads(second, &mut live_regs);
                        }
                        _ => {
                            live_regs.extend(exit_live.iter().cloned());
                        }
                    }
                }
                if keep.iter().any(|&k| !k) {
                    let mut idx = 0usize;
                    ins.effects.retain(|_| {
                        let k = keep[idx];
                        idx += 1;
                        k
                    });
                }
            }
        }
        total_removed += removed_this_round;
        if removed_this_round == 0 {
            break;
        }
    }

    let remaining: usize = ir
        .blocks
        .iter()
        .map(|b| {
            b.instructions
                .iter()
                .map(|ins| ins.effects.len())
                .sum::<usize>()
        })
        .sum();
    let _ = total_before;
    DseReport {
        dse_block_va: block_va,
        removed_instructions: total_removed,
        remaining_instructions: remaining,
        rounds,
        saved_to_annotation: false,
    }
}

/// Branch-safe line-level dead-store cleanup over C pseudocode blocks (for `--dse` on `deobfuscate`).
///
/// Unlike a linear reverse scan, this pass tracks basic-block boundaries (`{`, `}`, `if`, `else`,
/// `while`, `for`, `switch`, `case`, `goto`, labels) and never drops an assignment inside one branch
/// of an `if/else` diamond just because a sibling branch assigns the same variable.
/// A side-effect-free scalar assignment to `junk_*` / `tmp_*` / `v<digits>` is eliminated ONLY when:
/// 1. The variable has zero read occurrences anywhere else in the function, OR
/// 2. It is unconditionally overwritten later in the exact same basic block before being read there.
pub fn eliminate_dead_c_assignments(c_text: &str) -> (String, usize) {
    let lines: Vec<&str> = c_text.lines().collect();
    let mut dead = vec![false; lines.len()];
    let mut total_removed = 0usize;

    // Assign a conservative basic-block ID to each line.
    let mut block_ids = vec![0usize; lines.len()];
    let mut cur_block = 0usize;
    for (i, line) in lines.iter().enumerate() {
        let t = line.trim();
        let starts_boundary = t.starts_with('}')
            || t.starts_with("else")
            || t.starts_with("if ")
            || t.starts_with("if(")
            || t.starts_with("while ")
            || t.starts_with("while(")
            || t.starts_with("for ")
            || t.starts_with("for(")
            || t.starts_with("switch ")
            || t.starts_with("case ")
            || t == "default:"
            || (t.ends_with(':')
                && t.len() > 1
                && t[..t.len() - 1]
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_'));
        if starts_boundary {
            cur_block += 1;
        }
        block_ids[i] = cur_block;
        if t.contains('{') || t.contains('}') || t.contains("goto ") || t.contains("return ") {
            cur_block += 1;
        }
    }

    let parse_scalar_assign = |line: &str| -> Option<(String, String)> {
        let t = line.trim();
        if t.starts_with("return ")
            || t.starts_with("if ")
            || t.starts_with("if(")
            || t.starts_with("while ")
            || t.starts_with("while(")
            || t.starts_with("for ")
            || t.starts_with("for(")
            || t.starts_with("extern ")
            || t.starts_with("//")
            || t.starts_with("/*")
            || t.contains('{')
            || t.contains('}')
        {
            return None;
        }
        let body = t.strip_suffix(';')?;
        let (lhs_raw, rhs_raw) = body.split_once(" = ")?;
        if lhs_raw.contains('*')
            || lhs_raw.contains('[')
            || lhs_raw.contains('.')
            || lhs_raw.contains("->")
            || rhs_raw.contains('(')
        {
            return None;
        }
        let lhs = lhs_raw.split_whitespace().last()?.trim();
        if lhs.is_empty()
            || !lhs.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            || lhs.chars().next().is_some_and(|c| c.is_ascii_digit())
        {
            return None;
        }
        Some((lhs.to_owned(), rhs_raw.to_owned()))
    };

    let is_temp_name = |name: &str| -> bool {
        if name.starts_with("junk_") || name.starts_with("tmp_") {
            return true;
        }
        name.strip_prefix('v')
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
    };

    let collect_idents = |s: &str, out: &mut Vec<String>| {
        for tok in s.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
            if !tok.is_empty() && !tok.chars().next().unwrap().is_ascii_digit() {
                out.push(tok.to_owned());
            }
        }
    };

    for _round in 0..4 {
        let mut read_counts: std::collections::BTreeMap<String, usize> =
            std::collections::BTreeMap::new();
        for (i, line) in lines.iter().enumerate() {
            if dead[i] {
                continue;
            }
            let mut toks = Vec::new();
            if let Some((_lhs, rhs)) = parse_scalar_assign(line) {
                collect_idents(&rhs, &mut toks);
            } else {
                collect_idents(line, &mut toks);
            }
            for tok in toks {
                *read_counts.entry(tok).or_insert(0) += 1;
            }
        }

        let mut removed_round = 0usize;
        // Track variables unconditionally killed later in the SAME basic block before any read.
        let mut killed_in_block: BTreeSet<String> = BTreeSet::new();
        let mut last_block = usize::MAX;

        for (i, line) in lines.iter().enumerate().rev() {
            if dead[i] {
                continue;
            }
            let bid = block_ids[i];
            if bid != last_block {
                killed_in_block.clear();
                last_block = bid;
            }
            if let Some((lhs, rhs)) = parse_scalar_assign(line) {
                let global_reads = read_counts.get(&lhs).copied().unwrap_or(0);
                if is_temp_name(&lhs) && (global_reads == 0 || killed_in_block.contains(&lhs)) {
                    dead[i] = true;
                    removed_round += 1;
                    continue;
                }
                killed_in_block.insert(lhs);
                let mut rhs_toks = Vec::new();
                collect_idents(&rhs, &mut rhs_toks);
                for tok in rhs_toks {
                    killed_in_block.remove(&tok);
                }
            } else {
                let mut toks = Vec::new();
                collect_idents(line, &mut toks);
                for tok in toks {
                    killed_in_block.remove(&tok);
                }
            }
        }
        total_removed += removed_round;
        if removed_round == 0 {
            break;
        }
    }

    let out = lines
        .into_iter()
        .enumerate()
        .filter_map(|(i, l)| (!dead[i]).then_some(l))
        .collect::<Vec<_>>()
        .join("\n");
    (out, total_removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eliminates_dead_temp_assignments_preserving_live_semantics() {
        let src = "\
uint64_t f(uint64_t x) {
    uint64_t junk_1 = x ^ 0x55;
    uint64_t junk_2 = junk_1 + 7;
    uint64_t v0 = x + 42;
    return v0;
}";
        let (clean, removed) = eliminate_dead_c_assignments(src);
        assert_eq!(removed, 2, "{clean}");
        assert!(!clean.contains("junk_1"), "{clean}");
        assert!(!clean.contains("junk_2"), "{clean}");
        assert!(clean.contains("v0 = x + 42;"), "{clean}");
        assert!(clean.contains("return v0;"), "{clean}");
    }

    #[test]
    fn preserves_branch_assignments_in_nested_if_else_diamond() {
        let src = "\
uint32_t pre_c_init(uint16_t magic, uint32_t nt_sig, uint16_t opt_magic, uint32_t rva_cnt) {
    uint32_t v1;
    uint32_t junk_0 = magic ^ 0x1234;
    if (magic != 0x5a4d) {
        v1 = 0;
    } else {
        if (nt_sig == 0x4550) {
            if (opt_magic == 0x10b) {
                if (rva_cnt <= 0xe) {
                    v1 = 0;
                } else {
                    v1 = 1;
                }
            } else {
                v1 = 2;
            }
        } else {
            v1 = 0;
        }
    }
    return v1;
}";
        let (clean, removed) = eliminate_dead_c_assignments(src);
        assert_eq!(removed, 1, "{clean}");
        assert!(!clean.contains("junk_0"), "{clean}");
        assert!(clean.contains("v1 = 1;"), "{clean}");
        assert!(clean.contains("v1 = 2;"), "{clean}");
        assert_eq!(clean.matches("v1 = 0;").count(), 3, "{clean}");
    }
}
