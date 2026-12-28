//! Xtensa dense jump-table recovery (`switch/case` via `bgeui`/`bltui` + `l32r` + `addx4`/`slli` + `l32i` + `jx`).
//!
//! Recognizes the canonical GCC/LLVM Xtensa jump table pattern emitted across ESP-IDF / ESP32 / ESP32-S3:
//! ```text
//!     bgeui aS, N, default       # or: movi aB, N; bgeu aS, aB, default
//!     l32r  aT, table_lit        # table_base = *(u32*)table_lit
//!     addx4 aP, aS, aT           # or: slli aP, aS, 2; add aP, aP, aT
//!     l32i  aJ, aP, 0            # or: l32i.n aJ, aP, 0
//!     jx    aJ
//! ```
//! Every table entry is read from mapped image bytes and verified to point to an
//! executable address outside the guard/dispatch sequence.

use crate::analysis::{FunctionGraph, InstructionRecord};
use crate::image::Image;
use crate::jump_table::{Dispatch, JumpTableEntry, JumpTableEvidence};
use crate::xtensa::{self, Insn, Op};

const MAX_ENTRIES: u64 = 512;
const MAX_SETUP: usize = 10;

#[derive(Clone, Copy, Debug)]
enum RegVal {
    Unknown,
    Selector,
    ScaledSelector, // selector << 2
    TableBase(u64),
    EntryPtr(u64), // table_base + (selector << 2)
    LoadedTarget(u64),
}

fn decode_record(rec: &InstructionRecord) -> Option<Insn> {
    xtensa::record_instruction(rec.address, &rec.bytes)
}

fn read_u32_mapped(image: &Image, addr: u64) -> Option<u32> {
    let m = image.read_mapped_bytes(addr, 4).ok()?;
    (m.bytes.len() >= 4).then(|| u32::from_le_bytes([m.bytes[0], m.bytes[1], m.bytes[2], m.bytes[3]]))
}

fn reg_a(op: Option<&Op>) -> Option<usize> {
    match op {
        Some(Op::A(n)) => Some(usize::from(*n & 15)),
        _ => None,
    }
}

fn imm_val(op: Option<&Op>) -> Option<i64> {
    match op {
        Some(Op::Imm(v)) => Some(*v),
        _ => None,
    }
}

pub(crate) fn infer_all(image: &Image, graph: &FunctionGraph) -> Vec<Dispatch> {
    if image.info.format != "elf" || !xtensa::is_xtensa(&image.info.architecture) {
        return Vec::new();
    }
    graph
        .blocks
        .iter()
        .filter_map(|block| {
            let [before @ .., branch] = block.instructions.as_slice() else {
                return None;
            };
            infer_guarded(image, graph, before, branch)
        })
        .collect()
}

fn infer_guarded(
    image: &Image,
    graph: &FunctionGraph,
    before: &[InstructionRecord],
    branch_rec: &InstructionRecord,
) -> Option<Dispatch> {
    if branch_rec.flow != "conditional_branch" {
        return None;
    }
    let branch = decode_record(branch_rec)?;
    let ops = branch.operands();
    let default_address = branch.target?;
    let fallthrough = branch_rec.address.checked_add(u64::from(branch_rec.size))?;

    // Extract `(selector_reg, entry_count)` from guard branch:
    //   1. `bgeui aS, N, default` -> cases 0..N
    //   2. `movi aB, N` + `bgeu aS, aB, default` (or `bltu aB, aS, default` -> cases 0..=N)
    let (selector, count): (usize, u64) = match branch.mnemonic {
        "bgeui" => {
            let sel = reg_a(ops.first())?;
            let bound = imm_val(ops.get(1))?;
            if bound < 2 || bound as u64 > MAX_ENTRIES {
                return None;
            }
            (sel, bound as u64)
        }
        "bgeu" | "bltu" => {
            let r0 = reg_a(ops.first())?;
            let r1 = reg_a(ops.get(1))?;
            // Look back up to 3 instructions in the guard block for `movi`/`movi.n` defining bound
            let mut consts = [None::<i64>; 16];
            for rec in before.iter().rev().take(4).rev() {
                if let Some(ins) = decode_record(rec) {
                    let m = ins.mnemonic.trim_end_matches(".n");
                    if m == "movi"
                        && let (Some(d), Some(v)) = (reg_a(ins.operands().first()), imm_val(ins.operands().get(1)))
                    {
                        consts[d] = Some(v);
                    } else if m == "l32r"
                        && let (Some(d), Some(lit)) = (reg_a(ins.operands().first()), ins.literal)
                        && let Some(v) = read_u32_mapped(image, lit)
                    {
                        consts[d] = Some(i64::from(v));
                    }
                }
            }
            if branch.mnemonic == "bgeu" {
                let bound = consts[r1]?;
                if bound < 2 || bound as u64 > MAX_ENTRIES {
                    return None;
                }
                (r0, bound as u64)
            } else {
                // `bltu bound_reg, sel, default` -> if bound < sel goto default => sel <= bound (bound + 1 cases)
                let bound = consts[r0]?;
                if bound < 1 || (bound as u64) + 1 > MAX_ENTRIES {
                    return None;
                }
                (r1, (bound as u64) + 1)
            }
        }
        _ => return None,
    };

    // Locate the fallthrough dispatch block
    let dispatch_idx = graph
        .blocks
        .binary_search_by_key(&fallthrough, |b| b.start)
        .ok()?;
    let dispatch_block = &graph.blocks[dispatch_idx];
    let [setup @ .., jump_rec] = dispatch_block.instructions.as_slice() else {
        return None;
    };
    if setup.is_empty() || setup.len() > MAX_SETUP || jump_rec.flow != "indirect_branch" {
        return None;
    }

    let mut regs = [RegVal::Unknown; 16];
    regs[selector] = RegVal::Selector;

    // Also inherit `l32r` table base loaded right before the guard branch if any
    for rec in before.iter().rev().take(4).rev() {
        if let Some(ins) = decode_record(rec)
            && ins.mnemonic == "l32r"
            && let (Some(d), Some(lit)) = (reg_a(ins.operands().first()), ins.literal)
            && d != selector
            && let Some(val) = read_u32_mapped(image, lit)
        {
            regs[d] = RegVal::TableBase(u64::from(val));
        }
    }

    let mut expected_pc = fallthrough;
    for rec in setup {
        if rec.address != expected_pc {
            return None;
        }
        expected_pc = rec.address.checked_add(u64::from(rec.size))?;
        let ins = decode_record(rec)?;
        let m = ins.mnemonic.trim_end_matches(".n");
        let iops = ins.operands();
        match m {
            "nop" | "memw" => {}
            "mov" => {
                let d = reg_a(iops.first())?;
                let s = reg_a(iops.get(1))?;
                regs[d] = regs[s];
            }
            "l32r" => {
                let d = reg_a(iops.first())?;
                let lit = ins.literal?;
                let val = read_u32_mapped(image, lit)?;
                regs[d] = RegVal::TableBase(u64::from(val));
            }
            "slli" => {
                let d = reg_a(iops.first())?;
                let s = reg_a(iops.get(1))?;
                let sh = imm_val(iops.get(2))?;
                regs[d] = if matches!(regs[s], RegVal::Selector) && sh == 2 {
                    RegVal::ScaledSelector
                } else {
                    RegVal::Unknown
                };
            }
            "addx4" => {
                // addx4 aD, aS, aT -> aD = (aS << 2) + aT
                let d = reg_a(iops.first())?;
                let s = reg_a(iops.get(1))?;
                let t = reg_a(iops.get(2))?;
                regs[d] = match (regs[s], regs[t]) {
                    (RegVal::Selector, RegVal::TableBase(base)) => RegVal::EntryPtr(base),
                    _ => RegVal::Unknown,
                };
            }
            "add" => {
                let d = reg_a(iops.first())?;
                let s = reg_a(iops.get(1))?;
                let t = reg_a(iops.get(2))?;
                regs[d] = match (regs[s], regs[t]) {
                    (RegVal::ScaledSelector, RegVal::TableBase(base))
                    | (RegVal::TableBase(base), RegVal::ScaledSelector) => RegVal::EntryPtr(base),
                    _ => RegVal::Unknown,
                };
            }
            "l32i" => {
                let d = reg_a(iops.first())?;
                let base_r = reg_a(iops.get(1))?;
                let off = imm_val(iops.get(2)).unwrap_or(0);
                regs[d] = match regs[base_r] {
                    RegVal::EntryPtr(table) if off == 0 => RegVal::LoadedTarget(table),
                    _ => RegVal::Unknown,
                };
            }
            _ => {
                if let Some(d) = reg_a(iops.first()) {
                    regs[d] = RegVal::Unknown;
                }
            }
        }
    }

    if jump_rec.address != expected_pc {
        return None;
    }
    let jump = decode_record(jump_rec)?;
    if jump.mnemonic != "jx" {
        return None;
    }
    let jreg = reg_a(jump.operands().first())?;
    let RegVal::LoadedTarget(table) = regs[jreg] else {
        return None;
    };

    let dispatch_end = jump_rec.address.checked_add(u64::from(jump_rec.size))?;
    let valid_dest = |addr: u64| {
        addr != 0
            && !(branch_rec.address..dispatch_end).contains(&addr)
            && image.is_executable_address(addr)
    };
    if !valid_dest(default_address) || !table.is_multiple_of(4) {
        return None;
    }

    let table_len = (count as usize).checked_mul(4)?;
    let (table_file_offset, bytes) = image.read_static_jump_table(table, table_len).ok()?;
    let mut entries = Vec::with_capacity(count as usize);
    for (index, row) in bytes.chunks_exact(4).enumerate() {
        let target_address = u64::from(u32::from_le_bytes([row[0], row[1], row[2], row[3]]));
        if !valid_dest(target_address) {
            return None;
        }
        let row_off = (index * 4) as u64;
        entries.push(JumpTableEntry {
            index: index as u32,
            entry_address: table.checked_add(row_off)?,
            file_offset: table_file_offset.checked_add(row_off)?,
            bytes: row.iter().map(|b| format!("{b:02x}")).collect(),
            target_address,
        });
    }

    Some(Dispatch {
        jump_address: jump_rec.address,
        protected_start: fallthrough,
        compare_address: branch_rec.address,
        taken_guard: None,
        evidence: JumpTableEvidence {
            encoding: "xtensa_absolute_u32".to_owned(),
            selector: format!("a{selector}"),
            guard_address: branch_rec.address,
            alternate_guard_address: None,
            index_remap: None,
            selector_proof: None,
            reentry_guards: Vec::new(),
            default_address: Some(default_address),
            table_address: table,
            table_file_offset,
            target_base: None,
            entries,
            assumptions: Vec::new(),
        },
    })
}
