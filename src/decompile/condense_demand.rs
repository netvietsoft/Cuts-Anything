//! Unknown bits nothing observes.
//!
//! A register a call left unknown is often written in part afterwards and
//! then only read in that part: `mov cl, 1` over what a call left in RCX,
//! with only CL compared or passed on; a call preserving the low half of
//! an AArch64 V8 (D8) and only D8 read again. The merged value then still
//! names the unknown, `(unknown_rcx & ~0xff) | 1`, although no bit of the
//! unknown reaches anything the function computes, stores, compares,
//! returns or passes on.
//!
//! This pass computes, for every value, the bits its readers demand,
//! backwards from everything that observes a value whole (a store, a call,
//! a comparison, an exit, an effect intrinsic) through the operations that
//! read only some bits of an operand (a partial insert, an extract, a
//! mask, a low-bit arithmetic result, a join). An unknown of which no bit
//! is demanded reaches nothing observable: it is replaced by zero, and
//! simplification folds the merges it was part of. An unknown of which
//! some bit is demanded stays as it is. Every value takes part, including
//! values nothing reads any more, so the demand is an over-approximation.

use super::hir::{Class, Function, IntrinsicDef, Op, ValueId};
use crate::ir::{BinaryOp, Effect, Location, RegisterSlice, Value as IrValue};
use crate::ssa::Variable;

/// Rounds of demand propagation over the function at most; joins around
/// loops settle in a few.
const MAX_ROUNDS: usize = 64;

fn mask(bits: u16) -> u128 {
    if bits >= 128 {
        u128::MAX
    } else {
        (1u128 << bits) - 1
    }
}

/// The bits at and below the highest demanded one: what addition,
/// subtraction, multiplication and negation need of their operands.
fn low_fill(demand: u128) -> u128 {
    if demand == 0 {
        0
    } else {
        mask(128 - demand.leading_zeros() as u16)
    }
}

fn slice_mask(slice: &RegisterSlice) -> u128 {
    if slice.low_bit >= 128 {
        0
    } else {
        mask(u16::from(slice.bits))
            .checked_shl(u32::from(slice.low_bit))
            .unwrap_or(0)
    }
}

fn collect_ir_value_register_demand(
    val: &IrValue,
    reg_demands: &mut std::collections::HashMap<String, u128>,
) -> bool {
    match val {
        IrValue::Constant { .. } => true,
        IrValue::Read { location } => match location.as_ref() {
            Location::Register { slice } => {
                *reg_demands.entry(slice.root.to_string()).or_insert(0) |= slice_mask(slice);
                true
            }
            _ => false,
        },
        IrValue::Extend { value, .. }
        | IrValue::ByteSwap { value, .. }
        | IrValue::CountLeadingZeros { value, .. }
        | IrValue::RepeatLane { value, .. }
        | IrValue::PackedShiftLeft { value, .. } => {
            collect_ir_value_register_demand(value, reg_demands)
        }
        IrValue::Binary { left, right, .. }
        | IrValue::PackedBinary { left, right, .. }
        | IrValue::MultiplyHigh { left, right, .. }
        | IrValue::MipsDivide { left, right, .. }
        | IrValue::Arm32Add8Ge { left, right } => {
            collect_ir_value_register_demand(left, reg_demands)
                && collect_ir_value_register_demand(right, reg_demands)
        }
        IrValue::Aarch64Intrinsic { operands, .. } => operands
            .iter()
            .all(|operand| collect_ir_value_register_demand(operand, reg_demands)),
        IrValue::Aarch64Aes {
            state, round_key, ..
        } => {
            *reg_demands.entry(state.root.to_string()).or_insert(0) |= slice_mask(state);
            if let Some(rk) = round_key {
                *reg_demands.entry(rk.root.to_string()).or_insert(0) |= slice_mask(rk);
            }
            true
        }
        _ => false,
    }
}

/// Replace every unknown of which no bit is demanded by zero. Returns
/// whether anything changed.
pub fn run(function: &mut Function) -> bool {
    let count = function.values.len();
    if !function
        .values
        .iter()
        .any(|value| matches!(value.op, Op::Unknown { .. }))
    {
        return false;
    }
    let mut placed = vec![false; count];
    let mut live_ids: Vec<ValueId> = Vec::new();
    for block in &function.blocks {
        for &id in block.phis.iter().chain(&block.body) {
            if (id as usize) < count && !std::mem::replace(&mut placed[id as usize], true) {
                live_ids.push(id);
            }
        }
    }
    let mut demand = vec![0u128; count];
    let mut intrinsic_result_demand: std::collections::HashMap<(ValueId, u8), u128> =
        std::collections::HashMap::new();
    let bits = |id: ValueId| function.values[id as usize].bits;
    let constant = |id: ValueId| match function.values[id as usize].op {
        Op::Const(value) => Some(value.get()),
        _ => None,
    };
    let add = |demand: &mut Vec<u128>, id: ValueId, wanted: u128| -> bool {
        let wanted = wanted & mask(bits(id));
        let slot = &mut demand[id as usize];
        let before = *slot;
        *slot |= wanted;
        *slot != before
    };
    // Exits observe their values whole, and placed root statements (stores,
    // calls, side-effecting intrinsics) seed the backward walk.
    for block in &function.blocks {
        block.term.for_each_operand(|operand| {
            if (operand as usize) < count {
                add(&mut demand, operand, u128::MAX);
            }
        });
        for &id in &block.body {
            if (id as usize) < count && function.is_root(id) {
                add(&mut demand, id, u128::MAX);
            }
        }
    }
    // Discover all values reachable backward from placed instructions and exits
    // so dead, unplaced HIR values left behind by earlier rewrites cannot add
    // spurious 128-bit demands.
    let mut reachable = placed.clone();
    let mut rwork: Vec<ValueId> = live_ids.clone();
    for block in &function.blocks {
        block.term.for_each_operand(|operand| {
            if (operand as usize) < count && !std::mem::replace(&mut reachable[operand as usize], true) {
                rwork.push(operand);
            }
        });
    }
    while let Some(id) = rwork.pop() {
        function.values[id as usize].op.for_each_operand(|operand| {
            if (operand as usize) < count && !std::mem::replace(&mut reachable[operand as usize], true) {
                rwork.push(operand);
            }
        });
    }
    let all: Vec<ValueId> = (0..count as ValueId)
        .filter(|&id| reachable[id as usize])
        .collect();
    for _ in 0..MAX_ROUNDS {
        let mut changed = false;
        for &id in all.iter().rev() {
            let value = &function.values[id as usize];
            let wanted = demand[id as usize];
            let is_placed_root = placed[id as usize] && function.is_root(id);
            if wanted == 0 && !is_placed_root && !matches!(value.op, Op::Intrinsic { .. }) {
                continue;
            }
            match &value.op {
                Op::Phi { inputs, .. } => {
                    for &(_, input) in inputs.iter() {
                        changed |= add(&mut demand, input, wanted);
                    }
                }
                Op::Insert { lo, into, v } => {
                    let field = mask(bits(*v)).checked_shl(u32::from(*lo)).unwrap_or(0);
                    changed |= add(&mut demand, *into, wanted & !field);
                    changed |= add(&mut demand, *v, (wanted & field) >> lo);
                }
                Op::Extract { lo, v } => {
                    let part = (wanted & mask(value.bits))
                        .checked_shl(u32::from(*lo))
                        .unwrap_or(0);
                    changed |= add(&mut demand, *v, part);
                }
                Op::Ext { signed, v } => {
                    let width = bits(*v);
                    let mut part = wanted & mask(width);
                    if *signed && wanted & !mask(width) != 0 && width > 0 {
                        part |= 1u128 << (width - 1);
                    }
                    changed |= add(&mut demand, *v, part);
                }
                Op::Not(v) => changed |= add(&mut demand, *v, wanted),
                Op::Neg(v) => changed |= add(&mut demand, *v, low_fill(wanted)),
                Op::Select { c, t, f } => {
                    changed |= add(&mut demand, *c, u128::MAX);
                    changed |= add(&mut demand, *t, wanted);
                    changed |= add(&mut demand, *f, wanted);
                }
                Op::Result { of, index } => {
                    let entry = intrinsic_result_demand.entry((*of, *index)).or_insert(0);
                    let before = *entry;
                    *entry |= wanted;
                    if *entry != before {
                        changed = true;
                    }
                    if wanted != 0 && (*of as usize) < count {
                        changed |= add(&mut demand, *of, 1);
                    }
                }
                Op::Intrinsic { name, args } => {
                    let Some(def) = function.intrinsics.get(*name as usize) else {
                        if wanted == 0 && !is_placed_root {
                            continue;
                        }
                        for &arg in args.iter() {
                            if (arg as usize) < count {
                                changed |= add(&mut demand, arg, u128::MAX);
                            }
                        }
                        continue;
                    };
                    match def {
                        IntrinsicDef::Effect {
                            effect,
                            reads,
                            writes,
                            side_effect,
                        } if reads.len() == args.len() => {
                            let any_out = writes.iter().enumerate().any(|(idx, _)| {
                                u8::try_from(idx).ok().is_some_and(|u| {
                                    intrinsic_result_demand
                                        .get(&(id, u))
                                        .copied()
                                        .unwrap_or(0)
                                        != 0
                                })
                            });
                            if !*side_effect && !any_out && wanted == 0 && !is_placed_root {
                                continue;
                            }
                            let mut reg_demands: std::collections::HashMap<String, u128> =
                                std::collections::HashMap::new();
                            let out_demand_for_root = |root: &str| -> u128 {
                                let mut out = 0u128;
                                for (idx, &wvar) in writes.iter().enumerate() {
                                    if let Some(var_info) = function.vars.get(usize::from(wvar))
                                        && matches!(&var_info.variable, Variable::Register { root: r } if r == root)
                                    {
                                        out |= u8::try_from(idx)
                                            .ok()
                                            .and_then(|u| intrinsic_result_demand.get(&(id, u)).copied())
                                            .unwrap_or(if placed[id as usize] && *side_effect {
                                                0
                                            } else {
                                                u128::MAX
                                            });
                                    }
                                }
                                out
                            };
                            let exact_slices = match effect.as_ref() {
                                Effect::Aarch64Float {
                                    bits: fbits,
                                    operands,
                                    destination,
                                    merge_from,
                                    ..
                                } => {
                                    let ok = operands.iter().all(|op| {
                                        collect_ir_value_register_demand(op, &mut reg_demands)
                                    });
                                    if ok
                                        && let (Some(ds), Some(ms)) = (destination, merge_from)
                                    {
                                        let high = out_demand_for_root(&ds.root) & !mask(*fbits);
                                        *reg_demands.entry(ms.root.to_string()).or_insert(0) |=
                                            high & slice_mask(ms);
                                    }
                                    ok
                                }
                                Effect::Aarch64FloatFixed {
                                    source,
                                    destination,
                                    merge_from,
                                    floating_bits,
                                    ..
                                } => {
                                    let ok =
                                        collect_ir_value_register_demand(source, &mut reg_demands);
                                    if ok
                                        && let (Some(ds), Some(ms)) = (destination, merge_from)
                                    {
                                        let high =
                                            out_demand_for_root(&ds.root) & !mask(*floating_bits);
                                        *reg_demands.entry(ms.root.to_string()).or_insert(0) |=
                                            high & slice_mask(ms);
                                    }
                                    ok
                                }
                                Effect::Aarch64VectorFloat {
                                    operands,
                                    destination,
                                    ..
                                } => {
                                    for op_slice in operands {
                                        *reg_demands
                                            .entry(op_slice.root.to_string())
                                            .or_insert(0) |= slice_mask(op_slice);
                                    }
                                    let preserved_high =
                                        out_demand_for_root(&destination.root) & !slice_mask(destination);
                                    if preserved_high != 0 {
                                        *reg_demands
                                            .entry(destination.root.to_string())
                                            .or_insert(0) |= preserved_high;
                                    }
                                    true
                                }
                                _ => false,
                            };
                            if exact_slices {
                                for (&rvar, &arg) in reads.iter().zip(args.iter()) {
                                    if (arg as usize) >= count {
                                        continue;
                                    }
                                    let arg_mask = match function.vars.get(usize::from(rvar)).map(|v| &v.variable) {
                                        Some(Variable::Register { root })
                                            if root != "fpcr" && root != "fpsr" =>
                                        {
                                            reg_demands.get(root.as_str()).copied().unwrap_or(0)
                                        }
                                        _ => u128::MAX,
                                    };
                                    if arg_mask != 0 {
                                        changed |= add(&mut demand, arg, arg_mask);
                                    }
                                }
                            } else {
                                for &arg in args.iter() {
                                    if (arg as usize) < count {
                                        changed |= add(&mut demand, arg, u128::MAX);
                                    }
                                }
                            }
                        }
                        _ => {
                            if wanted == 0 && !is_placed_root {
                                continue;
                            }
                            for &arg in args.iter() {
                                if (arg as usize) < count {
                                    changed |= add(&mut demand, arg, u128::MAX);
                                }
                            }
                        }
                    }
                }
                Op::Bin(op, a, b) => {
                    let (a, b) = (*a, *b);
                    match op {
                        BinaryOp::And => match (constant(a), constant(b)) {
                            (_, Some(c)) => changed |= add(&mut demand, a, wanted & c),
                            (Some(c), _) => changed |= add(&mut demand, b, wanted & c),
                            _ => {
                                changed |= add(&mut demand, a, wanted);
                                changed |= add(&mut demand, b, wanted);
                            }
                        },
                        BinaryOp::Or => match (constant(a), constant(b)) {
                            (_, Some(c)) => changed |= add(&mut demand, a, wanted & !c),
                            (Some(c), _) => changed |= add(&mut demand, b, wanted & !c),
                            _ => {
                                changed |= add(&mut demand, a, wanted);
                                changed |= add(&mut demand, b, wanted);
                            }
                        },
                        BinaryOp::Xor => {
                            changed |= add(&mut demand, a, wanted);
                            changed |= add(&mut demand, b, wanted);
                        }
                        BinaryOp::Add | BinaryOp::Subtract | BinaryOp::Multiply => {
                            changed |= add(&mut demand, a, low_fill(wanted));
                            changed |= add(&mut demand, b, low_fill(wanted));
                        }
                        BinaryOp::ShiftLeft if constant(b).is_some_and(|k| k < 128) => {
                            let k = constant(b).unwrap_or(0) as u32;
                            changed |= add(&mut demand, a, wanted >> k);
                            changed |= add(&mut demand, b, u128::MAX);
                        }
                        BinaryOp::ShiftRight if constant(b).is_some_and(|k| k < 128) => {
                            let k = constant(b).unwrap_or(0) as u32;
                            changed |= add(&mut demand, a, wanted.checked_shl(k).unwrap_or(0));
                            changed |= add(&mut demand, b, u128::MAX);
                        }
                        _ => {
                            changed |= add(&mut demand, a, u128::MAX);
                            changed |= add(&mut demand, b, u128::MAX);
                        }
                    }
                }
                // Everything else reads its operands whole.
                op => {
                    let mut operands = Vec::new();
                    op.for_each_operand(|operand| operands.push(operand));
                    for operand in operands {
                        if (operand as usize) < count {
                            changed |= add(&mut demand, operand, u128::MAX);
                        }
                    }
                }
            }
        }
        if !changed {
            let mut replaced = false;
            for &id in &all {
                let value = &mut function.values[id as usize];
                if matches!(value.op, Op::Unknown { .. })
                    && value.class == Class::Int
                    && demand[id as usize] == 0
                    && value.uses > 0
                {
                    value.op = Op::constant(0);
                    replaced = true;
                }
            }
            return replaced;
        }
    }
    // Not settled within the bound: change nothing.
    false
}
