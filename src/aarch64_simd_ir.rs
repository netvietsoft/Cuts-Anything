//! Advanced SIMD instructions first lifted by IR schema 47, where earlier
//! schemas leave them opaque. Each becomes a write of the whole destination
//! V register with a `Value::Aarch64Intrinsic` whose meaning
//! `crate::ir::aarch64_intrinsic` defines, except SMOV, which is an
//! ordinary sign extension. Encodings follow DDI 0602 (Advanced SIMD
//! three same, two-register miscellaneous, across lanes, shift by
//! immediate, permute, extract, table lookup, three different, copy).

use super::{Effect, LiftStatus, Location, RegisterSlice, Value};
use crate::ir::{Aarch64IntrinsicOp, Aarch64Permute, Aarch64Reduction, Aarch64VectorCompare};

pub(super) fn lift(word: u32) -> Option<(LiftStatus, Vec<Effect>)> {
    if let Some((op, operands)) = sha3(word) {
        return Some((
            LiftStatus::Exact,
            vec![Effect::Write {
                destination: v(word & 31, 128),
                value: Value::Aarch64Intrinsic { op, operands },
                zero_extend_upper: false,
            }],
        ));
    }
    if word & 0x8000_0000 != 0 {
        return None;
    }
    if let Some(lifted) = smov(word) {
        return Some(lifted);
    }
    let rd = word & 31;
    let (op, operands) = three_same(word)
        .or_else(|| two_register(word))
        .or_else(|| across(word))
        .or_else(|| shift_immediate(word))
        .or_else(|| permute(word))
        .or_else(|| extract(word))
        .or_else(|| table(word))
        .or_else(|| three_different(word))?;
    if !op.valid() || operands.len() != op.operand_bits().len() {
        return None;
    }
    Some((
        LiftStatus::Exact,
        vec![Effect::Write {
            destination: v(rd, 128),
            value: Value::Aarch64Intrinsic { op, operands },
            zero_extend_upper: false,
        }],
    ))
}

type Lifted = (Aarch64IntrinsicOp, Vec<Value>);

/// The Advanced SIMD integer forms first lifted by IR schema 60 (see
/// `aarch64_pe_gaps_ir`), which earlier schemas leave opaque: from the
/// three-same class SHADD, UHADD, SRHADD, URHADD, SHSUB, UHSUB, SMAX,
/// UMAX, SMIN, UMIN, SABD, UABD, SABA, UABA, MLA and MLS; from the
/// three-different class SADDL, UADDL, SSUBL, USUBL, SSUBW, USUBW, SABAL,
/// UABAL, SABDL, UABDL, SMLAL, UMLAL, SMLSL, UMLSL, SMULL and UMULL, each
/// with its `2` form; from shift immediate SRSHR, URSHR, SRSRA, URSRA,
/// RSHRN and RSHRN2; and from by-element SMULL, UMULL, SMLAL, UMLAL,
/// SMLSL, UMLSL (with `2`), MLA and MLS. Each is a write of the whole
/// destination V register (Arm DDI 0602).
pub(super) fn lift_gaps(word: u32) -> Option<(LiftStatus, Vec<Effect>)> {
    if word & 0x8000_0000 != 0 {
        return None;
    }
    let (op, operands) = gaps_scalar(word)
        .or_else(|| gaps_three_same(word))
        .or_else(|| gaps_two_register(word))
        .or_else(|| gaps_three_different(word))
        .or_else(|| gaps_shift_immediate(word))
        .or_else(|| gaps_by_element(word))?;
    if !op.valid() || operands.len() != op.operand_bits().len() {
        return None;
    }
    Some((
        LiftStatus::Exact,
        vec![Effect::Write {
            destination: v(word & 31, 128),
            value: Value::Aarch64Intrinsic { op, operands },
            zero_extend_upper: false,
        }],
    ))
}

fn gaps_scalar(word: u32) -> Option<Lifted> {
    // AdvSIMD scalar SQABS / SQNEG (`0 1 U 11110 size 10000 00111 10 Rn Rd`,
    // e.g. `sqabs s0, s1` = `0x5ea0_7820`, `sqneg d0, d1` = `0x7ee0_7820`).
    if word & 0xdf3f_fc00 == 0x5e20_7800 {
        let unsigned = word & (1 << 29) != 0;
        let size = (word >> 22) & 3;
        let lane = 8u8 << size;
        let rn = (word >> 5) & 31;
        return Some((
            Aarch64IntrinsicOp::SaturatingUnary {
                negate: unsigned,
                bits: lane,
                lane,
            },
            vec![read_v(rn, lane)],
        ));
    }
    // ADDP Dd, Vn.2D (scalar pairwise reduce 2d).
    if word & 0xffff_fc00 == 0x5ef1_b800 {
        return Some((
            Aarch64IntrinsicOp::Reduce {
                reduction: Aarch64Reduction::Add,
                bits: 128,
                lane: 64,
            },
            vec![read_v((word >> 5) & 31, 128)],
        ));
    }
    // AdvSIMD scalar 64-bit three-same integer compares (`cmeq/cmge/cmgt/cmhs/cmhi/cmtst Dd, Dn, Dm`,
    // e.g. `cmhi d2, d2, d3` = `0x7ee3_3442`).
    if word & 0xdfe0_0400 == 0x5ee0_0400 {
        let unsigned = word & (1 << 29) != 0;
        let opcode = (word >> 11) & 31;
        let condition = match (unsigned, opcode) {
            (false, 0b00110) => Some(Aarch64VectorCompare::SignedGreater),
            (false, 0b00111) => Some(Aarch64VectorCompare::SignedGreaterOrEqual),
            (false, 0b10001) => Some(Aarch64VectorCompare::Test),
            (true, 0b00110) => Some(Aarch64VectorCompare::UnsignedHigher),
            (true, 0b00111) => Some(Aarch64VectorCompare::UnsignedHigherOrSame),
            (true, 0b10001) => Some(Aarch64VectorCompare::Equal),
            _ => None,
        };
        if let Some(condition) = condition {
            let rn = (word >> 5) & 31;
            let rm = (word >> 16) & 31;
            return Some((
                Aarch64IntrinsicOp::VectorCompare {
                    condition,
                    bits: 64,
                    lane: 64,
                },
                vec![read_v(rn, 64), read_v(rm, 64)],
            ));
        }
    }
    // AdvSIMD scalar 64-bit compare against zero (`cmeq/cmge/cmgt/cmle/cmlt Dd, Dn, #0`).
    if word & 0xdffe_0c00 == 0x5ee0_0800 {
        let unsigned = word & (1 << 29) != 0;
        let opcode = (word >> 12) & 31;
        let condition = match (unsigned, opcode) {
            (false, 0b01000) => Some(Aarch64VectorCompare::SignedGreater),
            (false, 0b01001) => Some(Aarch64VectorCompare::Equal),
            (false, 0b01010) => Some(Aarch64VectorCompare::SignedLess),
            (true, 0b01000) => Some(Aarch64VectorCompare::SignedGreaterOrEqual),
            (true, 0b01001) => Some(Aarch64VectorCompare::SignedLessOrEqual),
            _ => None,
        };
        if let Some(condition) = condition {
            let rn = (word >> 5) & 31;
            return Some((
                Aarch64IntrinsicOp::VectorCompare {
                    condition,
                    bits: 64,
                    lane: 64,
                },
                vec![read_v(rn, 64), Value::Constant { value: 0, bits: 64 }],
            ));
        }
    }
    // AdvSIMD scalar 64-bit shift-right immediate (`sshr/ushr/ssra/usra/srshr/urshr Dd, Dn, #shift`,
    // e.g. `ushr d1, d0, #0x10` = `0x7f70_0401`). `immh = 1xxx` (`bit 22 = 1`), `shift = 128 - imm`.
    if word & 0xdf40_0c00 == 0x5f40_0400 {
        let unsigned = word & (1 << 29) != 0;
        let opcode = (word >> 11) & 31;
        let imm = (word >> 16) & 0x7f;
        let shift = (128u32.saturating_sub(imm)) as u8;
        let rn = (word >> 5) & 31;
        let rd = word & 31;
        if (1..=64).contains(&shift) {
            match opcode {
                0b00000 => {
                    return Some((
                        Aarch64IntrinsicOp::ShiftRight {
                            signed: !unsigned,
                            accumulate: false,
                            insert: false,
                            bits: 64,
                            lane: 64,
                            amount: shift,
                        },
                        vec![read_v(rn, 64)],
                    ));
                }
                0b00010 => {
                    return Some((
                        Aarch64IntrinsicOp::ShiftRight {
                            signed: !unsigned,
                            accumulate: true,
                            insert: false,
                            bits: 64,
                            lane: 64,
                            amount: shift,
                        },
                        vec![read_v(rd, 64), read_v(rn, 64)],
                    ));
                }
                0b00100 => {
                    return Some((
                        Aarch64IntrinsicOp::RoundingShiftRight {
                            signed: !unsigned,
                            accumulate: false,
                            bits: 64,
                            lane: 64,
                            amount: shift,
                        },
                        vec![read_v(rn, 64)],
                    ));
                }
                0b00110 => {
                    return Some((
                        Aarch64IntrinsicOp::RoundingShiftRight {
                            signed: !unsigned,
                            accumulate: true,
                            bits: 64,
                            lane: 64,
                            amount: shift,
                        },
                        vec![read_v(rd, 64), read_v(rn, 64)],
                    ));
                }
                _ => {}
            }
        }
    }
    None
}

fn gaps_two_register(word: u32) -> Option<Lifted> {
    let (unsigned, size, _, rn, rd) = fields(word);
    let bits = width(word);
    // SQABS / SQNEG (vector): `0 Q U 01110 size 10000 00111 10 Rn Rd`, e.g. `sqabs v3.16b, v3.16b` (`0x4e20_7863`).
    if word & 0x9f3f_fc00 == 0x0e20_7800 {
        let lane = 8u8 << size;
        if lane < bits {
            let op = Aarch64IntrinsicOp::SaturatingUnary {
                negate: unsigned,
                bits,
                lane,
            };
            return Some((op, vec![read_v(rn, bits)]));
        }
    }
    if word & 0x9f3e_0c00 != 0x0e20_0800 {
        return None;
    }
    if size >= 3 {
        return None;
    }
    let upper = bits == 128;
    let lane = 8u8 << size;
    let narrow_sat = |signed_in, signed_out| {
        let mut ops = vec![read_v(rn, 128)];
        if upper {
            ops.push(read_v(rd, 128));
        }
        (
            Aarch64IntrinsicOp::SaturatingNarrow {
                signed_in,
                signed_out,
                upper,
                lane,
            },
            ops,
        )
    };
    Some(match (word >> 12) & 31 {
        0b00100 => (
            Aarch64IntrinsicOp::CountLeading {
                signed: !unsigned,
                bits,
                lane,
            },
            vec![read_v(rn, bits)],
        ),
        0b10010 if unsigned => narrow_sat(true, false),
        0b10100 => narrow_sat(!unsigned, !unsigned),
        _ => return None,
    })
}

fn gaps_three_same(word: u32) -> Option<Lifted> {
    let (unsigned, size, rm, rn, rd) = fields(word);
    let bits = width(word);
    // FEAT_DotProd `SDOT` / `UDOT` (vector: `0x0e80_9400`, by-element: `0x0f80_e000`,
    // e.g. `udot v16.4s, v8.16b, v0.4b[0]` = `0x6f80_e110`).
    if word & 0x9fe0_fc00 == 0x0e80_9400 || word & 0x9fc0_f400 == 0x0f80_e000 {
        let op = Aarch64IntrinsicOp::MultiplyAccumulateLanes {
            subtract: false,
            bits,
            lane: 32,
        };
        return Some((
            op,
            vec![read_v(rd, bits), read_v(rn, bits), read_v(rm, bits)],
        ));
    }
    let signed = !unsigned;
    let pair = || vec![read_v(rn, bits), read_v(rm, bits)];
    let with_old = || vec![read_v(rd, bits), read_v(rn, bits), read_v(rm, bits)];

    if let Some(lane_bits) = lane(word, size) {
        let shift = |saturating, rounding| Aarch64IntrinsicOp::SaturatingShiftByRegister {
            signed,
            saturating,
            rounding,
            bits,
            lane: lane_bits,
        };
        let sat_add = |subtract| Aarch64IntrinsicOp::SaturatingAdd {
            signed,
            subtract,
            bits,
            lane: lane_bits,
        };
        match word & 0x9f20_fc00 {
            0x0e20_0c00 => return Some((sat_add(false), pair())),
            0x0e20_2c00 => return Some((sat_add(true), pair())),
            0x0e20_4c00 => return Some((shift(true, false), pair())),
            0x0e20_5400 => return Some((shift(false, true), pair())),
            0x0e20_5c00 => return Some((shift(true, true), pair())),
            0x0e20_b400 if matches!(size, 1 | 2) => {
                return Some((
                    Aarch64IntrinsicOp::SaturatingDoublingMultiplyHigh {
                        rounding: unsigned,
                        bits,
                        lane: lane_bits,
                    },
                    pair(),
                ));
            }
            _ => {}
        }
    }

    if size == 3 {
        return None;
    }
    let lane = 8u8 << size;
    let halving = |rounding, subtract| Aarch64IntrinsicOp::HalvingAdd {
        signed,
        rounding,
        subtract,
        bits,
        lane,
    };
    let extreme = |minimum| Aarch64IntrinsicOp::LaneExtreme {
        signed,
        minimum,
        bits,
        lane,
    };
    let pair_extreme = |minimum| Aarch64IntrinsicOp::PairwiseExtreme {
        signed,
        minimum,
        bits,
        lane,
    };
    let difference = |accumulate| Aarch64IntrinsicOp::AbsoluteDifference {
        signed,
        accumulate,
        bits,
        lane,
    };
    Some(match word & 0x9f20_fc00 {
        0x0e20_0400 => (halving(false, false), pair()),
        0x0e20_1400 => (halving(true, false), pair()),
        0x0e20_2400 => (halving(false, true), pair()),
        0x0e20_6400 => (extreme(false), pair()),
        0x0e20_6c00 => (extreme(true), pair()),
        0x0e20_7400 => (difference(false), pair()),
        0x0e20_7c00 => (difference(true), with_old()),
        0x0e20_9400 => (
            Aarch64IntrinsicOp::MultiplyAccumulateLanes {
                subtract: unsigned,
                bits,
                lane,
            },
            with_old(),
        ),
        0x0e20_a400 => (pair_extreme(false), pair()),
        0x0e20_ac00 => (pair_extreme(true), pair()),
        _ => return None,
    })
}

fn gaps_shift_immediate(word: u32) -> Option<Lifted> {
    if word & 0x9f80_0400 != 0x0f00_0400 {
        return None;
    }
    let immh = (word >> 19) & 15;
    if immh == 0 {
        return None;
    }
    let (unsigned, _, _, rn, rd) = fields(word);
    let bits = width(word);
    let element = 8_u32 << (31 - immh.leading_zeros());
    let immhb = (word >> 16) & 127;
    let lane = u8::try_from(element).ok()?;
    let amount = (2 * element)
        .checked_sub(immhb)
        .and_then(|n| u8::try_from(n).ok())?;
    let rounding = |accumulate| -> Option<Lifted> {
        if lane == 64 && bits == 64 {
            return None;
        }
        let op = Aarch64IntrinsicOp::RoundingShiftRight {
            signed: !unsigned,
            accumulate,
            bits,
            lane,
            amount,
        };
        let mut operands = vec![read_v(rn, bits)];
        if accumulate {
            operands.push(read_v(rd, bits));
        }
        Some((op, operands))
    };
    let sat_narrow = |signed_in, signed_out, rounding| -> Option<Lifted> {
        if lane >= 64 {
            return None;
        }
        let upper = bits == 128;
        let mut operands = vec![read_v(rn, 128)];
        if upper {
            operands.push(read_v(rd, 128));
        }
        Some((
            Aarch64IntrinsicOp::SaturatingShiftRightNarrow {
                signed_in,
                signed_out,
                rounding,
                upper,
                lane,
                amount,
            },
            operands,
        ))
    };
    match ((word >> 11) & 31, unsigned) {
        (0b00100, _) => rounding(false),
        (0b00110, _) => rounding(true),
        (0b10000, true) => sat_narrow(true, false, false),
        (0b10001, true) => sat_narrow(true, false, true),
        (0b10001, false) if lane < 64 => {
            let upper = bits == 128;
            let mut operands = vec![read_v(rn, 128)];
            if upper {
                operands.push(read_v(rd, 128));
            }
            Some((
                Aarch64IntrinsicOp::RoundingShiftRightNarrow {
                    upper,
                    lane,
                    amount,
                },
                operands,
            ))
        }
        (0b10010, _) => sat_narrow(!unsigned, !unsigned, false),
        (0b10011, _) => sat_narrow(!unsigned, !unsigned, true),
        _ => None,
    }
}

fn gaps_by_element(word: u32) -> Option<Lifted> {
    let size = (word >> 22) & 3;
    if !matches!(size, 1 | 2) {
        return None;
    }
    let lane = 8_u8 << size;
    let (h, l, m) = ((word >> 11) & 1, (word >> 21) & 1, (word >> 20) & 1);
    let (rm, index) = if size == 1 {
        ((word >> 16) & 15, ((h << 2) | (l << 1) | m) as u8)
    } else {
        ((word >> 16) & 31, ((h << 1) | l) as u8)
    };
    let rn = (word >> 5) & 31;
    let rd = word & 31;
    let replicate = |total_bits: u8| Value::RepeatLane {
        value: Box::new(read_lane(rm, index, lane)),
        bits: total_bits.into(),
        lane_bits: lane.into(),
    };

    if matches!(word & 0xbf00_f400, 0x2f00_0000 | 0x2f00_4000) {
        let bits = width(word);
        let subtract = word & 0x4000 != 0;
        let op = Aarch64IntrinsicOp::MultiplyAccumulateLanes {
            subtract,
            bits,
            lane,
        };
        return Some((
            op,
            vec![read_v(rd, bits), read_v(rn, bits), replicate(bits)],
        ));
    }
    if word & 0xbf00_f400 == 0x0f00_8000 {
        let bits = width(word);
        return Some((
            Aarch64IntrinsicOp::MultiplyLanes { bits, lane },
            vec![read_v(rn, bits), replicate(bits)],
        ));
    }
    if matches!(word & 0xbf00_f400, 0x0f00_c000 | 0x0f00_d000) {
        let bits = width(word);
        let rounding = word & (1 << 12) != 0;
        return Some((
            Aarch64IntrinsicOp::SaturatingDoublingMultiplyHigh {
                rounding,
                bits,
                lane,
            },
            vec![read_v(rn, bits), replicate(bits)],
        ));
    }

    let (accumulate, subtract) = match word & 0x9f00_f400 {
        0x0f00_2000 => (true, false),
        0x0f00_6000 => (true, true),
        0x0f00_a000 => (false, false),
        _ => return None,
    };
    let unsigned = word & (1 << 29) != 0;
    let op = Aarch64IntrinsicOp::MultiplyLong {
        signed: !unsigned,
        accumulate,
        subtract,
        upper: width(word) == 128,
        lane,
    };
    let factor = replicate(128);
    let operands = if accumulate {
        vec![read_v(rd, 128), read_v(rn, 128), factor]
    } else {
        vec![read_v(rn, 128), factor]
    };
    Some((op, operands))
}

fn read_lane(number: u32, index: u8, lane_bits: u8) -> Value {
    Value::Read {
        location: Box::new(Location::Register {
            slice: RegisterSlice {
                root: format!("v{}", number & 31).into(),
                low_bit: index * lane_bits,
                bits: lane_bits,
            },
        }),
    }
}

fn gaps_three_different(word: u32) -> Option<Lifted> {
    let (unsigned, size, rm, rn, rd) = fields(word);
    if size == 3 {
        return None;
    }
    let upper = width(word) == 128;
    let lane = 8u8 << size;
    let signed = !unsigned;
    let pair = || vec![read_v(rn, 128), read_v(rm, 128)];
    let with_old = || vec![read_v(rd, 128), read_v(rn, 128), read_v(rm, 128)];
    let multiply = |accumulate, subtract| Aarch64IntrinsicOp::MultiplyLong {
        signed,
        accumulate,
        subtract,
        upper,
        lane,
    };
    let long = |subtract| Aarch64IntrinsicOp::AddLong {
        signed,
        subtract,
        upper,
        lane,
    };
    let difference = |accumulate| Aarch64IntrinsicOp::AbsoluteDifferenceLong {
        signed,
        accumulate,
        upper,
        lane,
    };
    let high_narrow = |rounding: bool| {
        let mut operands = vec![read_v(rn, 128), read_v(rm, 128)];
        if upper {
            operands.push(read_v(rd, 128));
        }
        (
            Aarch64IntrinsicOp::AddHighNarrow {
                subtract: unsigned,
                rounding,
                upper,
                lane,
            },
            operands,
        )
    };
    Some(match word & 0x9f20_fc00 {
        0x0e20_0000 => (long(false), pair()),
        0x0e20_2000 => (long(true), pair()),
        0x0e20_3000 => (
            Aarch64IntrinsicOp::SubtractWide {
                signed,
                upper,
                lane,
            },
            pair(),
        ),
        0x0e20_4000 => high_narrow(false),
        0x0e20_5000 => (difference(true), with_old()),
        0x0e20_6000 => high_narrow(true),
        0x0e20_7000 => (difference(false), pair()),
        0x0e20_8000 => (multiply(true, false), with_old()),
        0x0e20_a000 => (multiply(true, true), with_old()),
        0x0e20_c000 => (multiply(false, false), pair()),
        _ => return None,
    })
}

fn v(number: u32, bits: u8) -> Location {
    Location::Register {
        slice: RegisterSlice {
            root: format!("v{}", number & 31).into(),
            low_bit: 0,
            bits,
        },
    }
}

fn read_v(number: u32, bits: u8) -> Value {
    Value::Read {
        location: Box::new(v(number, bits)),
    }
}

fn width(word: u32) -> u8 {
    if word & (1 << 30) != 0 { 128 } else { 64 }
}

fn fields(word: u32) -> (bool, u32, u32, u32, u32) {
    let unsigned = word & (1 << 29) != 0;
    let size = (word >> 22) & 3;
    let rm = (word >> 16) & 31;
    let rn = (word >> 5) & 31;
    let rd = word & 31;
    (unsigned, size, rm, rn, rd)
}

/// A lane width the arrangement allows: 64-bit lanes need Q.
fn lane(word: u32, size: u32) -> Option<u8> {
    let lane = 8u8 << size;
    (lane < 64 || width(word) == 128).then_some(lane)
}

fn three_same(word: u32) -> Option<Lifted> {
    if word & 0x9f20_0400 != 0x0e20_0400 {
        return None;
    }
    let (unsigned, size, rm, rn, _) = fields(word);
    let bits = width(word);
    let lane = lane(word, size)?;
    let compare = |condition| Aarch64IntrinsicOp::VectorCompare {
        condition,
        bits,
        lane,
    };
    let op = match ((word >> 11) & 31, unsigned) {
        (0b00110, false) => compare(Aarch64VectorCompare::SignedGreater),
        (0b00111, false) => compare(Aarch64VectorCompare::SignedGreaterOrEqual),
        (0b00110, true) => compare(Aarch64VectorCompare::UnsignedHigher),
        (0b00111, true) => compare(Aarch64VectorCompare::UnsignedHigherOrSame),
        (0b10001, false) => compare(Aarch64VectorCompare::Test),
        (0b10001, true) => compare(Aarch64VectorCompare::Equal),
        (0b01000, signed) => Aarch64IntrinsicOp::ShiftByRegister {
            signed: !signed,
            bits,
            lane,
        },
        _ => return None,
    };
    Some((op, vec![read_v(rn, bits), read_v(rm, bits)]))
}

fn two_register(word: u32) -> Option<Lifted> {
    if word & 0x9f3e_0c00 != 0x0e20_0800 {
        return None;
    }
    let (unsigned, size, _, rn, rd) = fields(word);
    let bits = width(word);
    let upper = bits == 128;
    let zero = |condition| -> Option<Lifted> {
        let lane = lane(word, size)?;
        Some((
            Aarch64IntrinsicOp::VectorCompare {
                condition,
                bits,
                lane,
            },
            vec![
                read_v(rn, bits),
                Value::Constant {
                    value: 0,
                    bits: bits.into(),
                },
            ],
        ))
    };
    let one = |op| Some((op, vec![read_v(rn, bits)]));
    match ((word >> 12) & 31, unsigned) {
        (0b00000, false) if size < 3 => one(Aarch64IntrinsicOp::ReverseLanes {
            bits,
            lane: 8 << size,
            container: 64,
        }),
        (0b00001, false) if size == 0 => one(Aarch64IntrinsicOp::ReverseLanes {
            bits,
            lane: 8,
            container: 16,
        }),
        (0b00000, true) if size < 2 => one(Aarch64IntrinsicOp::ReverseLanes {
            bits,
            lane: 8 << size,
            container: 32,
        }),
        (0b00010 | 0b00110, signed) if size < 3 => {
            let accumulate = (word >> 12) & 31 == 0b00110;
            let op = Aarch64IntrinsicOp::PairwiseAddLong {
                signed: !signed,
                accumulate,
                bits,
                lane: 8 << size,
            };
            let mut operands = vec![read_v(rn, bits)];
            if accumulate {
                operands.push(read_v(rd, bits));
            }
            Some((op, operands))
        }
        (0b00101, false) if size == 0 => one(Aarch64IntrinsicOp::CountLaneOnes { bits }),
        (0b01000, false) => zero(Aarch64VectorCompare::SignedGreater),
        (0b01001, false) => zero(Aarch64VectorCompare::Equal),
        (0b01010, false) => zero(Aarch64VectorCompare::SignedLess),
        (0b01000, true) => zero(Aarch64VectorCompare::SignedGreaterOrEqual),
        (0b01001, true) => zero(Aarch64VectorCompare::SignedLessOrEqual),
        (0b01011, negate) => {
            let lane = lane(word, size)?;
            one(if negate {
                Aarch64IntrinsicOp::Negate { bits, lane }
            } else {
                Aarch64IntrinsicOp::LaneAbsolute { bits, lane }
            })
        }
        (0b10010, false) if size < 3 => narrow(upper, 8 << size, 0, rn, rd),
        (0b10011, true) if size < 3 => {
            let lane = 8u8 << size;
            Some((
                Aarch64IntrinsicOp::ShiftLeftLong {
                    signed: false,
                    upper,
                    lane,
                    amount: lane,
                },
                vec![read_v(rn, 128)],
            ))
        }
        _ => None,
    }
}

fn narrow(upper: bool, lane: u8, amount: u8, rn: u32, rd: u32) -> Option<Lifted> {
    let mut operands = vec![read_v(rn, 128)];
    if upper {
        operands.push(read_v(rd, 128));
    }
    Some((
        Aarch64IntrinsicOp::ShiftRightNarrow {
            upper,
            lane,
            amount,
        },
        operands,
    ))
}

fn across(word: u32) -> Option<Lifted> {
    if word & 0x9f3e_0c00 != 0x0e30_0800 {
        return None;
    }
    let (unsigned, size, _, rn, _) = fields(word);
    let bits = width(word);
    let reduction = match ((word >> 12) & 31, unsigned) {
        (0b00011, false) => Aarch64Reduction::SignedAddLong,
        (0b00011, true) => Aarch64Reduction::UnsignedAddLong,
        (0b01010, false) => Aarch64Reduction::SignedMaximum,
        (0b01010, true) => Aarch64Reduction::UnsignedMaximum,
        (0b11010, false) => Aarch64Reduction::SignedMinimum,
        (0b11010, true) => Aarch64Reduction::UnsignedMinimum,
        (0b11011, false) => Aarch64Reduction::Add,
        _ => return None,
    };
    // 4S needs Q; 2S and 64-bit lanes are reserved for these.
    if size == 3 || (size == 2 && bits == 64) {
        return None;
    }
    Some((
        Aarch64IntrinsicOp::Reduce {
            reduction,
            bits,
            lane: 8 << size,
        },
        vec![read_v(rn, bits)],
    ))
}

fn shift_immediate(word: u32) -> Option<Lifted> {
    if word & 0x9f80_0400 != 0x0f00_0400 {
        return None;
    }
    let immh = (word >> 19) & 15;
    if immh == 0 {
        return None;
    }
    let (unsigned, _, _, rn, rd) = fields(word);
    let bits = width(word);
    let element = 8u32 << (31 - immh.leading_zeros());
    let immhb = (word >> 16) & 127;
    let lane = u8::try_from(element).ok()?;
    if lane == 64 && bits == 64 && !matches!((word >> 11) & 31, 0b10000 | 0b10100) {
        return None;
    }
    let right = (2 * element)
        .checked_sub(immhb)
        .and_then(|n| u8::try_from(n).ok());
    let left = immhb
        .checked_sub(element)
        .and_then(|n| u8::try_from(n).ok());
    let shift_right = |signed, accumulate, insert| -> Option<Lifted> {
        let op = Aarch64IntrinsicOp::ShiftRight {
            signed,
            accumulate,
            insert,
            bits,
            lane,
            amount: right?,
        };
        let mut operands = vec![read_v(rn, bits)];
        if accumulate || insert {
            operands.push(read_v(rd, bits));
        }
        Some((op, operands))
    };
    match ((word >> 11) & 31, unsigned) {
        (0b00000, signed) => shift_right(!signed, false, false),
        (0b00010, signed) => shift_right(!signed, true, false),
        (0b01000, true) => shift_right(false, false, true),
        (0b01010, true) => Some((
            Aarch64IntrinsicOp::ShiftLeftInsert {
                bits,
                lane,
                amount: left?,
            },
            vec![read_v(rn, bits), read_v(rd, bits)],
        )),
        (0b10000, false) if lane < 64 => narrow(bits == 128, lane, right?, rn, rd),
        (0b10100, signed) if lane < 64 => Some((
            Aarch64IntrinsicOp::ShiftLeftLong {
                signed: !signed,
                upper: bits == 128,
                lane,
                amount: left?,
            },
            vec![read_v(rn, 128)],
        )),
        _ => None,
    }
}

fn permute(word: u32) -> Option<Lifted> {
    if word & 0xbf20_8c00 != 0x0e00_0800 {
        return None;
    }
    let (_, size, rm, rn, _) = fields(word);
    let bits = width(word);
    let permute = match (word >> 12) & 7 {
        0b001 => Aarch64Permute::Unzip1,
        0b010 => Aarch64Permute::Transpose1,
        0b011 => Aarch64Permute::Zip1,
        0b101 => Aarch64Permute::Unzip2,
        0b110 => Aarch64Permute::Transpose2,
        0b111 => Aarch64Permute::Zip2,
        _ => return None,
    };
    Some((
        Aarch64IntrinsicOp::Permute {
            permute,
            bits,
            lane: lane(word, size)?,
        },
        vec![read_v(rn, bits), read_v(rm, bits)],
    ))
}

fn extract(word: u32) -> Option<Lifted> {
    if word & 0xbfe0_8400 != 0x2e00_0000 {
        return None;
    }
    let (_, _, rm, rn, _) = fields(word);
    let bits = width(word);
    let byte = ((word >> 11) & 15) as u8;
    Some((
        Aarch64IntrinsicOp::Extract { bits, byte },
        vec![read_v(rn, bits), read_v(rm, bits)],
    ))
}

fn table(word: u32) -> Option<Lifted> {
    if word & 0xbfe0_8c00 != 0x0e00_0000 {
        return None;
    }
    let (_, _, rm, rn, rd) = fields(word);
    let bits = width(word);
    let registers = ((word >> 13) & 3) as u8 + 1;
    let extend = word & (1 << 12) != 0;
    let mut operands: Vec<Value> = (0..u32::from(registers))
        .map(|index| read_v((rn + index) % 32, 128))
        .collect();
    operands.push(read_v(rm, bits));
    if extend {
        operands.push(read_v(rd, bits));
    }
    Some((
        Aarch64IntrinsicOp::TableLookup {
            registers,
            extend,
            bits,
        },
        operands,
    ))
}

fn three_different(word: u32) -> Option<Lifted> {
    let (unsigned, size, rm, rn, _) = fields(word);
    let upper = width(word) == 128;
    if word & 0xbf20_fc00 == 0x0e20_e000 && matches!(size, 0 | 3) {
        return Some((
            Aarch64IntrinsicOp::PolynomialMultiplyLong {
                upper,
                lane: 8 << size,
            },
            vec![read_v(rn, 128), read_v(rm, 128)],
        ));
    }
    if word & 0x9f20_fc00 == 0x0e20_1000 && size < 3 {
        return Some((
            Aarch64IntrinsicOp::AddWide {
                signed: !unsigned,
                upper,
                lane: 8 << size,
            },
            vec![read_v(rn, 128), read_v(rm, 128)],
        ));
    }
    None
}

/// EOR3, BCAX, RAX1 and XAR (FEAT_SHA3).
fn sha3(word: u32) -> Option<Lifted> {
    let (rm, ra, rn) = ((word >> 16) & 31, (word >> 10) & 31, (word >> 5) & 31);
    let (op, operands) = match word {
        _ if word & 0xffe0_8000 == 0xce00_0000 => (
            Aarch64IntrinsicOp::ExclusiveOr3,
            vec![read_v(rn, 128), read_v(rm, 128), read_v(ra, 128)],
        ),
        _ if word & 0xffe0_8000 == 0xce20_0000 => (
            Aarch64IntrinsicOp::BitClearExclusiveOr,
            vec![read_v(rn, 128), read_v(rm, 128), read_v(ra, 128)],
        ),
        _ if word & 0xffe0_fc00 == 0xce60_8c00 => (
            Aarch64IntrinsicOp::RotateExclusiveOr,
            vec![read_v(rn, 128), read_v(rm, 128)],
        ),
        _ if word & 0xffe0_0000 == 0xce80_0000 => (
            Aarch64IntrinsicOp::ExclusiveOrRotate {
                amount: ((word >> 10) & 63) as u8,
            },
            vec![read_v(rn, 128), read_v(rm, 128)],
        ),
        _ => return None,
    };
    Some((op, operands))
}

/// SMOV Wd|Xd, Vn.T[index]: the lane, sign-extended.
fn smov(word: u32) -> Option<(LiftStatus, Vec<Effect>)> {
    if word & 0xbfe0_fc00 != 0x0e00_2c00 {
        return None;
    }
    let imm5 = (word >> 16) & 31;
    let size = imm5.trailing_zeros();
    let x_register = word & (1 << 30) != 0;
    // Byte and halfword lanes to W or X; word lanes only to X.
    if size > 2 || (size == 2 && !x_register) {
        return None;
    }
    let lane_bits = 8u8 << size;
    let index = (imm5 >> (size + 1)) as u8;
    let target = if x_register { 64 } else { 32 };
    let value = Value::Extend {
        value: Box::new(Value::Read {
            location: Box::new(Location::Register {
                slice: RegisterSlice {
                    root: format!("v{}", (word >> 5) & 31).into(),
                    low_bit: index * lane_bits,
                    bits: lane_bits,
                },
            }),
        }),
        bits: target.into(),
        signed: true,
    };
    Some(super::exact_write(word & 31, target, false, value))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn op(word: u32) -> Aarch64IntrinsicOp {
        let (status, effects) = lift(word).unwrap_or_else(|| panic!("{word:#010x}"));
        assert_eq!(status, LiftStatus::Exact);
        let [
            Effect::Write {
                value: Value::Aarch64Intrinsic { op, .. },
                ..
            },
        ] = effects.as_slice()
        else {
            panic!("{effects:?}");
        };
        *op
    }

    #[test]
    fn schema_60_integer_forms_decode_to_their_operations() {
        use Aarch64IntrinsicOp as O;
        let gap = |word: u32| {
            let (status, effects) =
                lift_gaps(word).unwrap_or_else(|| panic!("no schema 60 lift for {word:#010x}"));
            assert_eq!(status, LiftStatus::Exact);
            let [
                Effect::Write {
                    value: Value::Aarch64Intrinsic { op, operands },
                    ..
                },
            ] = effects.as_slice()
            else {
                panic!("{effects:?}");
            };
            assert_eq!(operands.len(), op.operand_bits().len(), "{word:#010x}");
            *op
        };
        // Each word is checked against an independent decoder's text.
        let text = |word: u32| {
            crate::aarch64::decode(&word.to_le_bytes())
                .map(|instruction| instruction.to_string())
                .unwrap_or_default()
        };
        for (word, mnemonic, op) in [
            (
                0x2e27_c0d0_u32,
                "umull ",
                O::MultiplyLong {
                    signed: false,
                    accumulate: false,
                    subtract: false,
                    upper: false,
                    lane: 8,
                },
            ),
            (
                0x6e61_8002,
                "umlal2 ",
                O::MultiplyLong {
                    signed: false,
                    accumulate: true,
                    subtract: false,
                    upper: true,
                    lane: 16,
                },
            ),
            (
                0x0e60_80e6,
                "smlal ",
                O::MultiplyLong {
                    signed: true,
                    accumulate: true,
                    subtract: false,
                    upper: false,
                    lane: 16,
                },
            ),
            (
                0x4eb0_6c90,
                "smin ",
                O::LaneExtreme {
                    signed: true,
                    minimum: true,
                    bits: 128,
                    lane: 32,
                },
            ),
            (
                0x4ea1_9636,
                "mla ",
                O::MultiplyAccumulateLanes {
                    subtract: false,
                    bits: 128,
                    lane: 32,
                },
            ),
            (
                0x6e21_7461,
                "uabd ",
                O::AbsoluteDifference {
                    signed: false,
                    accumulate: false,
                    bits: 128,
                    lane: 8,
                },
            ),
            (
                0x6e71_1610,
                "urhadd ",
                O::HalvingAdd {
                    signed: false,
                    rounding: true,
                    subtract: false,
                    bits: 128,
                    lane: 16,
                },
            ),
            (
                0x2e64_0042,
                "uaddl ",
                O::AddLong {
                    signed: false,
                    subtract: false,
                    upper: false,
                    lane: 16,
                },
            ),
            (
                0x2e20_7020,
                "uabdl ",
                O::AbsoluteDifferenceLong {
                    signed: false,
                    accumulate: false,
                    upper: false,
                    lane: 8,
                },
            ),
        ] {
            assert!(
                text(word).starts_with(mnemonic),
                "{word:#010x} decodes as {:?}",
                text(word)
            );
            assert_eq!(gap(word), op, "{word:#010x}");
        }
        for word in [
            0x4ee0_6400_u32, // SMAX .2d: reserved
            0x0ee0_c000,     // UMULL with size 3: reserved
            0x6e22_3420,     // CMHI: schema 47
            0x0e22_e020,     // PMULL: schema 47
            0x2e22_1020,     // UADDW: schema 47
            0x8e27_c0d0,     // bit 31 set
        ] {
            assert!(lift_gaps(word).is_none(), "{word:#010x}");
        }
        // Shift-immediate rounding (urshr, srshr, ursra, rshrn, rshrn2) and by-element forms (smull, umlal2, mla, mls).
        for (word, mnemonic, op) in [
            (
                0x6f18_2605_u32, // urshr v5.8h, v16.8h, #8
                "urshr ",
                O::RoundingShiftRight {
                    signed: false,
                    accumulate: false,
                    bits: 128,
                    lane: 16,
                    amount: 8,
                },
            ),
            (
                0x4f3c_3441, // srsra v1.4s, v2.4s, #4
                "srsra ",
                O::RoundingShiftRight {
                    signed: true,
                    accumulate: true,
                    bits: 128,
                    lane: 32,
                    amount: 4,
                },
            ),
            (
                0x0f09_8cc6, // rshrn v6.8b, v6.8h, #7
                "rshrn ",
                O::RoundingShiftRightNarrow {
                    upper: false,
                    lane: 8,
                    amount: 7,
                },
            ),
            (
                0x4f18_8c41, // rshrn2 v1.16h, v2.4s, #8
                "rshrn2 ",
                O::RoundingShiftRightNarrow {
                    upper: true,
                    lane: 16,
                    amount: 8,
                },
            ),
            (
                0x0f40_aae7, // smull v7.4s, v23.4h, v0.h[3]
                "smull ",
                O::MultiplyLong {
                    signed: true,
                    accumulate: false,
                    subtract: false,
                    upper: false,
                    lane: 16,
                },
            ),
            (
                0x6f82_2861, // umlal2 v1.2d, v3.4s, v2.s[3]
                "umlal2 ",
                O::MultiplyLong {
                    signed: false,
                    accumulate: true,
                    subtract: false,
                    upper: true,
                    lane: 32,
                },
            ),
            (
                0x6f81_0840, // mla v0.4s, v2.4s, v1.s[3]
                "mla ",
                O::MultiplyAccumulateLanes {
                    subtract: false,
                    bits: 128,
                    lane: 32,
                },
            ),
            (
                0x2f43_4020, // mls v0.4h, v1.4h, v3.h[0]
                "mls ",
                O::MultiplyAccumulateLanes {
                    subtract: true,
                    bits: 64,
                    lane: 16,
                },
            ),
            (
                0x5ef1_b820, // addp d0, v1.2d
                "addp ",
                O::Reduce {
                    reduction: Aarch64Reduction::Add,
                    bits: 128,
                    lane: 64,
                },
            ),
            (
                0x4ea0_4820, // cls v0.4s, v1.4s
                "cls ",
                O::CountLeading {
                    signed: true,
                    bits: 128,
                    lane: 32,
                },
            ),
            (
                0x6ea0_4820, // clz v0.4s, v1.4s
                "clz ",
                O::CountLeading {
                    signed: false,
                    bits: 128,
                    lane: 32,
                },
            ),
            (
                0x4e61_4820, // sqxtn2 v0.8h, v1.4s
                "sqxtn2 ",
                O::SaturatingNarrow {
                    signed_in: true,
                    signed_out: true,
                    upper: true,
                    lane: 16,
                },
            ),
            (
                0x6e21_2820, // sqxtun2 v0.16b, v1.8h
                "sqxtun2 ",
                O::SaturatingNarrow {
                    signed_in: true,
                    signed_out: false,
                    upper: true,
                    lane: 8,
                },
            ),
            (
                0x2e61_4820, // uqxtn v0.4h, v1.4s
                "uqxtn ",
                O::SaturatingNarrow {
                    signed_in: false,
                    signed_out: false,
                    upper: false,
                    lane: 16,
                },
            ),
            (
                0x4ea2_0c20, // sqadd v0.4s, v1.4s, v2.4s
                "sqadd ",
                O::SaturatingAdd {
                    signed: true,
                    subtract: false,
                    bits: 128,
                    lane: 32,
                },
            ),
            (
                0x6ee2_2c20, // uqsub v0.2d, v1.2d, v2.2d
                "uqsub ",
                O::SaturatingAdd {
                    signed: false,
                    subtract: true,
                    bits: 128,
                    lane: 64,
                },
            ),
            (
                0x4ee2_5c20, // sqrshl v0.2d, v1.2d, v2.2d
                "sqrshl ",
                O::SaturatingShiftByRegister {
                    signed: true,
                    saturating: true,
                    rounding: true,
                    bits: 128,
                    lane: 64,
                },
            ),
            (
                0x4ea2_b420, // sqdmulh v0.4s, v1.4s, v2.4s
                "sqdmulh ",
                O::SaturatingDoublingMultiplyHigh {
                    rounding: false,
                    bits: 128,
                    lane: 32,
                },
            ),
            (
                0x0f72_d020, // sqrdmulh v0.4h, v1.4h, v2.h[3]
                "sqrdmulh ",
                O::SaturatingDoublingMultiplyHigh {
                    rounding: true,
                    bits: 64,
                    lane: 16,
                },
            ),
            (
                0x4ea2_a420, // smaxp v0.4s, v1.4s, v2.4s
                "smaxp ",
                O::PairwiseExtreme {
                    signed: true,
                    minimum: false,
                    bits: 128,
                    lane: 32,
                },
            ),
            (
                0x2e22_ac20, // uminp v0.8b, v1.8b, v2.8b
                "uminp ",
                O::PairwiseExtreme {
                    signed: false,
                    minimum: true,
                    bits: 64,
                    lane: 8,
                },
            ),
            (
                0x0f1d_9420, // sqshrn v0.4h, v1.4s, #3
                "sqshrn ",
                O::SaturatingShiftRightNarrow {
                    signed_in: true,
                    signed_out: true,
                    rounding: false,
                    upper: false,
                    lane: 16,
                    amount: 3,
                },
            ),
            (
                0x6f1c_8c20, // sqrshrun2 v0.8h, v1.4s, #4
                "sqrshrun2 ",
                O::SaturatingShiftRightNarrow {
                    signed_in: true,
                    signed_out: false,
                    rounding: true,
                    upper: true,
                    lane: 16,
                    amount: 4,
                },
            ),
            (
                0x4fa2_8820, // mul v0.4s, v1.4s, v2.s[2]
                "mul ",
                O::MultiplyLanes {
                    bits: 128,
                    lane: 32,
                },
            ),
            (
                0x0e62_4020, // addhn v0.4h, v1.4s, v2.4s
                "addhn ",
                O::AddHighNarrow {
                    subtract: false,
                    rounding: false,
                    upper: false,
                    lane: 16,
                },
            ),
            (
                0x6e22_6020, // rsubhn2 v0.16b, v1.8h, v2.8h
                "rsubhn2 ",
                O::AddHighNarrow {
                    subtract: true,
                    rounding: true,
                    upper: true,
                    lane: 8,
                },
            ),
        ] {
            assert!(
                text(word).starts_with(mnemonic),
                "{word:#010x} decodes as {:?}",
                text(word)
            );
            assert_eq!(gap(word), op, "{word:#010x}");
        }
    }

    #[test]
    fn measured_words_decode_to_their_operations() {
        use Aarch64IntrinsicOp as O;
        // From the batch 9 measurement of opaque instructions.
        assert_eq!(
            op(0x6e24_3425), // cmhi v5.16b, v1.16b, v4.16b
            O::VectorCompare {
                condition: Aarch64VectorCompare::UnsignedHigher,
                bits: 128,
                lane: 8
            }
        );
        assert_eq!(
            op(0x4e00_0000), // tbl v0.16b, {v0.16b}, v1.16b (Rm = 0 here)
            O::TableLookup {
                registers: 1,
                extend: false,
                bits: 128
            }
        );
        assert_eq!(op(0x6e00_4021), O::Extract { bits: 128, byte: 8 }); // ext #8
        assert_eq!(op(0x0e20_5800), O::CountLaneOnes { bits: 64 }); // cnt v0.8b
        assert_eq!(
            op(0x2e30_3800), // uaddlv h0, v0.8b
            O::Reduce {
                reduction: Aarch64Reduction::UnsignedAddLong,
                bits: 64,
                lane: 8
            }
        );
        assert_eq!(
            op(0x6f2c_47c4), // sri v4.4s, v30.4s, #0x14
            O::ShiftRight {
                signed: false,
                accumulate: false,
                insert: true,
                bits: 128,
                lane: 32,
                amount: 20
            }
        );
        assert_eq!(
            op(0x6e60_098c), // rev32 v12.8h, v12.8h
            O::ReverseLanes {
                bits: 128,
                lane: 16,
                container: 32
            }
        );
        assert_eq!(
            op(0x0efd_e083), // pmull v3.1q, v4.1d, v29.1d
            O::PolynomialMultiplyLong {
                upper: false,
                lane: 64
            }
        );
        assert_eq!(
            op(0x2e20_2821), // uaddlp v1.4h, v1.8b
            O::PairwiseAddLong {
                signed: false,
                accumulate: false,
                bits: 64,
                lane: 8
            }
        );
        assert_eq!(
            op(0x0e01_3821), // zip1 v1.8b, v1.8b, v1.8b
            O::Permute {
                permute: Aarch64Permute::Zip1,
                bits: 64,
                lane: 8
            }
        );
        assert_eq!(
            op(0x2f08_a421), // ushll v1.8h, v1.8b, #0
            O::ShiftLeftLong {
                signed: false,
                upper: false,
                lane: 8,
                amount: 0
            }
        );
        assert_eq!(
            op(0x0e21_2800), // xtn v0.8b, v0.8h
            O::ShiftRightNarrow {
                upper: false,
                lane: 8,
                amount: 0
            }
        );
        assert_eq!(
            op(0x0f08_8400), // shrn v0.8b, v0.8h, #8
            O::ShiftRightNarrow {
                upper: false,
                lane: 8,
                amount: 8
            }
        );
        assert_eq!(
            op(0x6f78_0624), // ushr v4.2d, v17.2d, #8
            O::ShiftRight {
                signed: false,
                accumulate: false,
                insert: false,
                bits: 128,
                lane: 64,
                amount: 8
            }
        );
        assert_eq!(
            op(0x4f1a_1402), // ssra v2.8h, v0.8h, #6
            O::ShiftRight {
                signed: true,
                accumulate: true,
                insert: false,
                bits: 128,
                lane: 16,
                amount: 6
            }
        );
        assert_eq!(
            op(0x0e31_b800), // addv b0, v0.8b
            O::Reduce {
                reduction: Aarch64Reduction::Add,
                bits: 64,
                lane: 8
            }
        );
        assert_eq!(
            op(0x6ea3_4421), // ushl v1.4s, v1.4s, v3.4s
            O::ShiftByRegister {
                signed: false,
                bits: 128,
                lane: 32
            }
        );
        assert_eq!(
            op(0x2ea4_1021), // uaddw v1.2d, v1.2d, v4.2s
            O::AddWide {
                signed: false,
                upper: false,
                lane: 32
            }
        );
        assert_eq!(
            op(0x6ea0_b800), // neg v0.4s, v0.4s
            O::Negate {
                bits: 128,
                lane: 32
            }
        );
        // cmeq v2.4s, v2.4s, #0 (the emulator example's stop)
        assert_eq!(
            op(0x4ea0_9842),
            O::VectorCompare {
                condition: Aarch64VectorCompare::Equal,
                bits: 128,
                lane: 32
            }
        );
        // smov x15, v1.s[0]
        assert!(matches!(
            lift(0x4e04_2c2f).unwrap().1[0],
            Effect::Write {
                value: Value::Extend { signed: true, .. },
                ..
            }
        ));
        // SHA3 from the BootabilityBrain measurement.
        assert_eq!(op(0xce37_5915), O::BitClearExclusiveOr); // bcax
        assert_eq!(op(0xce9e_fc39), O::ExclusiveOrRotate { amount: 63 }); // xar #0x3f
        assert_eq!(op(0xce05_2819), O::ExclusiveOr3); // eor3
        assert_eq!(op(0xce7b_8f3e), O::RotateExclusiveOr); // rax1
        // Reserved arrangements stay out: cmhi .1d (Q = 0, size 3), addv .2s.
        assert!(lift(0x2ee4_3425).is_none());
        assert!(lift(0x0eb1_b800).is_none());
    }
}
