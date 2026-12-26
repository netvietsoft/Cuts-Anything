//! Scalar single- and double-precision encodings from Arm DDI 0602.
//! https://developer.arm.com/documentation/ddi0602/latest/

use super::super::{Aarch64FloatFixedOp, Aarch64FloatOp, Aarch64RoundingMode};
use super::{Effect, LiftStatus, Location, RegisterSlice, SelectCondition, Value};

const VECTOR_BITS: u8 = 128;

pub(super) fn lift(word: u32) -> Option<(LiftStatus, Vec<Effect>)> {
    use Aarch64FloatOp::*;

    // Scalar FP data processing and FP/general register transfers.
    if word & 0x7e00_0000 != 0x1e00_0000 {
        return None;
    }
    let bits = scalar_bits(word)?;
    let rd = word & 31;
    let rn = (word >> 5) & 31;
    let rm = (word >> 16) & 31;
    let left = || read_vector(rn, bits);
    let right = || read_vector(rm, bits);

    let op = match word & 0xff20_fc00 {
        0x1e20_2800 => Some(Add),
        0x1e20_3800 => Some(Subtract),
        0x1e20_0800 => Some(Multiply),
        0x1e20_1800 => Some(Divide),
        _ => None,
    };
    if let Some(op) = op {
        return Some(fp(op, bits, vec![left(), right()], Some((rd, rn))));
    }

    let op = match word & 0xff20_8000 {
        0x1f00_0000 => Some(FusedMultiplyAdd),
        0x1f00_8000 => Some(FusedMultiplySubtract),
        0x1f20_0000 => Some(NegatedFusedMultiplyAdd),
        0x1f20_8000 => Some(NegatedFusedMultiplySubtract),
        _ => None,
    };
    if let Some(op) = op {
        let ra = (word >> 10) & 31;
        return Some(fp(
            op,
            bits,
            vec![left(), right(), read_vector(ra, bits)],
            Some((rd, ra)),
        ));
    }

    let op = match word & 0xff3f_fc00 {
        0x1e20_c000 => Some(Abs),
        0x1e21_4000 => Some(Negate),
        0x1e21_c000 => Some(SquareRoot),
        _ => None,
    };
    if let Some(op) = op {
        return Some(fp(op, bits, vec![left()], Some((rd, rd))));
    }

    match word & 0xffff_fc00 {
        0x1e22_c000 => return Some(fp(Convert, 64, vec![left()], Some((rd, rd)))),
        0x1e62_4000 => return Some(fp(Convert, 32, vec![left()], Some((rd, rd)))),
        0x1e26_0000 | 0x9e66_0000 => {
            return Some(super::exact_write(rd, bits, false, left()));
        }
        0x1e27_0000 | 0x9e67_0000 => {
            return Some(write_vector(rd, super::read(rn, bits, false)));
        }
        _ => {}
    }

    if word & 0xff20_fc07 == 0x1e20_2000 {
        let op = if word & 0x10 == 0 {
            Compare
        } else {
            CompareSignaling
        };
        let rhs = if word & 8 == 0 {
            right()
        } else {
            // The canonical compare-to-zero encoding has the unused Rm field clear.
            if rm != 0 {
                return None;
            }
            super::constant(0, bits)
        };
        return Some(fp(op, bits, vec![left(), rhs], None));
    }

    let value = if word & 0xff3f_fc00 == 0x1e20_4000 {
        left()
    } else if word & 0xff20_1fe0 == 0x1e20_1000 {
        super::constant(expand_immediate(u64::from((word >> 13) & 0xff), bits), bits)
    } else if word & 0xff20_0c00 == 0x1e20_0c00 {
        let code = ((word >> 12) & 15) as u8;
        // ConditionHolds returns true for both AL and NV.
        if code < 14 {
            Value::Select {
                condition: SelectCondition::Aarch64 { code },
                when_true: Box::new(left()),
                when_false: Box::new(right()),
                bits: bits.into(),
            }
        } else {
            left()
        }
    } else {
        return None;
    };
    Some(write_vector(rd, value))
}

pub(super) fn lift_extrema(word: u32) -> Option<(LiftStatus, Vec<Effect>)> {
    use Aarch64FloatOp::*;
    let op = match word & 0xff20_fc00 {
        0x1e20_4800 => Maximum,
        0x1e20_5800 => Minimum,
        0x1e20_6800 => MaximumNumber,
        0x1e20_7800 => MinimumNumber,
        _ => return None,
    };
    let bits = scalar_bits(word)?;
    let rd = word & 31;
    let rn = (word >> 5) & 31;
    let rm = (word >> 16) & 31;
    Some(fp(
        op,
        bits,
        vec![read_vector(rn, bits), read_vector(rm, bits)],
        Some((rd, rn)),
    ))
}

/// Scalar AdvSIMD, conditional-compare, and FEAT_FP16 forms first lifted by IR
/// schema 60 (`aarch64_pe_gaps_ir`), which earlier schemas leave opaque:
/// - scalar `FEAT_FP16` (`ftype = 0b11`, 16-bit) arithmetic, extrema, FMA,
///   unary, register/GPR/immediate moves, compares, conditional compares, and select,
/// - `FCCMP` / `FCCMPE` (single and double precision),
/// - `FABD` (scalar AdvSIMD), `FADDP` (scalar pairwise `2S` / `2D`),
/// - `FMUL`, `FMLA`, `FMLS` (scalar AdvSIMD by element),
/// - `SCVTF`, `UCVTF`, `FCVTNS`/`P`/`M`/`Z`/`A` (scalar AdvSIMD register-to-register and fixed-point).
pub(super) fn lift_scalar_gaps(word: u32) -> Option<(LiftStatus, Vec<Effect>)> {
    use Aarch64FloatFixedOp::*;
    use Aarch64FloatOp::*;
    use Aarch64RoundingMode::*;

    if let Some(lifted) = lift_scalar_fp16(word) {
        return Some(lifted);
    }

    let rd = word & 31;
    let rn = (word >> 5) & 31;
    let rm = (word >> 16) & 31;

    // Scalar FCCMP / FCCMPE (single and double precision).
    if word & 0xff20_0c00 == 0x1e20_0400 {
        let bits = scalar_bits(word)?;
        let code = ((word >> 12) & 15) as u8;
        let fallback = (word & 15) as u8;
        let signaling = word & (1 << 4) != 0;
        return Some(fp(
            ConditionalCompare {
                code,
                fallback,
                signaling,
            },
            bits,
            vec![read_vector(rn, bits), read_vector(rm, bits)],
            None,
        ));
    }

    // AdvSIMD scalar FABD Sd|Dd, Sn|Dn, Sm|Dm.
    if word & 0xffa0_fc00 == 0x7ea0_d400 {
        let bits = 32 << ((word >> 22) & 1);
        return Some(fp(
            AbsoluteDifference,
            bits,
            vec![read_vector(rn, bits), read_vector(rm, bits)],
            Some((rd, rn)),
        ));
    }

    // AdvSIMD scalar pairwise FADDP / FMAXP / FMINP / FMAXNMP / FMINNMP (2S / 2D).
    if let Some(op) = match word & 0xffbf_fc00 {
        0x7e30_d800 => Some(Add),
        0x7e30_f800 => Some(Maximum),
        0x7eb0_f800 => Some(Minimum),
        0x7e30_c800 => Some(MaximumNumber),
        0x7eb0_c800 => Some(MinimumNumber),
        _ => None,
    } {
        let bits = 32 << ((word >> 22) & 1);
        return Some(fp(
            op,
            bits,
            vec![read_vector_lane(rn, 0, bits), read_vector_lane(rn, 1, bits)],
            Some((rd, rd)),
        ));
    }

    // FMOV Xd, Vn.d[1] (top 64-bit lane to GPR, e.g. `0x9eae_0017`) and FMOV Vd.d[1], Xn (`0x9eaf_0000`).
    if word & 0xffff_fc00 == 0x9eae_0000 {
        return Some(super::exact_write(
            rd,
            64,
            false,
            read_vector_lane(rn, 1, 64),
        ));
    }
    if word & 0xffff_fc00 == 0x9eaf_0000 {
        return Some((
            LiftStatus::Exact,
            vec![Effect::Write {
                destination: Location::Register {
                    slice: RegisterSlice {
                        root: format!("v{rd}").into(),
                        low_bit: 64,
                        bits: 64,
                    },
                },
                value: super::read(rn, 64, false),
                zero_extend_upper: false,
            }],
        ));
    }

    // AdvSIMD scalar FP by element: FMUL, FMLA, FMLS (single and double).
    let by_element = match word & 0xff80_f400 {
        0x5f80_9000 => Some(0),
        0x5f80_1000 => Some(1),
        0x5f80_5000 => Some(2),
        _ => None,
    };
    if let Some(kind) = by_element {
        let double = word & (1 << 22) != 0;
        let (high, low) = ((word >> 11) & 1, (word >> 21) & 1);
        let index = if double {
            if low != 0 {
                return None;
            }
            high as u8
        } else {
            ((high << 1) | low) as u8
        };
        let bits = if double { 64 } else { 32 };
        let element = read_vector_lane(rm, index, bits);
        return Some(match kind {
            0 => fp(
                Multiply,
                bits,
                vec![read_vector(rn, bits), element],
                Some((rd, rn)),
            ),
            1 => fp(
                FusedMultiplyAdd,
                bits,
                vec![read_vector(rn, bits), element, read_vector(rd, bits)],
                Some((rd, rd)),
            ),
            _ => fp(
                FusedMultiplySubtract,
                bits,
                vec![read_vector(rn, bits), element, read_vector(rd, bits)],
                Some((rd, rd)),
            ),
        });
    }

    // AdvSIMD scalar fixed-point shift conversions (S/UCVTF, FCVTZS/U).
    let fixed_kind = word & 0xdf80_fc00;
    if matches!(fixed_kind, 0x5f00_e400 | 0x5f00_fc00) {
        let immh = (word >> 19) & 15;
        let immb = (word >> 16) & 7;
        let imm = (immh << 3) | immb;
        let (bits, fractional_bits) = if immh & 0b1100 == 0b0100 {
            (32_u8, (64 - imm) as u8)
        } else if immh & 0b1000 != 0 {
            (64_u8, (128 - imm) as u8)
        } else {
            return None;
        };
        let unsigned = word & (1 << 29) != 0;
        let to_int = fixed_kind == 0x5f00_fc00;
        let op = match (to_int, unsigned) {
            (false, false) => FromSigned,
            (false, true) => FromUnsigned,
            (true, false) => ToSigned { round: TowardZero },
            (true, true) => ToUnsigned { round: TowardZero },
        };
        let merge_from = (!to_int).then(|| vector(rd, VECTOR_BITS));
        return Some((
            LiftStatus::Exact,
            vec![Effect::Aarch64FloatFixed {
                op,
                source: Box::new(read_vector(rn, bits)),
                destination: Some(vector(rd, VECTOR_BITS)),
                merge_from,
                floating_bits: bits.into(),
                integer_bits: bits.into(),
                fractional_bits,
            }],
        ));
    }

    // AdvSIMD scalar two-register miscellaneous integer <-> FP conversions.
    let vreg_conv = match word & 0xffbf_fc00 {
        0x5e21_d800 => Some((FromSigned, false)),
        0x7e21_d800 => Some((FromUnsigned, false)),
        0x5e21_a800 => Some((ToSigned { round: NearestEven }, true)),
        0x7e21_a800 => Some((ToUnsigned { round: NearestEven }, true)),
        0x5ea1_a800 => Some((
            ToSigned {
                round: PositiveInfinity,
            },
            true,
        )),
        0x7ea1_a800 => Some((
            ToUnsigned {
                round: PositiveInfinity,
            },
            true,
        )),
        0x5e21_b800 => Some((
            ToSigned {
                round: NegativeInfinity,
            },
            true,
        )),
        0x7e21_b800 => Some((
            ToUnsigned {
                round: NegativeInfinity,
            },
            true,
        )),
        0x5ea1_b800 => Some((ToSigned { round: TowardZero }, true)),
        0x7ea1_b800 => Some((ToUnsigned { round: TowardZero }, true)),
        0x5e21_c800 => Some((ToSigned { round: NearestAway }, true)),
        0x7e21_c800 => Some((ToUnsigned { round: NearestAway }, true)),
        _ => None,
    };
    if let Some((op, to_int)) = vreg_conv {
        let bits = 32 << ((word >> 22) & 1);
        let merge_from = (!to_int).then(|| vector(rd, VECTOR_BITS));
        return Some((
            LiftStatus::Exact,
            vec![Effect::Aarch64FloatFixed {
                op,
                source: Box::new(read_vector(rn, bits)),
                destination: Some(vector(rd, VECTOR_BITS)),
                merge_from,
                floating_bits: bits.into(),
                integer_bits: bits.into(),
                fractional_bits: 0,
            }],
        ));
    }

    // Scalar half-precision conversions (`FCVT` H <-> S/D).
    let half_conv = match word & 0xffff_fc00 {
        0x1e23_c000 => Some((32_u8, 16_u8)),
        0x1e63_c000 => Some((64, 16)),
        0x1ee2_4000 => Some((16, 32)),
        0x1ee2_c000 => Some((16, 64)),
        _ => None,
    };
    if let Some((src, dst)) = half_conv {
        return Some(fp(Convert, dst, vec![read_vector(rn, src)], Some((rd, rd))));
    }

    None
}

fn lift_scalar_fp16(word: u32) -> Option<(LiftStatus, Vec<Effect>)> {
    use Aarch64FloatOp::*;

    if word & 0x7e00_0000 != 0x1e00_0000 || ((word >> 22) & 3) != 3 {
        return None;
    }
    let rd = word & 31;
    let rn = (word >> 5) & 31;
    let rm = (word >> 16) & 31;
    let left = || read_vector(rn, 16);
    let right = || read_vector(rm, 16);

    let binary = match word & 0xffe0_fc00 {
        0x1ee0_0800 => Some(Multiply),
        0x1ee0_1800 => Some(Divide),
        0x1ee0_2800 => Some(Add),
        0x1ee0_3800 => Some(Subtract),
        0x1ee0_4800 => Some(Maximum),
        0x1ee0_5800 => Some(Minimum),
        0x1ee0_6800 => Some(MaximumNumber),
        0x1ee0_7800 => Some(MinimumNumber),
        0x1ee0_8800 => Some(NegatedMultiply),
        _ => None,
    };
    if let Some(op) = binary {
        return Some(fp(op, 16, vec![left(), right()], Some((rd, rn))));
    }

    let fma = match word & 0xffe0_8000 {
        0x1fc0_0000 => Some(FusedMultiplyAdd),
        0x1fc0_8000 => Some(FusedMultiplySubtract),
        0x1fe0_0000 => Some(NegatedFusedMultiplyAdd),
        0x1fe0_8000 => Some(NegatedFusedMultiplySubtract),
        _ => None,
    };
    if let Some(op) = fma {
        let ra = (word >> 10) & 31;
        return Some(fp(
            op,
            16,
            vec![left(), right(), read_vector(ra, 16)],
            Some((rd, ra)),
        ));
    }

    match word & 0xffff_fc00 {
        0x1ee0_4000 => return Some(write_vector(rd, left())),
        0x1ee0_c000 => return Some(fp(Abs, 16, vec![left()], Some((rd, rd)))),
        0x1ee1_4000 => return Some(fp(Negate, 16, vec![left()], Some((rd, rd)))),
        0x1ee1_c000 => return Some(fp(SquareRoot, 16, vec![left()], Some((rd, rd)))),
        0x1ee6_0000 => {
            return Some(super::exact_write(
                rd,
                32,
                false,
                Value::Extend {
                    value: Box::new(left()),
                    bits: 32,
                    signed: false,
                },
            ));
        }
        0x9ee6_0000 => {
            return Some(super::exact_write(
                rd,
                64,
                false,
                Value::Extend {
                    value: Box::new(left()),
                    bits: 64,
                    signed: false,
                },
            ));
        }
        0x1ee7_0000 | 0x9ee7_0000 => {
            return Some(write_vector(rd, super::read(rn, 16, false)));
        }
        _ => {}
    }

    if word & 0xffe0_1fe0 == 0x1ee0_1000 {
        return Some(write_vector(
            rd,
            super::constant(expand_immediate(u64::from((word >> 13) & 0xff), 16), 16),
        ));
    }

    if word & 0xffe0_fc07 == 0x1ee0_2000 {
        let op = if word & 0x10 == 0 {
            Compare
        } else {
            CompareSignaling
        };
        let rhs = if word & 8 == 0 {
            right()
        } else {
            if rm != 0 {
                return None;
            }
            super::constant(0, 16)
        };
        return Some(fp(op, 16, vec![left(), rhs], None));
    }

    if word & 0xffe0_0c00 == 0x1ee0_0400 {
        let code = ((word >> 12) & 15) as u8;
        let fallback = (word & 15) as u8;
        let signaling = word & (1 << 4) != 0;
        return Some(fp(
            ConditionalCompare {
                code,
                fallback,
                signaling,
            },
            16,
            vec![left(), right()],
            None,
        ));
    }

    if word & 0xffe0_0c00 == 0x1ee0_0c00 {
        let code = ((word >> 12) & 15) as u8;
        let value = if code < 14 {
            Value::Select {
                condition: SelectCondition::Aarch64 { code },
                when_true: Box::new(left()),
                when_false: Box::new(right()),
                bits: 16,
            }
        } else {
            left()
        };
        return Some(write_vector(rd, value));
    }

    None
}

/// FNMUL Sd|Dd, Sn|Dn, Sm|Dm: the negated product. First lifted by IR
/// schema 60 (`aarch64_pe_gaps_ir`); earlier schemas leave it opaque. Like
/// the other two-operand scalar arithmetic it merges the unwritten upper
/// bits of the destination from `Vn` (DDI 0602, FNMUL).
pub(super) fn lift_negated_multiply(word: u32) -> Option<(LiftStatus, Vec<Effect>)> {
    if word & 0xff20_fc00 != 0x1e20_8800 {
        return None;
    }
    let bits = scalar_bits(word)?;
    let rd = word & 31;
    let rn = (word >> 5) & 31;
    let rm = (word >> 16) & 31;
    Some(fp(
        Aarch64FloatOp::NegatedMultiply,
        bits,
        vec![read_vector(rn, bits), read_vector(rm, bits)],
        Some((rd, rn)),
    ))
}

pub(super) fn lift_rounding_and_conversion(word: u32) -> Option<(LiftStatus, Vec<Effect>)> {
    use Aarch64FloatFixedOp::*;
    use Aarch64RoundingMode::*;

    let floating_bits = if (word >> 22) & 3 == 3 {
        16
    } else {
        scalar_bits(word)?
    };
    let rd = word & 31;
    let rn = (word >> 5) & 31;
    let rounding = match word & 0xff3f_fc00 {
        0x1e24_4000 => Some((NearestEven, false)),
        0x1e24_c000 => Some((PositiveInfinity, false)),
        0x1e25_4000 => Some((NegativeInfinity, false)),
        0x1e25_c000 => Some((TowardZero, false)),
        0x1e26_4000 => Some((NearestAway, false)),
        0x1e27_4000 => Some((Fpcr, true)),
        0x1e27_c000 => Some((Fpcr, false)),
        _ => None,
    };
    if let Some((round, exact)) = rounding {
        return Some(fp(
            Aarch64FloatOp::RoundToIntegral { round, exact },
            floating_bits,
            vec![read_vector(rn, floating_bits)],
            Some((rd, rd)),
        ));
    }

    let integer_bits = if word >> 31 == 0 { 32 } else { 64 };
    // Both masks exclude sf, ftype, and bit 16 (signed vs. unsigned).
    // Fixed-point forms put the scale in bits 15 through 10.
    let (opcode, fractional_bits) = match word & 0x7f3e_0000 {
        0x1e02_0000 | 0x1e18_0000 => {
            let fractional_bits = 64 - ((word >> 10) & 63) as u8;
            if fractional_bits > integer_bits {
                return None;
            }
            (word & 0x7f3e_0000, fractional_bits)
        }
        _ => (word & 0x7f3e_fc00, 0),
    };
    let unsigned = word & (1 << 16) != 0;
    let (op, source, destination, merge_from) = if matches!(opcode, 0x1e02_0000 | 0x1e22_0000) {
        let destination = vector(rd, VECTOR_BITS);
        (
            if unsigned { FromUnsigned } else { FromSigned },
            super::read(rn, integer_bits, false),
            Some(destination.clone()),
            Some(destination),
        )
    } else {
        let round = match opcode {
            0x1e20_0000 => NearestEven,
            0x1e24_0000 => NearestAway,
            0x1e28_0000 => PositiveInfinity,
            0x1e30_0000 => NegativeInfinity,
            0x1e18_0000 | 0x1e38_0000 => TowardZero,
            _ => return None,
        };
        let destination = (rd != 31).then(|| RegisterSlice {
            root: format!("x{rd}").into(),
            low_bit: 0,
            bits: integer_bits,
        });
        (
            if unsigned {
                ToUnsigned { round }
            } else {
                ToSigned { round }
            },
            read_vector(rn, floating_bits),
            destination,
            None,
        )
    };
    Some((
        LiftStatus::Exact,
        vec![Effect::Aarch64FloatFixed {
            op,
            source: Box::new(source),
            destination,
            merge_from,
            floating_bits: floating_bits.into(),
            integer_bits: integer_bits.into(),
            fractional_bits,
        }],
    ))
}

fn scalar_bits(word: u32) -> Option<u8> {
    match (word >> 22) & 3 {
        0 => Some(32),
        1 => Some(64),
        _ => None,
    }
}

fn fp(
    op: Aarch64FloatOp,
    bits: u8,
    operands: Vec<Value>,
    registers: Option<(u32, u32)>,
) -> (LiftStatus, Vec<Effect>) {
    let (destination, merge_from) = registers
        .map(|(rd, merge)| {
            (
                Some(vector(rd, VECTOR_BITS)),
                Some(vector(merge, VECTOR_BITS)),
            )
        })
        .unwrap_or((None, None));
    (
        LiftStatus::Exact,
        vec![Effect::Aarch64Float {
            op,
            bits: bits.into(),
            operands,
            destination,
            merge_from,
        }],
    )
}

fn vector(number: u32, bits: u8) -> RegisterSlice {
    RegisterSlice {
        root: format!("v{number}").into(),
        low_bit: 0,
        bits,
    }
}

fn read_vector(number: u32, bits: u8) -> Value {
    read_vector_lane(number, 0, bits)
}

fn read_vector_lane(number: u32, index: u8, bits: u8) -> Value {
    Value::Read {
        location: Box::new(Location::Register {
            slice: RegisterSlice {
                root: format!("v{number}").into(),
                low_bit: index * bits,
                bits,
            },
        }),
    }
}

fn write_vector(rd: u32, value: Value) -> (LiftStatus, Vec<Effect>) {
    (
        LiftStatus::Exact,
        vec![Effect::Write {
            destination: Location::Register {
                slice: vector(rd, VECTOR_BITS),
            },
            value: Value::Extend {
                value: Box::new(value),
                bits: VECTOR_BITS.into(),
                signed: false,
            },
            zero_extend_upper: false,
        }],
    )
}

pub(super) fn expand_immediate(imm8: u64, bits: u8) -> u64 {
    // VFPExpandImm forms the exponent from NOT(imm8[6]), copies of imm8[6],
    // and imm8[5:4]. The high four fraction bits are imm8[3:0].
    let exponent_bits = match bits {
        16 => 5,
        32 => 8,
        _ => 11,
    };
    let fraction_bits = bits - exponent_bits - 1;
    let sign = imm8 >> 7;
    let exp_bit = (imm8 >> 6) & 1;
    let repeated = exp_bit * ((1 << (exponent_bits - 3)) - 1);
    let exponent = ((exp_bit ^ 1) << (exponent_bits - 1)) | (repeated << 2) | ((imm8 >> 4) & 3);
    (sign << (bits - 1)) | (exponent << fraction_bits) | ((imm8 & 15) << (fraction_bits - 4))
}

#[cfg(test)]
mod tests {
    use super::*;
    use Aarch64FloatFixedOp::*;
    use Aarch64FloatOp::*;
    use Aarch64RoundingMode::*;

    #[test]
    fn scalar_frint_preserves_width_rounding_exactness_and_destination_merge() {
        // The bases specify S0, S0; D and H are selected by ftype.
        for (base, round, exact) in [
            (0x1e24_4000, NearestEven, false),
            (0x1e24_c000, PositiveInfinity, false),
            (0x1e25_4000, NegativeInfinity, false),
            (0x1e25_c000, TowardZero, false),
            (0x1e26_4000, NearestAway, false),
            (0x1e27_4000, Fpcr, true),
            (0x1e27_c000, Fpcr, false),
        ] {
            for (ftype, bits) in [(0, 32), (1, 64), (3, 16)] {
                let word = base | (ftype << 22) | (11 << 5) | 31;
                assert_eq!(
                    lift_rounding_and_conversion(word),
                    Some(fp(
                        RoundToIntegral { round, exact },
                        bits,
                        vec![read_vector(11, bits)],
                        Some((31, 31)),
                    )),
                    "{word:#x}"
                );
            }
        }
    }

    #[test]
    fn fixed_conversions_preserve_signedness_widths_rounding_and_zero_registers() {
        for (base, round) in [
            (0x1e20_0000, NearestEven),
            (0x1e24_0000, NearestAway),
            (0x1e28_0000, PositiveInfinity),
            (0x1e30_0000, NegativeInfinity),
            (0x1e38_0000, TowardZero),
        ] {
            for (suffix, op) in [(0, ToSigned { round }), (1 << 16, ToUnsigned { round })] {
                let word = base | suffix | (3 << 22) | (31 << 5) | 31;
                assert_eq!(
                    lift_rounding_and_conversion(word),
                    Some((
                        LiftStatus::Exact,
                        vec![Effect::Aarch64FloatFixed {
                            op,
                            source: Box::new(read_vector(31, 16)),
                            destination: None,
                            merge_from: None,
                            floating_bits: 16,
                            integer_bits: 32,
                            fractional_bits: 0,
                        }],
                    )),
                    "{word:#x}"
                );
            }
        }

        for (word, op, integer_bits, fractional_bits) in [
            (0x1e62_03ff, FromSigned, 32, 0),   // SCVTF D31, WZR
            (0x9e63_03ff, FromUnsigned, 64, 0), // UCVTF D31, XZR
            (0x1e42_83ff, FromSigned, 32, 32),  // SCVTF D31, WZR, #32
        ] {
            assert_eq!(
                lift_rounding_and_conversion(word),
                Some((
                    LiftStatus::Exact,
                    vec![Effect::Aarch64FloatFixed {
                        op,
                        source: Box::new(super::super::constant(0, integer_bits)),
                        destination: Some(vector(31, VECTOR_BITS)),
                        merge_from: Some(vector(31, VECTOR_BITS)),
                        floating_bits: 64,
                        integer_bits: integer_bits.into(),
                        fractional_bits,
                    }],
                )),
                "{word:#x}"
            );
        }

        for (word, op, floating_bits, integer_bits, fractional_bits) in [
            (0x9e64_0061, ToSigned { round: NearestAway }, 64, 64, 0), // FCVTAS X1, D3
            (0x1e38_0045, ToSigned { round: TowardZero }, 32, 32, 0),  // FCVTZS W5, S2
            (0x1e59_8045, ToUnsigned { round: TowardZero }, 64, 32, 32), // FCVTZU W5, D2, #32
            (0x9e18_0045, ToSigned { round: TowardZero }, 32, 64, 64), // FCVTZS X5, S2, #64
        ] {
            let rd = word & 31;
            let rn = (word >> 5) & 31;
            assert_eq!(
                lift_rounding_and_conversion(word),
                Some((
                    LiftStatus::Exact,
                    vec![Effect::Aarch64FloatFixed {
                        op,
                        source: Box::new(read_vector(rn, floating_bits)),
                        destination: Some(RegisterSlice {
                            root: format!("x{rd}").into(),
                            low_bit: 0,
                            bits: integer_bits,
                        }),
                        merge_from: None,
                        floating_bits: floating_bits.into(),
                        integer_bits: integer_bits.into(),
                        fractional_bits,
                    }],
                )),
                "{word:#x}"
            );
        }
    }

    #[test]
    fn libm_fixed_to_float_words_keep_source_and_scale() {
        for (word, op, rd, rn, fractional_bits) in [
            (0x9e62_0042, FromSigned, 2, 2, 0),    // SCVTF D2, X2
            (0x9e42_4c00, FromSigned, 0, 0, 45),   // SCVTF D0, X0, #45
            (0x9e43_0c80, FromUnsigned, 0, 4, 61), // UCVTF D0, X4, #61
        ] {
            assert_eq!(
                lift_rounding_and_conversion(word),
                Some((
                    LiftStatus::Exact,
                    vec![Effect::Aarch64FloatFixed {
                        op,
                        source: Box::new(super::super::read(rn, 64, false)),
                        destination: Some(vector(rd, VECTOR_BITS)),
                        merge_from: Some(vector(rd, VECTOR_BITS)),
                        floating_bits: 64,
                        integer_bits: 64,
                        fractional_bits,
                    }],
                )),
                "{word:#x}"
            );
        }
    }

    #[test]
    fn rounding_and_conversion_reject_adjacent_unmodeled_encodings() {
        for word in [
            0x1ea4_4000, // reserved FRINTN ftype
            0x1ea2_0000, // reserved SCVTF ftype
            0x1e42_7fff, // undefined SCVTF D31, WZR, #33
            0x1e59_0045, // undefined FCVTZU W5, D2, #64
            0x1e22_0400, // unscaled SCVTF requires zero in bits 15:10
            0x1e26_0000, // FMOV W0, S0
            0x4e21_a820, // vector FCVTNS V0.4S, V1.4S
        ] {
            assert_eq!(lift_rounding_and_conversion(word), None, "{word:#x}");
        }
    }

    #[test]
    fn arithmetic_uses_the_instruction_specific_merge_register() {
        // v0 destination, v1/v2 operands, v3 addend.
        for (word, op, bits, operands, merge) in [
            (
                0x1e22_2820,
                Add,
                32,
                vec![read_vector(1, 32), read_vector(2, 32)],
                1,
            ),
            (
                0x1e62_3820,
                Subtract,
                64,
                vec![read_vector(1, 64), read_vector(2, 64)],
                1,
            ),
            (
                0x1e62_0820,
                Multiply,
                64,
                vec![read_vector(1, 64), read_vector(2, 64)],
                1,
            ),
            (
                0x1e22_1820,
                Divide,
                32,
                vec![read_vector(1, 32), read_vector(2, 32)],
                1,
            ),
            (0x1e20_c020, Abs, 32, vec![read_vector(1, 32)], 0),
            (0x1e61_4020, Negate, 64, vec![read_vector(1, 64)], 0),
            (0x1e61_c020, SquareRoot, 64, vec![read_vector(1, 64)], 0),
            (0x1e22_c020, Convert, 64, vec![read_vector(1, 32)], 0),
            (0x1e62_4020, Convert, 32, vec![read_vector(1, 64)], 0),
        ] {
            assert_eq!(
                lift(word),
                Some(fp(op, bits, operands, Some((0, merge)))),
                "{word:#x}"
            );
        }
        for (word, op) in [
            (0x1f42_0c20, FusedMultiplyAdd),
            (0x1f42_8c20, FusedMultiplySubtract),
            (0x1f62_0c20, NegatedFusedMultiplyAdd),
            (0x1f62_8c20, NegatedFusedMultiplySubtract),
        ] {
            assert_eq!(
                lift(word),
                Some(fp(
                    op,
                    64,
                    vec![read_vector(1, 64), read_vector(2, 64), read_vector(3, 64)],
                    Some((0, 3)),
                )),
                "{word:#x}"
            );
        }
    }

    #[test]
    fn compares_keep_operand_width_signaling_and_zero_form() {
        assert_eq!(
            lift(0x1e62_2020),
            Some(fp(
                Compare,
                64,
                vec![read_vector(1, 64), read_vector(2, 64)],
                None
            ))
        );
        assert_eq!(
            lift(0x1e20_2038),
            Some(fp(
                CompareSignaling,
                32,
                vec![read_vector(1, 32), Value::Constant { value: 0, bits: 32 }],
                None
            ))
        );
    }

    #[test]
    fn copies_and_selects_write_full_vector_and_keep_gpr_zero_rules() {
        assert_eq!(lift(0x1e20_4020), Some(write_vector(0, read_vector(1, 32))));
        assert_eq!(
            lift(0x1e2e_1000),
            Some(write_vector(
                0,
                Value::Constant {
                    value: 0x3f80_0000,
                    bits: 32
                }
            ))
        );
        assert_eq!(
            lift(0x1e70_1000),
            Some(write_vector(
                0,
                Value::Constant {
                    value: 0xc000_0000_0000_0000,
                    bits: 64
                }
            ))
        );
        assert_eq!(
            lift(0x1e27_03e0),
            Some(write_vector(0, Value::Constant { value: 0, bits: 32 }))
        );
        assert_eq!(
            lift(0x9e66_003f),
            Some((LiftStatus::Exact, vec![Effect::Nop]))
        );
        assert!(matches!(
            lift(0x1e26_0020).unwrap().1.as_slice(),
            [Effect::Write { destination: Location::Register { slice }, value, zero_extend_upper: true }]
                if slice.root == "x0" && slice.bits == 32 && *value == read_vector(1, 32)
        ));
        assert_eq!(
            lift(0x1e62_1c20),
            Some(write_vector(
                0,
                Value::Select {
                    condition: SelectCondition::Aarch64 { code: 1 },
                    when_true: Box::new(read_vector(1, 64)),
                    when_false: Box::new(read_vector(2, 64)),
                    bits: 64,
                }
            ))
        );
        assert_eq!(lift(0x1e62_fc20), Some(write_vector(0, read_vector(1, 64))));
    }

    #[test]
    fn negated_multiply_covers_single_and_double_and_rejects_neighbours() {
        // FNMUL S0, S1, S2 and FNMUL D0, D1, D2 (merge from Vn like FMUL).
        for (word, bits) in [(0x1e22_8820, 32), (0x1e62_8820, 64)] {
            assert_eq!(
                lift_negated_multiply(word),
                Some(fp(
                    NegatedMultiply,
                    bits,
                    vec![read_vector(1, bits), read_vector(2, bits)],
                    Some((0, 1)),
                )),
                "{word:#x}"
            );
        }
        // Register fields are decoded: FNMUL D31, D30, D29.
        assert_eq!(
            lift_negated_multiply(0x1e7d_8bdf),
            Some(fp(
                NegatedMultiply,
                64,
                vec![read_vector(30, 64), read_vector(29, 64)],
                Some((31, 30)),
            ))
        );
        for word in [
            0x1ee2_8820, // FNMUL H0, H1, H2 (half precision stays unmodeled)
            0x1ea2_8820, // reserved ftype
            0x1e22_0820, // FMUL S0, S1, S2
            0x1e22_9820, // not FNMUL (bits 15:10 differ)
            0x1f22_8820, // FP data-processing (3 source), not FNMUL
            0x0e22_8820, // Advanced SIMD, not scalar FP
        ] {
            assert_eq!(lift_negated_multiply(word), None, "{word:#x}");
        }
        // The plain scalar lifter still leaves it to schema 60.
        assert_eq!(lift(0x1e22_8820), None);
    }

    #[test]
    fn similar_unmodeled_and_reserved_words_do_not_lift() {
        for word in [
            0x1ee2_2820, // FADD H0, H1, H2
            0x1ea2_2820, // reserved FADD ftype
            0x4e22_d420, // FADD V0.4S, V1.4S, V2.4S
            0x1e23_c020, // FCVT H0, S1
            0x1e22_4000, // reserved FCVT to the same format
            0x9e26_0020, // scalar FP-to-GPR width mismatch
            0x9eae_0020, // FMOV X0, V1.D[1]
            0x1e22_2028, // noncanonical FCMP zero with nonzero Rm
        ] {
            assert_eq!(lift(word), None, "{word:#x}");
        }
    }

    #[test]
    fn scalar_gaps_lift_by_element_conversions_fabd_faddp_and_fccmp() {
        let text = |word: u32| {
            crate::aarch64::decode(&word.to_le_bytes())
                .map(|instruction| instruction.to_string())
                .unwrap_or_default()
        };
        // fmul s0, s0, v1.s[1]
        assert!(
            text(0x5fa1_9000).starts_with("fmul "),
            "{}",
            text(0x5fa1_9000)
        );
        assert_eq!(
            lift_scalar_gaps(0x5fa1_9000),
            Some(fp(
                Multiply,
                32,
                vec![read_vector(0, 32), read_vector_lane(1, 1, 32)],
                Some((0, 0)),
            ))
        );
        // fmla d2, d1, v3.d[1]
        assert!(
            text(0x5fc3_1822).starts_with("fmla "),
            "{}",
            text(0x5fc3_1822)
        );
        assert_eq!(
            lift_scalar_gaps(0x5fc3_1822),
            Some(fp(
                FusedMultiplyAdd,
                64,
                vec![
                    read_vector(1, 64),
                    read_vector_lane(3, 1, 64),
                    read_vector(2, 64),
                ],
                Some((2, 2)),
            ))
        );
        // fmls s4, s5, v6.s[3]
        assert!(
            text(0x5fa6_58a4).starts_with("fmls "),
            "{}",
            text(0x5fa6_58a4)
        );
        assert_eq!(
            lift_scalar_gaps(0x5fa6_58a4),
            Some(fp(
                FusedMultiplySubtract,
                32,
                vec![
                    read_vector(5, 32),
                    read_vector_lane(6, 3, 32),
                    read_vector(4, 32),
                ],
                Some((4, 4)),
            ))
        );
        // fabd s0, s0, s1; faddp d3, v3.2d; fccmp s5, s2, #0x4, mi
        assert!(
            text(0x7ea1_d400).starts_with("fabd "),
            "{}",
            text(0x7ea1_d400)
        );
        assert_eq!(
            lift_scalar_gaps(0x7ea1_d400),
            Some(fp(
                AbsoluteDifference,
                32,
                vec![read_vector(0, 32), read_vector(1, 32)],
                Some((0, 0)),
            ))
        );
        assert!(
            text(0x7e70_d863).starts_with("faddp "),
            "{}",
            text(0x7e70_d863)
        );
        assert_eq!(
            lift_scalar_gaps(0x7e70_d863),
            Some(fp(
                Add,
                64,
                vec![read_vector_lane(3, 0, 64), read_vector_lane(3, 1, 64)],
                Some((3, 3)),
            ))
        );
        assert!(
            text(0x1e22_44a4).starts_with("fccmp "),
            "{}",
            text(0x1e22_44a4)
        );
        assert_eq!(
            lift_scalar_gaps(0x1e22_44a4),
            Some(fp(
                ConditionalCompare {
                    code: 4,
                    fallback: 4,
                    signaling: false,
                },
                32,
                vec![read_vector(5, 32), read_vector(2, 32)],
                None,
            ))
        );
        // fccmpe d1, d2, #0x1, eq
        assert!(
            text(0x1e62_0431).starts_with("fccmpe "),
            "{}",
            text(0x1e62_0431)
        );
        assert_eq!(
            lift_scalar_gaps(0x1e62_0431),
            Some(fp(
                ConditionalCompare {
                    code: 0,
                    fallback: 1,
                    signaling: true,
                },
                64,
                vec![read_vector(1, 64), read_vector(2, 64)],
                None,
            ))
        );
        // scvtf s0, s0; ucvtf d1, d2; fcvtzs s1, s0; fcvtzu d0, d1, #8
        for (word, mnemonic, op, fbits, frac, has_merge) in [
            (0x5e21_d800_u32, "scvtf ", FromSigned, 32_u16, 0_u8, true),
            (0x7e61_d841, "ucvtf ", FromUnsigned, 64, 0, true),
            (
                0x5ea1_b801,
                "fcvtzs ",
                ToSigned { round: TowardZero },
                32,
                0,
                false,
            ),
            (
                0x7f48_fc20,
                "fcvtzu ",
                ToUnsigned { round: TowardZero },
                64,
                56,
                false,
            ),
        ] {
            assert!(
                text(word).starts_with(mnemonic),
                "{word:#x} -> {}",
                text(word)
            );
            let rd = word & 31;
            let rn = (word >> 5) & 31;
            assert_eq!(
                lift_scalar_gaps(word),
                Some((
                    LiftStatus::Exact,
                    vec![Effect::Aarch64FloatFixed {
                        op,
                        source: Box::new(read_vector(rn, fbits as u8)),
                        destination: Some(vector(rd, VECTOR_BITS)),
                        merge_from: has_merge.then(|| vector(rd, VECTOR_BITS)),
                        floating_bits: fbits,
                        integer_bits: fbits,
                        fractional_bits: frac,
                    }],
                )),
                "{word:#x}"
            );
        }
        // Reserved double-precision by-element with L=1, reserved ftype=10 fccmp, and scalar fmulx reject.
        for bad in [0x5fe0_9000_u32, 0x1ea2_44a0, 0x7fa1_9000, 0x5f04_e400] {
            assert_eq!(lift_scalar_gaps(bad), None, "{bad:#x}");
        }
        // Scalar FP16 fccmp h5, h2, #0x0, mi now lifts.
        assert!(
            text(0x1ee2_44a0).starts_with("fccmp "),
            "{}",
            text(0x1ee2_44a0)
        );
        assert_eq!(
            lift_scalar_gaps(0x1ee2_44a0),
            Some(fp(
                ConditionalCompare {
                    code: 4,
                    fallback: 0,
                    signaling: false,
                },
                16,
                vec![read_vector(5, 16), read_vector(2, 16)],
                None,
            ))
        );
        // Scalar half-precision FCVT H <-> S/D.
        for (word, src, dst) in [
            (0x1e23_c020_u32, 32_u8, 16_u8), // fcvt h0, s1
            (0x1e63_c043, 64, 16),           // fcvt h3, d2
            (0x1ee2_40a4, 16, 32),           // fcvt s4, h5
            (0x1ee2_c0e6, 16, 64),           // fcvt d6, h7
        ] {
            assert!(
                text(word).starts_with("fcvt "),
                "{word:#x} -> {}",
                text(word)
            );
            let rd = word & 31;
            let rn = (word >> 5) & 31;
            assert_eq!(
                lift_scalar_gaps(word),
                Some(fp(Convert, dst, vec![read_vector(rn, src)], Some((rd, rd)))),
                "{word:#x}"
            );
        }
    }
}
