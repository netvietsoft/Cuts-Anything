//! Single- and double-precision vector encodings from Arm DDI 0602.
//! https://developer.arm.com/documentation/ddi0602/latest/

use super::{Aarch64VectorFloatOp, Effect, LiftStatus, RegisterSlice};

const VECTOR_BITS: u8 = 128;

pub(super) fn lift(word: u32) -> Option<(LiftStatus, Vec<Effect>)> {
    use Aarch64VectorFloatOp::*;

    let upper = word & (1 << 30) != 0;
    let bits = if upper { VECTOR_BITS } else { 64 };
    let rd = word & 31;
    let rn = (word >> 5) & 31;
    let rm = (word >> 16) & 31;

    // FCVTN and FCVTN2 use Q to select the destination half. The mask fixes
    // sz=1 for f64-to-f32 narrowing. Both forms read the full source vector.
    if word & 0xbfff_fc00 == 0x0e61_6800 {
        return Some(vector_float(
            NarrowConvert { upper },
            bits,
            32,
            vec![vector(rn, VECTOR_BITS)],
            rd,
        ));
    }

    // Three-register encodings vary Q, sz, Rm, Rn, and Rd. Two-register
    // encodings fix bits 20:16 as part of their opcode.
    let op = match word & 0xbfa0_fc00 {
        0x0e20_d400 => Add,
        0x2e20_dc00 => Multiply,
        0x0e20_cc00 => FusedMultiplyAdd,
        _ => match word & 0xbfbf_fc00 {
            0x2ea0_f800 => Negate,
            0x0e21_a800 => ConvertToSignedNearestEven,
            _ => return None,
        },
    };

    let lane_bits = 32 << ((word >> 22) & 1);
    // sz:Q == 10 is undefined in these vector encodings.
    if lane_bits == bits {
        return None;
    }

    let source = vector(rn, bits);
    let operands = match op {
        Add | Multiply => vec![source, vector(rm, bits)],
        FusedMultiplyAdd => vec![vector(rd, bits), source, vector(rm, bits)],
        _ => vec![source],
    };
    Some(vector_float(op, bits, lane_bits, operands, rd))
}

/// The vector floating-point forms first lifted by IR schema 60 (see
/// `aarch64_pe_gaps_ir`), which earlier schemas leave opaque: FSUB, FDIV,
/// FMLS, FMAX and FMIN (three registers), FABS, and SCVTF, UCVTF, FCVTZS and
/// FCVTZU (two registers, integer and floating point of the same lane
/// width), plus FCMEQ, FCMGT and FCMGE against a register or zero, FMAXNM,
/// FMINNM and FABD. Single and double precision only; the half-precision
/// forms and the by-element forms stay unmodeled.
pub(super) fn lift_gaps(word: u32) -> Option<(LiftStatus, Vec<Effect>)> {
    use Aarch64VectorFloatOp::*;

    let bits = if word & (1 << 30) != 0 {
        VECTOR_BITS
    } else {
        64
    };
    let rd = word & 31;
    let rn = (word >> 5) & 31;
    let rm = (word >> 16) & 31;
    // FCVTL and FCVTL2 (f32 to f64): Q selects the source half; the result
    // is always two f64 lanes, read from the whole source register.
    if word & 0xbfff_fc00 == 0x0e61_7800 {
        let op = if word & (1 << 30) != 0 {
            WidenConvertUpper
        } else {
            WidenConvert
        };
        return Some(vector_float(
            op,
            VECTOR_BITS,
            64,
            vec![vector(rn, VECTOR_BITS)],
            rd,
        ));
    }
    // FCVTL and FCVTL2 (f16 to f32).
    if word & 0xbfff_fc00 == 0x0e21_7800 {
        let op = if word & (1 << 30) != 0 {
            WidenConvertUpper
        } else {
            WidenConvert
        };
        return Some(vector_float(
            op,
            VECTOR_BITS,
            32,
            vec![vector(rn, VECTOR_BITS)],
            rd,
        ));
    }
    // FCVTN and FCVTN2 (f32 to f16).
    if word & 0xbfff_fc00 == 0x0e21_6800 {
        let upper = word & (1 << 30) != 0;
        return Some(vector_float(
            NarrowConvert { upper },
            bits,
            16,
            vec![vector(rn, VECTOR_BITS)],
            rd,
        ));
    }
    // AdvSIMD vector fixed-point shift conversions (`SCVTF`, `UCVTF`, `FCVTZS`, `FCVTZU`
    // with `#fbits`, e.g. `fcvtzs v0.4s, v0.4s, #0xe` = `0x4f32fc00`,
    // `fcvtzs v0.2s, v0.2s, #0xe` = `0x0f32fc00`).
    let fixed_kind = word & 0x9f80_fc00;
    if matches!(fixed_kind, 0x0f00_e400 | 0x0f00_fc00) {
        let immh = (word >> 19) & 15;
        let lane_bits = if immh & 0b1100 == 0b0100 {
            32_u8
        } else if immh & 0b1000 != 0 {
            64_u8
        } else {
            return None;
        };
        if lane_bits == bits {
            return None;
        }
        let unsigned = word & (1 << 29) != 0;
        let to_int = fixed_kind == 0x0f00_fc00;
        let op = match (to_int, unsigned) {
            (false, false) => ConvertFromSigned,
            (false, true) => ConvertFromUnsigned,
            (true, false) => ConvertToSignedTowardZero,
            (true, true) => ConvertToUnsignedTowardZero,
        };
        return Some(vector_float(
            op,
            bits,
            lane_bits,
            vec![vector(rn, bits)],
            rd,
        ));
    }
    // Across-lanes FP extrema (`FMAXNMV`, `FMINNMV`, `FMAXV`, `FMINV`): `.4S` and `.4H`/`.8H`.
    if let Some(op) = match word & 0xffff_fc00 {
        0x6e30_c800 => Some(MaxNumberAcross),
        0x6eb0_c800 => Some(MinNumberAcross),
        0x6e30_f800 => Some(MaxAcross),
        0x6eb0_f800 => Some(MinAcross),
        _ => None,
    } {
        return Some(vector_float(
            op,
            VECTOR_BITS,
            32,
            vec![vector(rn, VECTOR_BITS)],
            rd,
        ));
    }
    if let Some(op) = match word & 0xbfff_fc00 {
        0x0e30_c800 => Some(MaxNumberAcross),
        0x0eb0_c800 => Some(MinNumberAcross),
        0x0e30_f800 => Some(MaxAcross),
        0x0eb0_f800 => Some(MinAcross),
        _ => None,
    } {
        return Some(vector_float(op, bits, 16, vec![vector(rn, bits)], rd));
    }
    // FMUL, FMLA and FMLS (vector, by element), single and double
    // precision: the element is H:L of a single, H of a double (L zero),
    // and M:Rm names any of the 32 registers.
    let by_element = match word & 0xbf80_f400 {
        0x0f80_9000 => Some(0),
        0x0f80_1000 => Some(1),
        0x0f80_5000 => Some(2),
        _ => None,
    };
    if let Some(kind) = by_element {
        let double = word & (1 << 22) != 0;
        let (high, low) = ((word >> 11) & 1, (word >> 21) & 1);
        let index = if double {
            if low != 0 {
                return None;
            }
            high
        } else {
            (high << 1) | low
        };
        let lane_bits = if double { 64 } else { 32 };
        // sz:Q == 10 is undefined.
        if lane_bits == bits {
            return None;
        }
        let op = match (kind, index) {
            (0, 0) => MultiplyElement0,
            (0, 1) => MultiplyElement1,
            (0, 2) => MultiplyElement2,
            (0, _) => MultiplyElement3,
            (1, 0) => FusedMultiplyAddElement0,
            (1, 1) => FusedMultiplyAddElement1,
            (1, 2) => FusedMultiplyAddElement2,
            (1, _) => FusedMultiplyAddElement3,
            (_, 0) => FusedMultiplySubtractElement0,
            (_, 1) => FusedMultiplySubtractElement1,
            (_, 2) => FusedMultiplySubtractElement2,
            _ => FusedMultiplySubtractElement3,
        };
        let operands = if kind == 0 {
            vec![vector(rn, bits), vector(rm, VECTOR_BITS)]
        } else {
            vec![vector(rd, bits), vector(rn, bits), vector(rm, VECTOR_BITS)]
        };
        return Some(vector_float(op, bits, lane_bits, operands, rd));
    }
    let op = match word & 0xbfa0_fc00 {
        0x0ea0_d400 => Subtract,
        0x2e20_d400 => PairwiseAdd,
        0x2e20_fc00 => Divide,
        0x0ea0_cc00 => FusedMultiplySubtract,
        0x0e20_f400 | 0x2e20_f400 => Maximum,
        0x0ea0_f400 | 0x2ea0_f400 => Minimum,
        0x0e20_e400 => Equal,
        0x2ea0_e400 => GreaterThan,
        0x2e20_e400 => GreaterEqual,
        0x2e20_ec00 => AbsoluteGreaterEqual,
        0x2ea0_ec00 => AbsoluteGreaterThan,
        0x0e20_c400 | 0x2e20_c400 => MaximumNumber,
        0x0ea0_c400 | 0x2ea0_c400 => MinimumNumber,
        0x2ea0_d400 => AbsoluteDifference,
        0x0e20_fc00 => ReciprocalStep,
        0x0ea0_fc00 => ReciprocalSqrtStep,
        _ => match word & 0xbfbf_fc00 {
            0x0ea0_f800 => Abs,
            0x2ea1_f800 => SquareRoot,
            0x0e21_d800 => ConvertFromSigned,
            0x2e21_d800 => ConvertFromUnsigned,
            0x2e21_a800 => ConvertToUnsignedNearestEven,
            0x0e21_b800 => ConvertToSignedNegative,
            0x2e21_b800 => ConvertToUnsignedNegative,
            0x0e21_c800 => ConvertToSignedNearestAway,
            0x2e21_c800 => ConvertToUnsignedNearestAway,
            0x0ea1_a800 => ConvertToSignedPositive,
            0x2ea1_a800 => ConvertToUnsignedPositive,
            0x0ea1_b800 => ConvertToSignedTowardZero,
            0x2ea1_b800 => ConvertToUnsignedTowardZero,
            0x0ea0_d800 => EqualToZero,
            0x0ea0_c800 => GreaterThanZero,
            0x2ea0_c800 => GreaterEqualZero,
            0x0ea0_e800 => LessThanZero,
            0x2ea0_d800 => LessEqualZero,
            0x0e21_8800 => RoundNearestEven,
            0x0e21_9800 => RoundNegative,
            0x0ea1_8800 => RoundPositive,
            0x0ea1_9800 => RoundTowardZero,
            0x2e21_8800 => RoundNearestAway,
            0x2e21_9800 => RoundExact,
            0x2ea1_9800 => RoundCurrent,
            0x0ea1_d800 => ReciprocalEstimate,
            0x2ea1_d800 => ReciprocalSqrtEstimate,
            _ => return lift_fp16_gaps(word),
        },
    };
    let lane_bits = 32 << ((word >> 22) & 1);
    // sz:Q == 10 is undefined in these vector encodings.
    if lane_bits == bits {
        return None;
    }
    let source = vector(rn, bits);
    let operands = match op {
        Subtract | PairwiseAdd | Divide | Maximum | Minimum | Equal | GreaterThan
        | GreaterEqual | AbsoluteGreaterEqual | AbsoluteGreaterThan | MaximumNumber
        | MinimumNumber | AbsoluteDifference | ReciprocalStep | ReciprocalSqrtStep => {
            vec![source, vector(rm, bits)]
        }
        FusedMultiplySubtract => vec![vector(rd, bits), source, vector(rm, bits)],
        _ => vec![source],
    };
    Some(vector_float(op, bits, lane_bits, operands, rd))
}

fn lift_fp16_gaps(word: u32) -> Option<(LiftStatus, Vec<Effect>)> {
    use Aarch64VectorFloatOp::*;

    let bits = if word & (1 << 30) != 0 {
        VECTOR_BITS
    } else {
        64
    };
    let rd = word & 31;
    let rn = (word >> 5) & 31;
    let rm = (word >> 16) & 31;

    // FP16 by-element FMUL, FMLA, FMLS: H:L:M index into V0..V15.
    let by_element = match word & 0xbfc0_f400 {
        0x0f00_9000 => Some(0),
        0x0f00_1000 => Some(1),
        0x0f00_5000 => Some(2),
        _ => None,
    };
    if let Some(kind) = by_element {
        let rm_fp16 = rm & 15;
        let index = (((word >> 11) & 1) << 2) | (((word >> 21) & 1) << 1) | ((word >> 20) & 1);
        let op = match (kind, index) {
            (0, 0) => MultiplyElement0,
            (0, 1) => MultiplyElement1,
            (0, 2) => MultiplyElement2,
            (0, 3) => MultiplyElement3,
            (0, 4) => MultiplyElement4,
            (0, 5) => MultiplyElement5,
            (0, 6) => MultiplyElement6,
            (0, _) => MultiplyElement7,
            (1, 0) => FusedMultiplyAddElement0,
            (1, 1) => FusedMultiplyAddElement1,
            (1, 2) => FusedMultiplyAddElement2,
            (1, 3) => FusedMultiplyAddElement3,
            (1, 4) => FusedMultiplyAddElement4,
            (1, 5) => FusedMultiplyAddElement5,
            (1, 6) => FusedMultiplyAddElement6,
            (1, _) => FusedMultiplyAddElement7,
            (_, 0) => FusedMultiplySubtractElement0,
            (_, 1) => FusedMultiplySubtractElement1,
            (_, 2) => FusedMultiplySubtractElement2,
            (_, 3) => FusedMultiplySubtractElement3,
            (_, 4) => FusedMultiplySubtractElement4,
            (_, 5) => FusedMultiplySubtractElement5,
            (_, 6) => FusedMultiplySubtractElement6,
            _ => FusedMultiplySubtractElement7,
        };
        let operands = if kind == 0 {
            vec![vector(rn, bits), vector(rm_fp16, VECTOR_BITS)]
        } else {
            vec![
                vector(rd, bits),
                vector(rn, bits),
                vector(rm_fp16, VECTOR_BITS),
            ]
        };
        return Some(vector_float(op, bits, 16, operands, rd));
    }

    let op = match word & 0xbfe0_fc00 {
        0x0e40_1400 => Add,
        0x0ec0_1400 => Subtract,
        0x2e40_1c00 => Multiply,
        0x2e40_3c00 => Divide,
        0x0e40_0c00 => FusedMultiplyAdd,
        0x0ec0_0c00 => FusedMultiplySubtract,
        0x2e40_1400 => PairwiseAdd,
        0x0e40_3400 => Maximum,
        0x0ec0_3400 => Minimum,
        0x0e40_0400 => MaximumNumber,
        0x0ec0_0400 => MinimumNumber,
        0x0e40_2400 => Equal,
        0x2e40_2400 => GreaterEqual,
        0x2ec0_2400 => GreaterThan,
        0x2e40_2c00 => AbsoluteGreaterEqual,
        0x2ec0_2c00 => AbsoluteGreaterThan,
        0x2ec0_1400 => AbsoluteDifference,
        0x0e40_3c00 => ReciprocalStep,
        0x0ec0_3c00 => ReciprocalSqrtStep,
        _ => match word & 0xbfff_fc00 {
            0x0ef8_f800 => Abs,
            0x2ef8_f800 => Negate,
            0x2ef9_f800 => SquareRoot,
            0x0e79_d800 => ConvertFromSigned,
            0x2e79_d800 => ConvertFromUnsigned,
            0x0e79_a800 => ConvertToSignedNearestEven,
            0x2e79_a800 => ConvertToUnsignedNearestEven,
            0x0e79_b800 => ConvertToSignedNegative,
            0x2e79_b800 => ConvertToUnsignedNegative,
            0x0e79_c800 => ConvertToSignedNearestAway,
            0x2e79_c800 => ConvertToUnsignedNearestAway,
            0x0ef9_a800 => ConvertToSignedPositive,
            0x2ef9_a800 => ConvertToUnsignedPositive,
            0x0ef9_b800 => ConvertToSignedTowardZero,
            0x2ef9_b800 => ConvertToUnsignedTowardZero,
            0x0ef8_d800 => EqualToZero,
            0x0ef8_c800 => GreaterThanZero,
            0x2ef8_c800 => GreaterEqualZero,
            0x0ef8_e800 => LessThanZero,
            0x2ef8_d800 => LessEqualZero,
            0x0e79_8800 => RoundNearestEven,
            0x0e79_9800 => RoundNegative,
            0x0ef9_8800 => RoundPositive,
            0x0ef9_9800 => RoundTowardZero,
            0x2e79_8800 => RoundNearestAway,
            0x2e79_9800 => RoundExact,
            0x2ef9_9800 => RoundCurrent,
            0x0ef9_d800 => ReciprocalEstimate,
            0x2ef9_d800 => ReciprocalSqrtEstimate,
            _ => return None,
        },
    };
    let source = vector(rn, bits);
    let operands = match op {
        Add | Subtract | Multiply | Divide | PairwiseAdd | Maximum | Minimum | MaximumNumber
        | MinimumNumber | Equal | GreaterEqual | GreaterThan | AbsoluteGreaterEqual
        | AbsoluteGreaterThan | AbsoluteDifference | ReciprocalStep | ReciprocalSqrtStep => {
            vec![source, vector(rm, bits)]
        }
        FusedMultiplyAdd | FusedMultiplySubtract => {
            vec![vector(rd, bits), source, vector(rm, bits)]
        }
        _ => vec![source],
    };
    Some(vector_float(op, bits, 16, operands, rd))
}

fn vector_float(
    op: Aarch64VectorFloatOp,
    bits: u8,
    lane_bits: u8,
    operands: Vec<RegisterSlice>,
    rd: u32,
) -> (LiftStatus, Vec<Effect>) {
    (
        LiftStatus::Exact,
        vec![Effect::Aarch64VectorFloat {
            op,
            bits: bits.into(),
            lane_bits: lane_bits.into(),
            operands,
            destination: vector(rd, VECTOR_BITS),
        }],
    )
}

fn vector(register: u32, bits: u8) -> RegisterSlice {
    RegisterSlice {
        root: format!("v{register}").into(),
        low_bit: 0,
        bits,
    }
}

#[cfg(test)]
mod tests {
    use super::Aarch64VectorFloatOp::*;
    use super::*;

    #[test]
    fn same_width_operations_lift_each_arrangement_and_read_old_accumulator() {
        // LLVM MC encodings, including registers that alias their destination.
        for (word, op, bits, lane_bits, rd, sources) in [
            (0x0e3d_d7df, Add, 64, 32, 31, &[30, 29][..]),
            (0x4e22_d402, Add, 128, 32, 2, &[0, 2][..]),
            (0x4e62_d402, Add, 128, 64, 2, &[0, 2][..]),
            (0x2e3f_dfbe, Multiply, 64, 32, 30, &[29, 31][..]),
            (0x6e25_dc20, Multiply, 128, 32, 0, &[1, 5][..]),
            (0x6e66_dc00, Multiply, 128, 64, 0, &[0, 6][..]),
            (0x0e3e_cffd, FusedMultiplyAdd, 64, 32, 29, &[29, 31, 30][..]),
            (0x4e22_cc05, FusedMultiplyAdd, 128, 32, 5, &[5, 0, 2][..]),
            (0x4e63_cc06, FusedMultiplyAdd, 128, 64, 6, &[6, 0, 3][..]),
            (0x2ea0_f800, Negate, 64, 32, 0, &[0][..]),
            (0x6ea0_fbdf, Negate, 128, 32, 31, &[30][..]),
            (0x6ee0_f863, Negate, 128, 64, 3, &[3][..]),
            (
                0x0e21_abfe,
                ConvertToSignedNearestEven,
                64,
                32,
                30,
                &[31][..],
            ),
            (
                0x4e21_abfe,
                ConvertToSignedNearestEven,
                128,
                32,
                30,
                &[31][..],
            ),
            (
                0x4e61_a883,
                ConvertToSignedNearestEven,
                128,
                64,
                3,
                &[4][..],
            ),
        ] {
            assert_effect(
                word,
                op,
                bits,
                lane_bits,
                rd,
                sources
                    .iter()
                    .map(|&register| vector(register, bits))
                    .collect(),
            );
        }
    }

    #[test]
    fn narrowing_reads_full_width_and_distinguishes_destination_halves() {
        // Both forms work with Vd == Vn.
        assert_effect(
            0x0e61_6800,
            NarrowConvert { upper: false },
            64,
            32,
            0,
            vec![vector(0, 128)],
        );
        assert_effect(
            0x4e61_6bff,
            NarrowConvert { upper: true },
            128,
            32,
            31,
            vec![vector(31, 128)],
        );
    }

    #[test]
    fn schema_60_forms_lift_each_arrangement_and_read_old_accumulator() {
        for (word, op, bits, lane_bits, rd, sources) in [
            (
                0x4ea2_d420_u32,
                Subtract,
                128_u8,
                32_u8,
                0_u32,
                &[1_u32, 2][..],
            ),
            (0x4ee2_d420, Subtract, 128, 64, 0, &[1, 2][..]),
            (0x0ea2_d420, Subtract, 64, 32, 0, &[1, 2][..]),
            (0x6e22_fc20, Divide, 128, 32, 0, &[1, 2][..]),
            (0x6e62_fc20, Divide, 128, 64, 0, &[1, 2][..]),
            (0x4e22_f420, Maximum, 128, 32, 0, &[1, 2][..]),
            (0x4ea2_f420, Minimum, 128, 32, 0, &[1, 2][..]),
            // FMLS accumulates: its first operand is the old destination.
            (
                0x4ea2_cc05,
                FusedMultiplySubtract,
                128,
                32,
                5,
                &[5, 0, 2][..],
            ),
            (
                0x4ee3_cc06,
                FusedMultiplySubtract,
                128,
                64,
                6,
                &[6, 0, 3][..],
            ),
            (0x4ea0_f820, Abs, 128, 32, 0, &[1][..]),
            (0x4ee0_fbdf, Abs, 128, 64, 31, &[30][..]),
            (0x4e22_e420, Equal, 128, 32, 0, &[1, 2][..]),
            (0x4e62_e420, Equal, 128, 64, 0, &[1, 2][..]),
            (0x6ea2_e420, GreaterThan, 128, 32, 0, &[1, 2][..]),
            (0x6e22_e420, GreaterEqual, 128, 32, 0, &[1, 2][..]),
            (0x4ea0_d820, EqualToZero, 128, 32, 0, &[1][..]),
            (0x4ea0_c820, GreaterThanZero, 128, 32, 0, &[1][..]),
            (0x6ea0_c820, GreaterEqualZero, 128, 32, 0, &[1][..]),
            (0x4e22_c420, MaximumNumber, 128, 32, 0, &[1, 2][..]),
            (0x4ea2_c420, MinimumNumber, 128, 32, 0, &[1, 2][..]),
            (0x6ea2_d420, AbsoluteDifference, 128, 32, 0, &[1, 2][..]),
            (0x6ea0_d820, LessEqualZero, 128, 32, 0, &[1][..]),
            (0x4ea0_e820, LessThanZero, 128, 32, 0, &[1][..]),
            (0x4e61_9821, RoundNegative, 128, 64, 1, &[1][..]),
            (0x6e21_9820, RoundExact, 128, 32, 0, &[1][..]),
            (0x6ea1_9820, RoundCurrent, 128, 32, 0, &[1][..]),
            (0x4ea1_d885, ReciprocalEstimate, 128, 32, 5, &[4][..]),
            (0x6ea1_d885, ReciprocalSqrtEstimate, 128, 32, 5, &[4][..]),
            (0x4e25_fc86, ReciprocalStep, 128, 32, 6, &[4, 5][..]),
            (0x4ea5_fc86, ReciprocalSqrtStep, 128, 32, 6, &[4, 5][..]),
            // FCVTL and FCVTL2 read the whole source and write f64 lanes.
            (0x0e61_7841, WidenConvert, 128, 64, 1, &[2][..]),
            (0x4e61_7841, WidenConvertUpper, 128, 64, 1, &[2][..]),
            // By element: fmla v31.4s, v28.4s, v19.s[0];
            // fmul v1.4s, v2.4s, v3.s[3]; fmla v0.2d, v1.2d, v2.d[1].
            (
                0x4f93_139f,
                FusedMultiplyAddElement0,
                128,
                32,
                31,
                &[31, 28, 19][..],
            ),
            (0x4fa3_9841, MultiplyElement3, 128, 32, 1, &[2, 3][..]),
            (
                0x4fc2_1820,
                FusedMultiplyAddElement1,
                128,
                64,
                0,
                &[0, 1, 2][..],
            ),
            (0x4e21_d820, ConvertFromSigned, 128, 32, 0, &[1][..]),
            (0x0e21_d820, ConvertFromSigned, 64, 32, 0, &[1][..]),
            (0x6e61_d820, ConvertFromUnsigned, 128, 64, 0, &[1][..]),
            (0x4ea1_b820, ConvertToSignedTowardZero, 128, 32, 0, &[1][..]),
            (
                0x6ee1_b820,
                ConvertToUnsignedTowardZero,
                128,
                64,
                0,
                &[1][..],
            ),
        ] {
            let (status, effects) =
                lift_gaps(word).unwrap_or_else(|| panic!("missing lift for {word:08x}"));
            assert_eq!(status, LiftStatus::Exact, "{word:08x}");
            let [
                Effect::Aarch64VectorFloat {
                    op: actual_op,
                    bits: actual_bits,
                    lane_bits: actual_lane_bits,
                    operands,
                    destination,
                },
            ] = effects.as_slice()
            else {
                panic!("expected one vector floating-point effect for {word:08x}");
            };
            assert_eq!(*actual_op, op, "{word:08x}");
            assert_eq!(operands.len(), op.operand_count(), "{word:08x}");
            assert_eq!(*actual_bits, u16::from(bits), "{word:08x}");
            assert_eq!(*actual_lane_bits, u16::from(lane_bits), "{word:08x}");
            let expected: Vec<_> = sources
                .iter()
                .map(|&register| vector(register, bits))
                .collect();
            assert_eq!(*operands, expected, "{word:08x}");
            assert_eq!(destination.root, format!("v{rd}"), "{word:08x}");
            assert_eq!((destination.low_bit, destination.bits), (0, 128));
            assert_eq!(op.accumulates(), operands.len() == 3, "{word:08x}");
            // FABS is not arithmetic: it neither reads nor writes FPSR.
            assert_eq!(op.updates_fpsr(), op != Abs, "{word:08x}");
        }
    }

    #[test]
    fn a_64_bit_by_element_form_reads_the_whole_element_register() {
        // fmul v4.2s, v4.2s, v0.s[0]: Vn at 64 bits, Vm whole.
        let (_, effects) = lift_gaps(0x0f80_9084).unwrap();
        let [
            Effect::Aarch64VectorFloat {
                op,
                bits,
                lane_bits,
                operands,
                ..
            },
        ] = effects.as_slice()
        else {
            panic!("{effects:?}");
        };
        assert_eq!((*op, *bits, *lane_bits), (MultiplyElement0, 64, 32));
        assert_eq!(*operands, vec![vector(4, 64), vector(0, 128)]);
        assert_eq!(op.element_index(), Some(0));
    }

    #[test]
    fn schema_60_forms_reject_undefined_and_nearby_encodings() {
        for word in [
            0x0ee2_d420, // FSUB with sz:Q = 10.
            0x2e62_fc20, // FDIV with sz:Q = 10.
            0x0ee2_cc05, // FMLS with sz:Q = 10.
            0x0ee0_f820, // FABS with sz:Q = 10.
            0x0e61_d820, // SCVTF with sz:Q = 10.
            0x4e22_d420, // FADD: lifted by `lift`, not by this function.
            0x6e22_dc20, // FMUL.
            0x4e22_cc05, // FMLA.
            0x6e22_f420, // FMAXP (U = 1).
            0x6e22_c420, // FMAXNMP (U = 1).
            0x4e21_a820, // FCVTNS.
            0x5ea1_b820, // FCVTZS scalar.
            0x4fe2_1005, // FMLA by element, double with L set: reserved.
            0x0fc0_9000, // FMUL by element, double with Q = 0: reserved.
            0x0e61_6800, // FCVTN: schema 31.
            0x4ea0_d020, // an FP two-register-miscellaneous word with no meaning.
        ] {
            assert!(lift_gaps(word).is_none(), "{word:08x}");
        }
        // The schema 31 lifter does not take the new forms.
        for word in [0x4ea2_d420_u32, 0x6e22_fc20, 0x4ea0_f820, 0x4e21_d820] {
            assert!(lift(word).is_none(), "{word:08x}");
        }
    }

    #[test]
    fn schema_60_lifts_extended_fp_and_fp16_forms() {
        let text = |word: u32| {
            crate::aarch64::decode(&word.to_le_bytes())
                .unwrap_or_else(|e| panic!("decode {word:08x}: {e:?}"))
                .to_string()
        };
        // FCVTL / FCVTL2 (f16 -> f32) and FCVTN / FCVTN2 (f32 -> f16).
        for (word, mnemonic, op, bits, lane_bits) in [
            (0x0e21_7820_u32, "fcvtl ", WidenConvert, 128_u16, 32_u16),
            (0x4e21_7820, "fcvtl2 ", WidenConvertUpper, 128, 32),
            (
                0x0e21_6820,
                "fcvtn ",
                NarrowConvert { upper: false },
                64,
                16,
            ),
            (
                0x4e21_6820,
                "fcvtn2 ",
                NarrowConvert { upper: true },
                128,
                16,
            ),
        ] {
            assert!(
                text(word).starts_with(mnemonic),
                "{word:#x} -> {}",
                text(word)
            );
            let (_, effects) = lift_gaps(word).unwrap();
            let [
                Effect::Aarch64VectorFloat {
                    op: got_op,
                    bits: got_bits,
                    lane_bits: got_lane,
                    operands,
                    ..
                },
            ] = effects.as_slice()
            else {
                panic!("{effects:?}");
            };
            assert_eq!((*got_op, *got_bits, *got_lane), (op, bits, lane_bits));
            assert_eq!(*operands, vec![vector(1, VECTOR_BITS)]);
        }

        // Across-lanes, 3-same f32/f64, 2-reg f32/f64, and FP16 forms.
        for (word, mnemonic, op, bits, lane_bits, expected_ops) in [
            (
                0x6e30_c820_u32,
                "fmaxnmv ",
                MaxNumberAcross,
                128_u16,
                32_u16,
                vec![vector(1, 128)],
            ),
            (
                0x6eb0_c820,
                "fminnmv ",
                MinNumberAcross,
                128,
                32,
                vec![vector(1, 128)],
            ),
            (
                0x6e30_f820,
                "fmaxv ",
                MaxAcross,
                128,
                32,
                vec![vector(1, 128)],
            ),
            (
                0x6eb0_f820,
                "fminv ",
                MinAcross,
                128,
                32,
                vec![vector(1, 128)],
            ),
            (
                0x0e30_f820,
                "fmaxv ",
                MaxAcross,
                64,
                16,
                vec![vector(1, 64)],
            ),
            (
                0x4eb0_c820,
                "fminnmv ",
                MinNumberAcross,
                128,
                16,
                vec![vector(1, 128)],
            ),
            (
                0x6e22_d420,
                "faddp ",
                PairwiseAdd,
                128,
                32,
                vec![vector(1, 128), vector(2, 128)],
            ),
            (
                0x6ee2_ec20,
                "facgt ",
                AbsoluteGreaterThan,
                128,
                64,
                vec![vector(1, 128), vector(2, 128)],
            ),
            (
                0x6ea1_f820,
                "fsqrt ",
                SquareRoot,
                128,
                32,
                vec![vector(1, 128)],
            ),
            (
                0x4e21_b820,
                "fcvtms ",
                ConvertToSignedNegative,
                128,
                32,
                vec![vector(1, 128)],
            ),
            (
                0x6e21_a820,
                "fcvtnu ",
                ConvertToUnsignedNearestEven,
                128,
                32,
                vec![vector(1, 128)],
            ),
            (
                0x0e5d_17df,
                "fadd ",
                Add,
                64,
                16,
                vec![vector(30, 64), vector(29, 64)],
            ),
            (
                0x0ec2_1420,
                "fsub ",
                Subtract,
                64,
                16,
                vec![vector(1, 64), vector(2, 64)],
            ),
            (
                0x6e42_1c20,
                "fmul ",
                Multiply,
                128,
                16,
                vec![vector(1, 128), vector(2, 128)],
            ),
            (
                0x4e42_0c20,
                "fmla ",
                FusedMultiplyAdd,
                128,
                16,
                vec![vector(0, 128), vector(1, 128), vector(2, 128)],
            ),
            (0x2ef8_fbdf, "fneg ", Negate, 64, 16, vec![vector(30, 64)]),
            (
                0x0e79_abfe,
                "fcvtns ",
                ConvertToSignedNearestEven,
                64,
                16,
                vec![vector(31, 64)],
            ),
            (
                0x4f22_9820,
                "fmul ",
                MultiplyElement6,
                128,
                16,
                vec![vector(1, 128), vector(2, 128)],
            ),
            (
                0x0f35_1841,
                "fmla ",
                FusedMultiplyAddElement7,
                64,
                16,
                vec![vector(1, 64), vector(2, 64), vector(5, 128)],
            ),
            (
                0x4f0f_5020,
                "fmls ",
                FusedMultiplySubtractElement0,
                128,
                16,
                vec![vector(0, 128), vector(1, 128), vector(15, 128)],
            ),
        ] {
            assert!(
                text(word).starts_with(mnemonic),
                "{word:#x} -> {}",
                text(word)
            );
            let (status, effects) =
                lift_gaps(word).unwrap_or_else(|| panic!("missing lift for {word:08x}"));
            assert_eq!(status, LiftStatus::Exact, "{word:08x}");
            let [
                Effect::Aarch64VectorFloat {
                    op: got_op,
                    bits: got_bits,
                    lane_bits: got_lane,
                    operands,
                    ..
                },
            ] = effects.as_slice()
            else {
                panic!("{effects:?}");
            };
            assert_eq!(
                (*got_op, *got_bits, *got_lane),
                (op, bits, lane_bits),
                "{word:08x}"
            );
            assert_eq!(operands, &expected_ops, "{word:08x}");
            assert_eq!(operands.len(), op.operand_count(), "{word:08x}");
        }
    }

    #[test]
    fn rejects_undefined_arrangements_and_nearby_encodings() {
        for word in [
            0x0e62_d402, // FADD with sz:Q = 10.
            0x2e66_dc00, // FMUL with sz:Q = 10.
            0x0e63_cc06, // FMLA with sz:Q = 10.
            0x2ee0_f863, // FNEG with sz:Q = 10.
            0x0e61_a883, // FCVTNS with sz:Q = 10.
            0x0e21_681f, // FCVTN f32 to f16.
            0x4e21_681f, // FCVTN2 f32 to f16.
            0x5e61_a8c5, // FCVTNS scalar.
            0x6e21_abfe, // FCVTNU.
            0x4e21_cbfe, // FCVTAS.
            0x4efe_cffd, // FMLS.
            0x4e7f_dfbe, // FMULX.
            0x4efd_d7df, // FSUB.
            0x6e7d_d7df, // FADDP.
            0x4ee0_fbdf, // FABS.
            0x4f82_1005, // FMLA by element.
            0x4f85_9020, // FMUL by element.
            0x0e5d_17df, // FADD FP16.
            0x2e5f_1fbe, // FMUL FP16.
            0x0e5e_0ffd, // FMLA FP16.
            0x2ef8_fbdf, // FNEG FP16.
            0x0e79_abfe, // FCVTNS FP16.
        ] {
            assert!(lift(word).is_none(), "{word:08x}");
        }
    }

    fn assert_effect(
        word: u32,
        op: Aarch64VectorFloatOp,
        bits: u8,
        lane_bits: u8,
        rd: u32,
        operands: Vec<RegisterSlice>,
    ) {
        let (status, effects) = lift(word).unwrap_or_else(|| panic!("missing lift for {word:08x}"));
        assert_eq!(status, LiftStatus::Exact);
        let [
            Effect::Aarch64VectorFloat {
                op: actual_op,
                bits: actual_bits,
                lane_bits: actual_lane_bits,
                operands: actual_operands,
                destination,
            },
        ] = effects.as_slice()
        else {
            panic!("expected exactly one vector floating-point effect for {word:08x}");
        };
        assert_eq!(*actual_op, op, "{word:08x}");
        assert_eq!(*actual_bits, u16::from(bits), "{word:08x}");
        assert_eq!(*actual_lane_bits, u16::from(lane_bits), "{word:08x}");
        assert_eq!(actual_operands, &operands, "{word:08x}");
        assert_eq!(destination.root, format!("v{rd}"), "{word:08x}");
        assert_eq!((destination.low_bit, destination.bits), (0, 128));
    }
}
