//! Bit operations on validated A32 and Thumb registers.

use super::{
    ArmMode, BinaryOp, Lifted, Location, Value, binary, conditional_write, constant, read,
    read_location, register,
};

#[derive(Clone, Copy)]
enum Operation {
    CountLeadingZeros,
    ReverseWord,
    ReverseHalfwords,
    ReverseSignedHalfword,
    ReverseBits,
    Extend { src_bits: u16, signed: bool },
}

pub(super) fn lift(mode: ArmMode, bytes: &[u8]) -> Option<Lifted> {
    use Operation::*;
    if let Some(bf) = lift_bitfield(mode, bytes) {
        return Some(bf);
    }
    let (operation, rd, rm, condition) = match (mode, bytes) {
        (ArmMode::Arm, &[a, b, c, d]) => {
            let word = u32::from_le_bytes([a, b, c, d]);
            let operation = match word & 0x0fff_0ff0 {
                0x016f_0f10 => CountLeadingZeros,
                0x06bf_0f30 => ReverseWord,
                0x06bf_0fb0 => ReverseHalfwords,
                0x06ff_0fb0 => ReverseSignedHalfword,
                0x06ff_0f30 => ReverseBits,
                0x06af_0070 => Extend {
                    src_bits: 8,
                    signed: true,
                },
                0x06bf_0070 => Extend {
                    src_bits: 16,
                    signed: true,
                },
                0x06ef_0070 => Extend {
                    src_bits: 8,
                    signed: false,
                },
                0x06ff_0070 => Extend {
                    src_bits: 16,
                    signed: false,
                },
                _ => return None,
            };
            (
                operation,
                (word >> 12) & 0xf,
                word & 0xf,
                (word >> 28) as u8,
            )
        }
        (ArmMode::Thumb, &[a, b]) => {
            let word = u32::from(u16::from_le_bytes([a, b]));
            let operation = match word & 0xffc0 {
                0xba00 => ReverseWord,
                0xba40 => ReverseHalfwords,
                0xbac0 => ReverseSignedHalfword,
                0xb200 => Extend {
                    src_bits: 16,
                    signed: true,
                },
                0xb240 => Extend {
                    src_bits: 8,
                    signed: true,
                },
                0xb280 => Extend {
                    src_bits: 16,
                    signed: false,
                },
                0xb2c0 => Extend {
                    src_bits: 8,
                    signed: false,
                },
                _ => return None,
            };
            (operation, word & 7, (word >> 3) & 7, 14)
        }
        (ArmMode::Thumb, &[a, b, c, d]) => {
            let first = u32::from(u16::from_le_bytes([a, b]));
            let second = u32::from(u16::from_le_bytes([c, d]));
            let rm = first & 0xf;
            let rm2 = second & 0xf;
            let operation = match (first & 0xfff0, second & 0xf0f0) {
                (0xfab0, 0xf080) if rm == rm2 => CountLeadingZeros,
                (0xfa90, 0xf080) if rm == rm2 => ReverseWord,
                (0xfa90, 0xf090) if rm == rm2 => ReverseHalfwords,
                (0xfa90, 0xf0a0) if rm == rm2 => ReverseBits,
                (0xfa90, 0xf0b0) if rm == rm2 => ReverseSignedHalfword,
                (0xfa0f, 0xf080) => Extend {
                    src_bits: 16,
                    signed: true,
                },
                (0xfa1f, 0xf080) => Extend {
                    src_bits: 16,
                    signed: false,
                },
                (0xfa4f, 0xf080) => Extend {
                    src_bits: 8,
                    signed: true,
                },
                (0xfa5f, 0xf080) => Extend {
                    src_bits: 8,
                    signed: false,
                },
                _ => return None,
            };
            let src_r = if matches!(operation, Extend { .. }) {
                rm2
            } else {
                rm
            };
            (operation, (second >> 8) & 0xf, src_r, 14)
        }
        _ => return None,
    };
    if condition > 14 || matches!(rd, 13 | 15) || matches!(rm, 13 | 15) {
        return None;
    }
    let value = match operation {
        CountLeadingZeros => Value::CountLeadingZeros {
            value: Box::new(read(rm)),
            bits: 32,
        },
        ReverseWord | ReverseHalfwords => Value::ByteSwap {
            value: Box::new(read(rm)),
            bits: 32,
            lane_bits: if matches!(operation, ReverseWord) {
                32
            } else {
                16
            },
        },
        ReverseSignedHalfword => {
            let mut slice = register(rm);
            slice.bits = 16;
            Value::Extend {
                value: Box::new(Value::ByteSwap {
                    value: Box::new(read_location(Location::Register { slice })),
                    bits: 16,
                    lane_bits: 16,
                }),
                bits: 32,
                signed: true,
            }
        }
        ReverseBits => {
            // Exact 32-bit bit-reversal via standard 5-stage parallel bit-swap network.
            let mut v = Value::ByteSwap {
                value: Box::new(read(rm)),
                bits: 32,
                lane_bits: 32,
            };
            for (mask, shift) in [(0x0f0f_0f0fu32, 4u32), (0x3333_3333, 2), (0x5555_5555, 1)] {
                let lo = binary(
                    BinaryOp::ShiftLeft,
                    binary(BinaryOp::And, v.clone(), constant(mask), 32),
                    constant(shift),
                    32,
                );
                let hi = binary(
                    BinaryOp::ShiftRight,
                    binary(BinaryOp::And, v, constant(!mask), 32),
                    constant(shift),
                    32,
                );
                v = binary(BinaryOp::Or, lo, hi, 32);
            }
            v
        }
        Extend { src_bits, signed } => {
            let mut slice = register(rm);
            slice.bits = src_bits as u8;
            Value::Extend {
                value: Box::new(read_location(Location::Register { slice })),
                bits: 32,
                signed,
            }
        }
    };
    conditional_write(rd, value, condition)
}

fn lift_bitfield(mode: ArmMode, bytes: &[u8]) -> Option<Lifted> {
    match (mode, bytes) {
        (ArmMode::Thumb, &[a, b, c, d]) => {
            let first = u32::from(u16::from_le_bytes([a, b]));
            let second = u32::from(u16::from_le_bytes([c, d]));
            if second & 0x8000 != 0 {
                return None;
            }
            let rn = first & 0xf;
            let rd = (second >> 8) & 0xf;
            let lsb = ((second >> 10) & 0x1c) | ((second >> 6) & 3);
            let width_or_msb = second & 0x1f;
            if matches!(rd, 13 | 15) || rn == 13 {
                return None;
            }
            match first & 0xfff0 {
                0xf3c0 if rn != 15 => {
                    // UBFX rd, rn, #lsb, #widthm1+1
                    let width = (width_or_msb + 1).min(32 - lsb);
                    let mask = if width >= 32 {
                        u32::MAX
                    } else {
                        (1u32 << width) - 1
                    };
                    let shifted = binary(BinaryOp::ShiftRight, read(rn), constant(lsb), 32);
                    conditional_write(rd, binary(BinaryOp::And, shifted, constant(mask), 32), 14)
                }
                0xf340 if rn != 15 => {
                    // SBFX rd, rn, #lsb, #widthm1+1
                    let width = (width_or_msb + 1).min(32 - lsb);
                    let shl = 32 - (lsb + width);
                    let shr = 32 - width;
                    let left = binary(BinaryOp::ShiftLeft, read(rn), constant(shl), 32);
                    conditional_write(
                        rd,
                        binary(BinaryOp::ShiftArithmeticRight, left, constant(shr), 32),
                        14,
                    )
                }
                0xf360 if width_or_msb >= lsb => {
                    // BFI / BFC rd, rn, #lsb, #msb-lsb+1
                    let width = width_or_msb - lsb + 1;
                    let raw_mask = if width >= 32 {
                        u32::MAX
                    } else {
                        (1u32 << width) - 1
                    };
                    let clear_mask = !(raw_mask << lsb);
                    let cleared = binary(BinaryOp::And, read(rd), constant(clear_mask), 32);
                    if rn == 15 {
                        conditional_write(rd, cleared, 14) // BFC
                    } else {
                        let ins = binary(
                            BinaryOp::ShiftLeft,
                            binary(BinaryOp::And, read(rn), constant(raw_mask), 32),
                            constant(lsb),
                            32,
                        );
                        conditional_write(rd, binary(BinaryOp::Or, cleared, ins, 32), 14) // BFI
                    }
                }
                _ => None,
            }
        }
        (ArmMode::Arm, &[a, b, c, d]) => {
            let word = u32::from_le_bytes([a, b, c, d]);
            let cond = (word >> 28) as u8;
            if cond > 14 {
                return None;
            }
            let rd = (word >> 12) & 0xf;
            let rn = word & 0xf;
            let lsb = (word >> 7) & 0x1f;
            let wm = (word >> 16) & 0x1f;
            if matches!(rd, 13 | 15) || rn == 13 {
                return None;
            }
            match word & 0x0fe0_0070 {
                0x07e0_0050 if rn != 15 => {
                    let width = (wm + 1).min(32 - lsb);
                    let mask = if width >= 32 {
                        u32::MAX
                    } else {
                        (1u32 << width) - 1
                    };
                    let shifted = binary(BinaryOp::ShiftRight, read(rn), constant(lsb), 32);
                    conditional_write(rd, binary(BinaryOp::And, shifted, constant(mask), 32), cond)
                }
                0x07a0_0050 if rn != 15 => {
                    let width = (wm + 1).min(32 - lsb);
                    let shl = 32 - (lsb + width);
                    let shr = 32 - width;
                    let left = binary(BinaryOp::ShiftLeft, read(rn), constant(shl), 32);
                    conditional_write(
                        rd,
                        binary(BinaryOp::ShiftArithmeticRight, left, constant(shr), 32),
                        cond,
                    )
                }
                0x07c0_0010 if wm >= lsb => {
                    let width = wm - lsb + 1;
                    let raw_mask = if width >= 32 {
                        u32::MAX
                    } else {
                        (1u32 << width) - 1
                    };
                    let cleared = binary(BinaryOp::And, read(rd), constant(!(raw_mask << lsb)), 32);
                    if rn == 15 {
                        conditional_write(rd, cleared, cond)
                    } else {
                        let ins = binary(
                            BinaryOp::ShiftLeft,
                            binary(BinaryOp::And, read(rn), constant(raw_mask), 32),
                            constant(lsb),
                            32,
                        );
                        conditional_write(rd, binary(BinaryOp::Or, cleared, ins, 32), cond)
                    }
                }
                _ => None,
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{Effect, LiftStatus};

    #[test]
    fn lead_zero_count_reads_one_word() {
        for (mode, bytes) in [
            (ArmMode::Thumb, [0xb2, 0xfa, 0x82, 0xf2]),
            (ArmMode::Arm, [0x12, 0x2f, 0x6f, 0xe1]),
        ] {
            let (status, effects) = lift(mode, &bytes).unwrap();
            assert_eq!(status, LiftStatus::Exact);
            assert!(matches!(effects.as_slice(), [Effect::Write {
                value: Value::CountLeadingZeros { value, bits: 32 }, ..
            }] if **value == read(2)));
        }
        assert!(lift(ArmMode::Thumb, &[0xb2, 0xfa, 0x83, 0xf2]).is_none());
    }

    #[test]
    fn signed_halfword_reverse_extends_after_swapping() {
        let (_, effects) = lift(ArmMode::Thumb, &[0xcc, 0xba]).unwrap();
        assert!(matches!(effects.as_slice(), [Effect::Write {
            value: Value::Extend { value, bits: 32, signed: true }, ..
        }] if matches!(value.as_ref(), Value::ByteSwap { bits: 16, lane_bits: 16, .. })));
    }
}
