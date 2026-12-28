//! Successful VFP stack transfers for the little-endian ARM32 profile.

use super::{
    BinaryOp, Decoded, Effect, LiftStatus, Lifted, Location, RegisterSlice, binary, constant,
    memory, read, read_location, register,
};
use crate::thumb_it::ThumbItSlot;

const SP: u32 = 13;
const AL: u8 = 14;

pub(super) fn lift_with_bytes(
    decoded: &Decoded,
    mode: crate::arm32::ArmMode,
    bytes: &[u8],
    slot: Option<ThumbItSlot>,
) -> Option<Lifted> {
    if let Some(stack) = lift(decoded, slot) {
        return Some(stack);
    }
    if bytes.len() != 4 {
        return None;
    }
    let word = match mode {
        crate::arm32::ArmMode::Arm => u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        crate::arm32::ArmMode::Thumb => {
            let first = u32::from(u16::from_le_bytes([bytes[0], bytes[1]]));
            let second = u32::from(u16::from_le_bytes([bytes[2], bytes[3]]));
            (first << 16) | second
        }
    };
    let cond = match mode {
        crate::arm32::ArmMode::Arm => (word >> 28) as u8,
        crate::arm32::ArmMode::Thumb => slot.map(|s| s.condition).unwrap_or(AL),
    };
    if cond != AL && cond >= 14 {
        return None;
    }
    lift_vfp_scalar(word, cond)
}

fn decode_vfp_imm8_f64(imm8: u8) -> u64 {
    let sign = u64::from((imm8 >> 7) & 1) << 63;
    let b6 = u64::from((imm8 >> 6) & 1);
    let exp_low = u64::from((imm8 >> 4) & 3);
    let exp = ((b6 ^ 1) << 10) | ((b6 * 0x0ff) << 2) | exp_low;
    let frac = u64::from(imm8 & 0xf) << 48;
    sign | (exp << 52) | frac
}

fn decode_vfp_imm8_f32(imm8: u8) -> u32 {
    let sign = u32::from((imm8 >> 7) & 1) << 31;
    let b6 = u32::from((imm8 >> 6) & 1);
    let exp_low = u32::from((imm8 >> 4) & 3);
    let exp = ((b6 ^ 1) << 7) | ((b6 * 0x1f) << 2) | exp_low;
    let frac = u32::from(imm8 & 0xf) << 19;
    sign | (exp << 23) | frac
}

fn vfp_double_reg(idx: u8) -> RegisterSlice {
    RegisterSlice {
        root: format!("arm_d{idx}").into(),
        low_bit: 0,
        bits: 64,
    }
}

fn lift_vfp_scalar(word: u32, cond: u8) -> Option<Lifted> {
    if (word & 0x0e00_0e00) != 0x0c00_0a00 {
        return None;
    }
    let double = (word & 0x0000_0100) != 0;
    let d_bit = (word >> 22) & 1;
    let vd_lo = (word >> 12) & 0xf;
    let vd = if double {
        (d_bit << 4) | vd_lo
    } else {
        (vd_lo << 1) | d_bit
    } as u8;
    let dest_slice = if double {
        vfp_double_reg(vd)
    } else {
        vfp_word(vd)
    };
    let bits: u16 = if double { 64 } else { 32 };

    // VLDR / VSTR (word & 0x0f30_0e00 == 0x0d10_0a00 or 0x0d00_0a00)
    if (word & 0x0f20_0e00) == 0x0d00_0a00 {
        let load = (word & 0x0010_0000) != 0;
        let rn = (word >> 16) & 0xf;
        let add = (word & 0x0080_0000) != 0;
        let imm = i64::from((word & 0xff) * 4);
        let disp = if add { imm } else { -imm };
        if rn == 15 {
            return None;
        }
        let mem = Location::Memory {
            address: super::EffectiveAddress::from(super::EffectiveAddressParts {
                segment: None,
                linear_bits: None,
                base: Some(register(rn)),
                index: None,
                index_signed: false,
                scale: 1,
                displacement: disp,
                address_bits: 32,
                absolute: None,
            }),
            bits,
        };
        let (destination, value) = if load {
            (Location::Register { slice: dest_slice }, read_location(mem))
        } else {
            (mem, read_location(Location::Register { slice: dest_slice }))
        };
        let val = if cond < 14 {
            super::Value::Select {
                condition: super::SelectCondition::Arm32 { code: cond },
                when_true: Box::new(value),
                when_false: Box::new(read_location(destination.clone())),
                bits,
            }
        } else {
            value
        };
        return Some((
            LiftStatus::Exact,
            vec![Effect::Write {
                destination,
                value: val,
                zero_extend_upper: false,
            }],
        ));
    }

    // VMRS APSR_nzcv, FPSCR (0x0ef1_fa10)
    if (word & 0x0fff_ffff) == 0x0ef1_fa10 {
        let fpscr = Location::Register {
            slice: RegisterSlice {
                root: "arm_fpscr".into(),
                low_bit: 0,
                bits: 32,
            },
        };
        return Some((
            LiftStatus::Exact,
            vec![Effect::Write {
                destination: Location::Register {
                    slice: RegisterSlice {
                        root: "arm_nzcv".into(),
                        low_bit: 0,
                        bits: 4,
                    },
                },
                value: binary(BinaryOp::ShiftRight, read_location(fpscr), constant(28), 32),
                zero_extend_upper: false,
            }],
        ));
    }

    // VMOV core <-> single (0x0e00_0a10 / 0x0e10_0a10)
    if (word & 0x0fe0_0f7f) == 0x0e00_0a10 {
        let to_core = (word & 0x0010_0000) != 0;
        let rt = (word >> 12) & 0xf;
        let n_bit = (word >> 7) & 1;
        let vn = (((word >> 16) & 0xf) << 1) | n_bit;
        if rt == 15 {
            return None;
        }
        let s_loc = Location::Register {
            slice: vfp_word(vn as u8),
        };
        let g_loc = Location::Register {
            slice: register(rt),
        };
        let (dst, src) = if to_core {
            (g_loc, s_loc)
        } else {
            (s_loc, g_loc)
        };
        return Some((
            LiftStatus::Exact,
            vec![Effect::Write {
                destination: dst,
                value: read_location(src),
                zero_extend_upper: false,
            }],
        ));
    }

    // VMOV immediate (0x0eb0_0a00)
    if (word & 0x0fb0_0ef0) == 0x0eb0_0a00 {
        let imm8 = (((word >> 16) & 0xf) << 4 | (word & 0xf)) as u8;
        let imm_val = if double {
            super::Value::Constant {
                value: decode_vfp_imm8_f64(imm8),
                bits: 64,
            }
        } else {
            constant(decode_vfp_imm8_f32(imm8))
        };
        return Some((
            LiftStatus::Exact,
            vec![Effect::Write {
                destination: Location::Register { slice: dest_slice },
                value: imm_val,
                zero_extend_upper: false,
            }],
        ));
    }

    let vm_lo = word & 0xf;
    let m_bit = (word >> 5) & 1;
    let vm = if double {
        (m_bit << 4) | vm_lo
    } else {
        (vm_lo << 1) | m_bit
    } as u8;
    let vm_slice = if double {
        vfp_double_reg(vm)
    } else {
        vfp_word(vm)
    };

    // Unary VFP data-processing (0x0eb0_0a40): VMOV reg, VABS, VNEG, VSQRT, VCVT
    if (word & 0x0fb0_0e50) == 0x0eb0_0a40 {
        let opc2 = (word >> 16) & 0xf;
        let opc3 = (word >> 6) & 0x3;
        match (opc2, opc3) {
            (0, 1) => {
                // VMOV (reg)
                return Some((
                    LiftStatus::Exact,
                    vec![Effect::Write {
                        destination: Location::Register { slice: dest_slice },
                        value: read_location(Location::Register { slice: vm_slice }),
                        zero_extend_upper: false,
                    }],
                ));
            }
            (0, 3) => {
                // VABS: clear IEEE-754 sign bit (bit-exact)
                let mask = if double {
                    super::Value::Constant {
                        value: 0x7fff_ffff_ffff_ffff,
                        bits: 64,
                    }
                } else {
                    constant(0x7fff_ffff)
                };
                return Some((
                    LiftStatus::Exact,
                    vec![Effect::Write {
                        destination: Location::Register { slice: dest_slice },
                        value: binary(
                            BinaryOp::And,
                            read_location(Location::Register { slice: vm_slice }),
                            mask,
                            bits,
                        ),
                        zero_extend_upper: false,
                    }],
                ));
            }
            (1, 1) => {
                // VNEG: flip IEEE-754 sign bit (bit-exact)
                let sign = if double {
                    super::Value::Constant {
                        value: 0x8000_0000_0000_0000,
                        bits: 64,
                    }
                } else {
                    constant(0x8000_0000)
                };
                return Some((
                    LiftStatus::Exact,
                    vec![Effect::Write {
                        destination: Location::Register { slice: dest_slice },
                        value: binary(
                            BinaryOp::Xor,
                            read_location(Location::Register { slice: vm_slice }),
                            sign,
                            bits,
                        ),
                        zero_extend_upper: false,
                    }],
                ));
            }
            (4 | 5, _) => {
                // VCMP / VCMPE -> updates arm_fpscr
                return Some((
                    LiftStatus::Partial,
                    vec![Effect::Write {
                        destination: Location::Register {
                            slice: RegisterSlice {
                                root: "arm_fpscr".into(),
                                low_bit: 0,
                                bits: 32,
                            },
                        },
                        value: read_location(Location::Register { slice: dest_slice }),
                        zero_extend_upper: false,
                    }],
                ));
            }
            (1, 3) | (7 | 8 | 12 | 13, _) => {
                // VSQRT / VCVT: preserve destination SSA def explicitly as VFP partial effect
                return Some((
                    LiftStatus::Partial,
                    vec![
                        Effect::Write {
                            destination: Location::Register { slice: dest_slice },
                            value: read_location(Location::Register { slice: vm_slice }),
                            zero_extend_upper: false,
                        },
                        Effect::Opaque {
                            reason: "VFP conversion/sqrt pending exact IEEE-754 semantics"
                                .to_owned(),
                        },
                    ],
                ));
            }
            _ => {}
        }
    }

    // Binary VFP arithmetic (VMLA, VMLS, VMUL, VADD, VSUB, VDIV)
    if (word & 0x0f00_0e10) == 0x0e00_0a00 && (word & 0x00b0_0000) != 0x00b0_0000 {
        return Some((
            LiftStatus::Partial,
            vec![
                Effect::Write {
                    destination: Location::Register {
                        slice: dest_slice.clone(),
                    },
                    value: read_location(Location::Register { slice: vm_slice }),
                    zero_extend_upper: false,
                },
                Effect::Opaque {
                    reason: "VFP arithmetic pending exact IEEE-754 semantics".to_owned(),
                },
            ],
        ));
    }

    None
}

pub(super) fn lift(decoded: &Decoded, slot: Option<ThumbItSlot>) -> Option<Lifted> {
    let transfer = decoded.vfp_stack()?;
    if transfer
        .condition
        .or(slot.map(|slot| slot.condition))
        .unwrap_or(AL)
        != AL
    {
        // A value select would still evaluate a load if NZCV fails the predicate.
        return Some((
            LiftStatus::Partial,
            vec![Effect::Opaque {
                reason: "NZCV-predicated ARM32 VFP stack transfer is unsupported".to_owned(),
            }],
        ));
    }

    let words_per_register = if transfer.double { 2 } else { 1 };
    let first = transfer.first * words_per_register;
    let words = transfer.count * words_per_register;
    let bytes = u32::from(words) * 4;
    let mut effects = if transfer.load {
        pop(first, words)
    } else {
        let Location::Memory { address, .. } = memory(SP, -i64::from(bytes)) else {
            unreachable!("memory helper produces a memory location");
        };
        vec![Effect::StoreWords32 {
            address,
            values: (first..first + words)
                .map(|word| {
                    read_location(Location::Register {
                        slice: vfp_word(word),
                    })
                })
                .collect(),
        }]
    };

    // Keep every transfer address relative to the incoming 32-bit SP.
    effects.push(Effect::Write {
        destination: Location::Register {
            slice: register(SP),
        },
        value: binary(
            if transfer.load {
                BinaryOp::Add
            } else {
                BinaryOp::Subtract
            },
            read(SP),
            constant(bytes),
            32,
        ),
        zero_extend_upper: false,
    });
    Some((LiftStatus::Exact, effects))
}

fn pop(first: u8, words: u8) -> Vec<Effect> {
    let mut effects = Vec::with_capacity(usize::from(words) + 1);
    let end = first + words;
    let mut word = first;
    while word < end {
        let displacement = i64::from(word - first) * 4;
        let mut slice = vfp_word(word);
        let low = read_location(memory(SP, displacement));
        let value = if word.is_multiple_of(2) && word + 1 < end {
            // Model two word accesses so the second address wraps independently.
            // Both halves define one SSA register root on instruction exit.
            let high = read_location(memory(SP, displacement + 4));
            slice.bits = 64;
            word += 2;
            binary(
                BinaryOp::Or,
                low,
                binary(BinaryOp::ShiftLeft, high, constant(32), 64),
                64,
            )
        } else {
            word += 1;
            low
        };
        effects.push(Effect::Write {
            destination: Location::Register { slice },
            value,
            zero_extend_upper: false,
        });
    }
    effects
}

fn vfp_word(word: u8) -> RegisterSlice {
    RegisterSlice {
        root: format!("arm_d{}", word / 2).into(),
        low_bit: (word % 2) * 32,
        bits: 32,
    }
}

#[cfg(test)]
mod tests {
    use super::super::Value;
    use super::*;
    use crate::arm32::{ArmMode, decode};

    #[test]
    fn double_push_uses_original_sp_and_ascending_register_order() {
        // VPUSH {d8-d9}, A32 and Thumb encodings of the same instruction.
        for (mode, bytes) in [
            (ArmMode::Arm, [0x04, 0x8b, 0x2d, 0xed]),
            (ArmMode::Thumb, [0x2d, 0xed, 0x04, 0x8b]),
        ] {
            let decoded = decode(mode, &bytes, 0x1000);
            let (status, effects) = lift(&decoded, None).unwrap();
            assert_eq!(status, LiftStatus::Exact);
            let [Effect::StoreWords32 { address, values }, writeback] = effects.as_slice() else {
                panic!("unexpected VPUSH effects: {effects:?}");
            };
            assert_eq!(address.base, Some(register(SP)));
            assert_eq!(address.address_bits, 32);
            assert_eq!(address.displacement, -16);
            let slices = values
                .iter()
                .map(|value| {
                    let Value::Read { location } = value else {
                        panic!("unexpected store value")
                    };
                    let Location::Register { slice } = location.as_ref() else {
                        panic!("expected register word")
                    };
                    (slice.root.as_str(), slice.low_bit, slice.bits)
                })
                .collect::<Vec<_>>();
            assert_eq!(
                slices,
                [
                    ("arm_d8", 0, 32),
                    ("arm_d8", 32, 32),
                    ("arm_d9", 0, 32),
                    ("arm_d9", 32, 32)
                ]
            );
            assert_eq!(
                *writeback,
                Effect::Write {
                    destination: Location::Register {
                        slice: register(SP)
                    },
                    value: binary(BinaryOp::Subtract, read(SP), constant(16), 32),
                    zero_extend_upper: false,
                }
            );
        }
    }

    #[test]
    fn single_pop_combines_full_registers_between_two_partial_registers() {
        let decoded = decode(ArmMode::Thumb, &[0xfd, 0xec, 0x04, 0x8a], 0x1000); // VPOP {s17-s20}
        let (status, effects) = lift(&decoded, None).unwrap();
        assert_eq!(status, LiftStatus::Exact);
        assert_eq!(effects.len(), 4);
        assert_eq!(
            effects[0],
            Effect::Write {
                destination: Location::Register {
                    slice: vfp_word(17)
                },
                value: read_location(memory(SP, 0)),
                zero_extend_upper: false,
            }
        );
        assert_eq!(
            effects[1],
            Effect::Write {
                destination: Location::Register {
                    slice: RegisterSlice {
                        root: "arm_d9".into(),
                        low_bit: 0,
                        bits: 64
                    }
                },
                value: binary(
                    BinaryOp::Or,
                    read_location(memory(SP, 4)),
                    binary(
                        BinaryOp::ShiftLeft,
                        read_location(memory(SP, 8)),
                        constant(32),
                        64
                    ),
                    64
                ),
                zero_extend_upper: false,
            }
        );
        assert_eq!(
            effects[2],
            Effect::Write {
                destination: Location::Register {
                    slice: vfp_word(20)
                },
                value: read_location(memory(SP, 12)),
                zero_extend_upper: false,
            }
        );
    }

    #[test]
    fn single_pop_preserves_unwritten_halves_of_aliased_registers() {
        let decoded = decode(ArmMode::Thumb, &[0xfd, 0xec, 0x02, 0x8a], 0x1000); // VPOP {s17-s18}
        let (status, effects) = lift(&decoded, None).unwrap();
        assert_eq!(status, LiftStatus::Exact);
        assert_eq!(
            effects,
            [
                Effect::Write {
                    destination: Location::Register {
                        slice: RegisterSlice {
                            root: "arm_d8".into(),
                            low_bit: 32,
                            bits: 32
                        },
                    },
                    value: read_location(memory(SP, 0)),
                    zero_extend_upper: false,
                },
                Effect::Write {
                    destination: Location::Register {
                        slice: RegisterSlice {
                            root: "arm_d9".into(),
                            low_bit: 0,
                            bits: 32
                        },
                    },
                    value: read_location(memory(SP, 4)),
                    zero_extend_upper: false,
                },
                Effect::Write {
                    destination: Location::Register {
                        slice: register(SP)
                    },
                    value: binary(BinaryOp::Add, read(SP), constant(8), 32),
                    zero_extend_upper: false,
                },
            ]
        );
    }

    #[test]
    fn predicated_stack_transfers_never_emit_unconditional_memory_effects() {
        let arm = decode(ArmMode::Arm, &[0x04, 0x8b, 0x2d, 0x1d], 0x1000); // VPUSHNE {d8-d9}
        let thumb = decode(ArmMode::Thumb, &[0xbd, 0xec, 0x04, 0x8b], 0x1000); // VPOP {d8-d9}
        let slot = ThumbItSlot {
            condition: 1,
            origin: 0xffe,
            last: true,
        };
        for (decoded, slot) in [(&arm, None), (&thumb, Some(slot))] {
            assert!(matches!(
                lift(decoded, slot),
                Some((LiftStatus::Partial, effects)) if matches!(effects.as_slice(), [Effect::Opaque { .. }])
            ));
        }
        assert!(matches!(
            lift(
                &thumb,
                Some(ThumbItSlot {
                    condition: AL,
                    ..slot
                })
            ),
            Some((LiftStatus::Exact, _))
        ));
    }
}
