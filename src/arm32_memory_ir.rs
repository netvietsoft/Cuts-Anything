//! Successful scalar transfers for verified A32 and Thumb encodings.

use super::{
    ArmMode, Effect, EffectiveAddress, EffectiveAddressParts, LiftStatus, Lifted, Location, Value,
    read_location, register,
};

pub(super) fn lift(mode: ArmMode, bytes: &[u8], pc: u64) -> Option<Lifted> {
    match (mode, bytes) {
        (ArmMode::Arm, &[b0, b1, b2, b3]) => {
            let word = u32::from_le_bytes([b0, b1, b2, b3]);
            if word & 0xff7f_0000 == 0xe51f_0000 {
                let rt = (word >> 12) & 0xf;
                let displacement = literal_displacement(word & 0xfff, word & 0x0080_0000 != 0);
                return load_literal(rt, pc, 8, displacement);
            }
            lift_a32_extra(word)
        }
        (ArmMode::Thumb, &[lo, hi]) => lift_t16(u32::from(u16::from_le_bytes([lo, hi])), pc),
        (ArmMode::Thumb, &[b0, b1, b2, b3]) => {
            let first = u32::from(u16::from_le_bytes([b0, b1]));
            let second = u32::from(u16::from_le_bytes([b2, b3]));
            lift_t32(first, second, pc)
        }
        _ => None,
    }
}

fn lift_t16(word: u32, pc: u64) -> Option<Lifted> {
    let rn = (word >> 3) & 7;
    let rt = word & 7;
    match word {
        0x4800..=0x4fff => load_literal((word >> 8) & 7, pc, 4, ((word & 0xff) * 4) as i32),
        0x5000..=0x5fff => {
            let rm = (word >> 6) & 7;
            let (load, bits, signed) = match (word >> 9) & 7 {
                0 => (false, 32, false),
                1 => (false, 16, false),
                2 => (false, 8, false),
                3 => (true, 8, true),
                4 => (true, 32, false),
                5 => (true, 16, false),
                6 => (true, 8, false),
                7 => (true, 16, true),
                _ => unreachable!(),
            };
            transfer(load, rt, bits, signed, address(Some(rn), Some(rm), 0, None))
        }
        0x7000..=0x8fff => {
            let bits = if word < 0x8000 { 8 } else { 16 };
            let offset = i64::from((word >> 6) & 0x1f) * i64::from(bits / 8);
            transfer(
                word & 0x800 != 0,
                rt,
                bits,
                false,
                address(Some(rn), None, offset, None),
            )
        }
        _ => None,
    }
}

fn lift_t32(first: u32, second: u32, pc: u64) -> Option<Lifted> {
    let rn = first & 0xf;
    let rt = second >> 12;
    let imm12 = second & 0xfff;
    if first & 0xff7f == 0xf85f {
        return load_literal(rt, pc, 4, literal_displacement(imm12, first & 0x80 != 0));
    }
    match first & 0xfff0 {
        0xf8c0 | 0xf8d0 if rn != 15 => transfer(
            first & 0x10 != 0,
            rt,
            32,
            false,
            address(Some(rn), None, i64::from(imm12), None),
        ),
        _ => None,
    }
}

fn lift_a32_extra(word: u32) -> Option<Lifted> {
    if word >> 28 != 0xe {
        return None;
    }
    let rn = (word >> 16) & 0xf;
    let rt = (word >> 12) & 0xf;
    let add = (word & 0x0080_0000) != 0;
    let pre = (word & 0x0100_0000) != 0;
    let writeback = (word & 0x0020_0000) != 0 || !pre;
    if rn == 15 || rt == 15 {
        return None;
    }
    // A32 LDRB / STRB immediate ([rn, #±imm12])
    if (word & 0x0e40_0000) == 0x0440_0000 && pre && (word & 0x0020_0000) == 0 {
        let load = (word & 0x0010_0000) != 0;
        let disp = i64::from(literal_displacement(word & 0xfff, add));
        return transfer(load, rt, 8, false, address(Some(rn), None, disp, None));
    }
    // A32 extra load/store immediate: LDRD/STRD, LDRH/STRH, LDRSB/LDRSH
    if (word & 0x0e40_0090) == 0x0040_0090 {
        let imm8 = ((word >> 4) & 0xf0) | (word & 0xf);
        let disp = i64::from(literal_displacement(imm8, add));
        let access_disp = if pre { disp } else { 0 };
        let sh = (word >> 5) & 3;
        let l = (word & 0x0010_0000) != 0;
        let eff_addr = address(Some(rn), None, access_disp, None);
        let mut effects = match (l, sh) {
            (false, 3) if rt % 2 == 0 && rt + 1 < 15 => {
                // STRD (L=0, S=1, H=1)
                vec![Effect::StorePair {
                    address: eff_addr,
                    element_bits: 32,
                    first: super::read(rt),
                    second: Box::new(super::read(rt + 1)),
                }]
            }
            (false, 2) if rt % 2 == 0 && rt + 1 < 15 => {
                // LDRD (L=0, S=1, H=0)
                let mut a2 = eff_addr.clone();
                a2.displacement += 4;
                vec![
                    Effect::Write {
                        destination: Location::Register {
                            slice: register(rt),
                        },
                        value: read_location(Location::Memory {
                            address: eff_addr,
                            bits: 32,
                        }),
                        zero_extend_upper: false,
                    },
                    Effect::Write {
                        destination: Location::Register {
                            slice: register(rt + 1),
                        },
                        value: read_location(Location::Memory {
                            address: a2,
                            bits: 32,
                        }),
                        zero_extend_upper: false,
                    },
                ]
            }
            (load, 1) => transfer(load, rt, 16, false, eff_addr)?.1,
            (true, 2) => transfer(true, rt, 8, true, eff_addr)?.1,
            (true, 3) => transfer(true, rt, 16, true, eff_addr)?.1,
            _ => return None,
        };
        if writeback && rn != rt {
            let op = if disp < 0 {
                super::BinaryOp::Subtract
            } else {
                super::BinaryOp::Add
            };
            effects.push(Effect::Write {
                destination: Location::Register {
                    slice: register(rn),
                },
                value: super::binary(op, super::read(rn), super::constant(imm8), 32),
                zero_extend_upper: false,
            });
        }
        return Some((LiftStatus::Exact, effects));
    }
    None
}

fn literal_displacement(imm12: u32, add: bool) -> i32 {
    if add { imm12 as i32 } else { -(imm12 as i32) }
}

fn load_literal(rt: u32, pc: u64, bias: u32, displacement: i32) -> Option<Lifted> {
    let base = (pc as u32).wrapping_add(bias) & !3;
    let target = u64::from(base.wrapping_add_signed(displacement));
    transfer(true, rt, 32, false, address(None, None, 0, Some(target)))
}

pub(super) fn address(
    base: Option<u32>,
    index: Option<u32>,
    displacement: i64,
    absolute: Option<u64>,
) -> EffectiveAddress {
    EffectiveAddress::from(EffectiveAddressParts {
        segment: None,
        linear_bits: None,
        base: base.map(register),
        index: index.map(register),
        index_signed: false,
        scale: 1,
        displacement,
        address_bits: 32,
        absolute,
    })
}

pub(super) fn transfer(
    load: bool,
    rt: u32,
    bits: u16,
    signed: bool,
    address: EffectiveAddress,
) -> Option<Lifted> {
    if rt == 15 {
        return None;
    }
    let memory = Location::Memory { address, bits };
    let mut slice = register(rt);
    let (destination, value) = if load {
        let mut value = read_location(memory);
        if bits < 32 {
            value = Value::Extend {
                value: Box::new(value),
                bits: 32,
                signed,
            };
        }
        (Location::Register { slice }, value)
    } else {
        slice.bits = bits as u8;
        (memory, read_location(Location::Register { slice }))
    };
    Some((
        LiftStatus::Exact,
        vec![Effect::Write {
            destination,
            value,
            zero_extend_upper: false,
        }],
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thumb_subword_loads_and_stores_keep_access_width() {
        // LDRSB r4, [r0, r1] and STRB r2, [r0, r1].
        let (_, effects) = lift(ArmMode::Thumb, &[0x44, 0x56], 0x20108).unwrap();
        assert!(matches!(effects.as_slice(), [Effect::Write {
            destination: Location::Register { slice },
            value: Value::Extend { value, signed: true, bits: 32 },
            ..
        }] if *slice == register(4) && matches!(value.as_ref(), Value::Read { location }
            if matches!(location.as_ref(), Location::Memory { address, bits: 8 }
                if address.base == Some(register(0)) && address.index == Some(register(1))))));
        let (_, effects) = lift(ArmMode::Thumb, &[0x42, 0x54], 0x20126).unwrap();
        assert!(matches!(effects.as_slice(), [Effect::Write {
            destination: Location::Memory { bits: 8, .. },
            value: Value::Read { location }, ..
        }] if matches!(location.as_ref(), Location::Register { slice }
            if slice.root == "arm_r2" && slice.low_bit == 0 && slice.bits == 8)));
    }

    #[test]
    fn thumb_literal_aligns_pc_and_wraps_the_32_bit_address() {
        let (_, effects) = lift(ArmMode::Thumb, &[0xdf, 0xf8, 0x10, 0x30], 0x20156).unwrap();
        assert!(matches!(effects.as_slice(), [Effect::Write {
            value: Value::Read { location }, ..
        }] if matches!(location.as_ref(), Location::Memory { address, bits: 32 }
            if address.absolute == Some(0x20168))));
        let (_, effects) = lift(ArmMode::Thumb, &[0x5f, 0xf8, 0x08, 0x20], 0xffff_fffc).unwrap();
        assert!(matches!(effects.as_slice(), [Effect::Write {
            value: Value::Read { location }, ..
        }] if matches!(location.as_ref(), Location::Memory { address, bits: 32 }
            if address.absolute == Some(0xffff_fff8))));
    }
}
