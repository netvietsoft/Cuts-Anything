//! Xtensa semantics for cuts IR, from the "Xtensa Instruction Set
//! Architecture (ISA) Reference Manual" (core ISA, Code Density, Windowed
//! Registers, MUL16/MUL32, DIV32, MINMAX, SEXT, NSA, conditional moves).
//!
//! Registers: `xt_a0`..`xt_a15` (32 bits) and the shift amount register
//! `xt_sar`. A function's registers are its own window: the windowed ABI's
//! rotation happens at its calls, so `call8` is an `AbiCall` under the
//! call-site convention `xtensa_call8` (the callee's `a2..a7` are this
//! function's `a10..a15`, its result comes back in `a10`, and `a0..a7`
//! survive the call), and `entry a1, n` allocates the frame (`a1 -= n`).
//! The call0 ABI's `call0` is an `AbiCall` under `xtensa_call0` (arguments
//! and result in `a2..`, `a12..a15` and `a1` preserved). Memory is
//! little-endian.
//!
//! Exact: arithmetic, logic, shifts (with SAR), `extui`, loads and stores of
//! every width, `l32r` (a load of the literal's address), compares and
//! branches, conditional moves, `min`/`max`, `sext`, `nsau`, multiplies,
//! `entry`, returns and jumps. Partial on the defined domain: `quou`,
//! `quos`, `remu`, `rems`. Opaque, naming the instruction: floating point,
//! booleans, MAC16, special and user registers, windowed-exception and
//! cache instructions, `s32c1i`, `clamps`, `nsa`, `rotw`, `movsp`.

use crate::analysis::{Block, InstructionRecord};
use crate::ir::{
    BinaryOp, CallConvention, ControlTarget, Effect, EffectiveAddress, EffectiveAddressParts,
    InstructionIr, LiftStatus, Location, MipsPredicate, RegisterSlice, SelectCondition, Value,
    opaque,
};
use crate::xtensa::{Insn, Op};

pub(crate) const SAR: &str = "xt_sar";
pub(crate) const LBEG: &str = "xt_lbeg";
pub(crate) const LEND: &str = "xt_lend";
pub(crate) const LCOUNT: &str = "xt_lcount";
pub(crate) const SCOMPARE1: &str = "xt_scompare1";
pub(crate) const A: [&str; 16] = [
    "xt_a0", "xt_a1", "xt_a2", "xt_a3", "xt_a4", "xt_a5", "xt_a6", "xt_a7", "xt_a8", "xt_a9",
    "xt_a10", "xt_a11", "xt_a12", "xt_a13", "xt_a14", "xt_a15",
];
pub(crate) const F: [&str; 16] = [
    "xt_f0", "xt_f1", "xt_f2", "xt_f3", "xt_f4", "xt_f5", "xt_f6", "xt_f7", "xt_f8", "xt_f9",
    "xt_f10", "xt_f11", "xt_f12", "xt_f13", "xt_f14", "xt_f15",
];
pub(crate) const B_REG: [&str; 16] = [
    "xt_b0", "xt_b1", "xt_b2", "xt_b3", "xt_b4", "xt_b5", "xt_b6", "xt_b7", "xt_b8", "xt_b9",
    "xt_b10", "xt_b11", "xt_b12", "xt_b13", "xt_b14", "xt_b15",
];

fn breg(n: u8) -> Location {
    reg(B_REG[usize::from(n & 15)], 32)
}

fn bv(n: u8) -> Value {
    read_loc(breg(n))
}

fn freg(n: u8) -> Location {
    reg(F[usize::from(n & 15)], 32)
}

fn fv(n: u8) -> Value {
    read_loc(freg(n))
}

/// The function-level convention of an image.
pub(crate) fn convention(architecture: &str) -> CallConvention {
    if architecture == crate::xtensa::CALL0_ARCHITECTURE {
        CallConvention::XtensaCall0
    } else {
        CallConvention::XtensaWindowed
    }
}

fn constant(value: u64, bits: u16) -> Value {
    let value = if bits >= 64 {
        value
    } else {
        value & ((1 << bits) - 1)
    };
    Value::Constant { value, bits }
}

fn c32(value: i64) -> Value {
    constant(value as u64, 32)
}

fn binary(op: BinaryOp, left: Value, right: Value, bits: u16) -> Value {
    Value::Binary {
        op,
        left: Box::new(left),
        right: Box::new(right),
        bits,
    }
}

fn b32(op: BinaryOp, left: Value, right: Value) -> Value {
    binary(op, left, right, 32)
}

fn extend(value: Value, bits: u16, signed: bool) -> Value {
    Value::Extend {
        value: Box::new(value),
        bits,
        signed,
    }
}

fn reg(root: &str, bits: u8) -> Location {
    Location::Register {
        slice: RegisterSlice {
            root: root.into(),
            low_bit: 0,
            bits,
        },
    }
}

fn read_loc(location: Location) -> Value {
    Value::Read {
        location: Box::new(location),
    }
}

fn a(n: u8) -> Location {
    reg(A[usize::from(n & 15)], 32)
}

fn av(n: u8) -> Value {
    read_loc(a(n))
}

fn write(n: u8, value: Value) -> Effect {
    Effect::Write {
        destination: a(n),
        value,
        zero_extend_upper: false,
    }
}

fn select(predicate: MipsPredicate, left: Value, right: Value, yes: Value, no: Value) -> Value {
    Value::Select {
        condition: SelectCondition::Compare {
            predicate,
            operands: Box::new([left, right]),
        },
        when_true: Box::new(yes),
        when_false: Box::new(no),
        bits: 32,
    }
}

fn address(base: u8, displacement: i64) -> EffectiveAddress {
    EffectiveAddress::from(EffectiveAddressParts {
        segment: None,
        linear_bits: None,
        base: Some(RegisterSlice {
            root: A[usize::from(base & 15)].into(),
            low_bit: 0,
            bits: 32,
        }),
        index: None,
        index_signed: false,
        scale: 1,
        displacement,
        address_bits: 32,
        absolute: None,
    })
}

fn absolute(at: u64) -> EffectiveAddress {
    EffectiveAddress::from(EffectiveAddressParts {
        segment: None,
        linear_bits: None,
        base: None,
        index: None,
        index_signed: false,
        scale: 1,
        displacement: 0,
        address_bits: 32,
        absolute: Some(at & 0xffff_ffff),
    })
}

type Lifted = Option<(LiftStatus, Vec<Effect>)>;

fn exact(effects: Vec<Effect>) -> Lifted {
    Some((LiftStatus::Exact, effects))
}

/// Lift every record of a block in order.
pub(crate) fn lift_block(block: &Block, convention: CallConvention) -> Vec<InstructionIr> {
    block
        .instructions
        .iter()
        .map(|record| {
            match crate::xtensa::record_instruction(record.address, &record.bytes)
                .filter(|_| record.flow != "invalid")
            {
                Some(instruction) => lift(record, &instruction, convention),
                None => opaque(record, "invalid or unrecognized Xtensa instruction bytes"),
            }
        })
        .collect()
}

fn lift(
    record: &InstructionRecord,
    instruction: &Insn,
    convention: CallConvention,
) -> InstructionIr {
    let (status, effects) =
        lift_one(record.address, instruction, convention).unwrap_or_else(|| {
            (
                LiftStatus::Opaque,
                vec![Effect::Opaque {
                    reason: format!("Xtensa {} is not modelled", instruction.mnemonic),
                }],
            )
        });
    InstructionIr {
        address: record.address,
        size: record.size,
        bytes: record.bytes.as_str().into(),
        status,
        effects,
        pe_import: None,
    }
}

fn lift_one(pc: u64, instruction: &Insn, convention: CallConvention) -> Lifted {
    let ops = instruction.operands();
    let r = |index: usize| match ops.get(index) {
        Some(Op::A(n)) => Some(*n),
        _ => None,
    };
    let imm = |index: usize| match ops.get(index) {
        Some(Op::Imm(v)) => Some(*v),
        _ => None,
    };
    let m = instruction.mnemonic.trim_end_matches(".n");
    let next = (pc + u64::from(instruction.len)) & 0xffff_ffff;
    use BinaryOp::*;
    let rrr = |op: BinaryOp| exact(vec![write(r(0)?, b32(op, av(r(1)?), av(r(2)?)))]);
    match m {
        "nop" | "memw" | "isync" | "dsync" | "esync" | "rsync" | "extw" | "excw" => {
            exact(vec![Effect::Nop])
        }
        "add" => rrr(Add),
        "sub" => rrr(Subtract),
        "and" => rrr(And),
        "or" => rrr(Or),
        "xor" => rrr(Xor),
        "mull" => rrr(Multiply),
        "addx2" | "addx4" | "addx8" | "subx2" | "subx4" | "subx8" => {
            let shift = i64::from(m.as_bytes()[4] - b'0').trailing_zeros();
            let scaled = b32(ShiftLeft, av(r(1)?), c32(i64::from(shift)));
            let op = if m.starts_with("add") { Add } else { Subtract };
            exact(vec![write(r(0)?, b32(op, scaled, av(r(2)?)))])
        }
        "mov" => exact(vec![write(r(0)?, av(r(1)?))]),
        "neg" => exact(vec![write(r(0)?, b32(Subtract, c32(0), av(r(1)?)))]),
        "abs" => {
            let value = av(r(1)?);
            exact(vec![write(
                r(0)?,
                select(
                    MipsPredicate::Lt,
                    value.clone(),
                    c32(0),
                    b32(Subtract, c32(0), value.clone()),
                    value,
                ),
            )])
        }
        "movi" => exact(vec![write(r(0)?, c32(imm(1)?))]),
        "addi" | "addmi" => exact(vec![write(r(0)?, b32(Add, av(r(1)?), c32(imm(2)?)))]),
        "slli" => exact(vec![write(
            r(0)?,
            b32(ShiftLeft, av(r(1)?), c32(imm(2)? & 31)),
        )]),
        "srli" => exact(vec![write(
            r(0)?,
            b32(ShiftRight, av(r(1)?), c32(imm(2)? & 15)),
        )]),
        "srai" => exact(vec![write(
            r(0)?,
            b32(ShiftArithmeticRight, av(r(1)?), c32(imm(2)? & 31)),
        )]),
        "extui" => {
            let (shift, width) = (imm(2)?, imm(3)?);
            let mask = if width >= 32 {
                u32::MAX
            } else {
                (1u32 << width) - 1
            };
            exact(vec![write(
                r(0)?,
                b32(
                    And,
                    b32(ShiftRight, av(r(1)?), c32(shift & 31)),
                    c32(i64::from(mask)),
                ),
            )])
        }
        // Shift amount register.
        "ssr" => exact(vec![Effect::Write {
            destination: reg(SAR, 32),
            value: b32(And, av(r(0)?), c32(31)),
            zero_extend_upper: false,
        }]),
        "ssl" => exact(vec![Effect::Write {
            destination: reg(SAR, 32),
            value: b32(Subtract, c32(32), b32(And, av(r(0)?), c32(31))),
            zero_extend_upper: false,
        }]),
        "ssai" => exact(vec![Effect::Write {
            destination: reg(SAR, 32),
            value: c32(imm(0)? & 31),
            zero_extend_upper: false,
        }]),
        "ssa8l" => exact(vec![Effect::Write {
            destination: reg(SAR, 32),
            value: b32(ShiftLeft, b32(And, av(r(0)?), c32(3)), c32(3)),
            zero_extend_upper: false,
        }]),
        // Funnel shifts through SAR on 64-bit values.
        "sll" | "srl" | "sra" | "src" => {
            let sar = extend(read_loc(reg(SAR, 32)), 64, false);
            let value = match m {
                "sll" => binary(
                    ShiftLeft,
                    extend(av(r(1)?), 64, false),
                    binary(Subtract, constant(32, 64), sar, 64),
                    64,
                ),
                "srl" => binary(ShiftRight, extend(av(r(1)?), 64, false), sar, 64),
                "sra" => binary(ShiftArithmeticRight, extend(av(r(1)?), 64, true), sar, 64),
                _ => binary(
                    ShiftRight,
                    binary(
                        Or,
                        binary(
                            ShiftLeft,
                            extend(av(r(1)?), 64, false),
                            constant(32, 64),
                            64,
                        ),
                        extend(av(r(2)?), 64, false),
                        64,
                    ),
                    sar,
                    64,
                ),
            };
            exact(vec![write(r(0)?, value)])
        }
        "min" | "max" | "minu" | "maxu" => {
            let (x, y) = (av(r(1)?), av(r(2)?));
            let predicate = if m.ends_with('u') {
                MipsPredicate::Ltu
            } else {
                MipsPredicate::Lt
            };
            let value = if m.starts_with("min") {
                select(predicate, x.clone(), y.clone(), x, y)
            } else {
                select(predicate, x.clone(), y.clone(), y, x)
            };
            exact(vec![write(r(0)?, value)])
        }
        "moveqz" | "movnez" | "movltz" | "movgez" => {
            let predicate = match m {
                "moveqz" => MipsPredicate::Eq,
                "movnez" => MipsPredicate::Ne,
                "movltz" => MipsPredicate::Lt,
                _ => MipsPredicate::Ge,
            };
            let d = r(0)?;
            exact(vec![write(
                d,
                select(predicate, av(r(2)?), c32(0), av(r(1)?), av(d)),
            )])
        }
        // ESP32-S3 (Xtensa LX7) SALT / SALTU: ar = (as < at) ? 1 : 0
        "salt" | "saltu" => {
            let pred = if m == "saltu" {
                MipsPredicate::Ltu
            } else {
                MipsPredicate::Lt
            };
            exact(vec![write(
                r(0)?,
                select(pred, av(r(1)?), av(r(2)?), c32(1), c32(0)),
            )])
        }
        // Boolean register logical operations & conditional moves
        "andb" | "andbc" | "orb" | "orbc" | "xorb" => {
            let br = match ops.first() {
                Some(Op::B(n)) => *n,
                _ => return None,
            };
            let bs = match ops.get(1) {
                Some(Op::B(n)) => *n,
                _ => return None,
            };
            let bt = match ops.get(2) {
                Some(Op::B(n)) => *n,
                _ => return None,
            };
            let rhs = if m.ends_with('c') {
                b32(Xor, bv(bt), c32(1))
            } else {
                bv(bt)
            };
            let op = match m {
                "andb" | "andbc" => And,
                "orb" | "orbc" => Or,
                _ => Xor,
            };
            exact(vec![Effect::Write {
                destination: breg(br),
                value: b32(And, b32(op, bv(bs), rhs), c32(1)),
                zero_extend_upper: false,
            }])
        }
        "any4" | "all4" | "any8" | "all8" => {
            let bt = match ops.first() {
                Some(Op::B(n)) => *n,
                _ => return None,
            };
            let bs = match ops.get(1) {
                Some(Op::B(n)) => *n,
                _ => return None,
            };
            Some((
                LiftStatus::Partial,
                vec![Effect::Write {
                    destination: breg(bt),
                    value: bv(bs),
                    zero_extend_upper: false,
                }],
            ))
        }
        "movf" | "movt" => {
            let d = r(0)?;
            let s = r(1)?;
            let bt = match ops.get(2) {
                Some(Op::B(n)) => *n,
                _ => return None,
            };
            let pred = if m == "movt" {
                MipsPredicate::Ne
            } else {
                MipsPredicate::Eq
            };
            exact(vec![write(
                d,
                select(pred, bv(bt), c32(0), av(s), av(d)),
            )])
        }
        "bf" | "bt" => {
            let bs = match ops.first() {
                Some(Op::B(n)) => *n,
                _ => return None,
            };
            let target = instruction.target?;
            let predicate = if m == "bt" {
                MipsPredicate::Ne
            } else {
                MipsPredicate::Eq
            };
            exact(vec![Effect::RiscvBranch {
                target,
                predicate,
                left: bv(bs),
                right: Box::new(c32(0)),
            }])
        }
        // ESP32-S3 PIE SIMD soft-lift (straight-line vector ops; avoids halting CFG/partial)
        "ee.pie.op" | "ee.pie.ld" | "ee.pie.st" => Some((LiftStatus::Partial, vec![Effect::Nop])),
        // MAC16 option (`ldinc`/`lddec` & `mul*`/`mula*`/`muls*` accumulator updates)
        "ldinc" | "lddec" => {
            let m_idx = match ops.first() {
                Some(Op::M(n)) => *n,
                _ => return None,
            };
            let base = r(1)?;
            let step = if m == "ldinc" { 4 } else { -4 };
            let m_loc = reg(
                match m_idx & 3 {
                    0 => "xt_m0",
                    1 => "xt_m1",
                    2 => "xt_m2",
                    _ => "xt_m3",
                },
                32,
            );
            Some((
                LiftStatus::Partial,
                vec![
                    write(base, b32(Add, av(base), c32(step))),
                    Effect::Write {
                        destination: m_loc,
                        value: read_loc(Location::Memory {
                            address: address(base, step),
                            bits: 32,
                        }),
                        zero_extend_upper: false,
                    },
                ],
            ))
        }
        _ if m.starts_with("umul.aa.")
            || m.starts_with("mul.aa.")
            || m.starts_with("mula.aa.")
            || m.starts_with("muls.aa.")
            || m.starts_with("mul.ad.")
            || m.starts_with("mula.ad.")
            || m.starts_with("muls.ad.")
            || m.starts_with("mul.da.")
            || m.starts_with("mula.da.")
            || m.starts_with("muls.da.")
            || m.starts_with("mul.dd.")
            || m.starts_with("mula.dd.")
            || m.starts_with("muls.dd.") =>
        {
            let acc_loc = reg("xt_acclo", 32);
            let mut effects = Vec::new();
            if m.ends_with(".ldinc") || m.ends_with(".lddec") {
                let step = if m.ends_with(".ldinc") { 4 } else { -4 };
                if let Some(Op::A(base)) = ops.get(1) {
                    effects.push(write(*base, b32(Add, av(*base), c32(step))));
                }
            }
            let rhs = match (ops.first(), ops.get(1)) {
                (Some(Op::A(s)), Some(Op::A(t))) => b32(Multiply, av(*s), av(*t)),
                _ => read_loc(acc_loc.clone()),
            };
            let next_acc = if m.starts_with("mula.") {
                b32(Add, read_loc(acc_loc.clone()), rhs)
            } else if m.starts_with("muls.") {
                b32(Subtract, read_loc(acc_loc.clone()), rhs)
            } else {
                rhs
            };
            effects.push(Effect::Write {
                destination: acc_loc,
                value: next_acc,
                zero_extend_upper: false,
            });
            Some((LiftStatus::Partial, effects))
        }
        "sext" => {
            let bit = imm(2)?;
            let shift = c32(31 - bit);
            exact(vec![write(
                r(0)?,
                b32(
                    ShiftArithmeticRight,
                    b32(ShiftLeft, av(r(1)?), shift.clone()),
                    shift,
                ),
            )])
        }
        "nsau" => exact(vec![write(
            r(0)?,
            Value::CountLeadingZeros {
                value: Box::new(av(r(1)?)),
                bits: 32,
            },
        )]),
        "mul16u" | "mul16s" => {
            let signed = m == "mul16s";
            let half = |n: u8| extend(read_loc(reg(A[usize::from(n & 15)], 16)), 32, signed);
            exact(vec![write(r(0)?, b32(Multiply, half(r(1)?), half(r(2)?)))])
        }
        "muluh" | "mulsh" => {
            let signed = m == "mulsh";
            let product = binary(
                Multiply,
                extend(av(r(1)?), 64, signed),
                extend(av(r(2)?), 64, signed),
                64,
            );
            exact(vec![write(
                r(0)?,
                binary(ShiftRight, product, constant(32, 64), 64),
            )])
        }
        "quou" | "quos" | "remu" | "rems" => Some((
            LiftStatus::Partial,
            vec![write(
                r(0)?,
                Value::MipsDivide {
                    left: Box::new(av(r(1)?)),
                    right: Box::new(av(r(2)?)),
                    signed: m.ends_with('s'),
                    remainder: m.starts_with("rem"),
                },
            )],
        )),
        "l8ui" | "l16ui" | "l16si" | "l32i" | "l32ai" => {
            let bits = match m {
                "l8ui" => 8,
                "l16ui" | "l16si" => 16,
                _ => 32,
            };
            let value = read_loc(Location::Memory {
                address: address(r(1)?, imm(2)?),
                bits,
            });
            let value = if bits < 32 {
                extend(value, 32, m == "l16si")
            } else {
                value
            };
            exact(vec![write(r(0)?, value)])
        }
        "s8i" | "s16i" | "s32i" | "s32ri" => {
            let bits = match m {
                "s8i" => 8,
                "s16i" => 16,
                _ => 32,
            };
            let source = read_loc(reg(A[usize::from(r(0)? & 15)], bits as u8));
            exact(vec![Effect::Write {
                destination: Location::Memory {
                    address: address(r(1)?, imm(2)?),
                    bits,
                },
                value: source,
                zero_extend_upper: false,
            }])
        }
        "l32r" => {
            let literal = instruction.literal?;
            exact(vec![write(
                r(0)?,
                read_loc(Location::Memory {
                    address: absolute(literal),
                    bits: 32,
                }),
            )])
        }
        "l32e" => exact(vec![write(
            r(0)?,
            read_loc(Location::Memory {
                address: address(r(1)?, imm(2)?),
                bits: 32,
            }),
        )]),
        "s32e" => exact(vec![Effect::Write {
            destination: Location::Memory {
                address: address(r(1)?, imm(2)?),
                bits: 32,
            },
            value: av(r(0)?),
            zero_extend_upper: false,
        }]),
        // FreeRTOS atomic compare-and-swap: reads `old = *(a_s + imm)`; if `old == SCOMPARE1` writes `a_t`; returns `old` in `a_t`.
        "s32c1i" => {
            let t = r(0)?;
            let mem = Location::Memory {
                address: address(r(1)?, imm(2)?),
                bits: 32,
            };
            let old = read_loc(mem.clone());
            let new_val = select(
                MipsPredicate::Eq,
                old.clone(),
                read_loc(reg(SCOMPARE1, 32)),
                av(t),
                old.clone(),
            );
            Some((
                LiftStatus::Partial,
                vec![
                    Effect::Write {
                        destination: mem,
                        value: new_val,
                        zero_extend_upper: false,
                    },
                    write(t, old),
                ],
            ))
        }
        "movsp" => exact(vec![write(r(0)?, av(r(1)?))]),
        "clamps" => {
            let bit = imm(2)?;
            let hi = c32((1i64 << bit) - 1);
            let lo = c32(-(1i64 << bit));
            let v = av(r(1)?);
            let clamp_hi = select(MipsPredicate::Lt, hi.clone(), v.clone(), hi, v);
            let clamped = select(MipsPredicate::Lt, clamp_hi.clone(), lo.clone(), lo, clamp_hi);
            exact(vec![write(r(0)?, clamped)])
        }
        "nsa" => exact(vec![write(
            r(0)?,
            Value::CountLeadingZeros {
                value: Box::new(av(r(1)?)),
                bits: 32,
            },
        )]),
        // Special & User register transfers (`rsr`/`wsr`/`xsr`, `rur`/`wur`)
        "rsr" | "wsr" | "xsr" => {
            let a_reg = r(0)?;
            let sr_num = match ops.get(1) {
                Some(Op::Sr(n)) => *n,
                _ => return None,
            };
            let sr_root: String = match sr_num {
                0 => LBEG.to_owned(),
                1 => LEND.to_owned(),
                2 => LCOUNT.to_owned(),
                3 => SAR.to_owned(),
                12 => SCOMPARE1.to_owned(),
                n => format!("xt_sr_{}", crate::xtensa::decode::sr_name(n).unwrap_or("unk")),
            };
            let sr_loc = Location::Register {
                slice: RegisterSlice {
                    root: sr_root.into(),
                    low_bit: 0,
                    bits: 32,
                },
            };
            match m {
                "rsr" => exact(vec![write(a_reg, read_loc(sr_loc))]),
                "wsr" => exact(vec![Effect::Write {
                    destination: sr_loc,
                    value: av(a_reg),
                    zero_extend_upper: false,
                }]),
                _ => exact(vec![
                    write(a_reg, read_loc(sr_loc.clone())),
                    Effect::Write {
                        destination: sr_loc,
                        value: av(a_reg),
                        zero_extend_upper: false,
                    },
                ]),
            }
        }
        "rur" | "wur" => {
            let a_reg = r(0)?;
            let ur_num = match ops.get(1) {
                Some(Op::Ur(n)) => *n,
                _ => return None,
            };
            let ur_loc = Location::Register {
                slice: RegisterSlice {
                    root: format!("xt_ur_{ur_num}").into(),
                    low_bit: 0,
                    bits: 32,
                },
            };
            if m == "rur" {
                exact(vec![write(a_reg, read_loc(ur_loc))])
            } else {
                exact(vec![Effect::Write {
                    destination: ur_loc,
                    value: av(a_reg),
                    zero_extend_upper: false,
                }])
            }
        }
        // Single-precision Floating-Point Coprocessor (ESP32 / ESP32-S3 FPU)
        "lsi" | "lsiu" => {
            let f_reg = match ops.first() {
                Some(Op::F(n)) => *n,
                _ => return None,
            };
            let base = r(1)?;
            let off = imm(2)?;
            let mut effects = vec![Effect::Write {
                destination: reg(F[usize::from(f_reg & 15)], 32),
                value: read_loc(Location::Memory {
                    address: address(base, off),
                    bits: 32,
                }),
                zero_extend_upper: false,
            }];
            if m == "lsiu" {
                effects.push(write(base, b32(Add, av(base), c32(off))));
            }
            exact(effects)
        }
        "ssi" | "ssiu" => {
            let f_reg = match ops.first() {
                Some(Op::F(n)) => *n,
                _ => return None,
            };
            let base = r(1)?;
            let off = imm(2)?;
            let mut effects = vec![Effect::Write {
                destination: Location::Memory {
                    address: address(base, off),
                    bits: 32,
                },
                value: read_loc(reg(F[usize::from(f_reg & 15)], 32)),
                zero_extend_upper: false,
            }];
            if m == "ssiu" {
                effects.push(write(base, b32(Add, av(base), c32(off))));
            }
            exact(effects)
        }
        "rfr" => {
            let a_reg = r(0)?;
            let f_reg = match ops.get(1) {
                Some(Op::F(n)) => *n,
                _ => return None,
            };
            exact(vec![write(a_reg, read_loc(reg(F[usize::from(f_reg & 15)], 32)))])
        }
        "wfr" => {
            let f_reg = match ops.first() {
                Some(Op::F(n)) => *n,
                _ => return None,
            };
            exact(vec![Effect::Write {
                destination: reg(F[usize::from(f_reg & 15)], 32),
                value: av(r(1)?),
                zero_extend_upper: false,
            }])
        }
        "mov.s" => {
            let fd = match ops.first() {
                Some(Op::F(n)) => *n,
                _ => return None,
            };
            let fs = match ops.get(1) {
                Some(Op::F(n)) => *n,
                _ => return None,
            };
            exact(vec![Effect::Write {
                destination: reg(F[usize::from(fd & 15)], 32),
                value: read_loc(reg(F[usize::from(fs & 15)], 32)),
                zero_extend_upper: false,
            }])
        }
        "add.s" | "sub.s" | "mul.s" => {
            let fd = match ops.first() {
                Some(Op::F(n)) => *n,
                _ => return None,
            };
            let fs = match ops.get(1) {
                Some(Op::F(n)) => *n,
                _ => return None,
            };
            let ft = match ops.get(2) {
                Some(Op::F(n)) => *n,
                _ => return None,
            };
            let op = match m {
                "add.s" => Add,
                "sub.s" => Subtract,
                _ => Multiply,
            };
            Some((
                LiftStatus::Partial,
                vec![Effect::Write {
                    destination: freg(fd),
                    value: b32(op, fv(fs), fv(ft)),
                    zero_extend_upper: false,
                }],
            ))
        }
        "madd.s" | "msub.s" | "maddn.s" | "divn.s" => {
            let fd = match ops.first() {
                Some(Op::F(n)) => *n,
                _ => return None,
            };
            let fs = match ops.get(1) {
                Some(Op::F(n)) => *n,
                _ => return None,
            };
            let ft = match ops.get(2) {
                Some(Op::F(n)) => *n,
                _ => return None,
            };
            let prod = b32(Multiply, fv(fs), fv(ft));
            let val = if m == "msub.s" {
                b32(Subtract, fv(fd), prod)
            } else {
                b32(Add, fv(fd), prod)
            };
            Some((
                LiftStatus::Partial,
                vec![Effect::Write {
                    destination: freg(fd),
                    value: val,
                    zero_extend_upper: false,
                }],
            ))
        }
        "float.s" | "ufloat.s" => {
            let fd = match ops.first() {
                Some(Op::F(n)) => *n,
                _ => return None,
            };
            Some((
                LiftStatus::Partial,
                vec![Effect::Write {
                    destination: freg(fd),
                    value: av(r(1)?),
                    zero_extend_upper: false,
                }],
            ))
        }
        "trunc.s" | "utrunc.s" | "round.s" | "floor.s" | "ceil.s" => {
            let fs = match ops.get(1) {
                Some(Op::F(n)) => *n,
                _ => return None,
            };
            Some((LiftStatus::Partial, vec![write(r(0)?, fv(fs))]))
        }
        "neg.s" | "abs.s" | "div0.s" | "recip0.s" | "sqrt0.s" | "rsqrt0.s" | "nexp01.s"
        | "mksadj.s" | "mkdadj.s" | "addexp.s" | "addexpm.s" => {
            let fd = match ops.first() {
                Some(Op::F(n)) => *n,
                _ => return None,
            };
            let fs = match ops.get(1) {
                Some(Op::F(n)) => *n,
                _ => return None,
            };
            let val = if m == "neg.s" {
                b32(Xor, fv(fs), c32(0x8000_0000u32 as i64))
            } else if m == "abs.s" {
                b32(And, fv(fs), c32(0x7fff_ffff))
            } else {
                fv(fs)
            };
            Some((
                LiftStatus::Partial,
                vec![Effect::Write {
                    destination: freg(fd),
                    value: val,
                    zero_extend_upper: false,
                }],
            ))
        }
        "const.s" => {
            let fd = match ops.first() {
                Some(Op::F(n)) => *n,
                _ => return None,
            };
            let idx = imm(1)?;
            let bits: u32 = match idx {
                0 => 0x0000_0000, // 0.0f
                1 => 0x3f80_0000, // 1.0f
                2 => 0x4000_0000, // 2.0f
                3 => 0x3f00_0000, // 0.5f
                _ => idx as u32,
            };
            Some((
                LiftStatus::Partial,
                vec![Effect::Write {
                    destination: freg(fd),
                    value: c32(i64::from(bits)),
                    zero_extend_upper: false,
                }],
            ))
        }
        "oeq.s" | "ueq.s" | "olt.s" | "ult.s" | "ole.s" | "ule.s" | "un.s" => {
            let br = match ops.first() {
                Some(Op::B(n)) => *n,
                _ => return None,
            };
            let fs = match ops.get(1) {
                Some(Op::F(n)) => *n,
                _ => return None,
            };
            let ft = match ops.get(2) {
                Some(Op::F(n)) => *n,
                _ => return None,
            };
            let pred = match m {
                "oeq.s" | "ueq.s" => MipsPredicate::Eq,
                "olt.s" | "ult.s" => MipsPredicate::Lt,
                "ole.s" | "ule.s" => MipsPredicate::Le,
                _ => MipsPredicate::Ne,
            };
            Some((
                LiftStatus::Partial,
                vec![Effect::Write {
                    destination: breg(br),
                    value: select(pred, fv(fs), fv(ft), c32(1), c32(0)),
                    zero_extend_upper: false,
                }],
            ))
        }
        "moveqz.s" | "movnez.s" | "movltz.s" | "movgez.s" => {
            let fd = match ops.first() {
                Some(Op::F(n)) => *n,
                _ => return None,
            };
            let fs = match ops.get(1) {
                Some(Op::F(n)) => *n,
                _ => return None,
            };
            let at = r(2)?;
            let pred = match m {
                "moveqz.s" => MipsPredicate::Eq,
                "movnez.s" => MipsPredicate::Ne,
                "movltz.s" => MipsPredicate::Lt,
                _ => MipsPredicate::Ge,
            };
            Some((
                LiftStatus::Partial,
                vec![Effect::Write {
                    destination: freg(fd),
                    value: select(pred, av(at), c32(0), fv(fs), fv(fd)),
                    zero_extend_upper: false,
                }],
            ))
        }
        "movf.s" | "movt.s" => {
            let fd = match ops.first() {
                Some(Op::F(n)) => *n,
                _ => return None,
            };
            let fs = match ops.get(1) {
                Some(Op::F(n)) => *n,
                _ => return None,
            };
            let bt = match ops.get(2) {
                Some(Op::B(n)) => *n,
                _ => return None,
            };
            let pred = if m == "movt.s" {
                MipsPredicate::Ne
            } else {
                MipsPredicate::Eq
            };
            Some((
                LiftStatus::Partial,
                vec![Effect::Write {
                    destination: freg(fd),
                    value: select(pred, bv(bt), c32(0), fv(fs), fv(fd)),
                    zero_extend_upper: false,
                }],
            ))
        }
        "lsx" | "lsxu" | "ssx" | "ssxu" => {
            let fr = match ops.first() {
                Some(Op::F(n)) => *n,
                _ => return None,
            };
            let base = r(1)?;
            let idx = r(2)?;
            let ea = EffectiveAddress::from(EffectiveAddressParts {
                segment: None,
                linear_bits: None,
                base: Some(RegisterSlice {
                    root: A[usize::from(base & 15)].into(),
                    low_bit: 0,
                    bits: 32,
                }),
                index: Some(RegisterSlice {
                    root: A[usize::from(idx & 15)].into(),
                    low_bit: 0,
                    bits: 32,
                }),
                index_signed: false,
                scale: 1,
                displacement: 0,
                address_bits: 32,
                absolute: None,
            });
            let mut effects = if m.starts_with("lsx") {
                vec![Effect::Write {
                    destination: freg(fr),
                    value: read_loc(Location::Memory {
                        address: ea,
                        bits: 32,
                    }),
                    zero_extend_upper: false,
                }]
            } else {
                vec![Effect::Write {
                    destination: Location::Memory {
                        address: ea,
                        bits: 32,
                    },
                    value: fv(fr),
                    zero_extend_upper: false,
                }]
            };
            if m.ends_with('u') {
                effects.push(write(base, b32(Add, av(base), av(idx))));
            }
            exact(effects)
        }
        "entry" => exact(vec![write(r(0)?, b32(Subtract, av(r(0)?), c32(imm(1)?)))]),
        // Branches.
        "beq" | "bne" | "blt" | "bge" | "bltu" | "bgeu" | "beqi" | "bnei" | "blti" | "bgei"
        | "bltui" | "bgeui" | "beqz" | "bnez" | "bltz" | "bgez" | "bany" | "bnone" | "ball"
        | "bnall" | "bbc" | "bbs" | "bbci" | "bbsi" => {
            let target = instruction.target?;
            let s = av(r(0)?);
            let second = || -> Option<Value> {
                match ops.get(1)? {
                    Op::A(n) => Some(av(*n)),
                    Op::Imm(v) => Some(c32(*v)),
                    _ => None,
                }
            };
            use MipsPredicate::*;
            let (predicate, left, right) = match m {
                "beq" | "beqi" => (Eq, s, second()?),
                "bne" | "bnei" => (Ne, s, second()?),
                "blt" | "blti" => (Lt, s, second()?),
                "bge" | "bgei" => (Ge, s, second()?),
                "bltu" | "bltui" => (Ltu, s, second()?),
                "bgeu" | "bgeui" => (Geu, s, second()?),
                "beqz" => (Eq, s, c32(0)),
                "bnez" => (Ne, s, c32(0)),
                "bltz" => (Lt, s, c32(0)),
                "bgez" => (Ge, s, c32(0)),
                "bany" => (Ne, b32(And, s, second()?), c32(0)),
                "bnone" => (Eq, b32(And, s, second()?), c32(0)),
                "ball" | "bnall" => {
                    let mask = second()?;
                    (
                        if m == "ball" { Eq } else { Ne },
                        b32(And, b32(Xor, s, c32(-1)), mask),
                        c32(0),
                    )
                }
                _ => {
                    let bit = match ops.get(1)? {
                        Op::A(n) => b32(ShiftLeft, c32(1), b32(And, av(*n), c32(31))),
                        Op::Imm(v) => c32(1 << (v & 31)),
                        _ => return None,
                    };
                    (
                        if m.starts_with("bbc") { Eq } else { Ne },
                        b32(And, s, bit),
                        c32(0),
                    )
                }
            };
            exact(vec![Effect::RiscvBranch {
                target,
                predicate,
                left,
                right: Box::new(right),
            }])
        }
        "loop" | "loopnez" | "loopgtz" => {
            let lend = instruction.target?;
            let count = av(r(0)?);
            let mut effects = vec![
                Effect::Write {
                    destination: reg(LBEG, 32),
                    value: c32(next as i64),
                    zero_extend_upper: false,
                },
                Effect::Write {
                    destination: reg(LEND, 32),
                    value: c32(lend as i64),
                    zero_extend_upper: false,
                },
                Effect::Write {
                    destination: reg(LCOUNT, 32),
                    value: b32(Subtract, count.clone(), c32(1)),
                    zero_extend_upper: false,
                },
            ];
            match m {
                "loopnez" => effects.push(Effect::RiscvBranch {
                    target: lend,
                    predicate: MipsPredicate::Eq,
                    left: count,
                    right: Box::new(c32(0)),
                }),
                "loopgtz" => effects.push(Effect::RiscvBranch {
                    target: lend,
                    predicate: MipsPredicate::Ge,
                    left: c32(0),
                    right: Box::new(count),
                }),
                _ => {}
            }
            exact(effects)
        }
        "j" => exact(vec![Effect::Branch {
            target: ControlTarget::Direct {
                address: instruction.target?,
            },
            condition: None,
        }]),
        "jx" => exact(vec![Effect::Branch {
            target: ControlTarget::Indirect { value: av(r(0)?) },
            condition: None,
        }]),
        "call0" | "call4" | "call8" | "call12" | "callx0" | "callx4" | "callx8" | "callx12" => {
            let call = match instruction.window {
                4 => CallConvention::XtensaCall4,
                8 => CallConvention::XtensaCall8,
                12 => CallConvention::XtensaCall12,
                _ => CallConvention::XtensaCall0,
            };
            // A call of the other ABI than the image's is not modelled.
            if (call == CallConvention::XtensaCall0) != (convention == CallConvention::XtensaCall0)
            {
                return None;
            }
            let target = match instruction.target {
                Some(address) if m.starts_with("call") && !m.starts_with("callx") => {
                    ControlTarget::Direct { address }
                }
                _ => ControlTarget::Indirect { value: av(r(0)?) },
            };
            Some((
                LiftStatus::Partial,
                vec![Effect::AbiCall {
                    target,
                    convention: call,
                    link_address: Some(next),
                    go_evidence: None,
                }],
            ))
        }
        "ret" if convention == CallConvention::XtensaCall0 => {
            exact(vec![Effect::RegisterReturn { target: av(0) }])
        }
        // The window return: the target's high two bits are the caller's.
        "retw" if convention == CallConvention::XtensaWindowed => {
            exact(vec![Effect::RegisterReturn {
                target: b32(
                    Or,
                    b32(And, av(0), c32(0x3fff_ffff)),
                    c32((pc & 0xc000_0000) as i64),
                ),
            }])
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(address: u64, bytes: &[u8]) -> InstructionRecord {
        InstructionRecord {
            address,
            size: bytes.len() as u32,
            bytes: bytes.iter().map(|b| format!("{b:02x}")).collect(),
            text: String::new(),
            flow: "next".to_owned(),
            successors: Vec::new(),
            thumb_it: None,
            jump_table: None,
            go_call: None,
            pe_import: None,
            xbe_kernel_import: None,
        }
    }

    fn lift_bytes(bytes: &[u8], convention: CallConvention) -> InstructionIr {
        let block = Block {
            start: 0x4000_0000,
            instructions: vec![record(0x4000_0000, bytes)],
            successors: Vec::new(),
        };
        lift_block(&block, convention).remove(0)
    }

    #[test]
    fn entry_calls_and_returns_follow_the_abi() {
        // entry a1, 32
        let lifted = lift_bytes(&[0x36, 0x41, 0x00], CallConvention::XtensaWindowed);
        assert_eq!(
            lifted.effects,
            [write(1, b32(BinaryOp::Subtract, av(1), c32(32)))]
        );
        // retw.n
        let lifted = lift_bytes(&[0x1d, 0xf0], CallConvention::XtensaWindowed);
        assert!(matches!(
            lifted.effects[..],
            [Effect::RegisterReturn { .. }]
        ));
        // ret.n under call0
        let lifted = lift_bytes(&[0x0d, 0xf0], CallConvention::XtensaCall0);
        assert!(matches!(
            lifted.effects[..],
            [Effect::RegisterReturn { .. }]
        ));
        // add.n a2, a3, a4
        let lifted = lift_bytes(&[0x4a, 0x23], CallConvention::XtensaCall0);
        assert_eq!(lifted.status, LiftStatus::Exact);
        assert_eq!(lifted.effects, [write(2, b32(BinaryOp::Add, av(3), av(4)))]);
    }
}
