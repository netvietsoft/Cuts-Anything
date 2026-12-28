//! Exact A64 operations without a first-class IR value, from IR schema 47:
//! CRC32, the FEAT_CSSC integer operations and Advanced SIMD lane operations
//! (compares, table lookups, extracts, reductions, shifts, permutes,
//! polynomial multiplication). `Value::Aarch64Intrinsic` names one; this
//! module defines what it computes. The emulator and the decompiler's
//! reference evaluator both use [`evaluate`], and the AArch64 replay checks
//! (`benchmarks/replay/aarch64-system`) compare it with real execution.
//!
//! Lane zero is the least significant lane. A vector result is always the
//! full 128-bit register: a 64-bit form clears bits 127:64, as an A64 write
//! of a D-sized vector does.

use serde::{Deserialize, Serialize};

/// A lane condition of the vector compares (CMEQ, CMHI, CMHS, CMGT, CMGE,
/// CMTST and the compares against zero CMLE and CMLT).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Aarch64VectorCompare {
    Equal,
    UnsignedHigher,
    UnsignedHigherOrSame,
    SignedGreater,
    SignedGreaterOrEqual,
    SignedLessOrEqual,
    SignedLess,
    Test,
}

/// Across-lane reductions (ADDV, UADDLV, SADDLV, UMAXV, UMINV, SMAXV, SMINV).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Aarch64Reduction {
    Add,
    UnsignedAddLong,
    SignedAddLong,
    UnsignedMaximum,
    UnsignedMinimum,
    SignedMaximum,
    SignedMinimum,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Aarch64Permute {
    Zip1,
    Zip2,
    Unzip1,
    Unzip2,
    Transpose1,
    Transpose2,
}

/// One operation. `bits` is the operand register width (32 or 64 for the
/// scalar forms, 64 or 128 for vectors) and `lane` the lane width the
/// arrangement names. Operands are listed with each variant.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Aarch64IntrinsicOp {
    /// CRC32{B,H,W,X} and CRC32C{B,H,W,X}: the accumulator (32 bits) and
    /// the data (`data_bits`); bit-reflected, no inversion. 32-bit result.
    Crc32 {
        castagnoli: bool,
        data_bits: u8,
    },
    /// UMAX, SMAX, UMIN, SMIN (register or immediate): two `bits` operands.
    Maximum {
        signed: bool,
        bits: u8,
    },
    Minimum {
        signed: bool,
        bits: u8,
    },
    /// ABS: two's complement magnitude; the most negative value stays.
    Absolute {
        bits: u8,
    },
    /// CNT (FEAT_CSSC): the number of set bits.
    CountOnes {
        bits: u8,
    },
    /// CTZ: trailing zero bits; zero yields `bits`.
    CountTrailingZeros {
        bits: u8,
    },
    /// Lane compares: left and right (`bits` each); all-ones lanes where
    /// the condition holds.
    VectorCompare {
        condition: Aarch64VectorCompare,
        bits: u8,
        lane: u8,
    },
    /// TBL (`extend` false) or TBX: `registers` table registers (128 bits
    /// each, consecutive), the index vector (`bits`), and for TBX the old
    /// destination (`bits`). An index past the table gives zero (TBL) or
    /// keeps the destination byte (TBX).
    TableLookup {
        registers: u8,
        extend: bool,
        bits: u8,
    },
    /// EXT: bytes `byte` onwards of the concatenation high:low of the two
    /// operands (`bits` each; the first operand is the low one).
    Extract {
        bits: u8,
        byte: u8,
    },
    /// CNT (vector): set bits of each byte lane.
    CountLaneOnes {
        bits: u8,
    },
    /// Across-lane reduction of one operand into the lowest lane of the
    /// result (`lane` wide, or twice that for the long forms).
    Reduce {
        reduction: Aarch64Reduction,
        bits: u8,
        lane: u8,
    },
    /// USHR, SSHR (`accumulate` false, `insert` false), USRA, SSRA
    /// (`accumulate`), SRI (`insert`): the source, and for the accumulating
    /// and inserting forms the old destination. `amount` is 1..=lane.
    ShiftRight {
        signed: bool,
        accumulate: bool,
        insert: bool,
        bits: u8,
        lane: u8,
        amount: u8,
    },
    /// SLI: the source and the old destination; `amount` is 0..lane.
    ShiftLeftInsert {
        bits: u8,
        lane: u8,
        amount: u8,
    },
    /// USHLL, SSHLL, SHLL and their `upper` (2) forms: the 128-bit source;
    /// lanes of `lane` bits from its low or high half, widened and shifted.
    ShiftLeftLong {
        signed: bool,
        upper: bool,
        lane: u8,
        amount: u8,
    },
    /// SHRN and XTN (`amount` 0), and their `upper` forms: the 128-bit
    /// source of lanes twice `lane`, and for an upper form the old
    /// destination whose low half is kept.
    ShiftRightNarrow {
        upper: bool,
        lane: u8,
        amount: u8,
    },
    /// REV16, REV32, REV64 (vector): lanes reversed within each container.
    ReverseLanes {
        bits: u8,
        lane: u8,
        container: u8,
    },
    /// UADDLP, SADDLP, UADALP, SADALP: the source (`bits`) and for the
    /// accumulating forms the old destination; adjacent `lane` pairs summed
    /// into lanes twice as wide.
    PairwiseAddLong {
        signed: bool,
        accumulate: bool,
        bits: u8,
        lane: u8,
    },
    /// ZIP1/2, UZP1/2, TRN1/2: two `bits` operands.
    Permute {
        permute: Aarch64Permute,
        bits: u8,
        lane: u8,
    },
    /// PMULL (`lane` 8 or 64) and PMULL2 (`upper`): carry-less products of
    /// the low or high halves of two 128-bit operands, into lanes twice
    /// `lane`.
    PolynomialMultiplyLong {
        upper: bool,
        lane: u8,
    },
    /// USHL, SSHL: each lane shifted by the signed low byte of the same
    /// lane of the second operand (negative shifts right).
    ShiftByRegister {
        signed: bool,
        bits: u8,
        lane: u8,
    },
    /// UADDW, SADDW and their `upper` forms: the wide operand (lanes twice
    /// `lane`) and the 128-bit narrow one.
    AddWide {
        signed: bool,
        upper: bool,
        lane: u8,
    },
    /// NEG (vector): two's complement negation of each lane.
    Negate {
        bits: u8,
        lane: u8,
    },
    /// ABS (vector).
    LaneAbsolute {
        bits: u8,
        lane: u8,
    },
    /// EOR3 (FEAT_SHA3): the exclusive or of three 128-bit operands.
    ExclusiveOr3,
    /// BCAX: first ^ (second & !third), 128 bits.
    BitClearExclusiveOr,
    /// RAX1: first ^ (second rotated left by one), per 64-bit lane.
    RotateExclusiveOr,
    /// XAR: (first ^ second) rotated right by `amount`, per 64-bit lane.
    ExclusiveOrRotate {
        amount: u8,
    },
    /// SMULL, UMULL, SMLAL, UMLAL, SMLSL, UMLSL and their `upper` (2)
    /// forms (IR schema 60): lanes of `lane` bits from the low or high half
    /// of two 128-bit operands, multiplied into lanes twice as wide, and for
    /// the accumulating forms added to or subtracted from the old
    /// destination (the first operand, 128 bits). Wraps modulo the wide lane.
    MultiplyLong {
        signed: bool,
        accumulate: bool,
        subtract: bool,
        upper: bool,
        lane: u8,
    },
    /// SMAX, UMAX, SMIN, UMIN (vector, schema 60): two `bits` operands.
    LaneExtreme {
        signed: bool,
        minimum: bool,
        bits: u8,
        lane: u8,
    },
    /// MLA, MLS (vector, schema 60): the old destination, then the two
    /// factors (`bits` each); each lane wraps.
    MultiplyAccumulateLanes {
        subtract: bool,
        bits: u8,
        lane: u8,
    },
    /// SABD, UABD, and with `accumulate` SABA, UABA (schema 60): the
    /// absolute difference of each lane pair, added to the old destination
    /// (the first operand) by the accumulating forms.
    AbsoluteDifference {
        signed: bool,
        accumulate: bool,
        bits: u8,
        lane: u8,
    },
    /// SABDL, UABDL, SABAL, UABAL and their `upper` forms (schema 60): as
    /// [`Self::AbsoluteDifference`] on the low or high half of two 128-bit
    /// operands, into lanes twice as wide.
    AbsoluteDifferenceLong {
        signed: bool,
        accumulate: bool,
        upper: bool,
        lane: u8,
    },
    /// SHADD, UHADD, SRHADD, URHADD (`rounding`), SHSUB, UHSUB
    /// (`subtract`) (schema 60): the sum or difference of each lane pair,
    /// computed without overflow, halved.
    HalvingAdd {
        signed: bool,
        rounding: bool,
        subtract: bool,
        bits: u8,
        lane: u8,
    },
    /// SADDL, UADDL, SSUBL, USUBL and their `upper` forms (schema 60): lanes
    /// of the low or high half of two 128-bit operands, extended to twice
    /// their width, then added or subtracted.
    AddLong {
        signed: bool,
        subtract: bool,
        upper: bool,
        lane: u8,
    },
    /// SSUBW, USUBW and their `upper` forms (schema 60): the wide operand
    /// (lanes twice `lane`) minus the extended lanes of the 128-bit narrow one.
    SubtractWide {
        signed: bool,
        upper: bool,
        lane: u8,
    },
    /// SRSHR, URSHR (`accumulate` false), SRSRA, URSRA (schema 60): right
    /// shift with rounding, optionally accumulating into the old destination.
    RoundingShiftRight {
        signed: bool,
        accumulate: bool,
        bits: u8,
        lane: u8,
        amount: u8,
    },
    /// RSHRN and RSHRN2 (`upper`) (schema 60): right shift narrow with
    /// rounding; `amount` is `1..=lane`.
    RoundingShiftRightNarrow {
        upper: bool,
        lane: u8,
        amount: u8,
    },
    /// LD3 deinterleave of 3 `64|128`-bit memory chunks into register `index` (0..3).
    Deinterleave3 {
        quad: bool,
        lane: u8,
        index: u8,
    },
    /// ST3 interleave of 3 registers into memory chunk `chunk` (0..3).
    Interleave3 {
        quad: bool,
        lane: u8,
        chunk: u8,
    },
    /// SQADD, UQADD, SQSUB, UQSUB (vector): saturating lane add or subtract.
    SaturatingAdd {
        signed: bool,
        subtract: bool,
        bits: u8,
        lane: u8,
    },
    /// SRSHL, URSHL, SQSHL, UQSHL, SQRSHL, UQRSHL (vector): shift by signed
    /// byte in `Rm` with optional rounding and/or saturation.
    SaturatingShiftByRegister {
        signed: bool,
        saturating: bool,
        rounding: bool,
        bits: u8,
        lane: u8,
    },
    /// SQDMULH, SQRDMULH (vector): `(2 * a * b (+ round)) >> lane`, saturated.
    SaturatingDoublingMultiplyHigh {
        rounding: bool,
        bits: u8,
        lane: u8,
    },
    /// MUL (vector, by element replicated as `RepeatLane`): `bits` lanes wrapping multiply.
    MultiplyLanes {
        bits: u8,
        lane: u8,
    },
    /// SQXTN, UQXTN, SQXTUN and their `2` forms: saturating extract narrow.
    SaturatingNarrow {
        signed_in: bool,
        signed_out: bool,
        upper: bool,
        lane: u8,
    },
    /// SQSHRN, UQSHRN, SQRSHRN, UQRSHRN, SQSHRUN, SQRSHRUN and `2` forms.
    SaturatingShiftRightNarrow {
        signed_in: bool,
        signed_out: bool,
        rounding: bool,
        upper: bool,
        lane: u8,
        amount: u8,
    },
    /// ADDHN, SUBHN, RADDHN, RSUBHN and `2` forms: high half of sum/difference.
    AddHighNarrow {
        subtract: bool,
        rounding: bool,
        upper: bool,
        lane: u8,
    },
    /// SMAXP, UMAXP, SMINP, UMINP (vector): pairwise extreme across concatenated `a:b`.
    PairwiseExtreme {
        signed: bool,
        minimum: bool,
        bits: u8,
        lane: u8,
    },
    /// CLS, CLZ (vector): count leading sign-bits (`signed`) or zero bits.
    CountLeading {
        signed: bool,
        bits: u8,
        lane: u8,
    },
    /// SQABS (`negate` false) and SQNEG (`negate` true), vector and scalar:
    /// two's complement magnitude or negation per signed `lane`, saturating
    /// `iN::MIN` to `iN::MAX`.
    SaturatingUnary {
        negate: bool,
        bits: u8,
        lane: u8,
    },
}

fn mask(bits: u32) -> u128 {
    if bits >= 128 {
        u128::MAX
    } else {
        (1u128 << bits) - 1
    }
}

fn get(value: u128, index: u32, lane: u32) -> u128 {
    (value >> (index * lane)) & mask(lane)
}

fn put(value: u128, index: u32, lane: u32) -> u128 {
    (value & mask(lane)) << (index * lane)
}

fn sign_extend(value: u128, bits: u32) -> i128 {
    let shift = 128 - bits;
    ((value << shift) as i128) >> shift
}

fn vector_shape(bits: u8, lane: u8) -> bool {
    matches!(bits, 64 | 128) && matches!(lane, 8 | 16 | 32 | 64) && lane <= bits
}

impl Aarch64IntrinsicOp {
    /// The width of the result.
    pub(crate) fn result_bits(self) -> u16 {
        match self {
            Self::Crc32 { .. } => 32,
            Self::Maximum { bits, .. }
            | Self::Minimum { bits, .. }
            | Self::Absolute { bits }
            | Self::CountOnes { bits }
            | Self::CountTrailingZeros { bits } => u16::from(bits),
            Self::Interleave3 { quad, .. } => {
                if quad {
                    128
                } else {
                    64
                }
            }
            _ => 128,
        }
    }

    /// The widths of the operands, in order.
    pub(crate) fn operand_bits(self) -> Vec<u16> {
        let b = |bits: u8| u16::from(bits);
        match self {
            Self::Crc32 { data_bits, .. } => vec![32, b(data_bits)],
            Self::Maximum { bits, .. } | Self::Minimum { bits, .. } => vec![b(bits), b(bits)],
            Self::Absolute { bits }
            | Self::CountOnes { bits }
            | Self::CountTrailingZeros { bits } => vec![b(bits)],
            Self::VectorCompare { bits, .. }
            | Self::Extract { bits, .. }
            | Self::Permute { bits, .. }
            | Self::ShiftByRegister { bits, .. } => vec![b(bits), b(bits)],
            Self::TableLookup {
                registers,
                extend,
                bits,
            } => {
                let mut widths = vec![128; usize::from(registers)];
                widths.push(b(bits));
                if extend {
                    widths.push(b(bits));
                }
                widths
            }
            Self::CountLaneOnes { bits }
            | Self::Reduce { bits, .. }
            | Self::ReverseLanes { bits, .. }
            | Self::Negate { bits, .. }
            | Self::LaneAbsolute { bits, .. } => vec![b(bits)],
            Self::ShiftRight {
                accumulate,
                insert,
                bits,
                ..
            } => {
                if accumulate || insert {
                    vec![b(bits), b(bits)]
                } else {
                    vec![b(bits)]
                }
            }
            Self::ShiftLeftInsert { bits, .. } => vec![b(bits), b(bits)],
            Self::ShiftLeftLong { .. } => vec![128],
            Self::ShiftRightNarrow { upper, .. } => {
                if upper {
                    vec![128, 128]
                } else {
                    vec![128]
                }
            }
            Self::PairwiseAddLong {
                accumulate, bits, ..
            } => {
                if accumulate {
                    vec![b(bits), b(bits)]
                } else {
                    vec![b(bits)]
                }
            }
            Self::PolynomialMultiplyLong { .. }
            | Self::AddWide { .. }
            | Self::RotateExclusiveOr
            | Self::ExclusiveOrRotate { .. } => vec![128, 128],
            Self::ExclusiveOr3 | Self::BitClearExclusiveOr => vec![128, 128, 128],
            Self::MultiplyLong { accumulate, .. }
            | Self::AbsoluteDifferenceLong { accumulate, .. } => {
                if accumulate {
                    vec![128, 128, 128]
                } else {
                    vec![128, 128]
                }
            }
            Self::AddLong { .. } | Self::SubtractWide { .. } => vec![128, 128],
            Self::LaneExtreme { bits, .. } | Self::HalvingAdd { bits, .. } => {
                vec![b(bits), b(bits)]
            }
            Self::MultiplyAccumulateLanes { bits, .. } => vec![b(bits), b(bits), b(bits)],
            Self::AbsoluteDifference {
                accumulate, bits, ..
            } => {
                if accumulate {
                    vec![b(bits), b(bits), b(bits)]
                } else {
                    vec![b(bits), b(bits)]
                }
            }
            Self::RoundingShiftRight {
                accumulate, bits, ..
            } => {
                if accumulate {
                    vec![b(bits), b(bits)]
                } else {
                    vec![b(bits)]
                }
            }
            Self::RoundingShiftRightNarrow { upper, .. } => {
                if upper {
                    vec![128, 128]
                } else {
                    vec![128]
                }
            }
            Self::Deinterleave3 { quad, .. } | Self::Interleave3 { quad, .. } => {
                let w = if quad { 128 } else { 64 };
                vec![w, w, w]
            }
            Self::SaturatingAdd { bits, .. }
            | Self::SaturatingShiftByRegister { bits, .. }
            | Self::SaturatingDoublingMultiplyHigh { bits, .. }
            | Self::MultiplyLanes { bits, .. }
            | Self::PairwiseExtreme { bits, .. } => vec![b(bits), b(bits)],
            Self::SaturatingNarrow { upper, .. }
            | Self::SaturatingShiftRightNarrow { upper, .. } => {
                if upper {
                    vec![128, 128]
                } else {
                    vec![128]
                }
            }
            Self::AddHighNarrow { upper, .. } => {
                if upper {
                    vec![128, 128, 128]
                } else {
                    vec![128, 128]
                }
            }
            Self::CountLeading { bits, .. } | Self::SaturatingUnary { bits, .. } => vec![b(bits)],
        }
    }

    /// Whether the fields describe an encodable operation.
    pub(crate) fn valid(self) -> bool {
        let scalar = |bits: u8| matches!(bits, 32 | 64);
        match self {
            Self::Crc32 { data_bits, .. } => matches!(data_bits, 8 | 16 | 32 | 64),
            Self::Maximum { bits, .. }
            | Self::Minimum { bits, .. }
            | Self::Absolute { bits }
            | Self::CountOnes { bits }
            | Self::CountTrailingZeros { bits } => scalar(bits),
            Self::VectorCompare { bits, lane, .. } => {
                vector_shape(bits, lane) && (lane < bits || (bits == 64 && lane == 64))
            }
            Self::Permute { bits, lane, .. }
            | Self::ShiftByRegister { bits, lane, .. }
            | Self::Negate { bits, lane }
            | Self::LaneAbsolute { bits, lane } => vector_shape(bits, lane) && lane < bits,
            Self::TableLookup {
                registers, bits, ..
            } => (1..=4).contains(&registers) && matches!(bits, 64 | 128),
            Self::Extract { bits, byte } => matches!(bits, 64 | 128) && byte < bits / 8,
            Self::CountLaneOnes { bits } => matches!(bits, 64 | 128),
            Self::Reduce {
                reduction,
                bits,
                lane,
            } => {
                let lanes = bits / lane.max(1);
                vector_shape(bits, lane)
                    && lane <= 32
                    && lanes >= 2
                    && !(lanes == 2 && !matches!(reduction, Aarch64Reduction::Add))
                    || (reduction == Aarch64Reduction::Add && bits == 128 && lane == 64)
            }
            Self::ShiftRight {
                bits,
                lane,
                amount,
                accumulate,
                insert,
                ..
            } => {
                vector_shape(bits, lane) && (1..=lane).contains(&amount) && !(accumulate && insert)
            }
            Self::ShiftLeftInsert { bits, lane, amount } => {
                vector_shape(bits, lane) && amount < lane
            }
            Self::ShiftLeftLong { lane, amount, .. } => {
                matches!(lane, 8 | 16 | 32) && amount <= lane
            }
            Self::ShiftRightNarrow { lane, amount, .. } => {
                matches!(lane, 8 | 16 | 32) && amount <= lane
            }
            Self::ReverseLanes {
                bits,
                lane,
                container,
            } => vector_shape(bits, lane) && matches!(container, 16 | 32 | 64) && lane < container,
            Self::PairwiseAddLong { bits, lane, .. } => {
                vector_shape(bits, lane) && lane <= 32 && lane < bits
            }
            Self::PolynomialMultiplyLong { lane, .. } => matches!(lane, 8 | 64),
            Self::AddWide { lane, .. } => matches!(lane, 8 | 16 | 32),
            Self::ExclusiveOr3 | Self::BitClearExclusiveOr | Self::RotateExclusiveOr => true,
            Self::ExclusiveOrRotate { amount } => amount < 64,
            Self::MultiplyLong {
                accumulate,
                subtract,
                lane,
                ..
            } => matches!(lane, 8 | 16 | 32) && (accumulate || !subtract),
            Self::AbsoluteDifferenceLong { lane, .. }
            | Self::AddLong { lane, .. }
            | Self::SubtractWide { lane, .. } => matches!(lane, 8 | 16 | 32),
            Self::LaneExtreme { bits, lane, .. }
            | Self::MultiplyAccumulateLanes { bits, lane, .. }
            | Self::AbsoluteDifference { bits, lane, .. } => {
                vector_shape(bits, lane) && lane <= 32 && lane < bits
            }
            Self::HalvingAdd {
                rounding,
                subtract,
                bits,
                lane,
                ..
            } => vector_shape(bits, lane) && lane <= 32 && lane < bits && !(rounding && subtract),
            Self::RoundingShiftRight {
                bits, lane, amount, ..
            } => vector_shape(bits, lane) && (1..=lane).contains(&amount),
            Self::RoundingShiftRightNarrow { lane, amount, .. } => {
                matches!(lane, 8 | 16 | 32) && (1..=lane).contains(&amount)
            }
            Self::Deinterleave3 { quad, lane, index } => {
                matches!(lane, 8 | 16 | 32 | 64) && !(lane == 64 && !quad) && index < 3
            }
            Self::Interleave3 { quad, lane, chunk } => {
                matches!(lane, 8 | 16 | 32 | 64) && !(lane == 64 && !quad) && chunk < 3
            }
            Self::SaturatingAdd { bits, lane, .. }
            | Self::SaturatingShiftByRegister { bits, lane, .. } => {
                vector_shape(bits, lane) && !(bits == 64 && lane == 64)
            }
            Self::SaturatingDoublingMultiplyHigh { bits, lane, .. }
            | Self::MultiplyLanes { bits, lane } => {
                vector_shape(bits, lane) && matches!(lane, 16 | 32)
            }
            Self::SaturatingNarrow {
                signed_in,
                signed_out,
                lane,
                ..
            } => matches!(lane, 8 | 16 | 32) && (signed_in || !signed_out),
            Self::SaturatingShiftRightNarrow {
                signed_in,
                signed_out,
                lane,
                amount,
                ..
            } => {
                matches!(lane, 8 | 16 | 32)
                    && (1..=lane).contains(&amount)
                    && (signed_in || !signed_out)
            }
            Self::AddHighNarrow { lane, .. } => matches!(lane, 8 | 16 | 32),
            Self::PairwiseExtreme { bits, lane, .. } | Self::CountLeading { bits, lane, .. } => {
                vector_shape(bits, lane) && lane <= 32
            }
            Self::SaturatingUnary { bits, lane, .. } => {
                (vector_shape(bits, lane) && lane < bits)
                    || (bits == lane && matches!(lane, 8 | 16 | 32 | 64))
            }
        }
    }

    /// The name the pseudocode gives the operation.
    pub(crate) fn name(self) -> String {
        let arrangement = |bits: u8, lane: u8| {
            let count = bits / lane.max(1);
            let kind = match lane {
                8 => 'b',
                16 => 'h',
                32 => 's',
                _ => 'd',
            };
            format!("{count}{kind}")
        };
        let size = |bits: u8| if bits == 64 { "x" } else { "w" };
        match self {
            Self::Crc32 {
                castagnoli,
                data_bits,
            } => format!(
                "crc32{}{}",
                if castagnoli { "c" } else { "" },
                match data_bits {
                    8 => 'b',
                    16 => 'h',
                    32 => 'w',
                    _ => 'x',
                }
            ),
            Self::Maximum { signed, bits } => {
                format!("{}max_{}", if signed { 's' } else { 'u' }, size(bits))
            }
            Self::Minimum { signed, bits } => {
                format!("{}min_{}", if signed { 's' } else { 'u' }, size(bits))
            }
            Self::Absolute { bits } => format!("abs_{}", size(bits)),
            Self::CountOnes { bits } => format!("cnt_{}", size(bits)),
            Self::CountTrailingZeros { bits } => format!("ctz_{}", size(bits)),
            Self::VectorCompare {
                condition,
                bits,
                lane,
            } => {
                let name = match condition {
                    Aarch64VectorCompare::Equal => "cmeq",
                    Aarch64VectorCompare::UnsignedHigher => "cmhi",
                    Aarch64VectorCompare::UnsignedHigherOrSame => "cmhs",
                    Aarch64VectorCompare::SignedGreater => "cmgt",
                    Aarch64VectorCompare::SignedGreaterOrEqual => "cmge",
                    Aarch64VectorCompare::SignedLessOrEqual => "cmle",
                    Aarch64VectorCompare::SignedLess => "cmlt",
                    Aarch64VectorCompare::Test => "cmtst",
                };
                format!("{name}_{}", arrangement(bits, lane))
            }
            Self::TableLookup {
                registers,
                extend,
                bits,
            } => format!(
                "{}{registers}_{}",
                if extend { "tbx" } else { "tbl" },
                arrangement(bits, 8)
            ),
            Self::Extract { bits, byte } => format!("ext_{}_{byte}", arrangement(bits, 8)),
            Self::CountLaneOnes { bits } => format!("cnt_{}", arrangement(bits, 8)),
            Self::Reduce {
                reduction,
                bits,
                lane,
            } => {
                let name = match reduction {
                    Aarch64Reduction::Add => "addv",
                    Aarch64Reduction::UnsignedAddLong => "uaddlv",
                    Aarch64Reduction::SignedAddLong => "saddlv",
                    Aarch64Reduction::UnsignedMaximum => "umaxv",
                    Aarch64Reduction::UnsignedMinimum => "uminv",
                    Aarch64Reduction::SignedMaximum => "smaxv",
                    Aarch64Reduction::SignedMinimum => "sminv",
                };
                format!("{name}_{}", arrangement(bits, lane))
            }
            Self::ShiftRight {
                signed,
                accumulate,
                insert,
                bits,
                lane,
                amount,
            } => {
                let name = match (insert, accumulate, signed) {
                    (true, _, _) => "sri",
                    (_, true, true) => "ssra",
                    (_, true, false) => "usra",
                    (_, false, true) => "sshr",
                    (_, false, false) => "ushr",
                };
                format!("{name}_{}_{amount}", arrangement(bits, lane))
            }
            Self::ShiftLeftInsert { bits, lane, amount } => {
                format!("sli_{}_{amount}", arrangement(bits, lane))
            }
            Self::ShiftLeftLong {
                signed,
                upper,
                lane,
                amount,
            } => format!(
                "{}shll{}_{}_{amount}",
                if signed { 's' } else { 'u' },
                if upper { "2" } else { "" },
                arrangement(64, lane)
            ),
            Self::ShiftRightNarrow {
                upper,
                lane,
                amount,
            } => {
                let base = if amount == 0 { "xtn" } else { "shrn" };
                format!(
                    "{base}{}_{}_{amount}",
                    if upper { "2" } else { "" },
                    arrangement(64, lane)
                )
            }
            Self::ReverseLanes {
                bits,
                lane,
                container,
            } => format!("rev{container}_{}", arrangement(bits, lane)),
            Self::PairwiseAddLong {
                signed,
                accumulate,
                bits,
                lane,
            } => format!(
                "{}{}_{}",
                if signed { 's' } else { 'u' },
                if accumulate { "adalp" } else { "addlp" },
                arrangement(bits, lane)
            ),
            Self::Permute {
                permute,
                bits,
                lane,
            } => {
                let name = match permute {
                    Aarch64Permute::Zip1 => "zip1",
                    Aarch64Permute::Zip2 => "zip2",
                    Aarch64Permute::Unzip1 => "uzp1",
                    Aarch64Permute::Unzip2 => "uzp2",
                    Aarch64Permute::Transpose1 => "trn1",
                    Aarch64Permute::Transpose2 => "trn2",
                };
                format!("{name}_{}", arrangement(bits, lane))
            }
            Self::PolynomialMultiplyLong { upper, lane } => {
                format!(
                    "pmull{}_{}",
                    if upper { "2" } else { "" },
                    arrangement(64, lane)
                )
            }
            Self::ShiftByRegister { signed, bits, lane } => format!(
                "{}shl_{}",
                if signed { 's' } else { 'u' },
                arrangement(bits, lane)
            ),
            Self::AddWide {
                signed,
                upper,
                lane,
            } => format!(
                "{}addw{}_{}",
                if signed { 's' } else { 'u' },
                if upper { "2" } else { "" },
                arrangement(64, lane)
            ),
            Self::Negate { bits, lane } => format!("neg_{}", arrangement(bits, lane)),
            Self::LaneAbsolute { bits, lane } => format!("abs_{}", arrangement(bits, lane)),
            Self::ExclusiveOr3 => "eor3_16b".to_owned(),
            Self::BitClearExclusiveOr => "bcax_16b".to_owned(),
            Self::RotateExclusiveOr => "rax1_2d".to_owned(),
            Self::ExclusiveOrRotate { amount } => format!("xar_2d_{amount}"),
            Self::MultiplyLong {
                signed,
                accumulate,
                subtract,
                upper,
                lane,
            } => format!(
                "{}{}{}_{}",
                if signed { 's' } else { 'u' },
                match (accumulate, subtract) {
                    (false, _) => "mull",
                    (true, false) => "mlal",
                    (true, true) => "mlsl",
                },
                if upper { "2" } else { "" },
                arrangement(128, lane.saturating_mul(2))
            ),
            Self::LaneExtreme {
                signed,
                minimum,
                bits,
                lane,
            } => format!(
                "{}{}_{}",
                if signed { 's' } else { 'u' },
                if minimum { "min" } else { "max" },
                arrangement(bits, lane)
            ),
            Self::MultiplyAccumulateLanes {
                subtract,
                bits,
                lane,
            } => format!(
                "{}_{}",
                if subtract { "mls" } else { "mla" },
                arrangement(bits, lane)
            ),
            Self::AbsoluteDifference {
                signed,
                accumulate,
                bits,
                lane,
            } => format!(
                "{}ab{}_{}",
                if signed { 's' } else { 'u' },
                if accumulate { 'a' } else { 'd' },
                arrangement(bits, lane)
            ),
            Self::AbsoluteDifferenceLong {
                signed,
                accumulate,
                upper,
                lane,
            } => format!(
                "{}ab{}l{}_{}",
                if signed { 's' } else { 'u' },
                if accumulate { 'a' } else { 'd' },
                if upper { "2" } else { "" },
                arrangement(128, lane.saturating_mul(2))
            ),
            Self::HalvingAdd {
                signed,
                rounding,
                subtract,
                bits,
                lane,
            } => format!(
                "{}{}h{}_{}",
                if signed { 's' } else { 'u' },
                if rounding { "r" } else { "" },
                if subtract { "sub" } else { "add" },
                arrangement(bits, lane)
            ),
            Self::AddLong {
                signed,
                subtract,
                upper,
                lane,
            } => format!(
                "{}{}l{}_{}",
                if signed { 's' } else { 'u' },
                if subtract { "sub" } else { "add" },
                if upper { "2" } else { "" },
                arrangement(128, lane.saturating_mul(2))
            ),
            Self::SubtractWide {
                signed,
                upper,
                lane,
            } => format!(
                "{}subw{}_{}",
                if signed { 's' } else { 'u' },
                if upper { "2" } else { "" },
                arrangement(128, lane.saturating_mul(2))
            ),
            Self::RoundingShiftRight {
                signed,
                accumulate,
                bits,
                lane,
                amount,
            } => format!(
                "{}r{}_{}_{amount}",
                if signed { 's' } else { 'u' },
                if accumulate { "sra" } else { "shr" },
                arrangement(bits, lane)
            ),
            Self::RoundingShiftRightNarrow {
                upper,
                lane,
                amount,
            } => format!(
                "rshrn{}_{}_{amount}",
                if upper { "2" } else { "" },
                arrangement(64, lane)
            ),
            Self::Deinterleave3 { quad, lane, index } => format!(
                "ld3_{}_{index}",
                arrangement(if quad { 128 } else { 64 }, lane)
            ),
            Self::Interleave3 { quad, lane, chunk } => format!(
                "st3_{}_{chunk}",
                arrangement(if quad { 128 } else { 64 }, lane)
            ),
            Self::SaturatingAdd {
                signed,
                subtract,
                bits,
                lane,
            } => format!(
                "{}q{}_{}",
                if signed { 's' } else { 'u' },
                if subtract { "sub" } else { "add" },
                arrangement(bits, lane)
            ),
            Self::SaturatingShiftByRegister {
                signed,
                saturating,
                rounding,
                bits,
                lane,
            } => format!(
                "{}{}{}shl_{}",
                if signed { 's' } else { 'u' },
                if saturating { "q" } else { "" },
                if rounding { "r" } else { "" },
                arrangement(bits, lane)
            ),
            Self::SaturatingDoublingMultiplyHigh {
                rounding,
                bits,
                lane,
            } => format!(
                "sq{}dmulh_{}",
                if rounding { "r" } else { "" },
                arrangement(bits, lane)
            ),
            Self::MultiplyLanes { bits, lane } => format!("mul_{}", arrangement(bits, lane)),
            Self::SaturatingNarrow {
                signed_in,
                signed_out,
                upper,
                lane,
            } => format!(
                "{}qxt{}n{}_{}",
                if signed_in { 's' } else { 'u' },
                if signed_in && !signed_out { "u" } else { "" },
                if upper { "2" } else { "" },
                arrangement(64, lane)
            ),
            Self::SaturatingShiftRightNarrow {
                signed_in,
                signed_out,
                rounding,
                upper,
                lane,
                amount,
            } => format!(
                "{}q{}shr{}n{}_{}_{amount}",
                if signed_in { 's' } else { 'u' },
                if rounding { "r" } else { "" },
                if signed_in && !signed_out { "u" } else { "" },
                if upper { "2" } else { "" },
                arrangement(64, lane)
            ),
            Self::AddHighNarrow {
                subtract,
                rounding,
                upper,
                lane,
            } => format!(
                "{}{}hn{}_{}",
                if rounding { "r" } else { "" },
                if subtract { "sub" } else { "add" },
                if upper { "2" } else { "" },
                arrangement(64, lane)
            ),
            Self::PairwiseExtreme {
                signed,
                minimum,
                bits,
                lane,
            } => format!(
                "{}{}p_{}",
                if signed { 's' } else { 'u' },
                if minimum { "min" } else { "max" },
                arrangement(bits, lane)
            ),
            Self::CountLeading { signed, bits, lane } => {
                format!(
                    "cl{}_{}",
                    if signed { 's' } else { 'z' },
                    arrangement(bits, lane)
                )
            }
            Self::SaturatingUnary { negate, bits, lane } => {
                format!(
                    "sq{}_{}",
                    if negate { "neg" } else { "abs" },
                    arrangement(bits, lane)
                )
            }
        }
    }
}

fn crc32(mut crc: u32, data: u128, bytes: u32, polynomial: u32) -> u32 {
    for index in 0..bytes {
        crc ^= ((data >> (8 * index)) & 0xff) as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ polynomial
            } else {
                crc >> 1
            };
        }
    }
    crc
}

fn carryless(left: u128, right: u128, bits: u32) -> u128 {
    let mut product = 0u128;
    for bit in 0..bits {
        if (right >> bit) & 1 != 0 {
            product ^= left << bit;
        }
    }
    product
}

/// Compute an operation from its operands, each already reduced to its
/// width. `None` when the operation or the operand count is malformed.
pub(crate) fn evaluate(op: Aarch64IntrinsicOp, operands: &[u128]) -> Option<u128> {
    if !op.valid() || operands.len() != op.operand_bits().len() {
        return None;
    }
    let widths = op.operand_bits();
    let operand = |index: usize| operands[index] & mask(u32::from(widths[index]));
    Some(match op {
        Aarch64IntrinsicOp::Crc32 {
            castagnoli,
            data_bits,
        } => {
            let polynomial = if castagnoli { 0x82f6_3b78 } else { 0xedb8_8320 };
            u128::from(crc32(
                operand(0) as u32,
                operand(1),
                u32::from(data_bits) / 8,
                polynomial,
            ))
        }
        Aarch64IntrinsicOp::Maximum { signed, bits }
        | Aarch64IntrinsicOp::Minimum { signed, bits } => {
            let bits = u32::from(bits);
            let (left, right) = (operand(0), operand(1));
            let left_first = if signed {
                sign_extend(left, bits) >= sign_extend(right, bits)
            } else {
                left >= right
            };
            let maximum = matches!(op, Aarch64IntrinsicOp::Maximum { .. });
            if left_first == maximum { left } else { right }
        }
        Aarch64IntrinsicOp::Absolute { bits } => {
            let bits = u32::from(bits);
            (sign_extend(operand(0), bits).unsigned_abs()) & mask(bits)
        }
        Aarch64IntrinsicOp::CountOnes { .. } => u128::from(operand(0).count_ones()),
        Aarch64IntrinsicOp::CountTrailingZeros { bits } => {
            u128::from(operand(0).trailing_zeros().min(u32::from(bits)))
        }
        Aarch64IntrinsicOp::VectorCompare {
            condition,
            bits,
            lane,
        } => {
            let (bits, lane) = (u32::from(bits), u32::from(lane));
            let (left, right) = (operand(0), operand(1));
            let mut result = 0;
            for index in 0..bits / lane {
                let (a, b) = (get(left, index, lane), get(right, index, lane));
                let (sa, sb) = (sign_extend(a, lane), sign_extend(b, lane));
                let holds = match condition {
                    Aarch64VectorCompare::Equal => a == b,
                    Aarch64VectorCompare::UnsignedHigher => a > b,
                    Aarch64VectorCompare::UnsignedHigherOrSame => a >= b,
                    Aarch64VectorCompare::SignedGreater => sa > sb,
                    Aarch64VectorCompare::SignedGreaterOrEqual => sa >= sb,
                    Aarch64VectorCompare::SignedLessOrEqual => sa <= sb,
                    Aarch64VectorCompare::SignedLess => sa < sb,
                    Aarch64VectorCompare::Test => a & b != 0,
                };
                if holds {
                    result |= put(u128::MAX, index, lane);
                }
            }
            result
        }
        Aarch64IntrinsicOp::TableLookup {
            registers,
            extend,
            bits,
        } => {
            let registers = usize::from(registers);
            let indices = operand(registers);
            let mut result = if extend { operand(registers + 1) } else { 0 };
            for index in 0..u32::from(bits) / 8 {
                let selector = get(indices, index, 8) as usize;
                if selector < registers * 16 {
                    let table = operand(selector / 16);
                    let byte = get(table, (selector % 16) as u32, 8);
                    result = (result & !put(0xff, index, 8)) | put(byte, index, 8);
                } else if !extend {
                    result &= !put(0xff, index, 8);
                }
            }
            result
        }
        Aarch64IntrinsicOp::Extract { bits, byte } => {
            let bits = u32::from(bits);
            let joined = if bits == 128 {
                // 256 bits: take 16 bytes starting at `byte`.
                let (low, high) = (operand(0), operand(1));
                let shift = u32::from(byte) * 8;
                if shift == 0 {
                    low
                } else {
                    (low >> shift) | (high << (128 - shift))
                }
            } else {
                let joined = operand(0) | (operand(1) << 64);
                (joined >> (u32::from(byte) * 8)) & mask(64)
            };
            joined
        }
        Aarch64IntrinsicOp::CountLaneOnes { bits } => {
            let value = operand(0);
            let mut result = 0;
            for index in 0..u32::from(bits) / 8 {
                result |= put(u128::from(get(value, index, 8).count_ones()), index, 8);
            }
            result
        }
        Aarch64IntrinsicOp::Reduce {
            reduction,
            bits,
            lane,
        } => {
            let (bits, lane) = (u32::from(bits), u32::from(lane));
            let value = operand(0);
            let lanes = (0..bits / lane).map(|index| get(value, index, lane));
            match reduction {
                Aarch64Reduction::Add => lanes.fold(0u128, |a, b| a.wrapping_add(b)) & mask(lane),
                Aarch64Reduction::UnsignedAddLong => lanes.sum::<u128>() & mask(lane * 2),
                Aarch64Reduction::SignedAddLong => {
                    (lanes.map(|v| sign_extend(v, lane)).sum::<i128>() as u128) & mask(lane * 2)
                }
                Aarch64Reduction::UnsignedMaximum => lanes.max().unwrap_or(0),
                Aarch64Reduction::UnsignedMinimum => lanes.min().unwrap_or(0),
                Aarch64Reduction::SignedMaximum => {
                    (lanes.map(|v| sign_extend(v, lane)).max().unwrap_or(0) as u128) & mask(lane)
                }
                Aarch64Reduction::SignedMinimum => {
                    (lanes.map(|v| sign_extend(v, lane)).min().unwrap_or(0) as u128) & mask(lane)
                }
            }
        }
        Aarch64IntrinsicOp::ShiftRight {
            signed,
            accumulate,
            insert,
            bits,
            lane,
            amount,
        } => {
            let (bits, lane, amount) = (u32::from(bits), u32::from(lane), u32::from(amount));
            let source = operand(0);
            let old = if accumulate || insert { operand(1) } else { 0 };
            let mut result = 0;
            for index in 0..bits / lane {
                let value = get(source, index, lane);
                // A signed shift by the full lane width is the sign fill,
                // which a shift by lane - 1 gives.
                let shifted = if signed {
                    ((sign_extend(value, lane) >> amount.min(lane - 1)) as u128) & mask(lane)
                } else if amount >= lane {
                    0
                } else {
                    value >> amount
                };
                let old_lane = get(old, index, lane);
                let lane_value = if insert {
                    if amount >= lane {
                        old_lane
                    } else {
                        let kept = mask(lane) & !(mask(lane) >> amount);
                        (old_lane & kept) | (value >> amount)
                    }
                } else if accumulate {
                    old_lane.wrapping_add(shifted) & mask(lane)
                } else {
                    shifted
                };
                result |= put(lane_value, index, lane);
            }
            result
        }
        Aarch64IntrinsicOp::ShiftLeftInsert { bits, lane, amount } => {
            let (bits, lane, amount) = (u32::from(bits), u32::from(lane), u32::from(amount));
            let (source, old) = (operand(0), operand(1));
            let mut result = 0;
            for index in 0..bits / lane {
                let inserted = (mask(lane) << amount) & mask(lane);
                let value = ((get(source, index, lane) << amount) & inserted)
                    | (get(old, index, lane) & !inserted & mask(lane));
                result |= put(value, index, lane);
            }
            result
        }
        Aarch64IntrinsicOp::ShiftLeftLong {
            signed,
            upper,
            lane,
            amount,
        } => {
            let lane = u32::from(lane);
            let half = if upper { operand(0) >> 64 } else { operand(0) };
            let mut result = 0;
            for index in 0..64 / lane {
                let value = get(half, index, lane);
                let wide = if signed {
                    (sign_extend(value, lane) as u128) & mask(2 * lane)
                } else {
                    value
                };
                result |= put(wide << amount, index, 2 * lane);
            }
            result
        }
        Aarch64IntrinsicOp::ShiftRightNarrow {
            upper,
            lane,
            amount,
        } => {
            let lane = u32::from(lane);
            let source = operand(0);
            let mut narrow = 0;
            for index in 0..64 / lane {
                narrow |= put(get(source, index, 2 * lane) >> amount, index, lane);
            }
            if upper {
                (operand(1) & mask(64)) | (narrow << 64)
            } else {
                narrow
            }
        }
        Aarch64IntrinsicOp::ReverseLanes {
            bits,
            lane,
            container,
        } => {
            let (bits, lane, container) = (u32::from(bits), u32::from(lane), u32::from(container));
            let value = operand(0);
            let per = container / lane;
            let mut result = 0;
            for index in 0..bits / lane {
                let base = index / per * per;
                let source = base + (per - 1 - index % per);
                result |= put(get(value, source, lane), index, lane);
            }
            result
        }
        Aarch64IntrinsicOp::PairwiseAddLong {
            signed,
            accumulate,
            bits,
            lane,
        } => {
            let (bits, lane) = (u32::from(bits), u32::from(lane));
            let source = operand(0);
            let old = if accumulate { operand(1) } else { 0 };
            let mut result = 0;
            for index in 0..bits / lane / 2 {
                let (a, b) = (
                    get(source, 2 * index, lane),
                    get(source, 2 * index + 1, lane),
                );
                let sum = if signed {
                    (sign_extend(a, lane) + sign_extend(b, lane)) as u128
                } else {
                    a + b
                };
                let sum = sum.wrapping_add(get(old, index, 2 * lane));
                result |= put(sum, index, 2 * lane);
            }
            result
        }
        Aarch64IntrinsicOp::Permute {
            permute,
            bits,
            lane,
        } => {
            let (bits, lane) = (u32::from(bits), u32::from(lane));
            let (a, b) = (operand(0), operand(1));
            let count = bits / lane;
            let half = count / 2;
            let element = |index: u32| -> u128 {
                if index < count {
                    get(a, index, lane)
                } else {
                    get(b, index - count, lane)
                }
            };
            let mut result = 0;
            for index in 0..count {
                let pair = index / 2;
                let value = match permute {
                    Aarch64Permute::Zip1 | Aarch64Permute::Zip2 => {
                        let base = if permute == Aarch64Permute::Zip2 {
                            half
                        } else {
                            0
                        };
                        if index % 2 == 0 {
                            get(a, base + pair, lane)
                        } else {
                            get(b, base + pair, lane)
                        }
                    }
                    Aarch64Permute::Unzip1 => element(2 * index),
                    Aarch64Permute::Unzip2 => element(2 * index + 1),
                    Aarch64Permute::Transpose1 | Aarch64Permute::Transpose2 => {
                        let offset = u32::from(permute == Aarch64Permute::Transpose2);
                        if index % 2 == 0 {
                            get(a, 2 * pair + offset, lane)
                        } else {
                            get(b, 2 * pair + offset, lane)
                        }
                    }
                };
                result |= put(value, index, lane);
            }
            result
        }
        Aarch64IntrinsicOp::PolynomialMultiplyLong { upper, lane } => {
            let lane = u32::from(lane);
            let shift = if upper { 64 } else { 0 };
            let (a, b) = (operand(0) >> shift, operand(1) >> shift);
            let mut result = 0;
            for index in 0..64 / lane {
                let product = carryless(get(a, index, lane), get(b, index, lane), lane);
                result |= put(product, index, 2 * lane);
            }
            result
        }
        Aarch64IntrinsicOp::ShiftByRegister { signed, bits, lane } => {
            let (bits, lane) = (u32::from(bits), u32::from(lane));
            let (a, b) = (operand(0), operand(1));
            let mut result = 0;
            for index in 0..bits / lane {
                let value = get(a, index, lane);
                let shift = i32::from(get(b, index, lane) as u8 as i8);
                let shifted = if shift >= 0 {
                    if shift as u32 >= lane {
                        0
                    } else {
                        (value << shift) & mask(lane)
                    }
                } else {
                    let right = shift.unsigned_abs();
                    if signed {
                        ((sign_extend(value, lane) >> right.min(lane - 1)) as u128) & mask(lane)
                    } else if right >= lane {
                        0
                    } else {
                        value >> right
                    }
                };
                result |= put(shifted, index, lane);
            }
            result
        }
        Aarch64IntrinsicOp::AddWide {
            signed,
            upper,
            lane,
        } => {
            let lane = u32::from(lane);
            let wide = operand(0);
            let narrow = if upper { operand(1) >> 64 } else { operand(1) };
            let mut result = 0;
            for index in 0..64 / lane {
                let value = get(narrow, index, lane);
                let extended = if signed {
                    sign_extend(value, lane) as u128
                } else {
                    value
                };
                let sum = get(wide, index, 2 * lane).wrapping_add(extended);
                result |= put(sum, index, 2 * lane);
            }
            result
        }
        Aarch64IntrinsicOp::Negate { bits, lane }
        | Aarch64IntrinsicOp::LaneAbsolute { bits, lane } => {
            let (bits, lane) = (u32::from(bits), u32::from(lane));
            let value = operand(0);
            let negate = matches!(op, Aarch64IntrinsicOp::Negate { .. });
            let mut result = 0;
            for index in 0..bits / lane {
                let lane_value = get(value, index, lane);
                let signed = sign_extend(lane_value, lane);
                let out = if negate || signed < 0 {
                    (lane_value.wrapping_neg()) & mask(lane)
                } else {
                    lane_value
                };
                result |= put(out, index, lane);
            }
            result
        }
        Aarch64IntrinsicOp::ExclusiveOr3 => operand(0) ^ operand(1) ^ operand(2),
        Aarch64IntrinsicOp::BitClearExclusiveOr => operand(0) ^ (operand(1) & !operand(2)),
        Aarch64IntrinsicOp::RotateExclusiveOr | Aarch64IntrinsicOp::ExclusiveOrRotate { .. } => {
            let (a, b) = (operand(0), operand(1));
            let mut result = 0;
            for index in 0..2 {
                let (x, y) = (get(a, index, 64) as u64, get(b, index, 64) as u64);
                let lane = match op {
                    Aarch64IntrinsicOp::ExclusiveOrRotate { amount } => {
                        (x ^ y).rotate_right(u32::from(amount))
                    }
                    _ => x ^ y.rotate_left(1),
                };
                result |= put(u128::from(lane), index, 64);
            }
            result
        }
        Aarch64IntrinsicOp::MultiplyLong {
            signed,
            accumulate,
            subtract,
            upper,
            lane,
        } => {
            let (accumulator, left, right) = if accumulate {
                (Some((operand(0), subtract)), operand(1), operand(2))
            } else {
                (None, operand(0), operand(1))
            };
            long_lanes(
                accumulator,
                left,
                right,
                upper,
                u32::from(lane),
                signed,
                |a, b| a * b,
            )
        }
        Aarch64IntrinsicOp::AbsoluteDifferenceLong {
            signed,
            accumulate,
            upper,
            lane,
        } => {
            let (accumulator, left, right) = if accumulate {
                (Some((operand(0), false)), operand(1), operand(2))
            } else {
                (None, operand(0), operand(1))
            };
            long_lanes(
                accumulator,
                left,
                right,
                upper,
                u32::from(lane),
                signed,
                |a, b| (a - b).abs(),
            )
        }
        Aarch64IntrinsicOp::AddLong {
            signed,
            subtract,
            upper,
            lane,
        } => long_lanes(
            None,
            operand(0),
            operand(1),
            upper,
            u32::from(lane),
            signed,
            |a, b| if subtract { a - b } else { a + b },
        ),
        Aarch64IntrinsicOp::SubtractWide {
            signed,
            upper,
            lane,
        } => {
            let lane = u32::from(lane);
            let wide = operand(0);
            let narrow = if upper { operand(1) >> 64 } else { operand(1) };
            let mut result = 0;
            for index in 0..64 / lane {
                let value = widen(get(narrow, index, lane), lane, signed) as u128;
                let difference = get(wide, index, 2 * lane).wrapping_sub(value);
                result |= put(difference, index, 2 * lane);
            }
            result
        }
        Aarch64IntrinsicOp::LaneExtreme {
            signed,
            minimum,
            bits,
            lane,
        } => {
            let (bits, lane) = (u32::from(bits), u32::from(lane));
            let (a, b) = (operand(0), operand(1));
            let mut result = 0;
            for index in 0..bits / lane {
                let (x, y) = (get(a, index, lane), get(b, index, lane));
                let (wide_x, wide_y) = (widen(x, lane, signed), widen(y, lane, signed));
                let keep_x = if minimum {
                    wide_x <= wide_y
                } else {
                    wide_x >= wide_y
                };
                result |= put(if keep_x { x } else { y }, index, lane);
            }
            result
        }
        Aarch64IntrinsicOp::MultiplyAccumulateLanes {
            subtract,
            bits,
            lane,
        } => {
            let (bits, lane) = (u32::from(bits), u32::from(lane));
            let (old, a, b) = (operand(0), operand(1), operand(2));
            let mut result = 0;
            for index in 0..bits / lane {
                let product = get(a, index, lane).wrapping_mul(get(b, index, lane));
                let previous = get(old, index, lane);
                let value = if subtract {
                    previous.wrapping_sub(product)
                } else {
                    previous.wrapping_add(product)
                };
                result |= put(value, index, lane);
            }
            result
        }
        Aarch64IntrinsicOp::AbsoluteDifference {
            signed,
            accumulate,
            bits,
            lane,
        } => {
            let (bits, lane) = (u32::from(bits), u32::from(lane));
            let (old, a, b) = if accumulate {
                (operand(0), operand(1), operand(2))
            } else {
                (0, operand(0), operand(1))
            };
            let mut result = 0;
            for index in 0..bits / lane {
                let difference = (widen(get(a, index, lane), lane, signed)
                    - widen(get(b, index, lane), lane, signed))
                .unsigned_abs();
                result |= put(get(old, index, lane).wrapping_add(difference), index, lane);
            }
            result
        }
        Aarch64IntrinsicOp::HalvingAdd {
            signed,
            rounding,
            subtract,
            bits,
            lane,
        } => {
            let (bits, lane) = (u32::from(bits), u32::from(lane));
            let (a, b) = (operand(0), operand(1));
            let mut result = 0;
            for index in 0..bits / lane {
                let (x, y) = (
                    widen(get(a, index, lane), lane, signed),
                    widen(get(b, index, lane), lane, signed),
                );
                let total = if subtract {
                    x - y
                } else {
                    x + y + i128::from(rounding)
                };
                result |= put((total >> 1) as u128, index, lane);
            }
            result
        }
        Aarch64IntrinsicOp::RoundingShiftRight {
            signed,
            accumulate,
            bits,
            lane,
            amount,
        } => {
            let (bits, lane, amount) = (u32::from(bits), u32::from(lane), u32::from(amount));
            let source = operand(0);
            let old = if accumulate { operand(1) } else { 0 };
            let round = 1_u128 << (amount - 1);
            let mut result = 0;
            for index in 0..bits / lane {
                let value = get(source, index, lane);
                let shifted = if signed {
                    (((sign_extend(value, lane) + round as i128) >> amount) as u128) & mask(lane)
                } else {
                    ((value + round) >> amount) & mask(lane)
                };
                let old_lane = get(old, index, lane);
                let lane_value = if accumulate {
                    old_lane.wrapping_add(shifted) & mask(lane)
                } else {
                    shifted
                };
                result |= put(lane_value, index, lane);
            }
            result
        }
        Aarch64IntrinsicOp::RoundingShiftRightNarrow {
            upper,
            lane,
            amount,
        } => {
            let (lane, amount) = (u32::from(lane), u32::from(amount));
            let source = operand(0);
            let round = 1_u128 << (amount - 1);
            let mut narrow = 0;
            for index in 0..64 / lane {
                let shifted = (get(source, index, 2 * lane) + round) >> amount;
                narrow |= put(shifted, index, lane);
            }
            if upper {
                (operand(1) & mask(64)) | (narrow << 64)
            } else {
                narrow
            }
        }
        Aarch64IntrinsicOp::Deinterleave3 { quad, lane, index } => {
            let lane = u32::from(lane);
            let count = if quad { 128 } else { 64 } / lane;
            let mut result = 0u128;
            for i in 0..count {
                let k = 3 * i + u32::from(index);
                let chunk = operand((k / count) as usize);
                result |= put(get(chunk, k % count, lane), i, lane);
            }
            result
        }
        Aarch64IntrinsicOp::Interleave3 { quad, lane, chunk } => {
            let lane = u32::from(lane);
            let count = if quad { 128 } else { 64 } / lane;
            let mut result = 0u128;
            for i in 0..count {
                let k = u32::from(chunk) * count + i;
                let reg = operand((k % 3) as usize);
                result |= put(get(reg, k / 3, lane), i, lane);
            }
            result
        }
        Aarch64IntrinsicOp::SaturatingAdd {
            signed,
            subtract,
            bits,
            lane,
        } => {
            let (bits, lane) = (u32::from(bits), u32::from(lane));
            let (a, b) = (operand(0), operand(1));
            let mut result = 0u128;
            for i in 0..bits / lane {
                let (x, y) = (get(a, i, lane), get(b, i, lane));
                let out = if signed {
                    let (sx, sy) = (sign_extend(x, lane), sign_extend(y, lane));
                    let total = if subtract { sx - sy } else { sx + sy };
                    saturate_signed(total, lane)
                } else if subtract {
                    x.saturating_sub(y)
                } else {
                    (x + y).min(mask(lane))
                };
                result |= put(out, i, lane);
            }
            result
        }
        Aarch64IntrinsicOp::SaturatingShiftByRegister {
            signed,
            saturating,
            rounding,
            bits,
            lane,
        } => {
            let (bits, lane) = (u32::from(bits), u32::from(lane));
            let (a, b) = (operand(0), operand(1));
            let mut result = 0u128;
            for i in 0..bits / lane {
                let v = get(a, i, lane);
                let shift = i32::from(get(b, i, lane) as u8 as i8);
                let out = if shift >= 0 {
                    let s = shift as u32;
                    if !saturating {
                        if s >= lane { 0 } else { (v << s) & mask(lane) }
                    } else if signed {
                        let sv = sign_extend(v, lane);
                        if s >= lane {
                            if sv > 0 {
                                mask(lane - 1)
                            } else if sv < 0 {
                                1u128 << (lane - 1)
                            } else {
                                0
                            }
                        } else {
                            saturate_signed(sv << s, lane)
                        }
                    } else if v == 0 {
                        0
                    } else if s >= lane {
                        mask(lane)
                    } else {
                        (v << s).min(mask(lane))
                    }
                } else {
                    let r = shift.unsigned_abs();
                    if r > lane + u32::from(rounding) {
                        if signed && !rounding && sign_extend(v, lane) < 0 {
                            mask(lane)
                        } else {
                            0
                        }
                    } else if signed {
                        let mut sv = sign_extend(v, lane);
                        if rounding && r > 0 {
                            sv += 1i128 << (r - 1);
                        }
                        let shifted = sv >> r.min(126);
                        if saturating {
                            saturate_signed(shifted, lane)
                        } else {
                            (shifted as u128) & mask(lane)
                        }
                    } else {
                        let mut uv = v;
                        if rounding && r > 0 {
                            uv = uv.saturating_add(1u128 << (r - 1));
                        }
                        let shifted = if r >= 128 { 0 } else { uv >> r };
                        if saturating {
                            shifted.min(mask(lane))
                        } else {
                            shifted & mask(lane)
                        }
                    }
                };
                result |= put(out, i, lane);
            }
            result
        }
        Aarch64IntrinsicOp::SaturatingDoublingMultiplyHigh {
            rounding,
            bits,
            lane,
        } => {
            let (bits, lane) = (u32::from(bits), u32::from(lane));
            let (a, b) = (operand(0), operand(1));
            let round = if rounding { 1i128 << (lane - 1) } else { 0 };
            let mut result = 0u128;
            for i in 0..bits / lane {
                let (x, y) = (
                    sign_extend(get(a, i, lane), lane),
                    sign_extend(get(b, i, lane), lane),
                );
                let prod = (2 * x * y + round) >> lane;
                result |= put(saturate_signed(prod, lane), i, lane);
            }
            result
        }
        Aarch64IntrinsicOp::MultiplyLanes { bits, lane } => {
            let (bits, lane) = (u32::from(bits), u32::from(lane));
            let (a, b) = (operand(0), operand(1));
            let mut result = 0u128;
            for i in 0..bits / lane {
                result |= put(get(a, i, lane).wrapping_mul(get(b, i, lane)), i, lane);
            }
            result
        }
        Aarch64IntrinsicOp::SaturatingNarrow {
            signed_in,
            signed_out,
            upper,
            lane,
        } => {
            let lane = u32::from(lane);
            let src = operand(0);
            let mut narrow = 0u128;
            for i in 0..64 / lane {
                let val = widen(get(src, i, 2 * lane), 2 * lane, signed_in);
                let sat = if signed_out {
                    saturate_signed(val, lane)
                } else {
                    saturate_unsigned(val, lane)
                };
                narrow |= put(sat, i, lane);
            }
            if upper {
                (operand(1) & mask(64)) | (narrow << 64)
            } else {
                narrow
            }
        }
        Aarch64IntrinsicOp::SaturatingShiftRightNarrow {
            signed_in,
            signed_out,
            rounding,
            upper,
            lane,
            amount,
        } => {
            let (lane, amount) = (u32::from(lane), u32::from(amount));
            let src = operand(0);
            let round = if rounding { 1i128 << (amount - 1) } else { 0 };
            let mut narrow = 0u128;
            for i in 0..64 / lane {
                let val = (widen(get(src, i, 2 * lane), 2 * lane, signed_in) + round) >> amount;
                let sat = if signed_out {
                    saturate_signed(val, lane)
                } else {
                    saturate_unsigned(val, lane)
                };
                narrow |= put(sat, i, lane);
            }
            if upper {
                (operand(1) & mask(64)) | (narrow << 64)
            } else {
                narrow
            }
        }
        Aarch64IntrinsicOp::AddHighNarrow {
            subtract,
            rounding,
            upper,
            lane,
        } => {
            let lane = u32::from(lane);
            let wide = 2 * lane;
            let (a, b) = (operand(0), operand(1));
            let round = if rounding { 1u128 << (lane - 1) } else { 0 };
            let mut narrow = 0u128;
            for i in 0..64 / lane {
                let (x, y) = (get(a, i, wide), get(b, i, wide));
                let res = if subtract {
                    x.wrapping_sub(y).wrapping_add(round) >> lane
                } else {
                    (x + y + round) >> lane
                };
                narrow |= put(res, i, lane);
            }
            if upper {
                (operand(2) & mask(64)) | (narrow << 64)
            } else {
                narrow
            }
        }
        Aarch64IntrinsicOp::PairwiseExtreme {
            signed,
            minimum,
            bits,
            lane,
        } => {
            let (bits, lane) = (u32::from(bits), u32::from(lane));
            let (a, b) = (operand(0), operand(1));
            let count = bits / lane;
            let half = count / 2;
            let mut result = 0u128;
            for i in 0..count {
                let (src, idx) = if i < half {
                    (a, 2 * i)
                } else {
                    (b, 2 * (i - half))
                };
                let (x, y) = (get(src, idx, lane), get(src, idx + 1, lane));
                let (wx, wy) = (widen(x, lane, signed), widen(y, lane, signed));
                let keep_x = if minimum { wx <= wy } else { wx >= wy };
                result |= put(if keep_x { x } else { y }, i, lane);
            }
            result
        }
        Aarch64IntrinsicOp::CountLeading { signed, bits, lane } => {
            let (bits, lane) = (u32::from(bits), u32::from(lane));
            let a = operand(0);
            let mut result = 0u128;
            for i in 0..bits / lane {
                let v = get(a, i, lane);
                let count = if signed {
                    let sign = (v >> (lane - 1)) & 1;
                    let norm = if sign == 1 { (!v) & mask(lane) } else { v };
                    let shifted = norm << (128 - lane);
                    shifted.leading_zeros().saturating_sub(1).min(lane - 1)
                } else {
                    (v << (128 - lane)).leading_zeros().min(lane)
                };
                result |= put(u128::from(count), i, lane);
            }
            result
        }
        Aarch64IntrinsicOp::SaturatingUnary { negate, bits, lane } => {
            let (bits, lane) = (u32::from(bits), u32::from(lane));
            let a = operand(0);
            let mut result = 0u128;
            for i in 0..bits / lane {
                let sv = sign_extend(get(a, i, lane), lane);
                let target = if negate { -sv } else { sv.abs() };
                result |= put(saturate_signed(target, lane), i, lane);
            }
            result
        }
    })
}

fn saturate_signed(value: i128, bits: u32) -> u128 {
    let limit = 1i128 << (bits - 1);
    (value.clamp(-limit, limit - 1) as u128) & mask(bits)
}

fn saturate_unsigned(value: i128, bits: u32) -> u128 {
    value.clamp(0, mask(bits) as i128) as u128
}

/// A lane value, sign- or zero-extended to 128 bits.
fn widen(value: u128, lane: u32, signed: bool) -> i128 {
    if signed {
        sign_extend(value, lane)
    } else {
        value as i128
    }
}

/// Lanes of `lane` bits from the low or high half of two operands,
/// combined into lanes twice as wide, and added to or subtracted from
/// (`(old, true)`) the lanes of an accumulator. Each lane wraps.
fn long_lanes(
    accumulator: Option<(u128, bool)>,
    left: u128,
    right: u128,
    upper: bool,
    lane: u32,
    signed: bool,
    combine: impl Fn(i128, i128) -> i128,
) -> u128 {
    let (left, right) = if upper {
        (left >> 64, right >> 64)
    } else {
        (left, right)
    };
    let wide = 2 * lane;
    let mut result = 0;
    for index in 0..64 / lane {
        let value = combine(
            widen(get(left, index, lane), lane, signed),
            widen(get(right, index, lane), lane, signed),
        ) as u128;
        let value = match accumulator {
            Some((old, subtract)) => {
                let old = get(old, index, wide);
                if subtract {
                    old.wrapping_sub(value)
                } else {
                    old.wrapping_add(value)
                }
            }
            None => value,
        };
        result |= put(value, index, wide);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_the_standard_check_values() {
        // CRC-32 and CRC-32C of "123456789", with the inversions the
        // instructions leave to software.
        let mut crc = !0u32;
        for byte in b"123456789" {
            crc = evaluate(
                Aarch64IntrinsicOp::Crc32 {
                    castagnoli: false,
                    data_bits: 8,
                },
                &[u128::from(crc), u128::from(*byte)],
            )
            .unwrap() as u32;
        }
        assert_eq!(!crc, 0xcbf4_3926);
        let mut crc = !0u32;
        for byte in b"123456789" {
            crc = evaluate(
                Aarch64IntrinsicOp::Crc32 {
                    castagnoli: true,
                    data_bits: 8,
                },
                &[u128::from(crc), u128::from(*byte)],
            )
            .unwrap() as u32;
        }
        assert_eq!(!crc, 0xe306_9283);
        // Eight bytes at once equal eight single bytes.
        let data = u64::from_le_bytes(*b"12345678");
        let wide = evaluate(
            Aarch64IntrinsicOp::Crc32 {
                castagnoli: true,
                data_bits: 64,
            },
            &[0xffff_ffff, u128::from(data)],
        )
        .unwrap();
        let mut narrow = 0xffff_ffffu128;
        for byte in b"12345678" {
            narrow = evaluate(
                Aarch64IntrinsicOp::Crc32 {
                    castagnoli: true,
                    data_bits: 8,
                },
                &[narrow, u128::from(*byte)],
            )
            .unwrap();
        }
        assert_eq!(wide, narrow);
    }

    #[test]
    fn schema_60_integer_lanes_compute_each_lane() {
        let run = |op, operands: &[u128]| evaluate(op, operands).unwrap();
        let mull = |signed, accumulate, subtract, upper, lane| Aarch64IntrinsicOp::MultiplyLong {
            signed,
            accumulate,
            subtract,
            upper,
            lane,
        };
        // UMULL .8h: 255 * 255 and 2 * 3.
        assert_eq!(
            run(mull(false, false, false, false, 8), &[0x02ff, 0x03ff]),
            0x0006_fe01
        );
        // SMULL .8h: -1 * 2.
        assert_eq!(
            run(mull(true, false, false, false, 8), &[0xff, 0x02]),
            0xfffe
        );
        // UMLAL: 1 + 16 * 16; UMLSL: 0 - 1 * 1 wraps in the 16-bit lane.
        assert_eq!(
            run(mull(false, true, false, false, 8), &[1, 0x10, 0x10]),
            0x0101
        );
        assert_eq!(run(mull(false, true, true, false, 8), &[0, 1, 1]), 0xffff);
        // UMULL2 reads the high halves.
        assert_eq!(
            run(mull(false, false, false, true, 32), &[3 << 64, 5 << 64]),
            15
        );
        // SMAX/UMAX .2s.
        let extreme = |signed, minimum| Aarch64IntrinsicOp::LaneExtreme {
            signed,
            minimum,
            bits: 64,
            lane: 32,
        };
        let (a, b) = (0x0000_0005_ffff_ffff, 0x0000_0003_0000_0001);
        assert_eq!(run(extreme(true, false), &[a, b]), 0x0000_0005_0000_0001);
        assert_eq!(run(extreme(false, false), &[a, b]), 0x0000_0005_ffff_ffff);
        assert_eq!(run(extreme(true, true), &[a, b]), 0x0000_0003_ffff_ffff);
        // MLA and MLS .2s: 10 + 3 * 4 and 10 - 3 * 4.
        let mla = |subtract| Aarch64IntrinsicOp::MultiplyAccumulateLanes {
            subtract,
            bits: 64,
            lane: 32,
        };
        assert_eq!(run(mla(false), &[10, 3, 4]), 22);
        assert_eq!(run(mla(true), &[10, 3, 4]), 0xffff_fffe);
        // UABD and SABD .8b; UABA adds to the old lane.
        let abd = |signed, accumulate| Aarch64IntrinsicOp::AbsoluteDifference {
            signed,
            accumulate,
            bits: 64,
            lane: 8,
        };
        assert_eq!(run(abd(false, false), &[3, 10]), 7);
        assert_eq!(run(abd(true, false), &[0x80, 0x7f]), 0xff);
        assert_eq!(run(abd(false, true), &[5, 1, 4]), 8);
        // UABAL: 5 + |1 - 4| in a 16-bit lane.
        let abal = Aarch64IntrinsicOp::AbsoluteDifferenceLong {
            signed: false,
            accumulate: true,
            upper: false,
            lane: 8,
        };
        assert_eq!(run(abal, &[5, 1, 4]), 8);
        // UHADD, URHADD, UHSUB .8b.
        let halve = |rounding, subtract| Aarch64IntrinsicOp::HalvingAdd {
            signed: false,
            rounding,
            subtract,
            bits: 64,
            lane: 8,
        };
        assert_eq!(run(halve(false, false), &[1, 2]), 1);
        assert_eq!(run(halve(true, false), &[1, 2]), 2);
        assert_eq!(run(halve(false, true), &[1, 2]), 0xff);
        // UADDL, USUBL, SADDL .8h.
        let long = |signed, subtract| Aarch64IntrinsicOp::AddLong {
            signed,
            subtract,
            upper: false,
            lane: 8,
        };
        assert_eq!(run(long(false, false), &[0xff, 0xff]), 0x1fe);
        assert_eq!(run(long(false, true), &[0, 1]), 0xffff);
        assert_eq!(run(long(true, false), &[0xff, 0xff]), 0xfffe);
        // USUBW .8h: 0x100 - 1.
        let subw = Aarch64IntrinsicOp::SubtractWide {
            signed: false,
            upper: false,
            lane: 8,
        };
        assert_eq!(run(subw, &[0x0100, 0x01]), 0x00ff);
    }

    #[test]
    fn schema_60_integer_lanes_name_and_reject_reserved_shapes() {
        let names = [
            (
                Aarch64IntrinsicOp::MultiplyLong {
                    signed: false,
                    accumulate: false,
                    subtract: false,
                    upper: false,
                    lane: 8,
                },
                "umull_8h",
            ),
            (
                Aarch64IntrinsicOp::MultiplyLong {
                    signed: true,
                    accumulate: true,
                    subtract: false,
                    upper: true,
                    lane: 16,
                },
                "smlal2_4s",
            ),
            (
                Aarch64IntrinsicOp::LaneExtreme {
                    signed: true,
                    minimum: false,
                    bits: 128,
                    lane: 32,
                },
                "smax_4s",
            ),
            (
                Aarch64IntrinsicOp::HalvingAdd {
                    signed: false,
                    rounding: true,
                    subtract: false,
                    bits: 128,
                    lane: 16,
                },
                "urhadd_8h",
            ),
            (
                Aarch64IntrinsicOp::SubtractWide {
                    signed: true,
                    upper: true,
                    lane: 16,
                },
                "ssubw2_4s",
            ),
            (
                Aarch64IntrinsicOp::RoundingShiftRight {
                    signed: false,
                    accumulate: false,
                    bits: 128,
                    lane: 16,
                    amount: 8,
                },
                "urshr_8h_8",
            ),
            (
                Aarch64IntrinsicOp::RoundingShiftRightNarrow {
                    upper: true,
                    lane: 8,
                    amount: 7,
                },
                "rshrn2_8b_7",
            ),
        ];
        for (op, name) in names {
            assert!(op.valid(), "{name}");
            assert_eq!(op.name(), name);
        }
        let urshr = Aarch64IntrinsicOp::RoundingShiftRight {
            signed: false,
            accumulate: false,
            bits: 64,
            lane: 16,
            amount: 4,
        };
        assert_eq!(evaluate(urshr, &[0x0018]), Some(2));
        let srsra = Aarch64IntrinsicOp::RoundingShiftRight {
            signed: true,
            accumulate: true,
            bits: 64,
            lane: 16,
            amount: 1,
        };
        assert_eq!(evaluate(srsra, &[0xffff, 10]), Some(10));
        let rshrn = Aarch64IntrinsicOp::RoundingShiftRightNarrow {
            upper: false,
            lane: 8,
            amount: 8,
        };
        assert_eq!(evaluate(rshrn, &[0x0380]), Some(4));
        for op in [
            Aarch64IntrinsicOp::MultiplyLong {
                signed: false,
                accumulate: false,
                subtract: false,
                upper: false,
                lane: 64,
            },
            Aarch64IntrinsicOp::MultiplyLong {
                signed: false,
                accumulate: false,
                subtract: true,
                upper: false,
                lane: 8,
            },
            Aarch64IntrinsicOp::LaneExtreme {
                signed: true,
                minimum: false,
                bits: 128,
                lane: 64,
            },
            Aarch64IntrinsicOp::HalvingAdd {
                signed: true,
                rounding: true,
                subtract: true,
                bits: 64,
                lane: 8,
            },
        ] {
            assert!(!op.valid(), "{op:?}");
            assert_eq!(evaluate(op, &[0, 0, 0]), None);
        }
    }

    #[test]
    fn lane_operations() {
        let op = |op| move |operands: &[u128]| evaluate(op, operands).unwrap();
        let cmhi = op(Aarch64IntrinsicOp::VectorCompare {
            condition: Aarch64VectorCompare::UnsignedHigher,
            bits: 64,
            lane: 8,
        });
        assert_eq!(
            cmhi(&[0x0102_0304_0506_0708, 0x0807_0605_0403_0201]),
            0xffff_ffff
        );
        let tbl = op(Aarch64IntrinsicOp::TableLookup {
            registers: 1,
            extend: false,
            bits: 128,
        });
        let table = 0x0f0e_0d0c_0b0a_0908_0706_0504_0302_0100u128;
        assert_eq!(tbl(&[table, 0x10_0f_01_00]), 0x00_0f_01_00);
        let ext = op(Aarch64IntrinsicOp::Extract { bits: 128, byte: 8 });
        assert_eq!(ext(&[1 | (2 << 64), 3 | (4 << 64)]), 2 | (3 << 64));
        let uaddlv = op(Aarch64IntrinsicOp::Reduce {
            reduction: Aarch64Reduction::UnsignedAddLong,
            bits: 64,
            lane: 8,
        });
        assert_eq!(uaddlv(&[0xffff_ffff_ffff_ffff]), 8 * 255);
        let sri = op(Aarch64IntrinsicOp::ShiftRight {
            signed: false,
            accumulate: false,
            insert: true,
            bits: 64,
            lane: 32,
            amount: 20,
        });
        assert_eq!(sri(&[0xffff_ffff, 0x1234_5678]), 0x1234_5fff);
        let zip1 = op(Aarch64IntrinsicOp::Permute {
            permute: Aarch64Permute::Zip1,
            bits: 64,
            lane: 8,
        });
        assert_eq!(zip1(&[0x0403_0201, 0x0807_0605]), 0x0804_0703_0602_0501);
        let pmull = op(Aarch64IntrinsicOp::PolynomialMultiplyLong {
            upper: false,
            lane: 64,
        });
        assert_eq!(pmull(&[0b11, 0b11]), 0b101);
        let rev32 = op(Aarch64IntrinsicOp::ReverseLanes {
            bits: 64,
            lane: 16,
            container: 32,
        });
        assert_eq!(rev32(&[0x0004_0003_0002_0001]), 0x0003_0004_0001_0002);
        let ushl = op(Aarch64IntrinsicOp::ShiftByRegister {
            signed: false,
            bits: 64,
            lane: 32,
        });
        assert_eq!(
            ushl(&[0x8000_0000_0000_0010, 0xff_0000_0002]),
            0x4000_0000_0000_0040
        );
        // Batch 7 schema-60 intrinsics.
        let lanes = |vals: [u16; 4]| {
            u128::from(vals[0])
                | (u128::from(vals[1]) << 16)
                | (u128::from(vals[2]) << 32)
                | (u128::from(vals[3]) << 48)
        };
        let orig = [
            lanes([0, 1, 2, 3]),
            lanes([4, 5, 6, 7]),
            lanes([8, 9, 10, 11]),
        ];
        let deint = [0, 1, 2].map(|index| {
            evaluate(
                Aarch64IntrinsicOp::Deinterleave3 {
                    quad: false,
                    lane: 16,
                    index,
                },
                &orig,
            )
            .unwrap()
        });
        assert_eq!(
            deint,
            [
                lanes([0, 3, 6, 9]),
                lanes([1, 4, 7, 10]),
                lanes([2, 5, 8, 11])
            ]
        );
        for chunk in 0..3 {
            let reint = evaluate(
                Aarch64IntrinsicOp::Interleave3 {
                    quad: false,
                    lane: 16,
                    chunk,
                },
                &deint,
            )
            .unwrap();
            assert_eq!(reint, orig[chunk as usize]);
        }
        let sqadd = op(Aarch64IntrinsicOp::SaturatingAdd {
            signed: true,
            subtract: false,
            bits: 64,
            lane: 8,
        });
        assert_eq!(sqadd(&[0x807f, 0x8001]), 0x807f);
        let uqsub = op(Aarch64IntrinsicOp::SaturatingAdd {
            signed: false,
            subtract: true,
            bits: 64,
            lane: 16,
        });
        assert_eq!(uqsub(&[0x0010_0002, 0x0005_0005]), 0x000b_0000);
        let sqrshl = op(Aarch64IntrinsicOp::SaturatingShiftByRegister {
            signed: true,
            saturating: true,
            rounding: true,
            bits: 64,
            lane: 16,
        });
        assert_eq!(sqrshl(&[0x4000_0007, 0x0002_ffff]), 0x7fff_0004);
        let sqdmulh = op(Aarch64IntrinsicOp::SaturatingDoublingMultiplyHigh {
            rounding: false,
            bits: 64,
            lane: 16,
        });
        assert_eq!(sqdmulh(&[0x8000_4000, 0x8000_4000]), 0x7fff_2000);
        let sqrdmulh = op(Aarch64IntrinsicOp::SaturatingDoublingMultiplyHigh {
            rounding: true,
            bits: 64,
            lane: 16,
        });
        assert_eq!(sqrdmulh(&[0x4000, 0x4001]), 0x2001);
        let mul = op(Aarch64IntrinsicOp::MultiplyLanes { bits: 64, lane: 16 });
        assert_eq!(mul(&[0x0003_8000, 0x0004_0002]), 0x000c_0000);
        let sqxtn2 = op(Aarch64IntrinsicOp::SaturatingNarrow {
            signed_in: true,
            signed_out: false,
            upper: true,
            lane: 16,
        });
        assert_eq!(
            sqxtn2(&[0x0001_0000_ffff_ffff_u128, 0x1234_5678_9abc_def0_u128]),
            (0xffff_0000_u128 << 64) | 0x1234_5678_9abc_def0_u128
        );
        let sqrshrn = op(Aarch64IntrinsicOp::SaturatingShiftRightNarrow {
            signed_in: true,
            signed_out: true,
            rounding: true,
            upper: false,
            lane: 16,
            amount: 1,
        });
        assert_eq!(sqrshrn(&[0x0001_ffff_0000_0003]), 0x7fff_0002);
        let rsubhn2 = op(Aarch64IntrinsicOp::AddHighNarrow {
            subtract: true,
            rounding: true,
            upper: true,
            lane: 16,
        });
        assert_eq!(
            rsubhn2(&[0x0002_8000_u128, 0x0000_0000_u128, 0xaaaa_u128]),
            (0x0003_u128 << 64) | 0xaaaa_u128
        );
        let smaxp = op(Aarch64IntrinsicOp::PairwiseExtreme {
            signed: true,
            minimum: false,
            bits: 64,
            lane: 16,
        });
        assert_eq!(
            smaxp(&[0xfffd_0005_fffe_0001, 0x0009_0004_fff0_fffe]),
            0x0009_fffe_0005_0001
        );
        let cls = op(Aarch64IntrinsicOp::CountLeading {
            signed: true,
            bits: 64,
            lane: 16,
        });
        let clz = op(Aarch64IntrinsicOp::CountLeading {
            signed: false,
            bits: 64,
            lane: 16,
        });
        assert_eq!(cls(&[0x7fff_8000_ffff_0001]), 0x0000_0000_000f_000e);
        assert_eq!(clz(&[0x7fff_8000_ffff_0001]), 0x0001_0000_0000_000f);
        // Malformed shapes evaluate to nothing.
        assert!(evaluate(Aarch64IntrinsicOp::Extract { bits: 64, byte: 8 }, &[0, 0]).is_none());
        assert!(evaluate(Aarch64IntrinsicOp::CountOnes { bits: 64 }, &[]).is_none());
    }
}
