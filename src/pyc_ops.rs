//! Version-aware CPython wordcode instruction decoder (Python 3.6–3.14).

use serde::Serialize;

use crate::pyc::{MarshalValue, PycCodeObject};

#[derive(Debug, Clone, Serialize)]
pub struct PycDecodedInstruction {
    pub offset: usize,
    pub end_offset: usize,
    pub opcode: u8,
    pub opname: &'static str,
    pub arg: u32,
    pub operand: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jump_target: Option<usize>,
    pub bytes: String,
    #[serde(skip)]
    pub kind: OpKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum JumpDir {
    AbsoluteWord,
    AbsoluteByte,
    RelativeForwardByte,
    RelativeForwardWord,
    RelativeBackwardWord,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryOp {
    Positive,
    Negative,
    Not,
    Invert,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmpKind {
    Lt,
    Le,
    Eq,
    Ne,
    Gt,
    Ge,
    In,
    NotIn,
    Is,
    IsNot,
    ExcMatch,
    Bad,
}

impl CmpKind {
    pub fn symbol(self) -> &'static str {
        match self {
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Eq => "==",
            Self::Ne => "!=",
            Self::Gt => ">",
            Self::Ge => ">=",
            Self::In => "in",
            Self::NotIn => "not in",
            Self::Is => "is",
            Self::IsNot => "is not",
            Self::ExcMatch => "matches_exc",
            Self::Bad => "?",
        }
    }

    pub fn from_classic(index: u32) -> Self {
        match index {
            0 => Self::Lt,
            1 => Self::Le,
            2 => Self::Eq,
            3 => Self::Ne,
            4 => Self::Gt,
            5 => Self::Ge,
            6 => Self::In,
            7 => Self::NotIn,
            8 => Self::Is,
            9 => Self::IsNot,
            10 => Self::ExcMatch,
            _ => Self::Bad,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpKind {
    Nop,
    Resume,
    Cache,
    PushNull,
    PopTop,
    DupTop,
    DupTopTwo,
    RotTwo,
    RotThree,
    RotFour,
    Copy(u32),
    Swap(u32),
    LoadConst(u32),
    ReturnConst(u32),
    LoadName(u32),
    StoreName(u32),
    DeleteName(u32),
    LoadGlobal { index: u32, push_null: bool },
    LoadFromDictOrGlobals(u32),
    LoadFromDictOrDeref(u32),
    LoadFast(u32),
    LoadFastPair { first: u32, second: u32 },
    StoreFast(u32),
    StoreFastLoadFast { store: u32, load: u32 },
    StoreFastPair { first: u32, second: u32 },
    DeleteFast(u32),
    LoadDeref(u32),
    StoreDeref(u32),
    DeleteDeref(u32),
    MakeCell(u32),
    CopyFreeVars(u32),
    LoadAttr { index: u32, self_or_null: bool },
    LoadMethod(u32),
    LoadSuperAttr { index: u32, push_null: bool },
    StoreAttr(u32),
    DeleteAttr(u32),
    LoadBuildClass,
    LoadAssertionError,
    LoadLocals,
    BinarySubscr,
    BinarySlice,
    StoreSubscr,
    StoreSlice,
    DeleteSubscr,
    Unary(UnaryOp),
    BinaryOp(u32),
    ClassicBinary(&'static str),
    Compare(CmpKind),
    IsOp(bool),
    ContainsOp(bool),
    ToBool,
    GetIter,
    GetLen,
    GetAwaitable,
    GetYieldFromIter,
    GetAiter,
    GetAnext,
    BuildTuple(u32),
    BuildList(u32),
    BuildSet(u32),
    BuildMap(u32),
    BuildConstKeyMap(u32),
    BuildString(u32),
    BuildSlice(u32),
    UnpackSequence(u32),
    UnpackEx(u32),
    ListAppend(u32),
    ListExtend(u32),
    SetAdd(u32),
    SetUpdate(u32),
    MapAdd(u32),
    DictUpdate(u32),
    DictMerge(u32),
    FormatSimple,
    FormatWithSpec,
    FormatValue(u32),
    ConvertValue(u32),
    ImportName(u32),
    ImportFrom(u32),
    ImportStar,
    MakeFunction { has_qualname: bool, arg: u32 },
    SetFunctionAttribute(u32),
    Call(u32),
    CallKw(u32),
    CallMethod(u32),
    CallFunctionEx(u32),
    Precall(u32),
    KwNames(u32),
    CallIntrinsic1(u32),
    CallIntrinsic2(u32),
    ForIter(usize),
    EndFor,
    EndSend,
    Jump(usize),
    PopJumpIfFalse(usize),
    PopJumpIfTrue(usize),
    PopJumpIfNone(usize),
    PopJumpIfNotNone(usize),
    JumpIfFalseOrPop(usize),
    JumpIfTrueOrPop(usize),
    JumpIfNotExcMatch(usize),
    ReturnValue,
    ReturnGenerator,
    YieldValue,
    YieldFrom,
    Send(usize),
    RaiseVarargs(u32),
    Reraise(u32),
    PushExcInfo,
    CheckExcMatch,
    CheckEgMatch,
    PopExcept,
    PopBlock,
    SetupFinally(usize),
    SetupWith(usize),
    BeforeWith,
    WithExceptStart,
    SetupAnnotations,
    MatchMapping,
    MatchSequence,
    MatchKeys,
    MatchClass(u32),
    Unsupported,
}

pub struct DecodedSequence {
    pub instructions: Vec<PycDecodedInstruction>,
    pub decoded_bytes: usize,
    pub unsupported: usize,
    pub diagnostics: Vec<String>,
}

pub fn decode_instructions(version: (u8, u8), co: &PycCodeObject) -> DecodedSequence {
    let bytes = &co.code;
    let mut out = Vec::new();
    let mut diagnostics = Vec::new();
    let mut unsupported = 0usize;

    if version < (3, 6) {
        diagnostics.push(format!(
            "Python {}.{} uses variable-length pre-wordcode opcodes; full wordcode decoding requires Python 3.6+",
            version.0, version.1
        ));
        return DecodedSequence {
            instructions: out,
            decoded_bytes: 0,
            unsupported: 1,
            diagnostics,
        };
    }

    if bytes.len() % 2 != 0 {
        diagnostics.push(format!(
            "wordcode buffer has odd byte length ({}); trailing byte ignored",
            bytes.len()
        ));
    }

    let word_count = bytes.len() / 2;
    let mut i = 0usize;
    let mut ext_arg: u32 = 0;
    let mut ext_start: Option<usize> = None;

    while i < word_count {
        let word_off = i * 2;
        let opcode = bytes[word_off];
        let raw_arg = u32::from(bytes[word_off + 1]);
        let full_arg = (ext_arg << 8) | raw_arg;

        if is_extended_arg(version, opcode) {
            if ext_start.is_none() {
                ext_start = Some(word_off);
            }
            ext_arg = full_arg & 0x00ff_ffff;
            i += 1;
            continue;
        }

        let start_offset = ext_start.unwrap_or(word_off);
        ext_arg = 0;
        ext_start = None;

        let spec = lookup_opcode(version, opcode, full_arg);
        let caches = if i + 1 + spec.cache_words <= word_count {
            spec.cache_words
        } else {
            diagnostics.push(format!(
                "truncated inline cache words for {} at offset 0x{word_off:x}",
                spec.name
            ));
            0
        };
        let end_offset = (i + 1 + caches) * 2;
        let jump_target = compute_jump(version, spec.jump, word_off, end_offset, full_arg);
        let operand = format_operand(co, spec.kind, full_arg, jump_target);
        if matches!(spec.kind, OpKind::Unsupported) {
            unsupported += 1;
        }

        let raw_slice = &bytes[start_offset..end_offset.min(bytes.len())];
        out.push(PycDecodedInstruction {
            offset: start_offset,
            end_offset,
            opcode,
            opname: spec.name,
            arg: full_arg,
            operand,
            jump_target,
            bytes: hex_bytes(raw_slice),
            kind: finalize_jump_kind(spec.kind, jump_target),
        });
        i += 1 + caches;
    }

    if unsupported > 0 {
        diagnostics.push(format!(
            "{unsupported} instruction(s) use unmodeled opcode(s) for Python {}.{}",
            version.0, version.1
        ));
    }

    DecodedSequence {
        instructions: out,
        decoded_bytes: word_count * 2,
        unsupported,
        diagnostics,
    }
}

fn finalize_jump_kind(kind: OpKind, target: Option<usize>) -> OpKind {
    let Some(t) = target else {
        return kind;
    };
    match kind {
        OpKind::ForIter(_) => OpKind::ForIter(t),
        OpKind::Jump(_) => OpKind::Jump(t),
        OpKind::PopJumpIfFalse(_) => OpKind::PopJumpIfFalse(t),
        OpKind::PopJumpIfTrue(_) => OpKind::PopJumpIfTrue(t),
        OpKind::PopJumpIfNone(_) => OpKind::PopJumpIfNone(t),
        OpKind::PopJumpIfNotNone(_) => OpKind::PopJumpIfNotNone(t),
        OpKind::JumpIfFalseOrPop(_) => OpKind::JumpIfFalseOrPop(t),
        OpKind::JumpIfTrueOrPop(_) => OpKind::JumpIfTrueOrPop(t),
        OpKind::JumpIfNotExcMatch(_) => OpKind::JumpIfNotExcMatch(t),
        OpKind::Send(_) => OpKind::Send(t),
        OpKind::SetupFinally(_) => OpKind::SetupFinally(t),
        OpKind::SetupWith(_) => OpKind::SetupWith(t),
        other => other,
    }
}

struct OpSpec {
    name: &'static str,
    kind: OpKind,
    cache_words: usize,
    jump: Option<JumpDir>,
}

impl OpSpec {
    const fn new(name: &'static str, kind: OpKind) -> Self {
        Self {
            name,
            kind,
            cache_words: 0,
            jump: None,
        }
    }

    const fn cache(mut self, cache_words: usize) -> Self {
        self.cache_words = cache_words;
        self
    }

    const fn jump(mut self, dir: JumpDir) -> Self {
        self.jump = Some(dir);
        self
    }
}

fn is_extended_arg(version: (u8, u8), opcode: u8) -> bool {
    if version >= (3, 13) {
        opcode == 71
    } else {
        opcode == 144
    }
}

fn compute_jump(
    version: (u8, u8),
    dir: Option<JumpDir>,
    _instr_offset: usize,
    end_offset: usize,
    arg: u32,
) -> Option<usize> {
    let dir = dir?;
    let a = usize::try_from(arg).ok()?;
    Some(match dir {
        JumpDir::AbsoluteWord => a.saturating_mul(2),
        JumpDir::AbsoluteByte => {
            if version >= (3, 10) {
                a.saturating_mul(2)
            } else {
                a
            }
        }
        JumpDir::RelativeForwardByte => {
            if version >= (3, 10) {
                end_offset.saturating_add(a.saturating_mul(2))
            } else {
                end_offset.saturating_add(a)
            }
        }
        JumpDir::RelativeForwardWord => end_offset.saturating_add(a.saturating_mul(2)),
        JumpDir::RelativeBackwardWord => end_offset.saturating_sub(a.saturating_mul(2)),
    })
}

fn lookup_opcode(version: (u8, u8), opcode: u8, arg: u32) -> OpSpec {
    if version >= (3, 13) {
        lookup_313(opcode, arg)
    } else if version >= (3, 12) {
        lookup_312(opcode, arg)
    } else if version >= (3, 11) {
        lookup_311(opcode, arg)
    } else {
        lookup_classic(version, opcode, arg)
    }
}

/// Verified against CPython 3.13.17 (`opcode.opmap` & `opcode._inline_cache_entries`).
fn lookup_313(opcode: u8, arg: u32) -> OpSpec {
    match opcode {
        0 => OpSpec::new("CACHE", OpKind::Cache),
        1 => OpSpec::new("BEFORE_ASYNC_WITH", OpKind::BeforeWith),
        2 => OpSpec::new("BEFORE_WITH", OpKind::BeforeWith),
        4 => OpSpec::new("BINARY_SLICE", OpKind::BinarySlice),
        5 => OpSpec::new("BINARY_SUBSCR", OpKind::BinarySubscr).cache(1),
        6 => OpSpec::new("CHECK_EG_MATCH", OpKind::CheckEgMatch),
        7 => OpSpec::new("CHECK_EXC_MATCH", OpKind::CheckExcMatch),
        8 => OpSpec::new("CLEANUP_THROW", OpKind::Nop),
        9 => OpSpec::new("DELETE_SUBSCR", OpKind::DeleteSubscr),
        10 => OpSpec::new("END_ASYNC_FOR", OpKind::EndFor),
        11 => OpSpec::new("END_FOR", OpKind::EndFor),
        12 => OpSpec::new("END_SEND", OpKind::EndSend),
        13 => OpSpec::new("EXIT_INIT_CHECK", OpKind::Nop),
        14 => OpSpec::new("FORMAT_SIMPLE", OpKind::FormatSimple),
        15 => OpSpec::new("FORMAT_WITH_SPEC", OpKind::FormatWithSpec),
        16 => OpSpec::new("GET_AITER", OpKind::GetAiter),
        18 => OpSpec::new("GET_ANEXT", OpKind::GetAnext),
        19 => OpSpec::new("GET_ITER", OpKind::GetIter),
        20 => OpSpec::new("GET_LEN", OpKind::GetLen),
        21 => OpSpec::new("GET_YIELD_FROM_ITER", OpKind::GetYieldFromIter),
        22 => OpSpec::new("INTERPRETER_EXIT", OpKind::ReturnValue),
        23 => OpSpec::new("LOAD_ASSERTION_ERROR", OpKind::LoadAssertionError),
        24 => OpSpec::new("LOAD_BUILD_CLASS", OpKind::LoadBuildClass),
        25 => OpSpec::new("LOAD_LOCALS", OpKind::LoadLocals),
        26 => OpSpec::new(
            "MAKE_FUNCTION",
            OpKind::MakeFunction {
                has_qualname: false,
                arg,
            },
        ),
        27 => OpSpec::new("MATCH_KEYS", OpKind::MatchKeys),
        28 => OpSpec::new("MATCH_MAPPING", OpKind::MatchMapping),
        29 => OpSpec::new("MATCH_SEQUENCE", OpKind::MatchSequence),
        30 => OpSpec::new("NOP", OpKind::Nop),
        31 => OpSpec::new("POP_EXCEPT", OpKind::PopExcept),
        32 => OpSpec::new("POP_TOP", OpKind::PopTop),
        33 => OpSpec::new("PUSH_EXC_INFO", OpKind::PushExcInfo),
        34 => OpSpec::new("PUSH_NULL", OpKind::PushNull),
        35 => OpSpec::new("RETURN_GENERATOR", OpKind::ReturnGenerator),
        36 => OpSpec::new("RETURN_VALUE", OpKind::ReturnValue),
        37 => OpSpec::new("SETUP_ANNOTATIONS", OpKind::SetupAnnotations),
        38 => OpSpec::new("STORE_SLICE", OpKind::StoreSlice),
        39 => OpSpec::new("STORE_SUBSCR", OpKind::StoreSubscr).cache(1),
        40 => OpSpec::new("TO_BOOL", OpKind::ToBool).cache(3),
        41 => OpSpec::new("UNARY_INVERT", OpKind::Unary(UnaryOp::Invert)),
        42 => OpSpec::new("UNARY_NEGATIVE", OpKind::Unary(UnaryOp::Negative)),
        43 => OpSpec::new("UNARY_NOT", OpKind::Unary(UnaryOp::Not)),
        44 => OpSpec::new("WITH_EXCEPT_START", OpKind::WithExceptStart),
        45 => OpSpec::new("BINARY_OP", OpKind::BinaryOp(arg)).cache(1),
        46 => OpSpec::new("BUILD_CONST_KEY_MAP", OpKind::BuildConstKeyMap(arg)),
        47 => OpSpec::new("BUILD_LIST", OpKind::BuildList(arg)),
        48 => OpSpec::new("BUILD_MAP", OpKind::BuildMap(arg)),
        49 => OpSpec::new("BUILD_SET", OpKind::BuildSet(arg)),
        50 => OpSpec::new("BUILD_SLICE", OpKind::BuildSlice(arg)),
        51 => OpSpec::new("BUILD_STRING", OpKind::BuildString(arg)),
        52 => OpSpec::new("BUILD_TUPLE", OpKind::BuildTuple(arg)),
        53 => OpSpec::new("CALL", OpKind::Call(arg)).cache(3),
        54 => OpSpec::new("CALL_FUNCTION_EX", OpKind::CallFunctionEx(arg)),
        55 => OpSpec::new("CALL_INTRINSIC_1", OpKind::CallIntrinsic1(arg)),
        56 => OpSpec::new("CALL_INTRINSIC_2", OpKind::CallIntrinsic2(arg)),
        57 => OpSpec::new("CALL_KW", OpKind::CallKw(arg)),
        58 => OpSpec::new("COMPARE_OP", OpKind::Compare(CmpKind::from_classic(arg >> 5))).cache(1),
        59 => OpSpec::new("CONTAINS_OP", OpKind::ContainsOp((arg & 1) != 0)).cache(1),
        60 => OpSpec::new("CONVERT_VALUE", OpKind::ConvertValue(arg)),
        61 => OpSpec::new("COPY", OpKind::Copy(arg)),
        62 => OpSpec::new("COPY_FREE_VARS", OpKind::CopyFreeVars(arg)),
        63 => OpSpec::new("DELETE_ATTR", OpKind::DeleteAttr(arg)),
        64 => OpSpec::new("DELETE_DEREF", OpKind::DeleteDeref(arg)),
        65 => OpSpec::new("DELETE_FAST", OpKind::DeleteFast(arg)),
        66 => OpSpec::new("DELETE_GLOBAL", OpKind::DeleteName(arg)),
        67 => OpSpec::new("DELETE_NAME", OpKind::DeleteName(arg)),
        68 => OpSpec::new("DICT_MERGE", OpKind::DictMerge(arg)),
        69 => OpSpec::new("DICT_UPDATE", OpKind::DictUpdate(arg)),
        71 => OpSpec::new("EXTENDED_ARG", OpKind::Nop),
        72 => OpSpec::new("FOR_ITER", OpKind::ForIter(0))
            .cache(1)
            .jump(JumpDir::RelativeForwardWord),
        73 => OpSpec::new("GET_AWAITABLE", OpKind::GetAwaitable),
        74 => OpSpec::new("IMPORT_FROM", OpKind::ImportFrom(arg)),
        75 => OpSpec::new("IMPORT_NAME", OpKind::ImportName(arg)),
        76 => OpSpec::new("IS_OP", OpKind::IsOp((arg & 1) != 0)),
        77 => OpSpec::new("JUMP_BACKWARD", OpKind::Jump(0))
            .cache(1)
            .jump(JumpDir::RelativeBackwardWord),
        78 => OpSpec::new("JUMP_BACKWARD_NO_INTERRUPT", OpKind::Jump(0))
            .jump(JumpDir::RelativeBackwardWord),
        79 => OpSpec::new("JUMP_FORWARD", OpKind::Jump(0)).jump(JumpDir::RelativeForwardWord),
        80 => OpSpec::new("LIST_APPEND", OpKind::ListAppend(arg)),
        81 => OpSpec::new("LIST_EXTEND", OpKind::ListExtend(arg)),
        82 => OpSpec::new(
            "LOAD_ATTR",
            OpKind::LoadAttr {
                index: arg >> 1,
                self_or_null: (arg & 1) != 0,
            },
        )
        .cache(9),
        83 => OpSpec::new("LOAD_CONST", OpKind::LoadConst(arg)),
        84 => OpSpec::new("LOAD_DEREF", OpKind::LoadDeref(arg)),
        85 | 86 | 87 => OpSpec::new("LOAD_FAST", OpKind::LoadFast(arg)),
        88 => OpSpec::new(
            "LOAD_FAST_LOAD_FAST",
            OpKind::LoadFastPair {
                first: arg >> 4,
                second: arg & 0x0f,
            },
        ),
        89 => OpSpec::new("LOAD_FROM_DICT_OR_DEREF", OpKind::LoadFromDictOrDeref(arg)),
        90 => OpSpec::new(
            "LOAD_FROM_DICT_OR_GLOBALS",
            OpKind::LoadFromDictOrGlobals(arg),
        ),
        91 => OpSpec::new(
            "LOAD_GLOBAL",
            OpKind::LoadGlobal {
                index: arg >> 1,
                push_null: (arg & 1) != 0,
            },
        )
        .cache(4),
        92 => OpSpec::new("LOAD_NAME", OpKind::LoadName(arg)),
        93 => OpSpec::new(
            "LOAD_SUPER_ATTR",
            OpKind::LoadSuperAttr {
                index: arg >> 2,
                push_null: (arg & 1) != 0,
            },
        )
        .cache(1),
        94 => OpSpec::new("MAKE_CELL", OpKind::MakeCell(arg)),
        95 => OpSpec::new("MAP_ADD", OpKind::MapAdd(arg)),
        96 => OpSpec::new("MATCH_CLASS", OpKind::MatchClass(arg)),
        97 => OpSpec::new("POP_JUMP_IF_FALSE", OpKind::PopJumpIfFalse(0))
            .cache(1)
            .jump(JumpDir::RelativeForwardWord),
        98 => OpSpec::new("POP_JUMP_IF_NONE", OpKind::PopJumpIfNone(0))
            .cache(1)
            .jump(JumpDir::RelativeForwardWord),
        99 => OpSpec::new("POP_JUMP_IF_NOT_NONE", OpKind::PopJumpIfNotNone(0))
            .cache(1)
            .jump(JumpDir::RelativeForwardWord),
        100 => OpSpec::new("POP_JUMP_IF_TRUE", OpKind::PopJumpIfTrue(0))
            .cache(1)
            .jump(JumpDir::RelativeForwardWord),
        101 => OpSpec::new("RAISE_VARARGS", OpKind::RaiseVarargs(arg)),
        102 => OpSpec::new("RERAISE", OpKind::Reraise(arg)),
        103 => OpSpec::new("RETURN_CONST", OpKind::ReturnConst(arg)),
        104 => OpSpec::new("SEND", OpKind::Send(0))
            .cache(1)
            .jump(JumpDir::RelativeForwardWord),
        105 => OpSpec::new("SET_ADD", OpKind::SetAdd(arg)),
        106 => OpSpec::new(
            "SET_FUNCTION_ATTRIBUTE",
            OpKind::SetFunctionAttribute(arg),
        ),
        107 => OpSpec::new("SET_UPDATE", OpKind::SetUpdate(arg)),
        108 => OpSpec::new("STORE_ATTR", OpKind::StoreAttr(arg)).cache(4),
        109 => OpSpec::new("STORE_DEREF", OpKind::StoreDeref(arg)),
        110 => OpSpec::new("STORE_FAST", OpKind::StoreFast(arg)),
        111 => OpSpec::new(
            "STORE_FAST_LOAD_FAST",
            OpKind::StoreFastLoadFast {
                store: arg >> 4,
                load: arg & 0x0f,
            },
        ),
        112 => OpSpec::new(
            "STORE_FAST_STORE_FAST",
            OpKind::StoreFastPair {
                first: arg >> 4,
                second: arg & 0x0f,
            },
        ),
        113 => OpSpec::new("STORE_GLOBAL", OpKind::StoreName(arg)),
        114 => OpSpec::new("STORE_NAME", OpKind::StoreName(arg)),
        115 => OpSpec::new("SWAP", OpKind::Swap(arg)),
        116 => OpSpec::new("UNPACK_EX", OpKind::UnpackEx(arg)),
        117 => OpSpec::new("UNPACK_SEQUENCE", OpKind::UnpackSequence(arg)).cache(1),
        118 => OpSpec::new("YIELD_VALUE", OpKind::YieldValue),
        149 => OpSpec::new("RESUME", OpKind::Resume),
        _ => OpSpec::new("UNKNOWN_OP", OpKind::Unsupported),
    }
}

fn lookup_312(opcode: u8, arg: u32) -> OpSpec {
    match opcode {
        0 => OpSpec::new("CACHE", OpKind::Cache),
        1 => OpSpec::new("POP_TOP", OpKind::PopTop),
        2 => OpSpec::new("PUSH_NULL", OpKind::PushNull),
        3 => OpSpec::new("INTERPRETER_EXIT", OpKind::ReturnValue),
        4 => OpSpec::new("END_FOR", OpKind::EndFor),
        5 => OpSpec::new("END_SEND", OpKind::EndSend),
        9 => OpSpec::new("NOP", OpKind::Nop),
        11 => OpSpec::new("UNARY_NEGATIVE", OpKind::Unary(UnaryOp::Negative)),
        12 => OpSpec::new("UNARY_NOT", OpKind::Unary(UnaryOp::Not)),
        15 => OpSpec::new("UNARY_INVERT", OpKind::Unary(UnaryOp::Invert)),
        25 => OpSpec::new("BINARY_SUBSCR", OpKind::BinarySubscr).cache(1),
        26 => OpSpec::new("BINARY_SLICE", OpKind::BinarySlice),
        27 => OpSpec::new("STORE_SLICE", OpKind::StoreSlice),
        30 => OpSpec::new("GET_LEN", OpKind::GetLen),
        31 => OpSpec::new("MATCH_MAPPING", OpKind::MatchMapping),
        32 => OpSpec::new("MATCH_SEQUENCE", OpKind::MatchSequence),
        33 => OpSpec::new("MATCH_KEYS", OpKind::MatchKeys),
        35 => OpSpec::new("PUSH_EXC_INFO", OpKind::PushExcInfo),
        36 => OpSpec::new("CHECK_EXC_MATCH", OpKind::CheckExcMatch),
        37 => OpSpec::new("CHECK_EG_MATCH", OpKind::CheckEgMatch),
        49 => OpSpec::new("WITH_EXCEPT_START", OpKind::WithExceptStart),
        50 => OpSpec::new("GET_AITER", OpKind::GetAiter),
        51 => OpSpec::new("GET_ANEXT", OpKind::GetAnext),
        52 => OpSpec::new("BEFORE_ASYNC_WITH", OpKind::BeforeWith),
        53 => OpSpec::new("BEFORE_WITH", OpKind::BeforeWith),
        54 => OpSpec::new("END_ASYNC_FOR", OpKind::EndFor),
        55 => OpSpec::new("CLEANUP_THROW", OpKind::Nop),
        60 => OpSpec::new("STORE_SUBSCR", OpKind::StoreSubscr).cache(1),
        61 => OpSpec::new("DELETE_SUBSCR", OpKind::DeleteSubscr),
        68 => OpSpec::new("GET_ITER", OpKind::GetIter),
        69 => OpSpec::new("GET_YIELD_FROM_ITER", OpKind::GetYieldFromIter),
        71 => OpSpec::new("LOAD_BUILD_CLASS", OpKind::LoadBuildClass),
        74 => OpSpec::new("LOAD_ASSERTION_ERROR", OpKind::LoadAssertionError),
        75 => OpSpec::new("RETURN_GENERATOR", OpKind::ReturnGenerator),
        83 => OpSpec::new("RETURN_VALUE", OpKind::ReturnValue),
        85 => OpSpec::new("SETUP_ANNOTATIONS", OpKind::SetupAnnotations),
        87 => OpSpec::new("LOAD_LOCALS", OpKind::LoadLocals),
        89 => OpSpec::new("POP_EXCEPT", OpKind::PopExcept),
        90 => OpSpec::new("STORE_NAME", OpKind::StoreName(arg)),
        91 => OpSpec::new("DELETE_NAME", OpKind::DeleteName(arg)),
        92 => OpSpec::new("UNPACK_SEQUENCE", OpKind::UnpackSequence(arg)).cache(1),
        93 => OpSpec::new("FOR_ITER", OpKind::ForIter(0))
            .cache(1)
            .jump(JumpDir::RelativeForwardWord),
        94 => OpSpec::new("UNPACK_EX", OpKind::UnpackEx(arg)),
        95 => OpSpec::new("STORE_ATTR", OpKind::StoreAttr(arg)).cache(4),
        96 => OpSpec::new("DELETE_ATTR", OpKind::DeleteAttr(arg)),
        97 => OpSpec::new("STORE_GLOBAL", OpKind::StoreName(arg)),
        98 => OpSpec::new("DELETE_GLOBAL", OpKind::DeleteName(arg)),
        99 => OpSpec::new("SWAP", OpKind::Swap(arg)),
        100 => OpSpec::new("LOAD_CONST", OpKind::LoadConst(arg)),
        101 => OpSpec::new("LOAD_NAME", OpKind::LoadName(arg)),
        102 => OpSpec::new("BUILD_TUPLE", OpKind::BuildTuple(arg)),
        103 => OpSpec::new("BUILD_LIST", OpKind::BuildList(arg)),
        104 => OpSpec::new("BUILD_SET", OpKind::BuildSet(arg)),
        105 => OpSpec::new("BUILD_MAP", OpKind::BuildMap(arg)),
        106 => OpSpec::new(
            "LOAD_ATTR",
            OpKind::LoadAttr {
                index: arg >> 1,
                self_or_null: (arg & 1) != 0,
            },
        )
        .cache(9),
        107 => {
            OpSpec::new("COMPARE_OP", OpKind::Compare(CmpKind::from_classic(arg >> 4))).cache(1)
        }
        108 => OpSpec::new("IMPORT_NAME", OpKind::ImportName(arg)),
        109 => OpSpec::new("IMPORT_FROM", OpKind::ImportFrom(arg)),
        110 => OpSpec::new("JUMP_FORWARD", OpKind::Jump(0)).jump(JumpDir::RelativeForwardWord),
        114 => {
            OpSpec::new("POP_JUMP_IF_FALSE", OpKind::PopJumpIfFalse(0))
                .jump(JumpDir::RelativeForwardWord)
        }
        115 => {
            OpSpec::new("POP_JUMP_IF_TRUE", OpKind::PopJumpIfTrue(0))
                .jump(JumpDir::RelativeForwardWord)
        }
        116 => OpSpec::new(
            "LOAD_GLOBAL",
            OpKind::LoadGlobal {
                index: arg >> 1,
                push_null: (arg & 1) != 0,
            },
        )
        .cache(4),
        117 => OpSpec::new("IS_OP", OpKind::IsOp((arg & 1) != 0)),
        118 => OpSpec::new("CONTAINS_OP", OpKind::ContainsOp((arg & 1) != 0)),
        119 => OpSpec::new("RERAISE", OpKind::Reraise(arg)),
        120 => OpSpec::new("COPY", OpKind::Copy(arg)),
        121 => OpSpec::new("RETURN_CONST", OpKind::ReturnConst(arg)),
        122 => OpSpec::new("BINARY_OP", OpKind::BinaryOp(arg)).cache(1),
        123 => OpSpec::new("SEND", OpKind::Send(0))
            .cache(1)
            .jump(JumpDir::RelativeForwardWord),
        124 | 127 | 143 => OpSpec::new("LOAD_FAST", OpKind::LoadFast(arg)),
        125 => OpSpec::new("STORE_FAST", OpKind::StoreFast(arg)),
        126 => OpSpec::new("DELETE_FAST", OpKind::DeleteFast(arg)),
        128 => {
            OpSpec::new("POP_JUMP_IF_NOT_NONE", OpKind::PopJumpIfNotNone(0))
                .jump(JumpDir::RelativeForwardWord)
        }
        129 => {
            OpSpec::new("POP_JUMP_IF_NONE", OpKind::PopJumpIfNone(0))
                .jump(JumpDir::RelativeForwardWord)
        }
        130 => OpSpec::new("RAISE_VARARGS", OpKind::RaiseVarargs(arg)),
        131 => OpSpec::new("GET_AWAITABLE", OpKind::GetAwaitable),
        132 => OpSpec::new(
            "MAKE_FUNCTION",
            OpKind::MakeFunction {
                has_qualname: false,
                arg,
            },
        ),
        133 => OpSpec::new("BUILD_SLICE", OpKind::BuildSlice(arg)),
        134 => OpSpec::new("JUMP_BACKWARD_NO_INTERRUPT", OpKind::Jump(0))
            .jump(JumpDir::RelativeBackwardWord),
        135 => OpSpec::new("MAKE_CELL", OpKind::MakeCell(arg)),
        136 => OpSpec::new("LOAD_CLOSURE", OpKind::LoadDeref(arg)),
        137 => OpSpec::new("LOAD_DEREF", OpKind::LoadDeref(arg)),
        138 => OpSpec::new("STORE_DEREF", OpKind::StoreDeref(arg)),
        139 => OpSpec::new("DELETE_DEREF", OpKind::DeleteDeref(arg)),
        140 => OpSpec::new("JUMP_BACKWARD", OpKind::Jump(0)).jump(JumpDir::RelativeBackwardWord),
        141 => OpSpec::new(
            "LOAD_SUPER_ATTR",
            OpKind::LoadSuperAttr {
                index: arg >> 2,
                push_null: (arg & 1) != 0,
            },
        )
        .cache(1),
        142 => OpSpec::new("CALL_FUNCTION_EX", OpKind::CallFunctionEx(arg)),
        144 => OpSpec::new("EXTENDED_ARG", OpKind::Nop),
        145 => OpSpec::new("LIST_APPEND", OpKind::ListAppend(arg)),
        146 => OpSpec::new("SET_ADD", OpKind::SetAdd(arg)),
        147 => OpSpec::new("MAP_ADD", OpKind::MapAdd(arg)),
        149 => OpSpec::new("COPY_FREE_VARS", OpKind::CopyFreeVars(arg)),
        150 => OpSpec::new("YIELD_VALUE", OpKind::YieldValue),
        151 => OpSpec::new("RESUME", OpKind::Resume),
        152 => OpSpec::new("MATCH_CLASS", OpKind::MatchClass(arg)),
        155 => OpSpec::new("FORMAT_VALUE", OpKind::FormatValue(arg)),
        156 => OpSpec::new("BUILD_CONST_KEY_MAP", OpKind::BuildConstKeyMap(arg)),
        157 => OpSpec::new("BUILD_STRING", OpKind::BuildString(arg)),
        162 => OpSpec::new("LIST_EXTEND", OpKind::ListExtend(arg)),
        163 => OpSpec::new("SET_UPDATE", OpKind::SetUpdate(arg)),
        164 => OpSpec::new("DICT_MERGE", OpKind::DictMerge(arg)),
        165 => OpSpec::new("DICT_UPDATE", OpKind::DictUpdate(arg)),
        171 => OpSpec::new("CALL", OpKind::Call(arg)).cache(3),
        172 => OpSpec::new("CALL_KW", OpKind::CallKw(arg)),
        173 => OpSpec::new("CALL_INTRINSIC_1", OpKind::CallIntrinsic1(arg)),
        174 => OpSpec::new("CALL_INTRINSIC_2", OpKind::CallIntrinsic2(arg)),
        175 => OpSpec::new(
            "LOAD_FROM_DICT_OR_GLOBALS",
            OpKind::LoadFromDictOrGlobals(arg),
        ),
        176 => OpSpec::new("LOAD_FROM_DICT_OR_DEREF", OpKind::LoadFromDictOrDeref(arg)),
        _ => OpSpec::new("UNKNOWN_OP", OpKind::Unsupported),
    }
}

fn lookup_311(opcode: u8, arg: u32) -> OpSpec {
    match opcode {
        0 => OpSpec::new("CACHE", OpKind::Cache),
        1 => OpSpec::new("POP_TOP", OpKind::PopTop),
        2 => OpSpec::new("PUSH_NULL", OpKind::PushNull),
        9 => OpSpec::new("NOP", OpKind::Nop),
        10 => OpSpec::new("UNARY_POSITIVE", OpKind::Unary(UnaryOp::Positive)),
        11 => OpSpec::new("UNARY_NEGATIVE", OpKind::Unary(UnaryOp::Negative)),
        12 => OpSpec::new("UNARY_NOT", OpKind::Unary(UnaryOp::Not)),
        15 => OpSpec::new("UNARY_INVERT", OpKind::Unary(UnaryOp::Invert)),
        25 => OpSpec::new("BINARY_SUBSCR", OpKind::BinarySubscr).cache(4),
        30 => OpSpec::new("GET_LEN", OpKind::GetLen),
        31 => OpSpec::new("MATCH_MAPPING", OpKind::MatchMapping),
        32 => OpSpec::new("MATCH_SEQUENCE", OpKind::MatchSequence),
        33 => OpSpec::new("MATCH_KEYS", OpKind::MatchKeys),
        35 => OpSpec::new("PUSH_EXC_INFO", OpKind::PushExcInfo),
        36 => OpSpec::new("CHECK_EXC_MATCH", OpKind::CheckExcMatch),
        37 => OpSpec::new("CHECK_EG_MATCH", OpKind::CheckEgMatch),
        49 => OpSpec::new("WITH_EXCEPT_START", OpKind::WithExceptStart),
        50 => OpSpec::new("GET_AITER", OpKind::GetAiter),
        51 => OpSpec::new("GET_ANEXT", OpKind::GetAnext),
        52 => OpSpec::new("BEFORE_ASYNC_WITH", OpKind::BeforeWith),
        53 => OpSpec::new("BEFORE_WITH", OpKind::BeforeWith),
        54 => OpSpec::new("END_ASYNC_FOR", OpKind::EndFor),
        60 => OpSpec::new("STORE_SUBSCR", OpKind::StoreSubscr).cache(1),
        61 => OpSpec::new("DELETE_SUBSCR", OpKind::DeleteSubscr),
        68 => OpSpec::new("GET_ITER", OpKind::GetIter),
        69 => OpSpec::new("GET_YIELD_FROM_ITER", OpKind::GetYieldFromIter),
        71 => OpSpec::new("LOAD_BUILD_CLASS", OpKind::LoadBuildClass),
        74 => OpSpec::new("LOAD_ASSERTION_ERROR", OpKind::LoadAssertionError),
        75 => OpSpec::new("RETURN_GENERATOR", OpKind::ReturnGenerator),
        83 => OpSpec::new("RETURN_VALUE", OpKind::ReturnValue),
        85 => OpSpec::new("SETUP_ANNOTATIONS", OpKind::SetupAnnotations),
        87 => OpSpec::new("PREP_RERAISE_STAR", OpKind::Nop),
        88 => OpSpec::new("POP_EXCEPT", OpKind::PopExcept),
        89 => OpSpec::new("POP_EXCEPT", OpKind::PopExcept),
        90 => OpSpec::new("STORE_NAME", OpKind::StoreName(arg)),
        91 => OpSpec::new("DELETE_NAME", OpKind::DeleteName(arg)),
        92 => OpSpec::new("UNPACK_SEQUENCE", OpKind::UnpackSequence(arg)).cache(1),
        93 => OpSpec::new("FOR_ITER", OpKind::ForIter(0)).jump(JumpDir::RelativeForwardWord),
        94 => OpSpec::new("UNPACK_EX", OpKind::UnpackEx(arg)),
        95 => OpSpec::new("STORE_ATTR", OpKind::StoreAttr(arg)).cache(4),
        96 => OpSpec::new("DELETE_ATTR", OpKind::DeleteAttr(arg)),
        97 => OpSpec::new("STORE_GLOBAL", OpKind::StoreName(arg)),
        98 => OpSpec::new("DELETE_GLOBAL", OpKind::DeleteName(arg)),
        99 => OpSpec::new("SWAP", OpKind::Swap(arg)),
        100 => OpSpec::new("LOAD_CONST", OpKind::LoadConst(arg)),
        101 => OpSpec::new("LOAD_NAME", OpKind::LoadName(arg)),
        102 => OpSpec::new("BUILD_TUPLE", OpKind::BuildTuple(arg)),
        103 => OpSpec::new("BUILD_LIST", OpKind::BuildList(arg)),
        104 => OpSpec::new("BUILD_SET", OpKind::BuildSet(arg)),
        105 => OpSpec::new("BUILD_MAP", OpKind::BuildMap(arg)),
        106 => OpSpec::new(
            "LOAD_ATTR",
            OpKind::LoadAttr {
                index: arg,
                self_or_null: false,
            },
        )
        .cache(4),
        107 => OpSpec::new("COMPARE_OP", OpKind::Compare(CmpKind::from_classic(arg))).cache(2),
        108 => OpSpec::new("IMPORT_NAME", OpKind::ImportName(arg)),
        109 => OpSpec::new("IMPORT_FROM", OpKind::ImportFrom(arg)),
        110 => OpSpec::new("JUMP_FORWARD", OpKind::Jump(0)).jump(JumpDir::RelativeForwardWord),
        111 => OpSpec::new("JUMP_IF_FALSE_OR_POP", OpKind::JumpIfFalseOrPop(0))
            .jump(JumpDir::RelativeForwardWord),
        112 => OpSpec::new("JUMP_IF_TRUE_OR_POP", OpKind::JumpIfTrueOrPop(0))
            .jump(JumpDir::RelativeForwardWord),
        114 => OpSpec::new("POP_JUMP_FORWARD_IF_FALSE", OpKind::PopJumpIfFalse(0))
            .jump(JumpDir::RelativeForwardWord),
        115 => OpSpec::new("POP_JUMP_FORWARD_IF_TRUE", OpKind::PopJumpIfTrue(0))
            .jump(JumpDir::RelativeForwardWord),
        116 => OpSpec::new(
            "LOAD_GLOBAL",
            OpKind::LoadGlobal {
                index: arg >> 1,
                push_null: (arg & 1) != 0,
            },
        )
        .cache(5),
        117 => OpSpec::new("IS_OP", OpKind::IsOp((arg & 1) != 0)),
        118 => OpSpec::new("CONTAINS_OP", OpKind::ContainsOp((arg & 1) != 0)),
        119 => OpSpec::new("RERAISE", OpKind::Reraise(arg)),
        120 => OpSpec::new("COPY", OpKind::Copy(arg)),
        122 => OpSpec::new("BINARY_OP", OpKind::BinaryOp(arg)).cache(1),
        123 => OpSpec::new("SEND", OpKind::Send(0)).jump(JumpDir::RelativeForwardWord),
        124 => OpSpec::new("LOAD_FAST", OpKind::LoadFast(arg)),
        125 => OpSpec::new("STORE_FAST", OpKind::StoreFast(arg)),
        126 => OpSpec::new("DELETE_FAST", OpKind::DeleteFast(arg)),
        128 => OpSpec::new("POP_JUMP_FORWARD_IF_NOT_NONE", OpKind::PopJumpIfNotNone(0))
            .jump(JumpDir::RelativeForwardWord),
        129 => OpSpec::new("POP_JUMP_FORWARD_IF_NONE", OpKind::PopJumpIfNone(0))
            .jump(JumpDir::RelativeForwardWord),
        130 => OpSpec::new("RAISE_VARARGS", OpKind::RaiseVarargs(arg)),
        131 => OpSpec::new("GET_AWAITABLE", OpKind::GetAwaitable),
        132 => OpSpec::new(
            "MAKE_FUNCTION",
            OpKind::MakeFunction {
                has_qualname: true,
                arg,
            },
        ),
        133 => OpSpec::new("BUILD_SLICE", OpKind::BuildSlice(arg)),
        134 => OpSpec::new("JUMP_BACKWARD_NO_INTERRUPT", OpKind::Jump(0))
            .jump(JumpDir::RelativeBackwardWord),
        135 => OpSpec::new("MAKE_CELL", OpKind::MakeCell(arg)),
        136 => OpSpec::new("LOAD_CLOSURE", OpKind::LoadDeref(arg)),
        137 => OpSpec::new("LOAD_DEREF", OpKind::LoadDeref(arg)),
        138 => OpSpec::new("STORE_DEREF", OpKind::StoreDeref(arg)),
        139 => OpSpec::new("DELETE_DEREF", OpKind::DeleteDeref(arg)),
        140 => OpSpec::new("JUMP_BACKWARD", OpKind::Jump(0)).jump(JumpDir::RelativeBackwardWord),
        142 => OpSpec::new("CALL_FUNCTION_EX", OpKind::CallFunctionEx(arg)),
        144 => OpSpec::new("EXTENDED_ARG", OpKind::Nop),
        145 => OpSpec::new("LIST_APPEND", OpKind::ListAppend(arg)),
        146 => OpSpec::new("SET_ADD", OpKind::SetAdd(arg)),
        147 => OpSpec::new("MAP_ADD", OpKind::MapAdd(arg)),
        148 => OpSpec::new("LOAD_CLASSDEREF", OpKind::LoadDeref(arg)),
        149 => OpSpec::new("COPY_FREE_VARS", OpKind::CopyFreeVars(arg)),
        150 => OpSpec::new("YIELD_VALUE", OpKind::YieldValue),
        151 => OpSpec::new("RESUME", OpKind::Resume),
        152 => OpSpec::new("MATCH_CLASS", OpKind::MatchClass(arg)),
        155 => OpSpec::new("FORMAT_VALUE", OpKind::FormatValue(arg)),
        156 => OpSpec::new("BUILD_CONST_KEY_MAP", OpKind::BuildConstKeyMap(arg)),
        157 => OpSpec::new("BUILD_STRING", OpKind::BuildString(arg)),
        160 => OpSpec::new("LOAD_METHOD", OpKind::LoadMethod(arg)).cache(10),
        162 => OpSpec::new("LIST_EXTEND", OpKind::ListExtend(arg)),
        163 => OpSpec::new("SET_UPDATE", OpKind::SetUpdate(arg)),
        164 => OpSpec::new("DICT_MERGE", OpKind::DictMerge(arg)),
        165 => OpSpec::new("DICT_UPDATE", OpKind::DictUpdate(arg)),
        166 => OpSpec::new("PRECALL", OpKind::Precall(arg)).cache(1),
        171 => OpSpec::new("CALL", OpKind::Call(arg)).cache(4),
        172 => OpSpec::new("KW_NAMES", OpKind::KwNames(arg)),
        173 => OpSpec::new("POP_JUMP_BACKWARD_IF_NOT_NONE", OpKind::PopJumpIfNotNone(0))
            .jump(JumpDir::RelativeBackwardWord),
        174 => OpSpec::new("POP_JUMP_BACKWARD_IF_NONE", OpKind::PopJumpIfNone(0))
            .jump(JumpDir::RelativeBackwardWord),
        175 => OpSpec::new("POP_JUMP_BACKWARD_IF_FALSE", OpKind::PopJumpIfFalse(0))
            .jump(JumpDir::RelativeBackwardWord),
        176 => OpSpec::new("POP_JUMP_BACKWARD_IF_TRUE", OpKind::PopJumpIfTrue(0))
            .jump(JumpDir::RelativeBackwardWord),
        _ => OpSpec::new("UNKNOWN_OP", OpKind::Unsupported),
    }
}

/// Python 3.6–3.10 classic wordcode mapping.
fn lookup_classic(version: (u8, u8), opcode: u8, arg: u32) -> OpSpec {
    match opcode {
        1 => OpSpec::new("POP_TOP", OpKind::PopTop),
        2 => OpSpec::new("ROT_TWO", OpKind::RotTwo),
        3 => OpSpec::new("ROT_THREE", OpKind::RotThree),
        4 => OpSpec::new("DUP_TOP", OpKind::DupTop),
        5 => OpSpec::new("DUP_TOP_TWO", OpKind::DupTopTwo),
        6 => OpSpec::new("ROT_FOUR", OpKind::RotFour),
        9 => OpSpec::new("NOP", OpKind::Nop),
        10 => OpSpec::new("UNARY_POSITIVE", OpKind::Unary(UnaryOp::Positive)),
        11 => OpSpec::new("UNARY_NEGATIVE", OpKind::Unary(UnaryOp::Negative)),
        12 => OpSpec::new("UNARY_NOT", OpKind::Unary(UnaryOp::Not)),
        15 => OpSpec::new("UNARY_INVERT", OpKind::Unary(UnaryOp::Invert)),
        16 => OpSpec::new("BINARY_MATRIX_MULTIPLY", OpKind::ClassicBinary("@")),
        17 => OpSpec::new("INPLACE_MATRIX_MULTIPLY", OpKind::ClassicBinary("@=")),
        19 => OpSpec::new("BINARY_POWER", OpKind::ClassicBinary("**")),
        20 => OpSpec::new("BINARY_MULTIPLY", OpKind::ClassicBinary("*")),
        22 => OpSpec::new("BINARY_MODULO", OpKind::ClassicBinary("%")),
        23 => OpSpec::new("BINARY_ADD", OpKind::ClassicBinary("+")),
        24 => OpSpec::new("BINARY_SUBTRACT", OpKind::ClassicBinary("-")),
        25 => OpSpec::new("BINARY_SUBSCR", OpKind::BinarySubscr),
        26 => OpSpec::new("BINARY_FLOOR_DIVIDE", OpKind::ClassicBinary("//")),
        27 => OpSpec::new("BINARY_TRUE_DIVIDE", OpKind::ClassicBinary("/")),
        28 => OpSpec::new("INPLACE_FLOOR_DIVIDE", OpKind::ClassicBinary("//=")),
        29 => OpSpec::new("INPLACE_TRUE_DIVIDE", OpKind::ClassicBinary("/=")),
        30 if version >= (3, 10) => OpSpec::new("GET_LEN", OpKind::GetLen),
        31 if version >= (3, 10) => OpSpec::new("MATCH_MAPPING", OpKind::MatchMapping),
        32 if version >= (3, 10) => OpSpec::new("MATCH_SEQUENCE", OpKind::MatchSequence),
        33 if version >= (3, 10) => OpSpec::new("MATCH_KEYS", OpKind::MatchKeys),
        50 => OpSpec::new("GET_AITER", OpKind::GetAiter),
        51 => OpSpec::new("GET_ANEXT", OpKind::GetAnext),
        52 => OpSpec::new("BEFORE_ASYNC_WITH", OpKind::BeforeWith),
        54 => OpSpec::new("END_ASYNC_FOR", OpKind::EndFor),
        55 => OpSpec::new("INPLACE_ADD", OpKind::ClassicBinary("+=")),
        56 => OpSpec::new("INPLACE_SUBTRACT", OpKind::ClassicBinary("-=")),
        57 => OpSpec::new("INPLACE_MULTIPLY", OpKind::ClassicBinary("*=")),
        59 => OpSpec::new("INPLACE_MODULO", OpKind::ClassicBinary("%=")),
        60 => OpSpec::new("STORE_SUBSCR", OpKind::StoreSubscr),
        61 => OpSpec::new("DELETE_SUBSCR", OpKind::DeleteSubscr),
        62 => OpSpec::new("BINARY_LSHIFT", OpKind::ClassicBinary("<<")),
        63 => OpSpec::new("BINARY_RSHIFT", OpKind::ClassicBinary(">>")),
        64 => OpSpec::new("BINARY_AND", OpKind::ClassicBinary("&")),
        65 => OpSpec::new("BINARY_XOR", OpKind::ClassicBinary("^")),
        66 => OpSpec::new("BINARY_OR", OpKind::ClassicBinary("|")),
        67 => OpSpec::new("INPLACE_POWER", OpKind::ClassicBinary("**=")),
        68 => OpSpec::new("GET_ITER", OpKind::GetIter),
        69 => OpSpec::new("GET_YIELD_FROM_ITER", OpKind::GetYieldFromIter),
        70 => OpSpec::new("PRINT_EXPR", OpKind::PopTop),
        71 => OpSpec::new("LOAD_BUILD_CLASS", OpKind::LoadBuildClass),
        72 => OpSpec::new("YIELD_FROM", OpKind::YieldFrom),
        73 => OpSpec::new("GET_AWAITABLE", OpKind::GetAwaitable),
        74 if version >= (3, 10) => OpSpec::new("LOAD_ASSERTION_ERROR", OpKind::LoadAssertionError),
        75 => OpSpec::new("INPLACE_LSHIFT", OpKind::ClassicBinary("<<=")),
        76 => OpSpec::new("INPLACE_RSHIFT", OpKind::ClassicBinary(">>=")),
        77 => OpSpec::new("INPLACE_AND", OpKind::ClassicBinary("&=")),
        78 => OpSpec::new("INPLACE_XOR", OpKind::ClassicBinary("^=")),
        79 => OpSpec::new("INPLACE_OR", OpKind::ClassicBinary("|=")),
        83 => OpSpec::new("RETURN_VALUE", OpKind::ReturnValue),
        84 => OpSpec::new("IMPORT_STAR", OpKind::ImportStar),
        85 => OpSpec::new("SETUP_ANNOTATIONS", OpKind::SetupAnnotations),
        86 => OpSpec::new("YIELD_VALUE", OpKind::YieldValue),
        87 => OpSpec::new("POP_BLOCK", OpKind::PopBlock),
        89 => OpSpec::new("POP_EXCEPT", OpKind::PopExcept),
        90 => OpSpec::new("STORE_NAME", OpKind::StoreName(arg)),
        91 => OpSpec::new("DELETE_NAME", OpKind::DeleteName(arg)),
        92 => OpSpec::new("UNPACK_SEQUENCE", OpKind::UnpackSequence(arg)),
        93 => OpSpec::new("FOR_ITER", OpKind::ForIter(0)).jump(JumpDir::RelativeForwardByte),
        94 => OpSpec::new("UNPACK_EX", OpKind::UnpackEx(arg)),
        95 => OpSpec::new("STORE_ATTR", OpKind::StoreAttr(arg)),
        96 => OpSpec::new("DELETE_ATTR", OpKind::DeleteAttr(arg)),
        97 => OpSpec::new("STORE_GLOBAL", OpKind::StoreName(arg)),
        98 => OpSpec::new("DELETE_GLOBAL", OpKind::DeleteName(arg)),
        100 => OpSpec::new("LOAD_CONST", OpKind::LoadConst(arg)),
        101 => OpSpec::new("LOAD_NAME", OpKind::LoadName(arg)),
        102 => OpSpec::new("BUILD_TUPLE", OpKind::BuildTuple(arg)),
        103 => OpSpec::new("BUILD_LIST", OpKind::BuildList(arg)),
        104 => OpSpec::new("BUILD_SET", OpKind::BuildSet(arg)),
        105 => OpSpec::new("BUILD_MAP", OpKind::BuildMap(arg)),
        106 => OpSpec::new(
            "LOAD_ATTR",
            OpKind::LoadAttr {
                index: arg,
                self_or_null: false,
            },
        ),
        107 => OpSpec::new("COMPARE_OP", OpKind::Compare(CmpKind::from_classic(arg))),
        108 => OpSpec::new("IMPORT_NAME", OpKind::ImportName(arg)),
        109 => OpSpec::new("IMPORT_FROM", OpKind::ImportFrom(arg)),
        110 => OpSpec::new("JUMP_FORWARD", OpKind::Jump(0)).jump(JumpDir::RelativeForwardByte),
        111 => OpSpec::new("JUMP_IF_FALSE_OR_POP", OpKind::JumpIfFalseOrPop(0))
            .jump(JumpDir::AbsoluteByte),
        112 => OpSpec::new("JUMP_IF_TRUE_OR_POP", OpKind::JumpIfTrueOrPop(0))
            .jump(JumpDir::AbsoluteByte),
        113 => OpSpec::new("JUMP_ABSOLUTE", OpKind::Jump(0)).jump(JumpDir::AbsoluteByte),
        114 => {
            OpSpec::new("POP_JUMP_IF_FALSE", OpKind::PopJumpIfFalse(0)).jump(JumpDir::AbsoluteByte)
        }
        115 => {
            OpSpec::new("POP_JUMP_IF_TRUE", OpKind::PopJumpIfTrue(0)).jump(JumpDir::AbsoluteByte)
        }
        116 => OpSpec::new(
            "LOAD_GLOBAL",
            OpKind::LoadGlobal {
                index: arg,
                push_null: false,
            },
        ),
        117 if version >= (3, 9) => OpSpec::new("IS_OP", OpKind::IsOp((arg & 1) != 0)),
        118 if version >= (3, 9) => OpSpec::new("CONTAINS_OP", OpKind::ContainsOp((arg & 1) != 0)),
        119 if version >= (3, 9) => OpSpec::new("RERAISE", OpKind::Reraise(arg)),
        121 if version >= (3, 9) => {
            OpSpec::new("JUMP_IF_NOT_EXC_MATCH", OpKind::JumpIfNotExcMatch(0))
                .jump(JumpDir::AbsoluteByte)
        }
        122 => {
            OpSpec::new("SETUP_FINALLY", OpKind::SetupFinally(0)).jump(JumpDir::RelativeForwardByte)
        }
        124 => OpSpec::new("LOAD_FAST", OpKind::LoadFast(arg)),
        125 => OpSpec::new("STORE_FAST", OpKind::StoreFast(arg)),
        126 => OpSpec::new("DELETE_FAST", OpKind::DeleteFast(arg)),
        129 if version >= (3, 10) => OpSpec::new("GEN_START", OpKind::PopTop),
        130 => OpSpec::new("RAISE_VARARGS", OpKind::RaiseVarargs(arg)),
        131 => OpSpec::new("CALL_FUNCTION", OpKind::Call(arg)),
        132 => OpSpec::new(
            "MAKE_FUNCTION",
            OpKind::MakeFunction {
                has_qualname: true,
                arg,
            },
        ),
        133 => OpSpec::new("BUILD_SLICE", OpKind::BuildSlice(arg)),
        135 => OpSpec::new("LOAD_CLOSURE", OpKind::LoadDeref(arg)),
        136 => OpSpec::new("LOAD_DEREF", OpKind::LoadDeref(arg)),
        137 => OpSpec::new("STORE_DEREF", OpKind::StoreDeref(arg)),
        138 => OpSpec::new("DELETE_DEREF", OpKind::DeleteDeref(arg)),
        141 => OpSpec::new("CALL_FUNCTION_KW", OpKind::CallKw(arg)),
        142 => OpSpec::new("CALL_FUNCTION_EX", OpKind::CallFunctionEx(arg)),
        143 => OpSpec::new("SETUP_WITH", OpKind::SetupWith(0)).jump(JumpDir::RelativeForwardByte),
        144 => OpSpec::new("EXTENDED_ARG", OpKind::Nop),
        145 => OpSpec::new("LIST_APPEND", OpKind::ListAppend(arg)),
        146 => OpSpec::new("SET_ADD", OpKind::SetAdd(arg)),
        147 => OpSpec::new("MAP_ADD", OpKind::MapAdd(arg)),
        148 => OpSpec::new("LOAD_CLASSDEREF", OpKind::LoadDeref(arg)),
        152 if version >= (3, 10) => OpSpec::new("MATCH_CLASS", OpKind::MatchClass(arg)),
        154 => {
            OpSpec::new("SETUP_ASYNC_WITH", OpKind::SetupWith(0)).jump(JumpDir::RelativeForwardByte)
        }
        155 => OpSpec::new("FORMAT_VALUE", OpKind::FormatValue(arg)),
        156 => OpSpec::new("BUILD_CONST_KEY_MAP", OpKind::BuildConstKeyMap(arg)),
        157 => OpSpec::new("BUILD_STRING", OpKind::BuildString(arg)),
        160 => OpSpec::new("LOAD_METHOD", OpKind::LoadMethod(arg)),
        161 => OpSpec::new("CALL_METHOD", OpKind::CallMethod(arg)),
        162 if version >= (3, 9) => OpSpec::new("LIST_EXTEND", OpKind::ListExtend(arg)),
        163 if version >= (3, 9) => OpSpec::new("SET_UPDATE", OpKind::SetUpdate(arg)),
        164 if version >= (3, 9) => OpSpec::new("DICT_MERGE", OpKind::DictMerge(arg)),
        165 if version >= (3, 9) => OpSpec::new("DICT_UPDATE", OpKind::DictUpdate(arg)),
        _ => OpSpec::new("UNKNOWN_OP", OpKind::Unsupported),
    }
}

pub(crate) fn binary_op_symbol(op: u32) -> &'static str {
    match op {
        0 => "+",
        1 => "&",
        2 => "//",
        3 => "<<",
        4 => "@",
        5 => "*",
        6 => "%",
        7 => "|",
        8 => "**",
        9 => ">>",
        10 => "-",
        11 => "/",
        12 => "^",
        13 => "+=",
        14 => "&=",
        15 => "//=",
        16 => "<<=",
        17 => "@=",
        18 => "*=",
        19 => "%=",
        20 => "|=",
        21 => "**=",
        22 => ">>=",
        23 => "-=",
        24 => "/=",
        25 => "^=",
        _ => "?=",
    }
}

pub(crate) fn local_name(co: &PycCodeObject, idx: u32) -> String {
    let i = idx as usize;
    if let Some(name) = co.localsplus.get(i) {
        name.clone()
    } else if let Some(name) = co.varnames.get(i) {
        name.clone()
    } else {
        format!("local_{i}")
    }
}

pub(crate) fn free_or_cell_name(co: &PycCodeObject, idx: u32) -> String {
    let i = idx as usize;
    if co.is_unified_locals {
        return co
            .localsplus
            .get(i)
            .cloned()
            .unwrap_or_else(|| format!("cell_{i}"));
    }
    if let Some(name) = co.cellvars.get(i) {
        return name.clone();
    }
    let free_i = i.saturating_sub(co.cellvars.len());
    co.freevars
        .get(free_i)
        .cloned()
        .unwrap_or_else(|| format!("cell_{i}"))
}

fn format_operand(
    co: &PycCodeObject,
    kind: OpKind,
    arg: u32,
    jump_target: Option<usize>,
) -> String {
    if let Some(target) = jump_target {
        return format!("to 0x{target:04x}");
    }
    match kind {
        OpKind::LoadConst(idx) | OpKind::ReturnConst(idx) => co
            .consts
            .get(idx as usize)
            .map(MarshalValue::display_python)
            .unwrap_or_else(|| format!("const_{idx}")),
        OpKind::LoadName(idx)
        | OpKind::StoreName(idx)
        | OpKind::DeleteName(idx)
        | OpKind::LoadFromDictOrGlobals(idx)
        | OpKind::StoreAttr(idx)
        | OpKind::DeleteAttr(idx)
        | OpKind::LoadMethod(idx)
        | OpKind::ImportName(idx)
        | OpKind::ImportFrom(idx) => co
            .names
            .get(idx as usize)
            .cloned()
            .unwrap_or_else(|| format!("name_{idx}")),
        OpKind::LoadGlobal { index, .. }
        | OpKind::LoadAttr { index, .. }
        | OpKind::LoadSuperAttr { index, .. } => co
            .names
            .get(index as usize)
            .cloned()
            .unwrap_or_else(|| format!("name_{index}")),
        OpKind::LoadFast(idx)
        | OpKind::StoreFast(idx)
        | OpKind::DeleteFast(idx)
        | OpKind::MakeCell(idx) => local_name(co, idx),
        OpKind::LoadFastPair { first, second }
        | OpKind::StoreFastPair { first, second } => format!(
            "({}, {})",
            local_name(co, first),
            local_name(co, second)
        ),
        OpKind::StoreFastLoadFast { store, load } => format!(
            "store={}, load={}",
            local_name(co, store),
            local_name(co, load)
        ),
        OpKind::LoadDeref(idx)
        | OpKind::StoreDeref(idx)
        | OpKind::DeleteDeref(idx)
        | OpKind::LoadFromDictOrDeref(idx) => free_or_cell_name(co, idx),
        OpKind::BinaryOp(op) => binary_op_symbol(op).to_owned(),
        OpKind::ClassicBinary(sym) => sym.to_owned(),
        OpKind::Compare(cmp) => cmp.symbol().to_owned(),
        OpKind::IsOp(neg) => if neg { "is not" } else { "is" }.to_owned(),
        OpKind::ContainsOp(neg) => if neg { "not in" } else { "in" }.to_owned(),
        OpKind::KwNames(idx) => co
            .consts
            .get(idx as usize)
            .map(MarshalValue::display_python)
            .unwrap_or_else(|| format!("kw_{idx}")),
        OpKind::Nop
        | OpKind::Resume
        | OpKind::Cache
        | OpKind::PushNull
        | OpKind::PopTop
        | OpKind::DupTop
        | OpKind::DupTopTwo
        | OpKind::RotTwo
        | OpKind::RotThree
        | OpKind::RotFour
        | OpKind::LoadBuildClass
        | OpKind::LoadAssertionError
        | OpKind::LoadLocals
        | OpKind::BinarySubscr
        | OpKind::BinarySlice
        | OpKind::StoreSubscr
        | OpKind::StoreSlice
        | OpKind::DeleteSubscr
        | OpKind::Unary(_)
        | OpKind::ToBool
        | OpKind::GetIter
        | OpKind::GetLen
        | OpKind::GetAwaitable
        | OpKind::GetYieldFromIter
        | OpKind::GetAiter
        | OpKind::GetAnext
        | OpKind::FormatSimple
        | OpKind::FormatWithSpec
        | OpKind::ImportStar
        | OpKind::ReturnValue
        | OpKind::ReturnGenerator
        | OpKind::YieldValue
        | OpKind::YieldFrom
        | OpKind::PushExcInfo
        | OpKind::CheckExcMatch
        | OpKind::CheckEgMatch
        | OpKind::PopExcept
        | OpKind::PopBlock
        | OpKind::BeforeWith
        | OpKind::WithExceptStart
        | OpKind::SetupAnnotations
        | OpKind::MatchMapping
        | OpKind::MatchSequence
        | OpKind::MatchKeys
        | OpKind::EndFor
        | OpKind::EndSend => String::new(),
        _ => arg.to_string(),
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}
