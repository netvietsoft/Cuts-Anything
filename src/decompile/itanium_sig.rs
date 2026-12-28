//! Bounded Itanium C++ ABI symbol signature helpers for C++ calls and returns.
//!
//! Only extracts parameter-class lists when the encoding unambiguously determines
//! ABI classes (`Integer` pointers/scalars/references vs IEEE `float`/`double`).
//! Structs, ambiguous templates, variadics, and clones return conservative answers
//! (`false` / `None`).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ParamClass {
    Integer,
    Float,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SlotKind {
    SingleGprInt,
    ZeroFloatOther,
    FloatScalar,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Receiver {
    Definite(bool),
    MaybeMember,
    Uncertain,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SpecialKind {
    None,
    CompleteCtor,
    UncertainCtor,
    Dtor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SubstEntry {
    kind: Option<SlotKind>,
    is_std_ns: bool,
}

const MAX_DEPTH: usize = 16;
const MAX_PARAMS: usize = 32;
const MAX_SUBS: usize = 128;

fn strip_version(symbol: &str) -> &str {
    symbol.split('@').next().unwrap_or(symbol)
}

/// Whether `symbol` is an Itanium constructor (`C1`/`C2`/`C3`/`CI1`/`CI2`)
/// or destructor (`D0`/`D1`/`D2`). Constructors and destructors return `void`
/// (AAPCS64/SysV `this`-return aside, they never return a floating-point value),
/// regardless of whether their parameter list contains complex C++ types or `...`.
pub(crate) fn is_ctor_or_dtor(symbol: &str) -> bool {
    let base = strip_version(symbol);
    if base.contains('.') {
        return false;
    }
    let Some(rest) = base.strip_prefix("_Z") else {
        return false;
    };
    let rest = rest.strip_prefix('L').unwrap_or(rest);
    let Some(after_n) = rest.strip_prefix('N') else {
        return false;
    };
    let mut parser = ItaniumParser::default();
    parser
        .parse_nested_name(after_n)
        .is_some_and(|(_, special, _, after_e)| special != SpecialKind::None && !after_e.is_empty())
}

/// Whether `symbol` encodes a guaranteed non-float return value: either a
/// constructor/destructor (`is_ctor_or_dtor`), or a function template whose
/// explicit mangled return type before the parameter list is `void`, a pointer
/// or reference, a built-in integer/bool, or a known non-HFA `std::` container.
pub(crate) fn has_non_float_return(symbol: &str) -> bool {
    if is_ctor_or_dtor(symbol) {
        return true;
    }
    let base = strip_version(symbol);
    if base.contains('.') {
        return false;
    }
    let Some(rest) = base.strip_prefix("_Z") else {
        return false;
    };
    if rest.starts_with(['T', 'G']) {
        return false;
    }
    let mut parser = ItaniumParser::default();
    let Some((_, special, function_templated, after_name)) = parser.parse_function_name(rest)
    else {
        return false;
    };
    if !function_templated || special != SpecialKind::None {
        return false;
    }
    // Strip top-level CV qualifiers before checking the encoded return type so
    // `const float` (`Kf`) stays `FloatScalar` and does not match non-float.
    let ret_slice = after_name.trim_start_matches(['r', 'V', 'K']);
    let Some(after_ret) = parser.parse_non_float_return_type(ret_slice) else {
        return false;
    };
    !after_ret.is_empty()
}

/// Upper bound on floating-point argument registers (`v0..v<N-1>` /
/// `xmm0..xmm<N-1>`) passed in registers for an Itanium C++ symbol (`None` if
/// the parameter list cannot be decoded unambiguously or is variadic).
///
/// The implicit `this` pointer (`MaybeMember` / `Definite(true)`) is always an
/// integer register, so it never affects the floating-point register count.
pub(crate) fn float_param_upper_bound(symbol: &str) -> Option<u8> {
    let sig = parse_signature(symbol)?;
    if sig.function_templated || sig.is_variadic {
        return None;
    }
    let count = sig
        .params
        .iter()
        .filter(|&&slot| slot == SlotKind::FloatScalar)
        .count();
    u8::try_from(count).ok()
}

/// Whether `symbol` is a variadic (`...z`) non-templated C++ symbol whose fixed
/// parameters before `...` pass zero floating-point argument registers.
pub(crate) fn variadic_fixed_zero_floats(symbol: &str) -> bool {
    let Some(sig) = parse_signature_raw(symbol) else {
        return false;
    };
    !sig.function_templated
        && sig.is_variadic
        && sig
            .params
            .iter()
            .all(|&slot| matches!(slot, SlotKind::SingleGprInt | SlotKind::ZeroFloatOther))
}

/// Whether `symbol` has a declared Itanium C++ parameter list whose arguments
/// are all integers, pointers, or references (with no variadic tail), even
/// considering an implicit `this` pointer.
#[cfg(test)]
pub(crate) fn takes_no_float_arguments(symbol: &str) -> bool {
    float_param_upper_bound(symbol) == Some(0)
}

/// Parameter class sequence for `symbol` under AAPCS64/SysV C++ ABI, resolved
/// conservatively when membership (`this`) is ambiguous.
pub(crate) fn ordered_parameters(
    symbol: &str,
    x0_set_for_call: bool,
    x0_unknown: bool,
) -> Option<Vec<ParamClass>> {
    let sig = parse_signature(symbol)?;
    if sig.function_templated || sig.is_variadic {
        return None;
    }
    let classes = single_slot_classes(&sig.params)?;
    let has_this = match sig.receiver {
        Receiver::Definite(b) => b,
        Receiver::MaybeMember => {
            if x0_set_for_call {
                true
            } else if x0_unknown {
                false
            } else {
                return None;
            }
        }
        Receiver::Uncertain => return None,
    };
    let mut out = Vec::with_capacity(usize::from(has_this) + classes.len());
    if has_this {
        out.push(ParamClass::Integer);
    }
    out.extend_from_slice(&classes);
    Some(out)
}

/// Parameter class sequence for a function's own definition under AAPCS64/SysV
/// C++ ABI when the body's observed GPR/FPR parameter counts match 1-to-1 and
/// `this` membership is unambiguous.
pub(crate) fn ordered_entry_parameters(
    symbol: &str,
    observed_gprs: usize,
    observed_fprs: usize,
) -> Option<Vec<ParamClass>> {
    let sig = parse_signature(symbol)?;
    if sig.function_templated || sig.is_variadic {
        return None;
    }
    let classes = single_slot_classes(&sig.params)?;
    let s_int = classes
        .iter()
        .filter(|&&c| c == ParamClass::Integer)
        .count();
    let s_flt = classes.iter().filter(|&&c| c == ParamClass::Float).count();
    let has_this = match sig.receiver {
        Receiver::Definite(b) => b,
        Receiver::MaybeMember => {
            if observed_gprs == 1 + s_int {
                true
            } else if observed_gprs == 0 && s_int == 0 {
                false
            } else {
                return None;
            }
        }
        Receiver::Uncertain => return None,
    };
    if observed_gprs != usize::from(has_this) + s_int || observed_fprs != s_flt {
        return None;
    }
    let mut out = Vec::with_capacity(usize::from(has_this) + classes.len());
    if has_this {
        out.push(ParamClass::Integer);
    }
    out.extend_from_slice(&classes);
    Some(out)
}

/// The order of the argument registers a function's body reads, from its
/// own symbol, when the body reads fewer registers than the signature
/// declares: `gprs` and `fprs` are the positions (0 to 7) of the integer and
/// floating-point argument registers the body reads, and each item of the
/// answer is a class with the position of one of them.
///
/// The declared classes give every parameter its register: the Nth integer
/// class is integer register N and the Nth floating-point class is
/// floating-point register N, so the registers the body reads are in the
/// order of the parameters that own them. A name that can be a member
/// function or a function of a namespace is laid out both ways, with and
/// without `this`; a layout that lacks a register the body reads is not the
/// function's, and the answer is given only when every layout left gives
/// the same order.
pub(crate) fn entry_register_order(
    symbol: &str,
    gprs: &[u8],
    fprs: &[u8],
) -> Option<Vec<(ParamClass, u8)>> {
    let sig = parse_signature(symbol)?;
    if sig.function_templated || sig.is_variadic {
        return None;
    }
    let classes = single_slot_classes(&sig.params)?;
    let receivers: &[bool] = match sig.receiver {
        Receiver::Definite(true) => &[true],
        Receiver::Definite(false) => &[false],
        Receiver::MaybeMember => &[true, false],
        Receiver::Uncertain => return None,
    };
    let mut answer: Option<Vec<(ParamClass, u8)>> = None;
    for &has_this in receivers {
        let mut order = Vec::with_capacity(gprs.len() + fprs.len());
        let (mut next_gpr, mut next_fpr) = (0u8, 0u8);
        let this = has_this.then_some(ParamClass::Integer);
        for class in this.into_iter().chain(classes.iter().copied()) {
            let (next, read) = match class {
                ParamClass::Integer => (&mut next_gpr, gprs),
                ParamClass::Float => (&mut next_fpr, fprs),
            };
            // The ninth argument of a class is passed on the stack.
            if *next < 8 {
                if read.contains(next) {
                    order.push((class, *next));
                }
                *next += 1;
            }
        }
        if gprs.iter().any(|&r| r >= next_gpr) || fprs.iter().any(|&r| r >= next_fpr) {
            continue;
        }
        match &answer {
            Some(first) if *first != order => return None,
            Some(_) => {}
            None => answer = Some(order),
        }
    }
    answer
}

fn single_slot_classes(slots: &[SlotKind]) -> Option<Vec<ParamClass>> {
    let mut out = Vec::with_capacity(slots.len());
    for &slot in slots {
        match slot {
            SlotKind::SingleGprInt => out.push(ParamClass::Integer),
            SlotKind::FloatScalar => out.push(ParamClass::Float),
            SlotKind::ZeroFloatOther => return None,
        }
    }
    Some(out)
}

struct ParsedSig {
    receiver: Receiver,
    function_templated: bool,
    is_variadic: bool,
    params: Vec<SlotKind>,
}

fn parse_signature(symbol: &str) -> Option<ParsedSig> {
    let sig = parse_signature_raw(symbol)?;
    (!sig.is_variadic).then_some(sig)
}

fn parse_signature_raw(symbol: &str) -> Option<ParsedSig> {
    let base = strip_version(symbol);
    // Cloned symbols (`.part.0`, `.isra.0`, `.cold`) can alter the ABI.
    if base.contains('.') {
        return None;
    }
    let rest = base.strip_prefix("_Z")?;
    if rest.starts_with(['T', 'G']) {
        return None;
    }
    let mut parser = ItaniumParser::default();
    let (mut receiver, special, function_templated, mut after_name) =
        parser.parse_function_name(rest)?;

    if matches!(special, SpecialKind::UncertainCtor) {
        receiver = Receiver::Uncertain;
    }

    if function_templated && special == SpecialKind::None {
        // Templated functions encode return type before parameter list.
        let (_, next) = parser.parse_type_with_subs(after_name, 0)?;
        after_name = next;
    }

    let (params, is_variadic) = parser.parse_param_list(after_name)?;
    Some(ParsedSig {
        receiver,
        function_templated,
        is_variadic,
        params,
    })
}

#[derive(Default)]
struct ItaniumParser {
    subs: Vec<SubstEntry>,
    subs_desynced: bool,
}

impl ItaniumParser {
    fn push_sub(&mut self, kind: Option<SlotKind>, is_std_ns: bool) {
        if self.subs_desynced {
            return;
        }
        if self.subs.len() >= MAX_SUBS {
            self.subs_desynced = true;
            return;
        }
        self.subs.push(SubstEntry { kind, is_std_ns });
    }

    fn lookup_sub(&self, index: usize) -> Option<SubstEntry> {
        if self.subs_desynced {
            return None;
        }
        self.subs.get(index).copied()
    }

    fn parse_function_name<'a>(
        &mut self,
        rest: &'a str,
    ) -> Option<(Receiver, SpecialKind, bool, &'a str)> {
        if let Some(after_n) = rest.strip_prefix('N') {
            self.parse_nested_name(after_n)
        } else {
            let (name_after, templated, is_member_op) = self.parse_unscoped_name(rest)?;
            let receiver = if is_member_op {
                Receiver::Definite(true)
            } else {
                Receiver::Definite(false)
            };
            Some((receiver, SpecialKind::None, templated, name_after))
        }
    }

    fn parse_unscoped_name<'a>(&mut self, input: &'a str) -> Option<(&'a str, bool, bool)> {
        let rest_input = input.strip_prefix('L').unwrap_or(input);
        let after = if let Some(after_st) = rest_input.strip_prefix("St") {
            let (_, after) = parse_source_name(after_st)?;
            after
        } else if rest_input
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_digit)
        {
            let (_, after) = parse_source_name(rest_input)?;
            after
        } else {
            return None;
        };
        let mut rest = skip_abi_tags(after)?;
        let mut templated = false;
        if rest.starts_with('I') {
            self.push_sub(None, false);
            rest = self.skip_template_args(rest, 0)?;
            templated = true;
        }
        Some((rest, templated, false))
    }

    fn parse_nested_name<'a>(
        &mut self,
        mut input: &'a str,
    ) -> Option<(Receiver, SpecialKind, bool, &'a str)> {
        let before_qual = input;
        input = input.trim_start_matches(['r', 'V', 'K', 'R', 'O']);
        let qualified = input.len() != before_qual.len();

        let mut components = 0usize;
        let mut special = SpecialKind::None;
        let mut last_templated = false;
        let mut member_op = false;

        for _ in 0..64 {
            if let Some(after_e) = input.strip_prefix('E') {
                if components == 0 {
                    return None;
                }
                let receiver = if matches!(special, SpecialKind::UncertainCtor) {
                    Receiver::Uncertain
                } else if qualified
                    || matches!(special, SpecialKind::CompleteCtor | SpecialKind::Dtor)
                    || member_op
                {
                    Receiver::Definite(true)
                } else if components >= 2 {
                    // `N3Foo3barE` can be either a non-static member function or a
                    // function in a namespace `Foo::bar`.
                    Receiver::MaybeMember
                } else {
                    Receiver::Definite(false)
                };
                return Some((receiver, special, last_templated, after_e));
            }
            if special != SpecialKind::None {
                return None;
            }
            last_templated = false;
            member_op = false;

            if let Some(after_st) = input.strip_prefix("St") {
                let (name, after) = parse_source_name(after_st)?;
                input = skip_abi_tags(after)?;
                components += 1;
                let is_ns = is_std_inline_ns(name);
                if input.starts_with('I') {
                    self.push_sub(None, is_ns);
                    input = self.skip_template_args(input, 0)?;
                    last_templated = true;
                    if !input.starts_with('E') {
                        self.push_sub(None, false);
                    }
                } else if !input.starts_with('E') {
                    self.push_sub(None, is_ns);
                }
            } else if let Some((entry, after)) = self.parse_substitution_prefix(input) {
                let _ = entry;
                input = after;
                components += 1;
                if input.starts_with('I') {
                    input = self.skip_template_args(input, 0)?;
                    last_templated = true;
                    if !input.starts_with('E') {
                        self.push_sub(None, false);
                    }
                }
            } else if input.as_bytes().first().is_some_and(u8::is_ascii_digit) {
                let (_, after) = parse_source_name(input)?;
                input = skip_abi_tags(after)?;
                components += 1;
                if input.starts_with('I') {
                    self.push_sub(None, false);
                    input = self.skip_template_args(input, 0)?;
                    last_templated = true;
                    if !input.starts_with('E') {
                        self.push_sub(None, false);
                    }
                } else if !input.starts_with('E') {
                    self.push_sub(None, false);
                }
            } else if input.starts_with("Dt") || input.starts_with("DT") {
                return None;
            } else if let Some(after_ci) = input.strip_prefix("CI")
                && after_ci
                    .as_bytes()
                    .first()
                    .is_some_and(|b| matches!(b, b'1' | b'2' | b'3'))
            {
                special = SpecialKind::UncertainCtor;
                let after_tags = skip_abi_tags(&after_ci[1..])?;
                let (_, next) = self.parse_type_with_subs(after_tags, 0)?;
                input = next;
                components += 1;
                if input.starts_with('I') {
                    input = self.skip_template_args(input, 0)?;
                    last_templated = true;
                }
            } else if input.starts_with('C') && input.len() >= 2 {
                special = match &input[..2] {
                    "C1" => SpecialKind::CompleteCtor,
                    "C2" | "C3" => SpecialKind::UncertainCtor,
                    _ => return None,
                };
                input = skip_abi_tags(&input[2..])?;
                components += 1;
                if input.starts_with('I') {
                    input = self.skip_template_args(input, 0)?;
                    last_templated = true;
                }
            } else if input.starts_with('D') && input.len() >= 2 {
                special = match &input[..2] {
                    "D0" | "D1" | "D2" => SpecialKind::Dtor,
                    _ => return None,
                };
                input = skip_abi_tags(&input[2..])?;
                components += 1;
                if input.starts_with('I') {
                    input = self.skip_template_args(input, 0)?;
                    last_templated = true;
                }
            } else if input.len() >= 2 && is_operator_name(&input[..2]) {
                member_op = matches!(&input[..2], "aS" | "ix" | "pt" | "cl");
                input = skip_abi_tags(&input[2..])?;
                components += 1;
                if input.starts_with('I') {
                    self.push_sub(None, false);
                    input = self.skip_template_args(input, 0)?;
                    last_templated = true;
                    if !input.starts_with('E') {
                        self.push_sub(None, false);
                    }
                }
            } else {
                return None;
            }
        }
        None
    }

    fn parse_substitution_prefix<'a>(
        &self,
        input: &'a str,
    ) -> Option<(Option<SubstEntry>, &'a str)> {
        if !input.starts_with('S') || input.len() < 2 {
            return None;
        }
        let second = input.as_bytes()[1];
        if second == b'_' {
            return Some((self.lookup_sub(0), &input[2..]));
        }
        if matches!(second, b'a' | b'b' | b's' | b'i' | b'o' | b'd') {
            let kind = match second {
                b'a' => Some(SlotKind::ZeroFloatOther),
                _ => Some(SlotKind::SingleGprInt),
            };
            return Some((
                Some(SubstEntry {
                    kind,
                    is_std_ns: false,
                }),
                &input[2..],
            ));
        }
        // `St` inside `parse_substitution_prefix` is handled explicitly by `St` callers.
        if second == b't' {
            return None;
        }
        let rest = &input[1..];
        let end = rest.find('_')?;
        if end == 0 {
            return None;
        }
        let mut val = 0usize;
        for &b in &rest.as_bytes()[..end] {
            let d = match b {
                b'0'..=b'9' => usize::from(b - b'0'),
                b'A'..=b'Z' => usize::from(b - b'A') + 10,
                _ => return None,
            };
            val = val.checked_mul(36)?.checked_add(d)?;
        }
        let entry = self.lookup_sub(val + 1);
        Some((entry, &rest[end + 1..]))
    }

    fn skip_template_args<'a>(&mut self, input: &'a str, depth: usize) -> Option<&'a str> {
        if depth >= MAX_DEPTH {
            return None;
        }
        let mut rest = input.strip_prefix('I')?;
        for _ in 0..128 {
            if let Some(after) = rest.strip_prefix('E') {
                return Some(after);
            }
            rest = self.skip_template_arg(rest, depth + 1)?;
        }
        None
    }

    fn skip_template_arg<'a>(&mut self, input: &'a str, depth: usize) -> Option<&'a str> {
        if depth >= MAX_DEPTH || input.is_empty() {
            return None;
        }
        if input.starts_with('X') {
            self.subs_desynced = true;
            return None;
        }
        if let Some(mut rest) = input.strip_prefix('J') {
            for _ in 0..64 {
                if let Some(after) = rest.strip_prefix('E') {
                    return Some(after);
                }
                rest = self.skip_template_arg(rest, depth + 1)?;
            }
            return None;
        }
        if let Some(rest) = input.strip_prefix('L') {
            let (_, mut after_type) = self.parse_type_with_subs(rest, depth + 1)?;
            let end = after_type.find('E')?;
            after_type = &after_type[end + 1..];
            return Some(after_type);
        }
        let (_, rest) = self.parse_type_with_subs(input, depth + 1)?;
        Some(rest)
    }

    fn parse_param_list(&mut self, mut input: &str) -> Option<(Vec<SlotKind>, bool)> {
        if input == "v" {
            return Some((Vec::new(), false));
        }
        if input.is_empty() {
            return None;
        }
        let mut params = Vec::new();
        let mut is_variadic = false;
        while !input.is_empty() {
            if params.len() >= MAX_PARAMS {
                return None;
            }
            if input == "z" {
                is_variadic = true;
                break;
            }
            if input.starts_with('z') {
                return None;
            }
            let (slot, rest) = self.parse_param_type(input)?;
            params.push(slot?);
            input = rest;
        }
        Some((params, is_variadic))
    }

    fn parse_param_type<'a>(&mut self, input: &'a str) -> Option<(Option<SlotKind>, &'a str)> {
        let (kind, rest) = self.parse_type_with_subs(input, 0)?;
        Some((kind, rest))
    }

    fn parse_non_float_return_type<'a>(&mut self, input: &'a str) -> Option<&'a str> {
        if input.is_empty() {
            return None;
        }
        if let Some(rest) = input.strip_prefix('v') {
            return Some(rest);
        }
        if matches!(input.as_bytes()[0], b'P' | b'R' | b'O') {
            let (_, rest) = self.parse_type_with_subs(&input[1..], 1)?;
            return Some(rest);
        }
        let (kind, rest) = self.parse_type_with_subs(input, 0)?;
        matches!(
            kind,
            Some(SlotKind::SingleGprInt | SlotKind::ZeroFloatOther)
        )
        .then_some(rest)
    }

    fn parse_type_with_subs<'a>(
        &mut self,
        input: &'a str,
        depth: usize,
    ) -> Option<(Option<SlotKind>, &'a str)> {
        if depth >= MAX_DEPTH || input.is_empty() {
            return None;
        }
        let b = input.as_bytes()[0];
        // Pointers and references always pass as one GPR (`SingleGprInt`) and push to `subs`.
        if matches!(b, b'P' | b'R' | b'O') {
            let (_, rest) = self.parse_type_with_subs(&input[1..], depth + 1)?;
            self.push_sub(Some(SlotKind::SingleGprInt), false);
            return Some((Some(SlotKind::SingleGprInt), rest));
        }
        // Group consecutive CV-qualifiers `[r|V|K]+` as one substitution node.
        let trimmed = input.trim_start_matches(['r', 'V', 'K']);
        if trimmed.len() != input.len() {
            let (inner_kind, rest) = self.parse_type_with_subs(trimmed, depth + 1)?;
            self.push_sub(inner_kind, false);
            return Some((inner_kind, rest));
        }
        if let Some(rest) = input.strip_prefix("Dh") {
            return Some((Some(SlotKind::FloatScalar), rest));
        }
        if matches!(b, b'f' | b'd') {
            return Some((Some(SlotKind::FloatScalar), &input[1..]));
        }
        if input.starts_with("Df") || input.starts_with("Dd") || input.starts_with("De") {
            return Some((None, &input[2..]));
        }
        if matches!(b, b'e' | b'g' | b'v' | b'z') {
            return Some((None, &input[1..]));
        }
        if let Some(rest) = skip_builtin_int(input) {
            return Some((Some(SlotKind::SingleGprInt), rest));
        }
        if let Some(after_st) = input.strip_prefix("St") {
            let (name, after) = parse_source_name(after_st)?;
            let after_tags = skip_abi_tags(after)?;
            let kind = classify_std_type_name(name);
            return if after_tags.starts_with('I') {
                self.push_sub(None, false);
                let after_tpl = self.skip_template_args(after_tags, depth + 1)?;
                self.push_sub(kind, false);
                Some((kind, after_tpl))
            } else {
                self.push_sub(kind, false);
                Some((kind, after_tags))
            };
        }
        if let Some((entry, after)) = self.parse_substitution_prefix(input) {
            return if after.starts_with('I') {
                let after_tpl = self.skip_template_args(after, depth + 1)?;
                self.push_sub(None, false);
                Some((None, after_tpl))
            } else {
                Some((entry.and_then(|e| e.kind), after))
            };
        }
        if let Some(after_n) = input.strip_prefix('N') {
            return self.parse_nested_type_with_subs(after_n, depth + 1);
        }
        if b.is_ascii_digit() {
            let (_, after) = parse_source_name(input)?;
            let after_tags = skip_abi_tags(after)?;
            return if after_tags.starts_with('I') {
                self.push_sub(None, false);
                let after_tpl = self.skip_template_args(after_tags, depth + 1)?;
                self.push_sub(None, false);
                Some((None, after_tpl))
            } else {
                self.push_sub(None, false);
                Some((None, after_tags))
            };
        }
        if let Some(mut rest) = input.strip_prefix('F') {
            for _ in 0..64 {
                if let Some(after_e) = rest.strip_prefix('E') {
                    let after_q = after_e.trim_start_matches(['r', 'V', 'K', 'R', 'O']);
                    self.push_sub(None, false);
                    return Some((None, after_q));
                }
                let (_, next) = self.parse_type_with_subs(rest, depth + 1)?;
                rest = next;
            }
            return None;
        }
        if let Some(after_a) = input.strip_prefix('A') {
            let under = after_a.find('_')?;
            if !after_a[..under].bytes().all(|b| b.is_ascii_digit()) {
                self.subs_desynced = true;
            }
            let (_, rest) = self.parse_type_with_subs(&after_a[under + 1..], depth + 1)?;
            self.push_sub(None, false);
            return Some((None, rest));
        }
        if let Some(after_t) = input.strip_prefix('T') {
            let after_param = if let Some(rest) = after_t.strip_prefix('_') {
                Some(rest)
            } else if let Some(end) = after_t.find('_')
                && end > 0
                && after_t[..end].bytes().all(|c| c.is_ascii_digit())
            {
                Some(&after_t[end + 1..])
            } else {
                None
            };
            if let Some(rest) = after_param {
                self.push_sub(None, false);
                return if rest.starts_with('I') {
                    let after_tpl = self.skip_template_args(rest, depth + 1)?;
                    self.push_sub(None, false);
                    Some((None, after_tpl))
                } else {
                    Some((None, rest))
                };
            }
            self.subs_desynced = true;
            return None;
        }
        if input.starts_with("Dp") || input.starts_with("Dt") || input.starts_with("DT") {
            self.subs_desynced = true;
            return None;
        }
        self.subs_desynced = true;
        None
    }

    fn parse_nested_type_with_subs<'a>(
        &mut self,
        mut input: &'a str,
        depth: usize,
    ) -> Option<(Option<SlotKind>, &'a str)> {
        if depth >= MAX_DEPTH {
            return None;
        }
        // Only classify `std[::(__ndk1|__1|__cxx11)]::<type>[I...E]` when the final
        // component is directly inside the std namespace (not a deeper `::iterator`).
        let mut std_prefix_depth: Option<usize> = None;
        let mut std_fs_depth: Option<usize> = None;
        let mut components = 0usize;
        let mut resolved_kind: Option<SlotKind> = None;

        for _ in 0..64 {
            if let Some(after_e) = input.strip_prefix('E') {
                if components == 0 {
                    return None;
                }
                self.push_sub(resolved_kind, false);
                return Some((resolved_kind, after_e));
            }
            resolved_kind = None;
            if let Some(after_st) = input.strip_prefix("St") {
                let (name, after) = parse_source_name(after_st)?;
                input = skip_abi_tags(after)?;
                components += 1;
                let is_ns = is_std_inline_ns(name);
                if components == 1 {
                    if is_ns && !input.starts_with('I') && !input.starts_with('E') {
                        std_prefix_depth = Some(1);
                    } else if name == "filesystem"
                        && !input.starts_with('I')
                        && !input.starts_with('E')
                    {
                        std_fs_depth = Some(1);
                    } else if input.starts_with('E') || input.starts_with('I') {
                        resolved_kind = classify_std_type_name(name);
                    }
                }
                if input.starts_with('I') {
                    self.push_sub(None, is_ns);
                    input = self.skip_template_args(input, depth + 1)?;
                    if !input.starts_with('E') {
                        self.push_sub(None, false);
                        resolved_kind = None;
                    }
                } else if !input.starts_with('E') {
                    self.push_sub(None, is_ns);
                    resolved_kind = None;
                }
            } else if let Some((entry, after)) = self.parse_substitution_prefix(input) {
                input = after;
                components += 1;
                if components == 1
                    && entry.is_some_and(|e| e.is_std_ns)
                    && !input.starts_with('I')
                    && !input.starts_with('E')
                {
                    std_prefix_depth = Some(1);
                }
                if input.starts_with('I') {
                    input = self.skip_template_args(input, depth + 1)?;
                    if !input.starts_with('E') {
                        self.push_sub(None, false);
                    }
                }
            } else if input.as_bytes().first().is_some_and(u8::is_ascii_digit) {
                let (name, after) = parse_source_name(input)?;
                input = skip_abi_tags(after)?;
                components += 1;
                let direct_in_std = std_prefix_depth == Some(1) && components == 2;
                if direct_in_std
                    && (name == "filesystem" || is_std_inline_ns(name))
                    && !input.starts_with('I')
                    && !input.starts_with('E')
                {
                    if name == "filesystem" {
                        std_fs_depth = Some(components);
                    } else {
                        std_prefix_depth = Some(components);
                    }
                }
                let in_std_fs = std_fs_depth.is_some_and(|d| components == d + 1);
                let candidate_kind = if direct_in_std {
                    classify_std_type_name(name)
                } else if in_std_fs && name == "path" {
                    Some(SlotKind::SingleGprInt)
                } else {
                    None
                };
                if input.starts_with('I') {
                    self.push_sub(None, false);
                    input = self.skip_template_args(input, depth + 1)?;
                    if input.starts_with('E') {
                        resolved_kind = candidate_kind;
                    } else {
                        self.push_sub(None, false);
                        resolved_kind = None;
                    }
                } else if input.starts_with('E') {
                    resolved_kind = candidate_kind;
                } else {
                    self.push_sub(None, false);
                    resolved_kind = None;
                }
            } else {
                self.subs_desynced = true;
                return None;
            }
        }
        None
    }
}

fn is_std_inline_ns(name: &str) -> bool {
    matches!(name, "__ndk1" | "__1" | "__cxx11")
}

fn classify_std_type_name(name: &str) -> Option<SlotKind> {
    // Non-trivial C++ standard types (with user-provided/virtual destructor or non-trivial
    // copy/move constructor, passed by hidden reference in 1 GPR under AAPCS64/SysV Itanium ABI),
    // plus single-word/empty-tag types passed in 1 integer GPR.
    // HFA-capable templates (`pair`, `tuple`, `complex`, `array`, `optional`, `variant`, `atomic`)
    // intentionally return `None` to preserve strict soundness.
    if matches!(
        name,
        "basic_string"
            | "vector"
            | "deque"
            | "list"
            | "forward_list"
            | "set"
            | "multiset"
            | "map"
            | "multimap"
            | "unordered_set"
            | "unordered_multiset"
            | "unordered_map"
            | "unordered_multimap"
            | "stack"
            | "queue"
            | "priority_queue"
            | "valarray"
            | "function"
            | "any"
            | "shared_ptr"
            | "weak_ptr"
            | "unique_ptr"
            | "exception_ptr"
            | "locale"
            | "thread"
            | "jthread"
            | "future"
            | "shared_future"
            | "promise"
            | "packaged_task"
            | "mutex"
            | "timed_mutex"
            | "recursive_mutex"
            | "recursive_timed_mutex"
            | "shared_mutex"
            | "shared_timed_mutex"
            | "condition_variable"
            | "condition_variable_any"
            | "once_flag"
            | "lock_guard"
            | "unique_lock"
            | "shared_lock"
            | "scoped_lock"
            | "basic_regex"
            | "match_results"
            | "basic_streambuf"
            | "basic_stringbuf"
            | "basic_filebuf"
            | "ios_base"
            | "basic_ios"
            | "basic_istream"
            | "basic_ostream"
            | "basic_iostream"
            | "basic_ostringstream"
            | "basic_istringstream"
            | "basic_stringstream"
            | "basic_ifstream"
            | "basic_ofstream"
            | "basic_fstream"
            | "error_category"
            | "system_error"
            | "exception"
            | "bad_alloc"
            | "bad_cast"
            | "bad_typeid"
            | "bad_exception"
            | "bad_weak_ptr"
            | "bad_function_call"
            | "bad_any_cast"
            | "bad_optional_access"
            | "bad_variant_access"
            | "logic_error"
            | "domain_error"
            | "invalid_argument"
            | "length_error"
            | "out_of_range"
            | "runtime_error"
            | "range_error"
            | "overflow_error"
            | "underflow_error"
            | "type_index"
            | "align_val_t"
            | "allocator"
            | "default_delete"
            | "nullopt_t"
            | "monostate"
            | "in_place_t"
            | "piecewise_construct_t"
            | "allocator_arg_t"
            | "defer_lock_t"
            | "try_to_lock_t"
            | "adopt_lock_t"
    ) {
        Some(SlotKind::SingleGprInt)
    } else if matches!(
        name,
        "basic_string_view"
            | "span"
            | "error_code"
            | "error_condition"
            | "from_chars_result"
            | "to_chars_result"
            | "bitset"
            | "nothrow_t"
            | "nullptr_t"
    ) {
        Some(SlotKind::ZeroFloatOther)
    } else {
        None
    }
}

fn parse_source_name(input: &str) -> Option<(&str, &str)> {
    let bytes = input.as_bytes();
    let mut digits = 0usize;
    while digits < bytes.len() && bytes[digits].is_ascii_digit() {
        digits += 1;
    }
    if digits == 0 {
        return None;
    }
    let len: usize = input[..digits].parse().ok()?;
    if len == 0 {
        return None;
    }
    let rest = &input[digits..];
    if rest.len() < len || !rest.is_char_boundary(len) {
        return None;
    }
    Some((&rest[..len], &rest[len..]))
}

fn skip_abi_tags(mut input: &str) -> Option<&str> {
    while let Some(after_b) = input.strip_prefix('B') {
        let (_, after) = parse_source_name(after_b)?;
        input = after;
    }
    Some(input)
}

fn is_operator_name(code: &str) -> bool {
    matches!(
        code,
        "nw" | "na"
            | "dl"
            | "da"
            | "ps"
            | "ng"
            | "ad"
            | "de"
            | "co"
            | "pl"
            | "mi"
            | "ml"
            | "dv"
            | "rm"
            | "an"
            | "or"
            | "eo"
            | "aS"
            | "pL"
            | "mI"
            | "mL"
            | "dV"
            | "rM"
            | "aN"
            | "oR"
            | "eO"
            | "ls"
            | "rs"
            | "lS"
            | "rS"
            | "eq"
            | "ne"
            | "lt"
            | "gt"
            | "le"
            | "ge"
            | "ss"
            | "nt"
            | "aa"
            | "oo"
            | "pp"
            | "mm"
            | "cm"
            | "pm"
            | "pt"
            | "cl"
            | "ix"
            | "qu"
    )
}

fn skip_builtin_int(input: &str) -> Option<&str> {
    if input.is_empty() {
        return None;
    }
    if matches!(
        input.as_bytes()[0],
        b'b' | b'c'
            | b'a'
            | b'h'
            | b's'
            | b't'
            | b'i'
            | b'j'
            | b'l'
            | b'm'
            | b'x'
            | b'y'
            | b'n'
            | b'o'
            | b'w'
    ) {
        return Some(&input[1..]);
    }
    if input.starts_with("Ds")
        || input.starts_with("Di")
        || input.starts_with("Du")
        || input.starts_with("Dn")
    {
        return Some(&input[2..]);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use ParamClass::{Float, Integer};

    #[test]
    fn recognizes_constructors_and_destructors() {
        assert!(is_ctor_or_dtor("_ZN3FooC1Ev"));
        assert!(is_ctor_or_dtor("_ZN3FooC2Ei"));
        assert!(is_ctor_or_dtor("_ZN3FooD0Ev"));
        assert!(is_ctor_or_dtor(
            "_ZNSt6__ndk16vectorIiNS_9allocatorIiEEED2Ev"
        ));
        assert!(!is_ctor_or_dtor("_ZN3Foo3barEv"));
        assert!(!is_ctor_or_dtor("_Z3fooi"));
        assert!(!is_ctor_or_dtor("_ZTV3Foo"));
    }

    #[test]
    fn detects_integer_only_signatures_soundly() {
        assert!(takes_no_float_arguments("_Z3fooiiPKc"));
        assert!(takes_no_float_arguments("_ZN3Foo3barEv"));
        assert!(takes_no_float_arguments(
            "_ZNSt6__ndk16vectorIfNS_9allocatorIfEEE5clearEv"
        ));
        assert!(takes_no_float_arguments("_ZN3FooC1EPKcRb"));
        assert!(!takes_no_float_arguments("_Z4lerpfff"));
        assert!(!takes_no_float_arguments("_ZN3Foo3barEf"));
        assert!(!takes_no_float_arguments("_Z3variz"));
        // By-value struct could be an HFA float aggregate -> false.
        assert!(!takes_no_float_arguments("_Z3take4Vec2"));
        // GCC clone -> false.
        assert!(!takes_no_float_arguments("_Z3fooi.isra.0"));
    }

    #[test]
    fn resolves_member_and_free_ordered_parameters_conservatively() {
        assert_eq!(
            ordered_parameters("_Z4lerpfff", false, false),
            Some(vec![Float, Float, Float])
        );
        assert_eq!(
            ordered_parameters("_Z5mixedifdPc", true, false),
            Some(vec![Integer, Float, Float, Integer])
        );
        assert_eq!(
            ordered_parameters("_ZNK3Foo3barEf", false, false),
            Some(vec![Integer, Float])
        );
        assert_eq!(
            ordered_parameters("_ZN3Foo3barEf", true, false),
            Some(vec![Integer, Float])
        );
        assert_eq!(
            ordered_parameters("_ZN3Foo3barEf", false, true),
            Some(vec![Float])
        );
        // Unqualified nested name with live entry x0 stays ambiguous -> None.
        assert_eq!(ordered_parameters("_ZN3Foo3barEf", false, false), None);
        // Pointer to float is passed in an integer GPR.
        assert_eq!(
            ordered_parameters(
                "_ZNSt6__ndk16vectorIfNS_9allocatorIfEEE9push_backERKf",
                true,
                false
            ),
            Some(vec![Integer, Integer])
        );
        // Base constructor C2 may take VTT -> None for ordered_parameters.
        assert_eq!(ordered_parameters("_ZN3FooC2Ef", true, false), None);
    }

    #[test]
    fn counts_float_param_upper_bounds_independently_of_this() {
        assert_eq!(float_param_upper_bound("_Z3fooiiPKc"), Some(0));
        assert_eq!(float_param_upper_bound("_ZN3FooC1EPKcRb"), Some(0));
        assert_eq!(float_param_upper_bound("_Z4lerpfff"), Some(3));
        assert_eq!(float_param_upper_bound("_ZN3Foo3barEf"), Some(1));
        assert_eq!(float_param_upper_bound("_ZNK3Foo3barEf"), Some(1));
        assert_eq!(float_param_upper_bound("_Z5mixedifdPc"), Some(2));
        assert_eq!(float_param_upper_bound("_Z3variz"), None);
        assert_eq!(float_param_upper_bound("_Z3take4Vec2"), None);
        assert_eq!(float_param_upper_bound("_Z3fooi.isra.0"), None);
    }

    #[test]
    fn resolves_entry_parameter_order_when_counts_match_unambiguously() {
        assert_eq!(
            ordered_entry_parameters("_ZN3FooC1Ef", 1, 1),
            Some(vec![Integer, Float])
        );
        assert_eq!(
            ordered_entry_parameters("_ZN3Foo4setXEf", 1, 1),
            Some(vec![Integer, Float])
        );
        assert_eq!(
            ordered_entry_parameters("_Z4lerpfPi", 1, 1),
            Some(vec![Float, Integer])
        );
        // `_ZN3Foo3barEfi` with (1, 1) is ambiguous (`Foo::bar(float, int)`
        // vs member `Foo::bar(float, int unused)`), so keep it None.
        assert_eq!(ordered_entry_parameters("_ZN3Foo3barEfi", 1, 1), None);
    }

    #[test]
    fn orders_the_registers_a_body_reads_when_it_reads_fewer_than_declared() {
        // `Quaternion::Quaternion(const Vec3&, float)` whose body reads `this`
        // and the float: a constructor always has `this`.
        assert_eq!(
            entry_register_order("_ZN10verenderer10QuaternionC1ERKNS_4Vec3Ef", &[0], &[0]),
            Some(vec![(Integer, 0), (Float, 0)])
        );
        // `std::__ndk1::to_chars(char*, char*, double)`: with or without
        // `this` the float follows the two integer registers read.
        assert_eq!(
            entry_register_order("_ZNSt6__ndk18to_charsEPcS0_d", &[0, 1], &[0]),
            Some(vec![(Integer, 0), (Integer, 1), (Float, 0)])
        );
        // `Foo::bar(float, int)` reading x0 and v0: `(v0, x0)` as a function
        // of a namespace, `(x0, v0)` as a member that ignores its int.
        assert_eq!(entry_register_order("_ZN3Foo3barEfi", &[0], &[0]), None);
        // Reading x1 too leaves the member layout alone.
        assert_eq!(
            entry_register_order("_ZN3Foo3barEfi", &[0, 1], &[0]),
            Some(vec![(Integer, 0), (Float, 0), (Integer, 1)])
        );
        // A free function: floats first, then the pointer; v1 is not read.
        assert_eq!(
            entry_register_order("_Z4lerpffPi", &[0], &[0]),
            Some(vec![(Float, 0), (Integer, 0)])
        );
        // A register no layout has, a structure by value, a variadic list
        // and a base-object constructor (a possible VTT argument) give none.
        assert_eq!(entry_register_order("_Z4lerpfPi", &[0, 1], &[0]), None);
        assert_eq!(entry_register_order("_Z3take4Vec2fPi", &[0], &[0]), None);
        assert_eq!(entry_register_order("_Z3logPKcfz", &[0], &[0]), None);
        assert_eq!(entry_register_order("_ZN3FooC2EPif", &[0], &[0]), None);
        // The ninth float is on the stack and takes no register.
        assert_eq!(
            entry_register_order("_Z1gfffffffffPi", &[0], &[7]),
            Some(vec![(Float, 7), (Integer, 0)])
        );
    }

    #[test]
    fn recognizes_complex_ctors_and_dtors_without_full_param_typing() {
        assert!(is_ctor_or_dtor("_ZN3FooC1ERKSt6vectorIiSaIiEE"));
        assert!(is_ctor_or_dtor("_ZN3FooC2IzEEiDpT_"));
        assert!(is_ctor_or_dtor("_ZN3BarCI13BazEi"));
        assert!(is_ctor_or_dtor("_ZN7MMCodec11AudioStreamD0Ev"));
        assert!(!is_ctor_or_dtor("_ZN7MMCodec11AudioStream8setSpeedEf"));
    }

    #[test]
    fn resolves_substitutions_std_types_templated_returns_and_variadics() {
        assert_eq!(
            float_param_upper_bound("_ZN2ns4Algo16GetInterpolationEfPfS1_"),
            Some(1)
        );
        assert_eq!(
            ordered_parameters("_ZNK2ns4Algo16GetInterpolationEfPfS1_", false, false),
            Some(vec![Integer, Float, Integer, Integer])
        );

        assert!(takes_no_float_arguments(
            "_ZN3Foo10setHandlerENSt6__ndk18functionIFvvEEE"
        ));
        assert_eq!(
            ordered_parameters(
                "_ZNK3Foo10setHandlerENSt6__ndk18functionIFvvEEE",
                false,
                false
            ),
            Some(vec![Integer, Integer])
        );

        // Potential HFA std types stay conservatively unknown.
        assert_eq!(
            float_param_upper_bound("_Z4takeNSt6__ndk17complexIfEE"),
            None
        );
        assert_eq!(float_param_upper_bound("_Z4takeNSt6__ndk14pairIffEE"), None);

        assert!(has_non_float_return(
            "_ZN7MMCodec10ObjectPoolIiE14allocate_chunkIJiEEEvDpT_"
        ));
        assert!(has_non_float_return("_Z6createIiEPT_v"));
        assert!(!has_non_float_return("_Z3getIfET_v"));
        assert!(!has_non_float_return("_Z5constIfEKfv"));

        assert!(variadic_fixed_zero_floats(
            "_ZN7_JNIEnv16CallObjectMethodEP8_jobjectP10_jmethodIDz"
        ));
        assert!(!variadic_fixed_zero_floats("_Z4logffPKcz"));
    }

    #[test]
    fn classifies_extended_non_hfa_std_types_and_filesystem_path_soundly() {
        // Non-trivial std::locale, std::any, std::filesystem::path, std::runtime_error -> 1 GPR each.
        assert_eq!(
            ordered_parameters(
                "_ZN3App4loadENSt6__ndk14__fs10filesystem4pathEf",
                true,
                false
            ),
            None // `__fs::filesystem::path` has intermediate `__fs` inline ns unless recognized; `std::__ndk1::filesystem::path` works:
        );
        assert_eq!(
            ordered_parameters(
                "_ZN3App4loadENSt6__ndk110filesystem4pathEf",
                true,
                false
            ),
            Some(vec![Integer, Integer, Float])
        );
        assert_eq!(
            ordered_parameters("_Z6formatRKSt6localeNSt6__ndk13anyEd", false, false),
            Some(vec![Integer, Integer, Float])
        );
        assert_eq!(
            ordered_parameters("_Z6reportSt13runtime_errorf", false, false),
            Some(vec![Integer, Float])
        );
        // `std::error_code` is 2 GPRs (`ZeroFloatOther`): `float_param_upper_bound` knows 0 floats,
        // while `ordered_parameters` stays `None` because it spans 2 GPRs.
        assert_eq!(float_param_upper_bound("_Z5checkSt10error_codef"), Some(1));
        assert_eq!(ordered_parameters("_Z5checkSt10error_codef", false, false), None);
        // HFA-capable templates (`optional<float>`, `array<float, 2>`, `tuple<float>`) stay `None`.
        assert_eq!(
            float_param_upper_bound("_Z4takeNSt6__ndk18optionalIfEE"),
            None
        );
        assert_eq!(
            float_param_upper_bound("_Z4takeNSt6__ndk15arrayIfLm2EEE"),
            None
        );
    }
}
