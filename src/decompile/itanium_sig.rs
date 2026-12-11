//! Bounded Itanium C++ ABI symbol signature helpers for C++ calls and returns.
//!
//! Only extracts parameter-class lists when the encoding unambiguously determines
//! ABI classes (`Integer` pointers/scalars/references vs IEEE `float`/`double`).
//! Structs, substitutions, templates on the function itself, variadics, and clones
//! return conservative answers (`false` / `None`).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ParamClass {
    Integer,
    Float,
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

const MAX_DEPTH: usize = 16;
const MAX_PARAMS: usize = 32;

fn strip_version(symbol: &str) -> &str {
    symbol.split('@').next().unwrap_or(symbol)
}

/// Whether `symbol` is an Itanium constructor (`C1`/`C2`/`C3`) or destructor
/// (`D0`/`D1`/`D2`). Constructors and destructors return `void` (AAPCS64/SysV
/// `this`-return aside, they never return a floating-point value).
pub(crate) fn is_ctor_or_dtor(symbol: &str) -> bool {
    parse_signature(symbol).is_some_and(|sig| sig.special != SpecialKind::None)
}

/// Upper bound on floating-point argument registers (`v0..v<N-1>` /
/// `xmm0..xmm<N-1>`) passed in registers for an Itanium C++ symbol (`None` if
/// the parameter list cannot be decoded unambiguously).
///
/// The implicit `this` pointer (`MaybeMember` / `Definite(true)`) is always an
/// integer register, so it never affects the floating-point register count.
pub(crate) fn float_param_upper_bound(symbol: &str) -> Option<u8> {
    let sig = parse_signature(symbol)?;
    if sig.function_templated {
        return None;
    }
    let count = sig
        .params
        .iter()
        .filter(|&&class| class == ParamClass::Float)
        .count();
    u8::try_from(count).ok()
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
    if sig.function_templated {
        return None;
    }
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
    let mut out = Vec::with_capacity(usize::from(has_this) + sig.params.len());
    if has_this {
        out.push(ParamClass::Integer);
    }
    out.extend_from_slice(&sig.params);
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
    if sig.function_templated {
        return None;
    }
    let s_int = sig
        .params
        .iter()
        .filter(|&&c| c == ParamClass::Integer)
        .count();
    let s_flt = sig
        .params
        .iter()
        .filter(|&&c| c == ParamClass::Float)
        .count();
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
    let mut out = Vec::with_capacity(usize::from(has_this) + sig.params.len());
    if has_this {
        out.push(ParamClass::Integer);
    }
    out.extend_from_slice(&sig.params);
    Some(out)
}

struct ParsedSig {
    receiver: Receiver,
    special: SpecialKind,
    function_templated: bool,
    params: Vec<ParamClass>,
}

fn parse_signature(symbol: &str) -> Option<ParsedSig> {
    let base = strip_version(symbol);
    // Cloned symbols (`.part.0`, `.isra.0`, `.cold`) can alter the ABI.
    if base.contains('.') {
        return None;
    }
    let rest = base.strip_prefix("_Z")?;
    if rest.starts_with(['T', 'G']) {
        return None;
    }
    let (mut receiver, special, function_templated, mut after_name) =
        if let Some(after_n) = rest.strip_prefix('N') {
            parse_nested_name(after_n)?
        } else {
            let (name_after, templated, is_member_op) = parse_unscoped_name(rest)?;
            let receiver = if is_member_op {
                Receiver::Definite(true)
            } else {
                Receiver::Definite(false)
            };
            (receiver, SpecialKind::None, templated, name_after)
        };

    if matches!(special, SpecialKind::UncertainCtor) {
        receiver = Receiver::Uncertain;
    }

    if function_templated && special == SpecialKind::None {
        // Templated functions encode return type before parameter list.
        after_name = skip_type(after_name, 0)?;
    }

    let params = parse_param_list(after_name)?;
    Some(ParsedSig {
        receiver,
        special,
        function_templated,
        params,
    })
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

fn parse_unscoped_name(input: &str) -> Option<(&str, bool, bool)> {
    let after = if let Some(after_st) = input.strip_prefix("St") {
        let (_, after) = parse_source_name(after_st)?;
        after
    } else if input.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        let (_, after) = parse_source_name(input)?;
        after
    } else {
        return None;
    };
    let mut rest = skip_abi_tags(after)?;
    let mut templated = false;
    if rest.starts_with('I') {
        rest = skip_template_args(rest, 0)?;
        templated = true;
    }
    Some((rest, templated, false))
}

fn parse_nested_name(mut input: &str) -> Option<(Receiver, SpecialKind, bool, &str)> {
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
            } else if qualified || matches!(special, SpecialKind::CompleteCtor | SpecialKind::Dtor) || member_op {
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

        if let Some(after) = skip_substitution(input) {
            input = after;
            components += 1;
        } else if input.as_bytes().first().is_some_and(u8::is_ascii_digit) {
            let (_, after) = parse_source_name(input)?;
            input = skip_abi_tags(after)?;
            components += 1;
        } else if let Some(after_dt) = input.strip_prefix("Dt").or_else(|| input.strip_prefix("DT")) {
            let _ = after_dt;
            return None;
        } else if input.starts_with('C') && input.len() >= 2 {
            special = match &input[..2] {
                "C1" => SpecialKind::CompleteCtor,
                "C2" | "C3" => SpecialKind::UncertainCtor,
                _ => return None,
            };
            input = skip_abi_tags(&input[2..])?;
            components += 1;
        } else if input.starts_with('D') && input.len() >= 2 {
            special = match &input[..2] {
                "D0" | "D1" | "D2" => SpecialKind::Dtor,
                _ => return None,
            };
            input = skip_abi_tags(&input[2..])?;
            components += 1;
        } else if input.len() >= 2 && is_operator_name(&input[..2]) {
            member_op = matches!(&input[..2], "aS" | "ix" | "pt" | "cl");
            input = skip_abi_tags(&input[2..])?;
            components += 1;
        } else if input.starts_with("cv") {
            return None;
        } else {
            return None;
        }

        if input.starts_with('I') {
            input = skip_template_args(input, 0)?;
            last_templated = true;
        }
    }
    None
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

fn skip_substitution(input: &str) -> Option<&str> {
    if !input.starts_with('S') || input.len() < 2 {
        return None;
    }
    let second = input.as_bytes()[1];
    if matches!(second, b'_' | b't' | b'a' | b'b' | b's' | b'i' | b'o' | b'd') {
        return Some(&input[2..]);
    }
    let rest = &input[1..];
    let end = rest.find('_')?;
    if end == 0 || !rest[..end].bytes().all(|b| b.is_ascii_digit() || b.is_ascii_uppercase()) {
        return None;
    }
    Some(&rest[end + 1..])
}

fn skip_template_args(input: &str, depth: usize) -> Option<&str> {
    if depth >= MAX_DEPTH {
        return None;
    }
    let mut rest = input.strip_prefix('I')?;
    for _ in 0..128 {
        if let Some(after) = rest.strip_prefix('E') {
            return Some(after);
        }
        rest = skip_template_arg(rest, depth + 1)?;
    }
    None
}

fn skip_template_arg(input: &str, depth: usize) -> Option<&str> {
    if depth >= MAX_DEPTH || input.is_empty() {
        return None;
    }
    if let Some(after_x) = input.strip_prefix('X') {
        let mut rest = after_x;
        // Bounded scan only for nested literals/names is complex; bail on arbitrary X exprs.
        let _ = &mut rest;
        return None;
    }
    if input.starts_with('J') {
        let mut rest = &input[1..];
        for _ in 0..64 {
            if let Some(after) = rest.strip_prefix('E') {
                return Some(after);
            }
            rest = skip_template_arg(rest, depth + 1)?;
        }
        return None;
    }
    if let Some(mut rest) = input.strip_prefix('L') {
        rest = skip_type(rest, depth + 1)?;
        let end = rest.find('E')?;
        return Some(&rest[end + 1..]);
    }
    skip_type(input, depth + 1)
}

fn parse_param_list(mut input: &str) -> Option<Vec<ParamClass>> {
    if input == "v" {
        return Some(Vec::new());
    }
    if input.is_empty() {
        return None;
    }
    let mut params = Vec::new();
    while !input.is_empty() {
        if params.len() >= MAX_PARAMS {
            return None;
        }
        let (class, rest) = classify_param(input, 0)?;
        params.push(class);
        input = rest;
    }
    Some(params)
}

fn classify_param(input: &str, depth: usize) -> Option<(ParamClass, &str)> {
    if depth >= MAX_DEPTH || input.is_empty() {
        return None;
    }
    // Pointers and references always pass in an integer GPR.
    if matches!(input.as_bytes()[0], b'P' | b'R' | b'O') {
        let rest = skip_type(&input[1..], depth + 1)?;
        return Some((ParamClass::Integer, rest));
    }
    if let Some(rest) = input.strip_prefix("Dh") {
        return Some((ParamClass::Float, rest));
    }
    if matches!(input.as_bytes()[0], b'f' | b'd') {
        return Some((ParamClass::Float, &input[1..]));
    }
    if let Some(rest) = skip_builtin_int(input) {
        return Some((ParamClass::Integer, rest));
    }
    None
}

fn skip_builtin_int(input: &str) -> Option<&str> {
    if input.is_empty() {
        return None;
    }
    if matches!(
        input.as_bytes()[0],
        b'b' | b'c' | b'a' | b'h' | b's' | b't' | b'i' | b'j' | b'l' | b'm' | b'x' | b'y' | b'n' | b'o' | b'w'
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

fn skip_type(mut input: &str, depth: usize) -> Option<&str> {
    if depth >= MAX_DEPTH {
        return None;
    }
    // Strip CV/pointer/reference prefixes iteratively.
    loop {
        if input.is_empty() {
            return None;
        }
        let b = input.as_bytes()[0];
        if matches!(b, b'r' | b'V' | b'K' | b'P' | b'R' | b'O') {
            input = &input[1..];
            continue;
        }
        break;
    }
    if let Some(rest) = skip_builtin_int(input) {
        return Some(rest);
    }
    if matches!(input.as_bytes()[0], b'v' | b'f' | b'd' | b'e' | b'g' | b'z') {
        return Some(&input[1..]);
    }
    if input.starts_with("Dh") || input.starts_with("Df") || input.starts_with("Dd") || input.starts_with("De") {
        return Some(&input[2..]);
    }
    if let Some(rest) = skip_substitution(input) {
        return Some(if rest.starts_with('I') {
            skip_template_args(rest, depth + 1)?
        } else {
            rest
        });
    }
    if let Some(mut rest) = input.strip_prefix('N') {
        for _ in 0..64 {
            if let Some(after_e) = rest.strip_prefix('E') {
                return Some(after_e);
            }
            if let Some(after) = skip_substitution(rest) {
                rest = after;
            } else if rest.as_bytes().first().is_some_and(u8::is_ascii_digit) {
                let (_, after) = parse_source_name(rest)?;
                rest = skip_abi_tags(after)?;
            } else {
                return None;
            }
            if rest.starts_with('I') {
                rest = skip_template_args(rest, depth + 1)?;
            }
        }
        return None;
    }
    if input.as_bytes()[0].is_ascii_digit() {
        let (_, after) = parse_source_name(input)?;
        let after = skip_abi_tags(after)?;
        return Some(if after.starts_with('I') {
            skip_template_args(after, depth + 1)?
        } else {
            after
        });
    }
    if let Some(mut rest) = input.strip_prefix('F') {
        for _ in 0..64 {
            if let Some(after_e) = rest.strip_prefix('E') {
                return Some(after_e.trim_start_matches(['r', 'V', 'K', 'R', 'O']));
            }
            rest = skip_type(rest, depth + 1)?;
        }
        return None;
    }
    if let Some(after_a) = input.strip_prefix('A') {
        let under = after_a.find('_')?;
        return skip_type(&after_a[under + 1..], depth + 1);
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
        assert!(is_ctor_or_dtor("_ZNSt6__ndk16vectorIiNS_9allocatorIiEEED2Ev"));
        assert!(!is_ctor_or_dtor("_ZN3Foo3barEv"));
        assert!(!is_ctor_or_dtor("_Z3fooi"));
        assert!(!is_ctor_or_dtor("_ZTV3Foo"));
    }

    #[test]
    fn detects_integer_only_signatures_soundly() {
        assert!(takes_no_float_arguments("_Z3fooiiPKc"));
        assert!(takes_no_float_arguments("_ZN3Foo3barEv"));
        assert!(takes_no_float_arguments("_ZNSt6__ndk16vectorIfNS_9allocatorIfEEE5clearEv"));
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
            ordered_parameters("_ZNSt6__ndk16vectorIfNS_9allocatorIfEEE9push_backERKf", true, false),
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
}
