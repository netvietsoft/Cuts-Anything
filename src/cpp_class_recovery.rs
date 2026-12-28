//! Real C++17 `struct` / `class` Layout & Member Method Recovery (Wave 9.5 / P3).
//!
//! For eligible reconstructed C++ class scopes (e.g. `CSHA1`, `GPUImageFilter`,
//! `MMDetectionPlugin_AIDetector`), recovers:
//!   1. All `this` (`arg0`) byte-offset fields accessed across every method of the class,
//!      synthesizing a byte-backed C++17 `struct <Class>` with typed inline field accessors
//!      (`this->m_u32_18()`, `this->m_v128_0()`, `this->m_field_10()`),
//!   2. Real C++17 member method signatures & implementations (`void CSHA1::Reset()`),
//!      with clean `this->...` accesses and non-colliding method names,
//!   3. Zero-overhead 1-line ABI-compatible free-function shims matching `forward_decls.hpp`
//!      so every cross-translation-unit caller continues to compile with 0 errors.
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::decompile::semantic_names::{replace_identifier, sanitize_cpp_ident};

/// Minimal view of a reconstructed function unit needed for class/struct synthesis.
#[derive(Debug, Clone)]
pub struct ClassMethodInput<'a> {
    pub va: u64,
    pub c_name: &'a str,
    pub display_name: &'a str,
    pub return_type: &'a str,
    pub params: &'a [(String, String)],
    pub body: &'a [String],
    pub is_partial: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FieldAccessKind {
    Typed(String),
    Poly,
}

#[derive(Debug, Clone)]
pub struct RecoveredField {
    pub offset: u64,
    pub name: String,
    pub cpp_type: Option<String>, // None => cuts::FieldRef
    pub is_direct_member: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ClassHierarchyInfo {
    /// Direct base class names recovered from Itanium or MSVC RTTI.
    pub base_classes: Vec<String>,
    /// Virtual method VA -> vtable slot index recovered from `ClassModel`.
    pub virtual_slots: BTreeMap<u64, usize>,
}

/// Extract per-class RTTI base hierarchy and vtable slot metadata from `ClassModel`
/// (works uniformly across ELF/Mach-O Itanium ABI and Windows PE MSVC RTTI).
pub fn build_hierarchy_map(model: &crate::classes::ClassModel) -> BTreeMap<String, ClassHierarchyInfo> {
    let mut out: BTreeMap<String, ClassHierarchyInfo> = BTreeMap::new();
    for cls in &model.classes {
        let short = cls.name.rsplit("::").next().unwrap_or(&cls.name).trim();
        let key = sanitize_cpp_ident(short);
        if key.is_empty() {
            continue;
        }
        let entry = out.entry(key).or_default();
        for base in &cls.bases {
            if base.direct && !base.virtual_base {
                let bshort = base.name.rsplit("::").next().unwrap_or(&base.name).trim();
                let bkey = sanitize_cpp_ident(bshort);
                if !bkey.is_empty() && !entry.base_classes.contains(&bkey) {
                    entry.base_classes.push(bkey);
                }
            }
        }
        for &vt_idx in &cls.vtables {
            if let Some(vt) = model.vtables.get(vt_idx) {
                for (slot_idx, target) in vt.slots.iter().enumerate() {
                    if let crate::classes::SlotTarget::Code(va) = target {
                        entry.virtual_slots.entry(*va).or_insert(slot_idx);
                    }
                }
            }
        }
    }
    out
}

#[derive(Debug, Clone)]
pub struct MethodBinding {
    pub member_name: String,
    pub is_instance: bool,
    pub is_virtual: bool,
    pub vtable_slot: Option<usize>,
    pub this_param_name: String,
    pub this_param_type: String,
}

#[derive(Debug, Clone)]
pub struct RecoveredClassSpec {
    pub class_name: String,
    pub base_class: Option<String>,
    pub external_bases: Vec<String>,
    pub storage_bytes: u64,
    pub all_direct_fields: bool,
    pub fields: Vec<RecoveredField>,
    pub field_by_offset: BTreeMap<u64, RecoveredField>,
    pub methods: Vec<MethodBinding>,
}

const RESERVED_TYPE_NAMES: &[&str] = &[
    "free_functions",
    "std",
    "pugi",
    "verenderer",
    "media",
    "cuts",
    "FILE",
    "DIR",
    "JavaVM",
    "JNIEnv",
    "_JNIEnv",
    "jobject",
    "jclass",
    "jstring",
    "jarray",
    "jvalue",
    "Bytef",
    "Dl_info",
    "regex_t",
    "regmatch_t",
    "stack_t",
    "uint128_t",
    "int128_t",
    "flags_t",
];

fn is_valid_class_ident(name: &str) -> bool {
    if name.is_empty()
        || name.starts_with('_')
        || name.starts_with("std_")
        || name.starts_with("ns_")
        || name.starts_with("sub_")
        || RESERVED_TYPE_NAMES
            .iter()
            .any(|r| r.eq_ignore_ascii_case(name))
    {
        return false;
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_alphabetic() {
        return false;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return false;
    }
    sanitize_cpp_ident(name) == name
}

fn is_this_compatible_type(ty: &str) -> bool {
    ty.ends_with('*')
        || matches!(
            ty,
            "uint64_t" | "uintptr_t" | "int64_t" | "uint32_t" | "jobject" | "HANDLE" | "LPVOID"
        )
}

fn field_size_align(ty: &str) -> Option<(u64, u64)> {
    match ty {
        "uint8_t" | "int8_t" | "bool" | "char" => Some((1, 1)),
        "uint16_t" | "int16_t" => Some((2, 2)),
        "uint32_t" | "int32_t" | "float" => Some((4, 4)),
        "uint64_t" | "int64_t" | "double" => Some((8, 8)),
        "uint128_t" | "int128_t" => Some((16, 16)),
        _ => None,
    }
}

/// Partition typed fields into non-overlapping naturally aligned offsets eligible for
/// real C++17 data-member layout (`struct` fields + `static_assert(offsetof(...))`).
fn compute_non_overlapping_typed_offsets(fields: &[RecoveredField]) -> BTreeSet<u64> {
    let mut selected = BTreeSet::new();
    let mut cursor = 0u64;
    for f in fields {
        let Some(ref ty) = f.cpp_type else {
            continue;
        };
        let Some((sz, align)) = field_size_align(ty) else {
            continue;
        };
        if f.offset >= cursor && (f.offset % align == 0) {
            selected.insert(f.offset);
            cursor = f.offset + sz;
        }
    }
    selected
}

fn param_is_reassigned_or_addr_taken(param: &str, body: &[String]) -> bool {
    let assign_pat = format!("{param} = ");
    let compound = [
        format!("{param} += "),
        format!("{param} -= "),
        format!("{param}++"),
        format!("{param}--"),
        format!("++{param}"),
        format!("--{param}"),
        format!("&{param}"),
    ];
    for line in body {
        let t = line.trim();
        if t.starts_with(&assign_pat) || t.contains(&format!("; {assign_pat}")) {
            return true;
        }
        if compound.iter().any(|p| t.contains(p)) {
            return true;
        }
        // Check local shadowing `Type param = ...;` or `Type param;`
        if let Some(pos) = t.find(param)
            && pos > 0
            && (t[..pos].ends_with(' ') || t[..pos].ends_with('*'))
        {
            let before = t[..pos].trim();
            let after = &t[pos + param.len()..];
            if (after.starts_with(" = ") || after.starts_with(';') || after.starts_with('{'))
                && matches!(
                    before,
                    "uint64_t"
                        | "int64_t"
                        | "uint32_t"
                        | "int32_t"
                        | "uint8_t*"
                        | "uint8_t *"
                        | "void*"
                        | "void *"
                        | "uint128_t"
                )
            {
                return true;
            }
        }
    }
    false
}

fn body_contains_word(body: &[String], word: &str) -> bool {
    let wb = word.as_bytes();
    for line in body {
        let b = line.as_bytes();
        let mut i = 0usize;
        while let Some(rel) = line[i..].find(word) {
            let pos = i + rel;
            let left_ok = pos == 0 || !(b[pos - 1].is_ascii_alphanumeric() || b[pos - 1] == b'_');
            let end = pos + wb.len();
            let right_ok = end >= b.len() || !(b[end].is_ascii_alphanumeric() || b[end] == b'_');
            if left_ok && right_ok {
                return true;
            }
            i = pos + 1;
        }
    }
    false
}

fn parse_hex_offset(s: &str) -> Option<u64> {
    let t = s.trim();
    let hex = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X"))?;
    if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let val = u64::from_str_radix(hex, 16).ok()?;
    (val <= 0x10000).then_some(val)
}

fn collect_this_field_accesses(
    param: &str,
    body: &[String],
    out: &mut BTreeMap<u64, FieldAccessKind>,
) -> usize {
    let mut hits = 0usize;
    let fa_pat = format!("cuts::field_at({param}, ");
    let mem_p0 = format!("({param})");
    let mem_plus = format!("({param} + ");
    for line in body {
        // 1. `cuts::field_at(arg0, 0xHEX)`
        let mut s = 0usize;
        while let Some(rel) = line[s..].find(&fa_pat) {
            let pos = s + rel + fa_pat.len();
            if let Some(end) = line[pos..].find(')')
                && let Some(off) = parse_hex_offset(&line[pos..pos + end])
            {
                out.insert(off, FieldAccessKind::Poly);
                hits += 1;
            }
            s = pos;
        }
        // 2. `cuts::mem<T>(arg0 + 0xHEX)` and `cuts::mem<T>(arg0)`
        let mut m = 0usize;
        while let Some(rel) = line[m..].find("cuts::mem<") {
            let ty_start = m + rel + "cuts::mem<".len();
            let Some(gt) = line[ty_start..].find('>') else {
                break;
            };
            let ty = &line[ty_start..ty_start + gt];
            let after = &line[ty_start + gt + 1..];
            if after.starts_with(&mem_p0) {
                record_typed_field(out, 0, ty);
                hits += 1;
            } else if let Some(rest) = after.strip_prefix(&mem_plus)
                && let Some(end) = rest.find(')')
                && let Some(off) = parse_hex_offset(&rest[..end])
            {
                record_typed_field(out, off, ty);
                hits += 1;
            }
            m = ty_start + gt + 1;
        }
    }
    hits
}

fn record_typed_field(out: &mut BTreeMap<u64, FieldAccessKind>, off: u64, ty: &str) {
    match out.get(&off) {
        None => {
            out.insert(off, FieldAccessKind::Typed(ty.to_owned()));
        }
        Some(FieldAccessKind::Typed(prev)) if prev == ty => {}
        _ => {
            out.insert(off, FieldAccessKind::Poly);
        }
    }
}

fn short_type_tag(ty: &str) -> &'static str {
    match ty {
        "uint128_t" => "v128",
        "uint64_t" => "u64",
        "int64_t" => "i64",
        "uint32_t" => "u32",
        "int32_t" => "i32",
        "uint16_t" => "u16",
        "int16_t" => "i16",
        "uint8_t" => "u8",
        "int8_t" => "i8",
        "float" => "f32",
        "double" => "f64",
        _ => "field",
    }
}

fn clean_short_method_name(display_name: &str) -> Option<String> {
    let no_args = display_name
        .split('(')
        .next()
        .unwrap_or(display_name)
        .trim();
    let short = no_args.rsplit("::").next().unwrap_or(no_args).trim();
    if short.is_empty()
        || short.starts_with('~')
        || short.starts_with("operator")
        || short.starts_with('_')
        || !short.as_bytes()[0].is_ascii_alphabetic()
        || !short
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return None;
    }
    let san = sanitize_cpp_ident(short);
    (san == short).then_some(san)
}

/// Analyze a scope's functions and synthesize a real C++17 `struct` spec when safe.
pub fn recover_class_spec(
    scope: &str,
    items: &[ClassMethodInput<'_>],
    forbidden_names: &BTreeSet<String>,
) -> Option<RecoveredClassSpec> {
    recover_class_spec_with_hierarchy(scope, items, forbidden_names, None, &BTreeSet::new())
}

/// Analyze a scope's functions with optional RTTI/vtable hierarchy metadata to synthesize
/// a real C++17 `struct` with direct ABI-checked fields, inheritance (`Derived : public Base`),
/// and `virtual` method annotations.
pub fn recover_class_spec_with_hierarchy(
    scope: &str,
    items: &[ClassMethodInput<'_>],
    forbidden_names: &BTreeSet<String>,
    hierarchy: Option<&ClassHierarchyInfo>,
    known_recovered_bases: &BTreeSet<String>,
) -> Option<RecoveredClassSpec> {
    if items.is_empty() || !is_valid_class_ident(scope) {
        return None;
    }
    if forbidden_names.contains(scope) || forbidden_names.contains(&scope.to_ascii_lowercase()) {
        return None;
    }
    // Never emit `struct Scope` if any method body or parameter mentions `Scope` as a local/param/callee.
    for m in items {
        if m.params.iter().any(|(_, n)| n == scope) || body_contains_word(m.body, scope) {
            return None;
        }
    }

    let mut raw_fields: BTreeMap<u64, FieldAccessKind> = BTreeMap::new();
    let mut instance_flags: Vec<bool> = Vec::with_capacity(items.len());
    let mut total_field_hits = 0usize;

    for m in items {
        let mut is_inst = false;
        if let Some((p0_ty, p0_name)) = m.params.first()
            && is_this_compatible_type(p0_ty)
            && !param_is_reassigned_or_addr_taken(p0_name, m.body)
            && !body_contains_word(m.body, "this")
        {
            let hits = collect_this_field_accesses(p0_name, m.body, &mut raw_fields);
            if hits > 0 {
                is_inst = true;
                total_field_hits += hits;
            }
        }
        instance_flags.push(is_inst);
    }

    // Only synthesize a C++ class struct if we recovered at least 1 real `this` field access!
    if total_field_hits == 0 || raw_fields.is_empty() {
        return None;
    }

    let mut max_off = 0u64;
    let mut fields = Vec::with_capacity(raw_fields.len());
    let mut used_member_names = BTreeSet::new();
    used_member_names.insert("_raw".to_owned());
    used_member_names.insert("_ext_raw".to_owned());
    used_member_names.insert("AbiLayout".to_owned());
    used_member_names.insert(scope.to_owned());

    let mut has_poly = false;
    for (off, kind) in raw_fields {
        max_off = max_off.max(off);
        let (name, cpp_type) = match kind {
            FieldAccessKind::Typed(ty) => (format!("m_{}_{off:x}", short_type_tag(&ty)), Some(ty)),
            FieldAccessKind::Poly => {
                has_poly = true;
                (format!("m_field_{off:x}"), None)
            }
        };
        used_member_names.insert(name.clone());
        fields.push(RecoveredField {
            offset: off,
            name,
            cpp_type,
            is_direct_member: false,
        });
    }

    let storage_bytes = ((max_off + 32).clamp(64, 65536) + 15) & !15;

    // Resolve RTTI base class (inherit directly when the base is a known recovered class in this project).
    let mut base_class = None;
    let mut external_bases = Vec::new();
    if let Some(h) = hierarchy {
        for b in &h.base_classes {
            if b == scope {
                continue;
            }
            if base_class.is_none()
                && known_recovered_bases.contains(b)
                && !forbidden_names.contains(b)
            {
                base_class = Some(b.clone());
            } else if !external_bases.contains(b) {
                external_bases.push(b.clone());
            }
        }
    }

    let aligned_typed = compute_non_overlapping_typed_offsets(&fields);
    // Direct C++17 data members are emitted when ALL recovered fields are non-overlapping
    // naturally-aligned typed fields and there is no inherited base storage conflict.
    let all_direct_fields = !has_poly
        && base_class.is_none()
        && !fields.is_empty()
        && fields.iter().all(|f| aligned_typed.contains(&f.offset));

    let mut field_by_offset = BTreeMap::new();
    for f in &mut fields {
        f.is_direct_member = all_direct_fields;
        field_by_offset.insert(f.offset, f.clone());
    }

    // Count short method name occurrences to give unique methods clean hand-written names (`Reset`, `Transform`).
    let mut short_counts: BTreeMap<String, usize> = BTreeMap::new();
    for m in items {
        if let Some(sn) = clean_short_method_name(m.display_name) {
            *short_counts.entry(sn).or_default() += 1;
        }
    }

    let mut methods = Vec::with_capacity(items.len());
    for (idx, m) in items.iter().enumerate() {
        let preferred = clean_short_method_name(m.display_name).filter(|sn| {
            short_counts.get(sn).copied().unwrap_or(0) == 1 && !used_member_names.contains(sn)
        });
        let mut member_name = preferred.unwrap_or_else(|| m.c_name.to_owned());
        if !used_member_names.insert(member_name.clone()) {
            member_name = format!("fn_{:x}", m.va);
            used_member_names.insert(member_name.clone());
        }
        let is_instance = instance_flags[idx];
        let vtable_slot = hierarchy.and_then(|h| h.virtual_slots.get(&m.va).copied());
        // Only mark `virtual` when we aren't emitting standard-layout direct fields with `offsetof`
        // (adding a vptr would shift field offsets by 8 bytes!) AND when it's an instance method.
        let is_virtual = is_instance && !all_direct_fields && vtable_slot.is_some();
        let (this_param_type, this_param_name) = if is_instance {
            (m.params[0].0.clone(), m.params[0].1.clone())
        } else {
            (String::new(), String::new())
        };
        methods.push(MethodBinding {
            member_name,
            is_instance,
            is_virtual,
            vtable_slot,
            this_param_name,
            this_param_type,
        });
    }

    Some(RecoveredClassSpec {
        class_name: scope.to_owned(),
        base_class,
        external_bases,
        storage_bytes,
        all_direct_fields,
        fields,
        field_by_offset,
        methods,
    })
}

fn emit_padded_field_members(out: &mut String, fields: &[RecoveredField], aligned_set: &BTreeSet<u64>, total_bytes: u64, indent: &str) {
    let mut cursor = 0u64;
    for f in fields {
        if !aligned_set.contains(&f.offset) {
            continue;
        }
        let Some(ref ty) = f.cpp_type else { continue; };
        let Some((sz, _)) = field_size_align(ty) else { continue; };
        if f.offset > cursor {
            let pad = f.offset - cursor;
            let _ = writeln!(out, "{indent}uint8_t _pad_{cursor:x}[0x{pad:x}]{{}};");
        }
        let _ = writeln!(out, "{indent}{ty} {}{{}}; // +0x{:x}", f.name, f.offset);
        cursor = f.offset + sz;
    }
    if total_bytes > cursor {
        let tail = total_bytes - cursor;
        let _ = writeln!(out, "{indent}uint8_t _pad_tail[0x{tail:x}]{{}};");
    }
}

/// Render the `struct <Class>` header declarations into `include/<Scope>.hpp`.
pub fn emit_class_hpp(spec: &RecoveredClassSpec, items: &[ClassMethodInput<'_>]) -> String {
    let mut hpp = String::from("#pragma once\n#include \"forward_decls.hpp\"\n");
    if let Some(ref base) = spec.base_class {
        let _ = writeln!(hpp, "#include \"{base}.hpp\"");
    }
    hpp.push('\n');
    let _ = writeln!(hpp, "// Reconstructed C++17 class layout: {}", spec.class_name);
    for ext in &spec.external_bases {
        let _ = writeln!(hpp, "// RTTI direct base (external): {ext}");
    }

    let inherit = match &spec.base_class {
        Some(base) => format!(" : public {base}"),
        None => String::new(),
    };
    let _ = writeln!(hpp, "struct {}{} {{", spec.class_name, inherit);

    let aligned_set = compute_non_overlapping_typed_offsets(&spec.fields);
    if spec.all_direct_fields {
        // Real ABI-verified C++17 data members (no `_raw[]` wrapper needed!)
        emit_padded_field_members(&mut hpp, &spec.fields, &aligned_set, spec.storage_bytes, "    ");
        hpp.push('\n');
    } else {
        if spec.base_class.is_none() {
            let _ = writeln!(hpp, "    uint8_t _raw[0x{:x}]{{}};", spec.storage_bytes);
        } else {
            let _ = writeln!(hpp, "    uint8_t _ext_raw[0x{:x}]{{}};", spec.storage_bytes);
        }
        // Emit nested ABI-verified `struct AbiLayout` documenting exact typed field offsets.
        if !aligned_set.is_empty() {
            hpp.push_str("\n    struct AbiLayout {\n");
            emit_padded_field_members(&mut hpp, &spec.fields, &aligned_set, spec.storage_bytes, "        ");
            hpp.push_str("    };\n");
            for f in &spec.fields {
                if aligned_set.contains(&f.offset) {
                    let _ = writeln!(
                        hpp,
                        "    static_assert(offsetof(AbiLayout, {}) == 0x{:x}, \"ABI offset mismatch\");",
                        f.name, f.offset
                    );
                }
            }
        }
        hpp.push('\n');

        let base_ptr = if spec.base_class.is_some() {
            "reinterpret_cast<uint8_t*>(this)"
        } else {
            "_raw"
        };
        for f in &spec.fields {
            if let Some(ref ty) = f.cpp_type {
                let _ = writeln!(
                    hpp,
                    "    {ty}& {}() noexcept {{ return cuts::mem<{ty}>({base_ptr} + 0x{:x}); }}",
                    f.name, f.offset
                );
            } else {
                let _ = writeln!(
                    hpp,
                    "    cuts::FieldRef {}() noexcept {{ return cuts::field_at({base_ptr}, 0x{:x}); }}",
                    f.name, f.offset
                );
            }
        }
        hpp.push('\n');
    }

    for (m, b) in items.iter().zip(spec.methods.iter()) {
        let vslot_note = b
            .vtable_slot
            .map(|s| format!(" [vtable slot #{s}]"))
            .unwrap_or_default();
        if b.is_instance {
            let rest: Vec<String> = m.params[1..]
                .iter()
                .map(|(ty, n)| format!("{ty} {n}"))
                .collect();
            let vkw = if b.is_virtual { "virtual " } else { "" };
            let _ = writeln!(
                hpp,
                "    {vkw}{} {}({}); // 0x{:x} ({}){vslot_note}",
                m.return_type,
                b.member_name,
                rest.join(", "),
                m.va,
                m.display_name
            );
        } else {
            let plist: Vec<String> = m.params.iter().map(|(ty, n)| format!("{ty} {n}")).collect();
            let _ = writeln!(
                hpp,
                "    static {} {}({}); // 0x{:x} ({}){vslot_note}",
                m.return_type,
                b.member_name,
                plist.join(", "),
                m.va,
                m.display_name
            );
        }
    }
    hpp.push_str("};\n");

    if spec.all_direct_fields {
        for f in &spec.fields {
            let _ = writeln!(
                hpp,
                "static_assert(offsetof({}, {}) == 0x{:x}, \"ABI offset mismatch\");",
                spec.class_name, f.name, f.offset
            );
        }
    }
    hpp
}

/// Rewrite an instance method body to use `this->m_*` (direct field) or `this->m_*()` (accessor)
/// and `this` instead of raw `arg0`.
fn rewrite_instance_body(
    spec: &RecoveredClassSpec,
    binding: &MethodBinding,
    body: &[String],
) -> Vec<String> {
    let p0 = &binding.this_param_name;
    let this_cast = format!("cuts::ptr_cast<{}>(this)", binding.this_param_type);
    let mut out = Vec::with_capacity(body.len());

    for line in body {
        let mut cur = line.clone();
        // 1. Replace `cuts::field_at(p0, 0xHEX)` and `cuts::mem<T>(p0 + 0xHEX)`
        for f in &spec.fields {
            let access = if f.is_direct_member {
                format!("this->{}", f.name)
            } else {
                format!("this->{}()", f.name)
            };
            if f.cpp_type.is_none() {
                let pat = format!("cuts::field_at({p0}, 0x{:x})", f.offset);
                if cur.contains(&pat) {
                    cur = cur.replace(&pat, &access);
                }
            } else if let Some(ref ty) = f.cpp_type {
                let pat_off = format!("cuts::mem<{ty}>({p0} + 0x{:x})", f.offset);
                if cur.contains(&pat_off) {
                    cur = cur.replace(&pat_off, &access);
                }
                if f.offset == 0 {
                    let pat_zero = format!("cuts::mem<{ty}>({p0})");
                    if cur.contains(&pat_zero) {
                        cur = cur.replace(&pat_zero, &access);
                    }
                }
            }
        }
        // 2. Replace any remaining standalone `p0` references with typed `this`.
        if cur.contains(p0.as_str()) {
            cur = replace_identifier(&cur, p0, &this_cast);
        }
        out.push(cur);
    }
    out
}

/// Render a shard of `.cpp` method implementations + ABI-compatible free-function shims.
pub fn emit_class_cpp_shard(
    spec: &RecoveredClassSpec,
    items: &[ClassMethodInput<'_>],
    bindings: &[MethodBinding],
) -> String {
    let mut cpp = format!("#include \"{}.hpp\"\n\n", spec.class_name);
    for (m, b) in items.iter().zip(bindings.iter()) {
        let _ = writeln!(
            cpp,
            "// {} @ 0x{:x}{}",
            m.display_name,
            m.va,
            if m.is_partial { " [partial]" } else { "" }
        );
        if b.is_instance {
            let rest_sig: Vec<String> = m.params[1..]
                .iter()
                .map(|(ty, n)| format!("{ty} {n}"))
                .collect();
            let rest_call: Vec<&str> = m.params[1..].iter().map(|(_, n)| n.as_str()).collect();
            let _ = writeln!(
                cpp,
                "{} {}::{}({}) {{",
                m.return_type,
                spec.class_name,
                b.member_name,
                rest_sig.join(", ")
            );
            for bl in rewrite_instance_body(spec, b, m.body) {
                cpp.push_str(&bl);
                cpp.push('\n');
            }
            cpp.push_str("}\n\n");

            // ABI-compatible free-function shim matching `forward_decls.hpp`
            let full_sig: Vec<String> =
                m.params.iter().map(|(ty, n)| format!("{ty} {n}")).collect();
            let p0 = &m.params[0].1;
            let call = format!(
                "cuts::ptr_cast<{}*>({p0})->{}({})",
                spec.class_name,
                b.member_name,
                rest_call.join(", ")
            );
            if m.return_type == "void" {
                let _ = writeln!(
                    cpp,
                    "void {}({}) {{ {call}; }}\n",
                    m.c_name,
                    full_sig.join(", ")
                );
            } else {
                let _ = writeln!(
                    cpp,
                    "{} {}({}) {{ return {call}; }}\n",
                    m.return_type,
                    m.c_name,
                    full_sig.join(", ")
                );
            }
        } else {
            let full_sig: Vec<String> =
                m.params.iter().map(|(ty, n)| format!("{ty} {n}")).collect();
            let full_call: Vec<&str> = m.params.iter().map(|(_, n)| n.as_str()).collect();
            let _ = writeln!(
                cpp,
                "{} {}::{}({}) {{",
                m.return_type,
                spec.class_name,
                b.member_name,
                full_sig.join(", ")
            );
            for bl in m.body {
                cpp.push_str(bl);
                cpp.push('\n');
            }
            cpp.push_str("}\n\n");

            let call = format!(
                "{}::{}({})",
                spec.class_name,
                b.member_name,
                full_call.join(", ")
            );
            if m.return_type == "void" {
                let _ = writeln!(
                    cpp,
                    "void {}({}) {{ {call}; }}\n",
                    m.c_name,
                    full_sig.join(", ")
                );
            } else {
                let _ = writeln!(
                    cpp,
                    "{} {}({}) {{ return {call}; }}\n",
                    m.return_type,
                    m.c_name,
                    full_sig.join(", ")
                );
            }
        }
    }
    cpp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovers_csha1_struct_fields_and_member_methods() {
        let p_reset = vec![("uint8_t*".to_owned(), "arg0".to_owned())];
        let body_reset = vec![
            "    cuts::field_at(arg0, 0x18) = 0;".to_owned(),
            "    uint64_t v1 = g_1680;".to_owned(),
            "    cuts::mem<uint128_t>(arg0) = cuts::mem<uint128_t>(0x1670);".to_owned(),
            "    cuts::field_at(arg0, 0x10) = v1;".to_owned(),
        ];
        let items = vec![ClassMethodInput {
            va: 0x2540,
            c_name: "Reset_2540",
            display_name: "CSHA1::Reset",
            return_type: "void",
            params: &p_reset,
            body: &body_reset,
            is_partial: false,
        }];
        let spec = recover_class_spec("CSHA1", &items, &BTreeSet::new()).expect("CSHA1 spec");
        assert_eq!(spec.class_name, "CSHA1");
        assert_eq!(spec.methods[0].member_name, "Reset");
        assert!(spec.methods[0].is_instance);
        let hpp = emit_class_hpp(&spec, &items);
        assert!(hpp.contains("struct CSHA1 {"), "{hpp}");
        assert!(hpp.contains("void Reset();"), "{hpp}");
        let cpp = emit_class_cpp_shard(&spec, &items, &spec.methods);
        assert!(cpp.contains("void CSHA1::Reset() {"), "{cpp}");
        assert!(cpp.contains("this->m_field_18() = 0;"), "{cpp}");
        assert!(
            cpp.contains("this->m_v128_0() = cuts::mem<uint128_t>(0x1670);"),
            "{cpp}"
        );
        assert!(
            cpp.contains(
                "void Reset_2540(uint8_t* arg0) { cuts::ptr_cast<CSHA1*>(arg0)->Reset(); }"
            ),
            "{cpp}"
        );
    }
}
