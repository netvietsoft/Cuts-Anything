//! Android JNI Function-Table, JavaVM & C++ ELF Vtable Decoder + Boolean Simplifier (Wave 9.5 / P2+P5).
//!
//! Decodes raw AArch64 indirect function-table dispatches:
//!   - All 229 `JNINativeInterface` slots (`0x20..=0x740`, exact NDK AArch64 layout)
//!     e.g. `(*(*v1 + 0x538))(v1, arg0)` -> `cuts::jni_env(v1)->NewStringUTF(arg0)`
//!     e.g. `(*(*v1 + 0x88))(v1)` -> `cuts::jni_env(v1)->ExceptionClear()`
//!     e.g. `(*(*v1 + 0xb8))(v1, v2)` -> `cuts::jni_env(v1)->DeleteLocalRef(v2)`
//!   - All 5 `JNIInvokeInterface` (`JavaVM`) slots (`0x18..=0x38`)
//!     e.g. `(*(*vm + 0x28))(vm)` -> `cuts::java_vm(vm)->DetachCurrentThread()`
//!   - C++ Itanium ABI `_ZTV...` virtual table slots recovered via `crate::classes::ClassModel`
//!   - Compiler-inverted ternary boolean expressions (`(a != 0 ? b != 0 : 0) ? c == 0 : 1` -> `(!a || !b || !c)`)
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::collections::BTreeMap;

use crate::classes::{self, SlotTarget};
use crate::function_index::FunctionIndex;
use crate::image::Image;

/// Exact Android NDK AArch64 (LP64, `sizeof(void*) == 8`) `JNINativeInterface` byte-offset table.
pub fn jni_native_slot_name(byte_offset: u64) -> Option<&'static str> {
    match byte_offset {
        0x20 => Some("GetVersion"),
        0x28 => Some("DefineClass"),
        0x30 => Some("FindClass"),
        0x38 => Some("FromReflectedMethod"),
        0x40 => Some("FromReflectedField"),
        0x48 => Some("ToReflectedMethod"),
        0x50 => Some("GetSuperclass"),
        0x58 => Some("IsAssignableFrom"),
        0x60 => Some("ToReflectedField"),
        0x68 => Some("Throw"),
        0x70 => Some("ThrowNew"),
        0x78 => Some("ExceptionOccurred"),
        0x80 => Some("ExceptionDescribe"),
        0x88 => Some("ExceptionClear"),
        0x90 => Some("FatalError"),
        0x98 => Some("PushLocalFrame"),
        0xa0 => Some("PopLocalFrame"),
        0xa8 => Some("NewGlobalRef"),
        0xb0 => Some("DeleteGlobalRef"),
        0xb8 => Some("DeleteLocalRef"),
        0xc0 => Some("IsSameObject"),
        0xc8 => Some("NewLocalRef"),
        0xd0 => Some("EnsureLocalCapacity"),
        0xd8 => Some("AllocObject"),
        0xe0 => Some("NewObject"),
        0xe8 => Some("NewObjectV"),
        0xf0 => Some("NewObjectA"),
        0xf8 => Some("GetObjectClass"),
        0x100 => Some("IsInstanceOf"),
        0x108 => Some("GetMethodID"),
        0x110 => Some("CallObjectMethod"),
        0x118 => Some("CallObjectMethodV"),
        0x120 => Some("CallObjectMethodA"),
        0x128 => Some("CallBooleanMethod"),
        0x130 => Some("CallBooleanMethodV"),
        0x138 => Some("CallBooleanMethodA"),
        0x140 => Some("CallByteMethod"),
        0x148 => Some("CallByteMethodV"),
        0x150 => Some("CallByteMethodA"),
        0x158 => Some("CallCharMethod"),
        0x160 => Some("CallCharMethodV"),
        0x168 => Some("CallCharMethodA"),
        0x170 => Some("CallShortMethod"),
        0x178 => Some("CallShortMethodV"),
        0x180 => Some("CallShortMethodA"),
        0x188 => Some("CallIntMethod"),
        0x190 => Some("CallIntMethodV"),
        0x198 => Some("CallIntMethodA"),
        0x1a0 => Some("CallLongMethod"),
        0x1a8 => Some("CallLongMethodV"),
        0x1b0 => Some("CallLongMethodA"),
        0x1b8 => Some("CallFloatMethod"),
        0x1c0 => Some("CallFloatMethodV"),
        0x1c8 => Some("CallFloatMethodA"),
        0x1d0 => Some("CallDoubleMethod"),
        0x1d8 => Some("CallDoubleMethodV"),
        0x1e0 => Some("CallDoubleMethodA"),
        0x1e8 => Some("CallVoidMethod"),
        0x1f0 => Some("CallVoidMethodV"),
        0x1f8 => Some("CallVoidMethodA"),
        0x200 => Some("CallNonvirtualObjectMethod"),
        0x208 => Some("CallNonvirtualObjectMethodV"),
        0x210 => Some("CallNonvirtualObjectMethodA"),
        0x218 => Some("CallNonvirtualBooleanMethod"),
        0x220 => Some("CallNonvirtualBooleanMethodV"),
        0x228 => Some("CallNonvirtualBooleanMethodA"),
        0x230 => Some("CallNonvirtualByteMethod"),
        0x238 => Some("CallNonvirtualByteMethodV"),
        0x240 => Some("CallNonvirtualByteMethodA"),
        0x248 => Some("CallNonvirtualCharMethod"),
        0x250 => Some("CallNonvirtualCharMethodV"),
        0x258 => Some("CallNonvirtualCharMethodA"),
        0x260 => Some("CallNonvirtualShortMethod"),
        0x268 => Some("CallNonvirtualShortMethodV"),
        0x270 => Some("CallNonvirtualShortMethodA"),
        0x278 => Some("CallNonvirtualIntMethod"),
        0x280 => Some("CallNonvirtualIntMethodV"),
        0x288 => Some("CallNonvirtualIntMethodA"),
        0x290 => Some("CallNonvirtualLongMethod"),
        0x298 => Some("CallNonvirtualLongMethodV"),
        0x2a0 => Some("CallNonvirtualLongMethodA"),
        0x2a8 => Some("CallNonvirtualFloatMethod"),
        0x2b0 => Some("CallNonvirtualFloatMethodV"),
        0x2b8 => Some("CallNonvirtualFloatMethodA"),
        0x2c0 => Some("CallNonvirtualDoubleMethod"),
        0x2c8 => Some("CallNonvirtualDoubleMethodV"),
        0x2d0 => Some("CallNonvirtualDoubleMethodA"),
        0x2d8 => Some("CallNonvirtualVoidMethod"),
        0x2e0 => Some("CallNonvirtualVoidMethodV"),
        0x2e8 => Some("CallNonvirtualVoidMethodA"),
        0x2f0 => Some("GetFieldID"),
        0x2f8 => Some("GetObjectField"),
        0x300 => Some("GetBooleanField"),
        0x308 => Some("GetByteField"),
        0x310 => Some("GetCharField"),
        0x318 => Some("GetShortField"),
        0x320 => Some("GetIntField"),
        0x328 => Some("GetLongField"),
        0x330 => Some("GetFloatField"),
        0x338 => Some("GetDoubleField"),
        0x340 => Some("SetObjectField"),
        0x348 => Some("SetBooleanField"),
        0x350 => Some("SetByteField"),
        0x358 => Some("SetCharField"),
        0x360 => Some("SetShortField"),
        0x368 => Some("SetIntField"),
        0x370 => Some("SetLongField"),
        0x378 => Some("SetFloatField"),
        0x380 => Some("SetDoubleField"),
        0x388 => Some("GetStaticMethodID"),
        0x390 => Some("CallStaticObjectMethod"),
        0x398 => Some("CallStaticObjectMethodV"),
        0x3a0 => Some("CallStaticObjectMethodA"),
        0x3a8 => Some("CallStaticBooleanMethod"),
        0x3b0 => Some("CallStaticBooleanMethodV"),
        0x3b8 => Some("CallStaticBooleanMethodA"),
        0x3c0 => Some("CallStaticByteMethod"),
        0x3c8 => Some("CallStaticByteMethodV"),
        0x3d0 => Some("CallStaticByteMethodA"),
        0x3d8 => Some("CallStaticCharMethod"),
        0x3e0 => Some("CallStaticCharMethodV"),
        0x3e8 => Some("CallStaticCharMethodA"),
        0x3f0 => Some("CallStaticShortMethod"),
        0x3f8 => Some("CallStaticShortMethodV"),
        0x400 => Some("CallStaticShortMethodA"),
        0x408 => Some("CallStaticIntMethod"),
        0x410 => Some("CallStaticIntMethodV"),
        0x418 => Some("CallStaticIntMethodA"),
        0x420 => Some("CallStaticLongMethod"),
        0x428 => Some("CallStaticLongMethodV"),
        0x430 => Some("CallStaticLongMethodA"),
        0x438 => Some("CallStaticFloatMethod"),
        0x440 => Some("CallStaticFloatMethodV"),
        0x448 => Some("CallStaticFloatMethodA"),
        0x450 => Some("CallStaticDoubleMethod"),
        0x458 => Some("CallStaticDoubleMethodV"),
        0x460 => Some("CallStaticDoubleMethodA"),
        0x468 => Some("CallStaticVoidMethod"),
        0x470 => Some("CallStaticVoidMethodV"),
        0x478 => Some("CallStaticVoidMethodA"),
        0x480 => Some("GetStaticFieldID"),
        0x488 => Some("GetStaticObjectField"),
        0x490 => Some("GetStaticBooleanField"),
        0x498 => Some("GetStaticByteField"),
        0x4a0 => Some("GetStaticCharField"),
        0x4a8 => Some("GetStaticShortField"),
        0x4b0 => Some("GetStaticIntField"),
        0x4b8 => Some("GetStaticLongField"),
        0x4c0 => Some("GetStaticFloatField"),
        0x4c8 => Some("GetStaticDoubleField"),
        0x4d0 => Some("SetStaticObjectField"),
        0x4d8 => Some("SetStaticBooleanField"),
        0x4e0 => Some("SetStaticByteField"),
        0x4e8 => Some("SetStaticCharField"),
        0x4f0 => Some("SetStaticShortField"),
        0x4f8 => Some("SetStaticIntField"),
        0x500 => Some("SetStaticLongField"),
        0x508 => Some("SetStaticFloatField"),
        0x510 => Some("SetStaticDoubleField"),
        0x518 => Some("NewString"),
        0x520 => Some("GetStringLength"),
        0x528 => Some("GetStringChars"),
        0x530 => Some("ReleaseStringChars"),
        0x538 => Some("NewStringUTF"),
        0x540 => Some("GetStringUTFLength"),
        0x548 => Some("GetStringUTFChars"),
        0x550 => Some("ReleaseStringUTFChars"),
        0x558 => Some("GetArrayLength"),
        0x560 => Some("NewObjectArray"),
        0x568 => Some("GetObjectArrayElement"),
        0x570 => Some("SetObjectArrayElement"),
        0x578 => Some("NewBooleanArray"),
        0x580 => Some("NewByteArray"),
        0x588 => Some("NewCharArray"),
        0x590 => Some("NewShortArray"),
        0x598 => Some("NewIntArray"),
        0x5a0 => Some("NewLongArray"),
        0x5a8 => Some("NewFloatArray"),
        0x5b0 => Some("NewDoubleArray"),
        0x5b8 => Some("GetBooleanArrayElements"),
        0x5c0 => Some("GetByteArrayElements"),
        0x5c8 => Some("GetCharArrayElements"),
        0x5d0 => Some("GetShortArrayElements"),
        0x5d8 => Some("GetIntArrayElements"),
        0x5e0 => Some("GetLongArrayElements"),
        0x5e8 => Some("GetFloatArrayElements"),
        0x5f0 => Some("GetDoubleArrayElements"),
        0x5f8 => Some("ReleaseBooleanArrayElements"),
        0x600 => Some("ReleaseByteArrayElements"),
        0x608 => Some("ReleaseCharArrayElements"),
        0x610 => Some("ReleaseShortArrayElements"),
        0x618 => Some("ReleaseIntArrayElements"),
        0x620 => Some("ReleaseLongArrayElements"),
        0x628 => Some("ReleaseFloatArrayElements"),
        0x630 => Some("ReleaseDoubleArrayElements"),
        0x638 => Some("GetBooleanArrayRegion"),
        0x640 => Some("GetByteArrayRegion"),
        0x648 => Some("GetCharArrayRegion"),
        0x650 => Some("GetShortArrayRegion"),
        0x658 => Some("GetIntArrayRegion"),
        0x660 => Some("GetLongArrayRegion"),
        0x668 => Some("GetFloatArrayRegion"),
        0x670 => Some("GetDoubleArrayRegion"),
        0x678 => Some("SetBooleanArrayRegion"),
        0x680 => Some("SetByteArrayRegion"),
        0x688 => Some("SetCharArrayRegion"),
        0x690 => Some("SetShortArrayRegion"),
        0x698 => Some("SetIntArrayRegion"),
        0x6a0 => Some("SetLongArrayRegion"),
        0x6a8 => Some("SetFloatArrayRegion"),
        0x6b0 => Some("SetDoubleArrayRegion"),
        0x6b8 => Some("RegisterNatives"),
        0x6c0 => Some("UnregisterNatives"),
        0x6c8 => Some("MonitorEnter"),
        0x6d0 => Some("MonitorExit"),
        0x6d8 => Some("GetJavaVM"),
        0x6e0 => Some("GetStringRegion"),
        0x6e8 => Some("GetStringUTFRegion"),
        0x6f0 => Some("GetPrimitiveArrayCritical"),
        0x6f8 => Some("ReleasePrimitiveArrayCritical"),
        0x700 => Some("GetStringCritical"),
        0x708 => Some("ReleaseStringCritical"),
        0x710 => Some("NewWeakGlobalRef"),
        0x718 => Some("DeleteWeakGlobalRef"),
        0x720 => Some("ExceptionCheck"),
        0x728 => Some("NewDirectByteBuffer"),
        0x730 => Some("GetDirectBufferAddress"),
        0x738 => Some("GetDirectBufferCapacity"),
        0x740 => Some("GetObjectRefType"),
        _ => None,
    }
}

/// Exact Android NDK AArch64 `JNIInvokeInterface` (`JavaVM`) byte-offset table.
pub fn java_vm_slot_name(byte_offset: u64) -> Option<&'static str> {
    match byte_offset {
        0x18 => Some("DestroyJavaVM"),
        0x20 => Some("AttachCurrentThread"),
        0x28 => Some("DetachCurrentThread"),
        0x30 => Some("GetEnv"),
        0x38 => Some("AttachCurrentThreadAsDaemon"),
        _ => None,
    }
}

/// ARM32 (ILP32, `sizeof(void*) == 4`) `JNINativeInterface` byte-offset table (`0x10..=0x3a0`).
pub fn jni_native_slot_name_arm32(byte_offset: u64) -> Option<&'static str> {
    if !byte_offset.is_multiple_of(4) {
        return None;
    }
    jni_native_slot_name(byte_offset.saturating_mul(2))
}

/// ARM32 (ILP32, `sizeof(void*) == 4`) `JNIInvokeInterface` (`JavaVM`) byte-offset table (`0xc..=0x1c`).
pub fn jni_invoke_slot_name_arm32(byte_offset: u64) -> Option<&'static str> {
    if !byte_offset.is_multiple_of(4) {
        return None;
    }
    java_vm_slot_name(byte_offset.saturating_mul(2))
}

/// Recovered C++ ELF/PE vtable slot names keyed by class name (`Class -> [slot0, slot1, ...]`).
#[derive(Debug, Clone, Default)]
pub struct VtableLookup {
    /// `class_name -> slot_index -> demangled method display`
    pub by_class: BTreeMap<String, Vec<Option<String>>>,
}

impl VtableLookup {
    pub fn build(image: &Image, index: &FunctionIndex) -> Self {
        let model = classes::build(image, index, None);
        Self::from_model(&model, index)
    }

    pub fn from_model(model: &classes::ClassModel, index: &FunctionIndex) -> Self {
        let mut by_class = BTreeMap::new();
        for vt in &model.vtables {
            if vt.offset != 0 {
                continue;
            }
            let cls_name = vt.class_name(model).into_owned();
            if cls_name.starts_with("vtable_") {
                continue;
            }
            let mut slot_names = Vec::with_capacity(vt.slots.len());
            for slot in &vt.slots {
                let name = match slot {
                    SlotTarget::Code(va) => index.at_entry(*va).and_then(|func| {
                        let raw = index.function_name(&func)?.name;
                        let dem = classes::demangle::itanium_symbol(raw)
                            .map(|d| d.qualified)
                            .unwrap_or_else(|| raw.to_owned());
                        Some(dem)
                    }),
                    SlotTarget::Import(sym) => Some(sym.clone()),
                    SlotTarget::Null => None,
                };
                slot_names.push(name);
            }
            if slot_names.iter().any(Option::is_some) {
                by_class.insert(cls_name, slot_names);
            }
        }
        Self { by_class }
    }

    pub fn lookup_slot(&self, class_name: &str, slot_idx: usize) -> Option<&str> {
        self.by_class
            .get(class_name)
            .and_then(|slots| slots.get(slot_idx))
            .and_then(|s| s.as_deref())
    }
}

fn find_balanced_paren(s: &str, open_idx: usize) -> Option<usize> {
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    for (rel, ch) in s[open_idx..].char_indices() {
        if in_str {
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(open_idx + rel);
                }
            }
            _ => {}
        }
    }
    None
}

fn split_top_level_commas(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    for ch in s.chars() {
        if in_str {
            cur.push(ch);
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_str = true;
                cur.push(ch);
            }
            '(' | '[' | '<' => {
                depth += 1;
                cur.push(ch);
            }
            ')' | ']' | '>' => {
                depth -= 1;
                cur.push(ch);
            }
            ',' if depth == 0 => {
                out.push(cur.trim().to_owned());
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_owned());
    }
    out
}

fn parse_hex_or_dec(s: &str) -> Option<u64> {
    let t = s.trim().trim_end_matches(['u', 'U', 'l', 'L']);
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else if !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()) {
        t.parse::<u64>().ok()
    } else {
        None
    }
}

/// Extract `(receiver, byte_offset)` from either:
///   `cuts::mem<uint64_t>(cuts::mem<uint64_t>(RECV) + 0xOFF)`
///   `cuts::deref<uint64_t>(cuts::ptr_cast<uintptr_t>(cuts::deref<uint64_t>(cuts::ptr_cast<uintptr_t>(RECV)) + 0xOFF))`
fn extract_double_deref_offset(expr: &str) -> Option<(String, u64)> {
    let t = expr.trim();
    let inner = t
        .strip_prefix("cuts::mem<uint64_t>(")
        .and_then(|s| s.strip_suffix(')'))
        .or_else(|| {
            t.strip_prefix("cuts::deref<uint64_t>(cuts::ptr_cast<uintptr_t>(")
                .and_then(|s| s.strip_suffix("))"))
        })?;
    let (lhs, rhs) = inner.rsplit_once(" + ")?;
    let off = parse_hex_or_dec(rhs)?;
    let lhs_t = lhs.trim();
    let recv = lhs_t
        .strip_prefix("cuts::mem<uint64_t>(")
        .and_then(|s| s.strip_suffix(')'))
        .or_else(|| {
            lhs_t
                .strip_prefix("cuts::deref<uint64_t>(cuts::ptr_cast<uintptr_t>(")
                .and_then(|s| s.strip_suffix("))"))
        })?;
    let r = recv.trim();
    if !r.is_empty() && r.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        Some((r.to_owned(), off))
    } else {
        None
    }
}

fn is_vm_context(func_display: &str, recv: &str, full_body_has_vm: bool) -> bool {
    let low_fn = func_display.to_ascii_lowercase();
    let low_r = recv.to_ascii_lowercase();
    low_r.contains("vm")
        || low_fn.contains("detachcurrentthread")
        || low_fn.contains("attachcurrentthread")
        || low_fn.contains("javavm")
        || low_fn.contains("cacheenv")
        || (recv.starts_with("g_") && full_body_has_vm)
}

/// Decode AArch64 `JNINativeInterface`, `JavaVM`, and C++ vtable indirect calls across a function body.
pub fn decode_jni_and_vtable_calls(
    lines: Vec<String>,
    func_display: &str,
    vtables: &VtableLookup,
) -> Vec<String> {
    let full_has_jni = lines.iter().any(|l| {
        l.contains("jni_env")
            || l.contains("JNIEnv")
            || l.contains("cacheEnv")
            || l.contains("getEnv")
            || l.contains("pthread_getspecific")
            || l.contains("JavaVM")
    });
    let full_has_vm = lines.iter().any(|l| {
        l.contains("JavaVM") || l.contains("getJavaVM") || l.contains("DetachCurrentThread")
    });
    let class_scope = func_display
        .split('(')
        .next()
        .unwrap_or(func_display)
        .rsplit_once("::")
        .map(|(c, _)| c.trim())
        .unwrap_or("");

    // Track `vTable = *(uint64_t **)OBJ;` bindings for C++ virtual call resolution.
    let mut vtable_var_to_obj: BTreeMap<String, String> = BTreeMap::new();
    // Track 2-line split double-deref loads: `vN = cuts::mem<uint64_t>(cuts::mem<uint64_t>(RECV) + 0xOFF);`
    // -> `(recv, off, output_line_idx)`
    let mut split_slot_loads: BTreeMap<String, (String, u64, usize)> = BTreeMap::new();
    let mut dead_load_lines: Vec<usize> = Vec::new();

    let mut out = Vec::with_capacity(lines.len());
    for raw in lines {
        let mut line = raw;
        let t = line.trim();

        // Record `v3 = *(uint64_t **)arg1;` or `uint64_t *v3 = *(uint64_t **)arg1;`
        if let Some((lhs, rhs_semi)) = t.split_once(" = *(uint64_t **)")
            && let Some(obj) = rhs_semi.strip_suffix(';')
        {
            let vname = lhs
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .rfind(|s| !s.is_empty())
                .unwrap_or("");
            let obj_clean = obj.trim().trim_matches(|c| c == '(' || c == ')');
            if !vname.is_empty() && !obj_clean.is_empty() {
                vtable_var_to_obj.insert(vname.to_owned(), obj_clean.to_owned());
            }
        }

        // Record 2-line split slot load `uint64_t v2 = cuts::mem<uint64_t>(cuts::mem<uint64_t>(g_1cd3d0) + 0x28);`
        if let Some((lhs, rhs_semi)) = t.split_once(" = ")
            && let Some(rhs) = rhs_semi.strip_suffix(';')
            && let Some((recv, off)) = extract_double_deref_offset(rhs)
        {
            let vname = lhs
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .rfind(|s| !s.is_empty())
                .unwrap_or("");
            if !vname.is_empty()
                && (java_vm_slot_name(off).is_some() || jni_native_slot_name(off).is_some())
            {
                split_slot_loads.insert(vname.to_owned(), (recv, off, out.len()));
            }
        }

        // Rewrite `cuts::call_indirect(...)` calls
        if line.contains("cuts::call_indirect(") {
            let mut search_from = 0usize;
            let mut guard = 0usize;
            while let Some(rel) = line[search_from..].find("cuts::call_indirect(") {
                guard += 1;
                if guard > 8 {
                    break;
                }
                let pos = search_from + rel;
                let open = pos + "cuts::call_indirect".len();
                let Some(close) = find_balanced_paren(&line, open) else {
                    break;
                };
                let args = split_top_level_commas(&line[open + 1..close]);
                if args.len() >= 2 {
                    let target = args[0].trim();
                    let arg0 = args[1].trim();
                    let rest_args = &args[2..];

                    // Case A: Inline double-deref JNI/JavaVM dispatch
                    if let Some((recv, off)) = extract_double_deref_offset(target)
                        && recv == arg0
                    {
                        if is_vm_context(func_display, &recv, full_has_vm)
                            && let Some(vm_fn) = java_vm_slot_name(off)
                        {
                            let repl =
                                format!("cuts::java_vm({recv})->{vm_fn}({})", rest_args.join(", "));
                            line.replace_range(pos..=close, &repl);
                            search_from = pos + repl.len();
                            continue;
                        }
                        if (full_has_jni || off >= 0x40)
                            && let Some(jni_fn) = jni_native_slot_name(off)
                        {
                            let repl = format!(
                                "cuts::jni_env({recv})->{jni_fn}({})",
                                rest_args.join(", ")
                            );
                            line.replace_range(pos..=close, &repl);
                            search_from = pos + repl.len();
                            continue;
                        }
                    }

                    // Case B: 2-line split JNI/JavaVM dispatch (`v2` loaded from `(*(*recv + off))`)
                    if let Some((recv, off, load_idx)) = split_slot_loads.get(target).cloned()
                        && recv == arg0
                    {
                        // Strip spurious trailing self-fnptr arg (e.g. `cuts::call_indirect(v2, g_1cd3d0, v2)`).
                        let clean_rest: Vec<String> = rest_args
                            .iter()
                            .filter(|a| a.trim() != target)
                            .cloned()
                            .collect();
                        if is_vm_context(func_display, &recv, full_has_vm)
                            && let Some(vm_fn) = java_vm_slot_name(off)
                        {
                            let repl = format!(
                                "cuts::java_vm({recv})->{vm_fn}({})",
                                clean_rest.join(", ")
                            );
                            line.replace_range(pos..=close, &repl);
                            if load_idx + 1 == out.len() {
                                dead_load_lines.push(load_idx);
                            }
                            search_from = pos + repl.len();
                            continue;
                        }
                        if full_has_jni && let Some(jni_fn) = jni_native_slot_name(off) {
                            let repl = format!(
                                "cuts::jni_env({recv})->{jni_fn}({})",
                                clean_rest.join(", ")
                            );
                            line.replace_range(pos..=close, &repl);
                            if load_idx + 1 == out.len() {
                                dead_load_lines.push(load_idx);
                            }
                            search_from = pos + repl.len();
                            continue;
                        }
                    }

                    // Case C: C++ vtable call `cuts::call_indirect(v3[K], obj, ...)`
                    if let Some(br) = target.find('[')
                        && let Some(end_br) = target.strip_suffix(']').map(|s| &s[br + 1..])
                        && let Ok(slot_idx) = end_br.trim().parse::<usize>()
                    {
                        let vt_var = target[..br].trim();
                        if vtable_var_to_obj.get(vt_var).is_some_and(|o| o == arg0) {
                            let call_args = if rest_args.is_empty() {
                                format!("{arg0}, {}", slot_idx * 8)
                            } else {
                                format!("{arg0}, {}, {}", slot_idx * 8, rest_args.join(", "))
                            };
                            let comment = if (arg0 == "arg0" || arg0 == "this")
                                && let Some(mname) = vtables.lookup_slot(class_scope, slot_idx)
                            {
                                format!(" /* virtual {mname} */")
                            } else {
                                String::new()
                            };
                            let repl = format!("cuts::call_vtable({call_args}){comment}");
                            line.replace_range(pos..=close, &repl);
                            search_from = pos + repl.len();
                            continue;
                        }
                    }
                }
                search_from = close + 1;
            }
        }
        out.push(line);
    }
    if !dead_load_lines.is_empty() {
        let drop_set: std::collections::BTreeSet<usize> = dead_load_lines.into_iter().collect();
        out = out
            .into_iter()
            .enumerate()
            .filter_map(|(idx, l)| (!drop_set.contains(&idx)).then_some(l))
            .collect();
    }
    out
}

/// Simplify compiler-inverted boolean ternaries & redundant boolean returns (P5).
pub fn simplify_decompiled_exprs(line: &str) -> String {
    let mut cur = line.to_owned();
    let t = cur.trim();
    let indent = &cur[..cur.len() - t.len()];

    // 1. `if (v2) return v2 == 0;` -> `if (v2) return 0;`
    if let Some(rest) = t.strip_prefix("if (")
        && let Some((cond, body)) = rest.split_once(") return ")
        && let Some(ret_expr) = body.strip_suffix(';')
    {
        let c = cond.trim();
        let r = ret_expr.trim();
        if c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            if r == format!("{c} == 0") {
                return format!("{indent}if ({c}) return 0;");
            }
            if r == format!("{c} != 0") {
                return format!("{indent}if ({c}) return 1;");
            }
        }
    }

    // 2. `(A != 0 ? B != 0 : 0) ? C == 0 : 1` -> `(!(A) || !(B) || !(C))`
    if cur.contains(" != 0 ? ") && cur.contains(" : 0) ? ") && cur.contains(" == 0 : 1") {
        if let Some(p1) = cur.find('(')
            && let Some(q1) = cur[p1 + 1..].find(" != 0 ? ")
            && let Some(c1) = cur[p1 + 1 + q1 + 8..].find(" != 0 : 0) ? ")
            && let Some(e1) = cur[p1 + 1 + q1 + 8 + c1 + 13..].find(" == 0 : 1")
        {
            let a = cur[p1 + 1..p1 + 1 + q1].trim();
            let b_start = p1 + 1 + q1 + 8;
            let b = cur[b_start..b_start + c1].trim();
            let c_start = b_start + c1 + 13;
            let c = cur[c_start..c_start + e1].trim();
            let end_idx = c_start + e1 + " == 0 : 1".len();
            if [a, b, c].iter().all(|x| {
                !x.is_empty() && x.bytes().all(|ch| ch.is_ascii_alphanumeric() || ch == b'_')
            }) {
                let repl = format!("(!{a} || !{b} || !{c})");
                cur.replace_range(p1..end_idx, &repl);
            }
        }
    }

    // 3. `(A != 0 ? B == 0 : 1)` -> `(!A || !B)`
    if cur.contains(" != 0 ? ") && cur.contains(" == 0 : 1") {
        if let Some(p1) = cur.find('(')
            && let Some(q1) = cur[p1 + 1..].find(" != 0 ? ")
            && let Some(e1) = cur[p1 + 1 + q1 + 8..].find(" == 0 : 1)")
        {
            let a = cur[p1 + 1..p1 + 1 + q1].trim();
            let b_start = p1 + 1 + q1 + 8;
            let b = cur[b_start..b_start + e1].trim();
            let end_idx = b_start + e1 + " == 0 : 1)".len();
            if [a, b].iter().all(|x| {
                !x.is_empty() && x.bytes().all(|ch| ch.is_ascii_alphanumeric() || ch == b'_')
            }) {
                let repl = format!("(!{a} || !{b})");
                cur.replace_range(p1..end_idx, &repl);
            }
        }
    }

    cur
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_jni_and_javavm_vtable_slots() {
        let lines = vec![
            "    void* v1 = cuts::c_pthread_getspecific(g_1cd3d8);".to_owned(),
            "    uint64_t v2 = cuts::call_indirect(cuts::mem<uint64_t>(cuts::mem<uint64_t>(v1) + 0x538), v1, arg0);".to_owned(),
            "    cuts::call_indirect(cuts::mem<uint64_t>(cuts::mem<uint64_t>(v1) + 0x88), v1);".to_owned(),
            "    cuts::call_indirect(cuts::mem<uint64_t>(cuts::mem<uint64_t>(v1) + 0xb8), v1, v2);".to_owned(),
        ];
        let out = decode_jni_and_vtable_calls(
            lines,
            "MTFilterKernel::_getClassID",
            &VtableLookup::default(),
        );
        let joined = out.join("\n");
        assert!(
            joined.contains("cuts::jni_env(v1)->NewStringUTF(arg0)"),
            "{joined}"
        );
        assert!(
            joined.contains("cuts::jni_env(v1)->ExceptionClear()"),
            "{joined}"
        );
        assert!(
            joined.contains("cuts::jni_env(v1)->DeleteLocalRef(v2)"),
            "{joined}"
        );
    }

    #[test]
    fn decodes_split_javavm_detach_thread() {
        let lines = vec![
            "    uint64_t v2 = cuts::mem<uint64_t>(cuts::mem<uint64_t>(g_1cd3d0) + 0x28);"
                .to_owned(),
            "    return cuts::call_indirect(v2, g_1cd3d0, v2);".to_owned(),
        ];
        let out = decode_jni_and_vtable_calls(
            lines,
            "MTFilterKernel::_detachCurrentThread",
            &VtableLookup::default(),
        );
        let joined = out.join("\n");
        assert!(
            joined.contains("cuts::java_vm(g_1cd3d0)->DetachCurrentThread()"),
            "{joined}"
        );
    }

    #[test]
    fn simplifies_inverted_null_check_ternary() {
        assert_eq!(
            simplify_decompiled_exprs("    v2 = (arg0 != 0 ? arg2 != 0 : 0) ? arg1 == 0 : 1;"),
            "    v2 = (!arg0 || !arg2 || !arg1);"
        );
        assert_eq!(
            simplify_decompiled_exprs("    if (v2) return v2 == 0;"),
            "    if (v2) return 0;"
        );
    }
}
