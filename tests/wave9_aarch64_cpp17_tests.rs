//! Wave 9 End-to-End Verification Suite (M1 → M5):
//! - M1: `partial-audit` health classification & Wave 9 profile layering
//! - M2: Android AArch64 `tpidr_el0` canary folding, IEEE-754 float/NEON lowering, zero `sp - 0x...`
//! - M3: `libc++` SSO/vector/ASCII lifting, JNI double-`this` fix, GLES/Android constants, semantic naming
//! - M4: Real `clang++ -std=c++17 -c` object compilation with `cuts_runtime.hpp` + `sdk_stubs/`

use std::fs;
use std::path::Path;

use cuts::cpp_compilable_emitter::transform_function_handwritten;
use cuts::cpp_runtime_assets;
use cuts::decompile::float_expr::{
    NeonStyle, format_exact_f32, format_exact_f64, lower_float_expressions,
};
use cuts::decompile::libcxx_lifter::lift_libcxx_idioms;
use cuts::decompile::sdk_constants::symbolize_sdk_and_fix_jni;
use cuts::decompile::semantic_names::polish_semantic_cpp;
use cuts::decompile::stack_vars::{promote_stack_variables, resolve_rodata_128_constants};
use cuts::partial_audit::classify_binary_health;
use cuts::verify_syntax::{self, CppVerifyLevel};

#[test]
fn wave9_m1_partial_audit_classifies_healthy_truncated_and_vm() {
    let (vm, _) = classify_binary_health(Path::new("libdexvmp.so"), &[0; 64]);
    assert_eq!(vm, "vm_obfuscated");

    let mut trunc = vec![0u8; 64];
    trunc[0..4].copy_from_slice(b"\x7fELF");
    trunc[4] = 2;
    trunc[5] = 1;
    trunc[40..48].copy_from_slice(&0x20000u64.to_le_bytes());
    trunc[58..60].copy_from_slice(&64u16.to_le_bytes());
    trunc[60..62].copy_from_slice(&8u16.to_le_bytes());
    let (tr, _) = classify_binary_health(Path::new("libmfxkit.so"), &trunc);
    assert_eq!(tr, "truncated_elf");
}

#[test]
fn wave9_m2_m3_transforms_real_meitu_get_face_rect_cleanly() {
    let raw = r#"
// ==== 0xbe4c0  [complete] ====
// assumes: aapcs64 at 5 calls with inferred arguments; saves of x29, x30, x21, x20, x19 not shown
jfloatArray MTFilterKernelFaceDataJNI_getFaceRect(JNIEnv *x0, jobject x1, uint64_t x2, uint32_t x3, uint64_t x4) {
    uint64_t local_38;
    jfloatArray v3;
    uint64_t v1 = __mrs_tpidr_el0().x21;
    local_38 = *(uint64_t*)(v1 + 0x28);
    if (x2 == 0) {
        int32_t v2 = MTRTFILTERKERNEL_GetLogLevel(?);
        if (v2 <= 5) __android_log_print(6, "FilterKernel" /* 0x7c24e */, "ERROR: MTFilterKernel::FilterkernelNativeFace getFaceRect, faceData object is NULL" /* 0x7067f */, x3, x4) /* arguments inferred */;
        v3 = 0;
    } else if ((int32_t)*(uint32_t*)x2 <= (int32_t)x3) {
        v3 = 0;
    } else {
        *(uint128_t*)(sp - 0x50) = *(uint128_t*)(x2 + (uint64_t)(int32_t)(uint32_t)x3 * 0x2b58 + 0x18);
        v3 = env->NewFloatArray(x0, 4);
        env->SetFloatArrayRegion(x0, v3, 0, 4, sp - 0x50);
    }
    if (*(uint64_t*)(v1 + 0x28) != local_38) __stack_chk_fail();
    return v3;
}
"#;
    let (clean, _defs, prov, _shaders) =
        transform_function_handwritten(raw, NeonStyle::VectorOps, true, None, None);

    assert!(!clean.contains("__mrs_tpidr_el0"), "{clean}");
    assert!(!clean.contains("__stack_chk_fail"), "{clean}");
    assert!(!clean.contains("sp - 0x50"), "{clean}");
    assert!(!clean.contains("(?)"), "{clean}");
    assert!(!clean.contains("/* arguments inferred */"), "{clean}");
    assert!(!clean.contains("/* 0x7c24e */"), "{clean}");
    assert!(!clean.contains("// assumes:"), "{clean}");
    assert!(clean.contains("ANDROID_LOG_ERROR"), "{clean}");
    assert!(clean.contains("env->NewFloatArray(4)"), "{clean}");
    assert!(
        clean.contains("env->SetFloatArrayRegion(") && !clean.contains("SetFloatArrayRegion(env,"),
        "{clean}"
    );
    assert!(clean.contains("float stack_buf_50[4] = {};"), "{clean}");
    assert!(clean.contains("faceData"), "{clean}");
    assert!(clean.contains("logLevel"), "{clean}");
    assert!(!prov.is_empty());
}

#[test]
fn wave9_m2_float_neon_and_rodata_128_roundtrip() {
    assert_eq!(format_exact_f32(0x43a2_0000), "324.0f");
    assert_eq!(format_exact_f32(0xbf80_0000), "-1.0f");
    assert_eq!(format_exact_f64(0x4009_21fb_5444_2d18), "3.141592653589793");

    let raw = r#"
void filter_pass(float a, float b) {
    uint128_t v1 = __aarch64_float_bits32_fma(fpcr=fpcr, v0=a, v1=0x3f000000, v2=b).v0;
    uint128_t v2 = __aarch64_vector_float_add_4s(fpcr=fpcr, v0=va, v1=vb).v0;
    auto k = *(uint128_t*)0x8eb00;
}
"#;
    let (after_fp, fp_stats) = lower_float_expressions(raw, NeonStyle::VectorOps);
    assert!(after_fp.contains("std::fmaf(a, 0.5f, b)"), "{after_fp}");
    assert!(after_fp.contains("(va + vb)"), "{after_fp}");
    assert_eq!(fp_stats.neon_ops_lowered, 1);

    let (after_intr, _) = lower_float_expressions(raw, NeonStyle::Intrinsics);
    assert!(after_intr.contains("vaddq_f32(va, vb)"), "{after_intr}");

    let mut raw16 = [0u8; 16];
    raw16[0..4].copy_from_slice(&0.299f32.to_le_bytes());
    raw16[4..8].copy_from_slice(&0.587f32.to_le_bytes());
    raw16[8..12].copy_from_slice(&0.114f32.to_le_bytes());
    raw16[12..16].copy_from_slice(&1.0f32.to_le_bytes());
    let (after_ro, defs, n) =
        resolve_rodata_128_constants(&after_fp, |a| (a == 0x8eb00).then_some(raw16));
    assert_eq!(n, 1);
    assert!(after_ro.contains("cuts::load_f32x4(kRodata_8eb00)"));
    assert!(defs[0].contains("0.299f") && defs[0].contains("1.0f"));
}

#[test]
fn wave9_m3_libcxx_and_gles_constants() {
    let raw = r#"
void bind_shader(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >& name, uint32_t tex) {
    if (*(uint32_t*)p == 0x65646f6d) {
        glActiveTexture(0x84c0);
        glBindTexture(0xde1, tex);
        glTexParameteri(0xde1, 0x2801, 0x2601);
        glTexParameteri(0xde1, 0x2802, 0x812f);
        glClear(0x4100);
    }
    if ((tag & 1) != 0) _ZdlPv(ptr);
}
"#;
    let (s1, stl) = lift_libcxx_idioms(raw);
    let (s2, sdk) = symbolize_sdk_and_fix_jni(&s1, None);
    let (s3, _) = polish_semantic_cpp(&s2, true);
    let (s4, _) = promote_stack_variables(&s3);
    assert!(s4.contains("std::string& name"), "{s4}");
    assert!(s4.contains("std::memcmp(p, \"mode\", 4) == 0"), "{s4}");
    assert!(s4.contains("GL_TEXTURE0"), "{s4}");
    assert!(s4.contains("GL_TEXTURE_2D"), "{s4}");
    assert!(s4.contains("GL_TEXTURE_MIN_FILTER"), "{s4}");
    assert!(s4.contains("GL_LINEAR"), "{s4}");
    assert!(s4.contains("GL_CLAMP_TO_EDGE"), "{s4}");
    assert!(
        s4.contains("GL_COLOR_BUFFER_BIT | GL_DEPTH_BUFFER_BIT"),
        "{s4}"
    );
    assert!(!s4.contains("operator delete(ptr)"), "{s4}");
    assert_eq!(stl.sso_dtors_removed, 1);
    assert!(sdk.magic_constants_symbolized >= 7);
}

#[test]
fn wave9_m4_real_clangpp_compiles_runtime_stubs_and_clean_cpp17() {
    let tmp = std::env::temp_dir().join("cuts_wave9_m4_clang_test");
    let _ = fs::remove_dir_all(&tmp);
    let inc = tmp.join("include");
    let src = tmp.join("src");
    fs::create_dir_all(&inc).unwrap();
    fs::create_dir_all(&src).unwrap();

    cpp_runtime_assets::write_runtime_and_sdk_stubs(&inc).unwrap();

    let sample_cpp = r#"
#include "cuts_runtime.hpp"
#include <jni.h>
#include <android/log.h>
#include <GLES3/gl3.h>

jfloatArray getFaceRect(JNIEnv* env, jobject thiz, uint64_t faceData, int32_t idx) {
    if (faceData == 0) {
        __android_log_print(ANDROID_LOG_ERROR, "FilterKernel", "faceData object is NULL");
        return nullptr;
    }
    float rect[4] = {0.1f, 0.2f, 0.5f, 0.8f};
    cuts::f32x4 v = cuts::load_f32x4(rect) * cuts::f32x4(2.0f) + cuts::f32x4(0.5f);
    jfloatArray arr = env->NewFloatArray(4);
    env->SetFloatArrayRegion(arr, 0, 4, v.v);
    glActiveTexture(GL_TEXTURE0);
    glBindTexture(GL_TEXTURE_2D, 1);
    return arr;
}
"#;
    fs::write(src.join("sample.cpp"), sample_cpp).unwrap();

    let host_rep =
        verify_syntax::verify_cpp17_project(&tmp, CppVerifyLevel::ObjectCompile, false).unwrap();
    if host_rep.tool != "none" {
        assert!(host_rep.valid, "host clang++ compile failed: {host_rep:?}");
        assert_eq!(host_rep.pass_rate_pct, 100.0);
    }

    let ndk_rep =
        verify_syntax::verify_cpp17_project(&tmp, CppVerifyLevel::ObjectCompile, true).unwrap();
    if ndk_rep.tool != "none" {
        assert!(ndk_rep.valid, "NDK clang++ compile failed: {ndk_rep:?}");
        assert_eq!(ndk_rep.pass_rate_pct, 100.0);
    }
    let _ = fs::remove_dir_all(&tmp);
}
