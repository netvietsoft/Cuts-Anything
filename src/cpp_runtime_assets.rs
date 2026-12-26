//! Embedded Zero-Dependency C++17 Runtime & Android/GLES SDK Stubs (Wave 9.4).
//!
//! Provides:
//! - `CUTS_RUNTIME_HPP`: Portable header-only C++17 runtime (`cuts::bit_cast`,
//!   `cuts::AnyVal`, `cuts::GlobalSlot`, `cuts::FieldRef`, `cuts::deref<T>`,
//!   `cuts::field_at`, `cuts::f32x4`, `cuts::load<T>`, `cuts::store<T>`,
//!   `cuts::store_128`, `cuts::fma_d`/`fma_f`, `cuts::ror/rol`,
//!   `cuts::call_vtable`, `cuts::call_indirect`, `cuts::op_new`,
//!   `cuts::op_delete`, `cuts::jni_env`, `cuts::unmodeled_op`, plus C++17
//!   `uint64_t` overloads for libc/POSIX helpers). Uses only lean C/C++17
//!   headers (`<cmath>`, `<cstdarg>`, `<cstddef>`, `<cstdint>`, `<cstdio>`,
//!   `<cstdlib>`, `<cstring>`, `<new>`, `<type_traits>`) so it compiles
//!   identically under both Host `clang++` and Android NDK
//!   `aarch64-linux-android*-clang++`.
//! - Strict C++17 SDK stubs (`sdk_stubs/jni.h`, `GLES3/gl3.h`, `EGL/egl.h`,
//!   `android/log.h`) used automatically when compiling on a host without
//!   Android NDK sysroot headers.
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::fs;
use std::path::Path;

use anyhow::Result;

pub const CUTS_RUNTIME_HPP: &str = r#"#pragma once
// Cuts Anything Wave 9.4 - Portable C++17 Native Runtime Support Header
// Zero external dependencies; compiles cleanly on Host clang++/g++ and Android NDK r26-r28.

#include <cmath>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <initializer_list>
#include <new>
#include <type_traits>

#if defined(__ANDROID__) || defined(__unix__) || defined(__APPLE__)
#include <dirent.h>
#include <dlfcn.h>
#include <pthread.h>
#include <regex.h>
#include <sched.h>
#include <semaphore.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#if defined(__ANDROID__) || defined(__linux__)
#include <sys/prctl.h>
#endif
#endif

// Portable zlib/common C type aliases used across reconstructed native signatures
using Bytef = uint8_t;
using uLongf = unsigned long;
using uLong = unsigned long;
using uInt = unsigned int;

#if defined(__SIZEOF_INT128__)
using uint128_t = unsigned __int128;
using int128_t = __int128;
#else
struct uint128_t {
    uint64_t lo = 0;
    uint64_t hi = 0;
    constexpr uint128_t() = default;
    constexpr uint128_t(uint64_t v) : lo(v), hi(0) {}
    constexpr uint128_t(int64_t v) : lo(static_cast<uint64_t>(v)), hi(0) {}
    constexpr uint128_t(int v) : lo(static_cast<uint64_t>(v)), hi(0) {}
    constexpr uint128_t(double d) : lo(static_cast<uint64_t>(d)), hi(0) {}
    constexpr uint128_t(float f) : lo(static_cast<uint64_t>(f)), hi(0) {}
    constexpr uint128_t(uint64_t l, uint64_t h) : lo(l), hi(h) {}
    constexpr operator uint64_t() const { return lo; }
    constexpr explicit operator uint32_t() const { return static_cast<uint32_t>(lo); }
    constexpr explicit operator uint16_t() const { return static_cast<uint16_t>(lo); }
    constexpr explicit operator uint8_t() const { return static_cast<uint8_t>(lo); }
    constexpr explicit operator int64_t() const { return static_cast<int64_t>(lo); }
    constexpr explicit operator int32_t() const { return static_cast<int32_t>(lo); }
    constexpr explicit operator float() const { return static_cast<float>(lo); }
    constexpr explicit operator double() const { return static_cast<double>(lo); }
    constexpr explicit operator bool() const { return (lo | hi) != 0; }
    constexpr bool operator==(const uint128_t& o) const { return lo == o.lo && hi == o.hi; }
    constexpr bool operator!=(const uint128_t& o) const { return !(*this == o); }
};
using int128_t = uint128_t;
#endif

using flags_t = uint32_t;

struct _JNIEnv;
#if !defined(__ANDROID__)
using JNIEnv = _JNIEnv;
#endif

namespace cuts {

template <class To, class From>
inline To bit_cast(const From& src) noexcept {
    static_assert(sizeof(To) == sizeof(From), "cuts::bit_cast size mismatch");
    To dst{};
    std::memcpy(&dst, &src, sizeof(To));
    return dst;
}

template <class To, class From>
inline To ptr_cast(From val) noexcept {
    if constexpr (std::is_same_v<std::decay_t<To>, std::decay_t<From>>) {
        return val;
    } else if constexpr (std::is_pointer_v<From> && std::is_pointer_v<To>) {
        return reinterpret_cast<To>(const_cast<void*>(reinterpret_cast<const void*>(val)));
    } else if constexpr (std::is_integral_v<From> && std::is_pointer_v<To>) {
        return reinterpret_cast<To>(static_cast<uintptr_t>(val));
    } else if constexpr (std::is_pointer_v<From> && std::is_integral_v<To>) {
        return static_cast<To>(reinterpret_cast<uintptr_t>(val));
    } else if constexpr (std::is_array_v<std::remove_reference_t<From>> && std::is_integral_v<To>) {
        return static_cast<To>(reinterpret_cast<uintptr_t>(val));
    } else {
        return static_cast<To>(val);
    }
}

template <class From>
inline uint32_t to_u32(From v) noexcept {
    return ptr_cast<uint32_t>(v);
}

template <class From>
inline int32_t to_i32(From v) noexcept {
    return static_cast<int32_t>(ptr_cast<uint32_t>(v));
}

template <class From>
inline uint64_t to_u64(const From& v) noexcept {
    if constexpr (std::is_array_v<std::remove_reference_t<From>>) {
        return reinterpret_cast<uintptr_t>(v);
    } else {
        return ptr_cast<uint64_t>(v);
    }
}

template <class From>
inline double to_f64(const From& v) noexcept {
    if constexpr (std::is_floating_point_v<std::decay_t<From>>) {
        return static_cast<double>(v);
    } else if constexpr (std::is_same_v<std::decay_t<From>, uint128_t>) {
        return static_cast<double>(static_cast<uint64_t>(v));
    } else {
        return static_cast<double>(v);
    }
}

template <class From>
inline float to_f32(const From& v) noexcept {
    return static_cast<float>(to_f64(v));
}

/// Polymorphic ABI return/value carrier for unprototyped / external / indirect calls.
struct AnyVal {
    uint64_t lo = 0;
    uint64_t hi = 0;

    constexpr AnyVal() noexcept = default;
    explicit constexpr AnyVal(uint64_t v) noexcept : lo(v), hi(0) {}
    explicit constexpr AnyVal(int64_t v) noexcept : lo(static_cast<uint64_t>(v)), hi(0) {}
    explicit constexpr AnyVal(uint32_t v) noexcept : lo(v), hi(0) {}
    explicit constexpr AnyVal(int32_t v) noexcept : lo(static_cast<uint64_t>(static_cast<int64_t>(v))), hi(0) {}
    explicit constexpr AnyVal(uint16_t v) noexcept : lo(v), hi(0) {}
    explicit constexpr AnyVal(int16_t v) noexcept : lo(static_cast<uint64_t>(static_cast<int64_t>(v))), hi(0) {}
    explicit constexpr AnyVal(uint8_t v) noexcept : lo(v), hi(0) {}
    explicit constexpr AnyVal(int8_t v) noexcept : lo(static_cast<uint64_t>(static_cast<int64_t>(v))), hi(0) {}
    explicit constexpr AnyVal(bool v) noexcept : lo(v ? 1u : 0u), hi(0) {}
    explicit AnyVal(float f) noexcept : lo(bit_cast<uint32_t>(f)), hi(0) {}
    explicit AnyVal(double d) noexcept : lo(bit_cast<uint64_t>(d)), hi(0) {}
    explicit AnyVal(const void* p) noexcept : lo(reinterpret_cast<uintptr_t>(p)), hi(0) {}
    template <class R, class... A>
    AnyVal(R (*fn)(A...)) noexcept : lo(reinterpret_cast<uintptr_t>(fn)), hi(0) {}
    explicit AnyVal(std::nullptr_t) noexcept : lo(0), hi(0) {}

    operator uint64_t() const noexcept { return lo; }
    operator int64_t() const noexcept { return static_cast<int64_t>(lo); }
    operator uint32_t() const noexcept { return static_cast<uint32_t>(lo); }
    operator int32_t() const noexcept { return static_cast<int32_t>(lo); }
#if defined(_WIN32)
    operator long() const noexcept { return static_cast<long>(lo); }
    operator unsigned long() const noexcept { return static_cast<unsigned long>(lo); }
#endif
    operator uint16_t() const noexcept { return static_cast<uint16_t>(lo); }
    operator int16_t() const noexcept { return static_cast<int16_t>(lo); }
    operator uint8_t() const noexcept { return static_cast<uint8_t>(lo); }
    operator int8_t() const noexcept { return static_cast<int8_t>(lo); }
    operator float() const noexcept { return bit_cast<float>(static_cast<uint32_t>(lo)); }
    operator double() const noexcept { return bit_cast<double>(lo); }
    operator uint128_t() const noexcept { return static_cast<uint128_t>(lo); }
    operator bool() const noexcept { return (lo | hi) != 0; }

    template <typename T>
    operator T*() const noexcept {
        return reinterpret_cast<T*>(static_cast<uintptr_t>(lo));
    }

    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    bool operator==(R rhs) const noexcept { return lo == static_cast<uint64_t>(static_cast<int64_t>(rhs)); }
    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    bool operator!=(R rhs) const noexcept { return lo != static_cast<uint64_t>(static_cast<int64_t>(rhs)); }
    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    bool operator<(R rhs) const noexcept { return static_cast<int64_t>(lo) < static_cast<int64_t>(rhs); }
    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    bool operator<=(R rhs) const noexcept { return static_cast<int64_t>(lo) <= static_cast<int64_t>(rhs); }
    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    bool operator>(R rhs) const noexcept { return static_cast<int64_t>(lo) > static_cast<int64_t>(rhs); }
    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    bool operator>=(R rhs) const noexcept { return static_cast<int64_t>(lo) >= static_cast<int64_t>(rhs); }
    bool operator==(std::nullptr_t) const noexcept { return lo == 0; }
    bool operator!=(std::nullptr_t) const noexcept { return lo != 0; }

    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    uint64_t operator+(R rhs) const noexcept { return lo + static_cast<uint64_t>(rhs); }
    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    uint64_t operator-(R rhs) const noexcept { return lo - static_cast<uint64_t>(rhs); }
    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    uint64_t operator*(R rhs) const noexcept { return lo * static_cast<uint64_t>(rhs); }
    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    uint64_t operator/(R rhs) const noexcept { return rhs ? lo / static_cast<uint64_t>(rhs) : 0; }
    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    uint64_t operator&(R rhs) const noexcept { return lo & static_cast<uint64_t>(rhs); }
    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    uint64_t operator|(R rhs) const noexcept { return lo | static_cast<uint64_t>(rhs); }
    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    uint64_t operator^(R rhs) const noexcept { return lo ^ static_cast<uint64_t>(rhs); }
    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    uint64_t operator>>(R n) const noexcept { return lo >> static_cast<unsigned>(n); }
    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    uint64_t operator<<(R n) const noexcept { return lo << static_cast<unsigned>(n); }
    uint64_t operator+(const AnyVal& rhs) const noexcept { return lo + rhs.lo; }
    uint64_t operator-(const AnyVal& rhs) const noexcept { return lo - rhs.lo; }
    uint64_t operator*(const AnyVal& rhs) const noexcept { return lo * rhs.lo; }
    uint64_t operator/(const AnyVal& rhs) const noexcept { return rhs.lo ? lo / rhs.lo : 0; }
    uint64_t operator&(const AnyVal& rhs) const noexcept { return lo & rhs.lo; }
    uint64_t operator|(const AnyVal& rhs) const noexcept { return lo | rhs.lo; }
    uint64_t operator^(const AnyVal& rhs) const noexcept { return lo ^ rhs.lo; }
    bool operator==(const AnyVal& rhs) const noexcept { return lo == rhs.lo; }
    bool operator!=(const AnyVal& rhs) const noexcept { return lo != rhs.lo; }
    bool operator<(const AnyVal& rhs) const noexcept { return static_cast<int64_t>(lo) < static_cast<int64_t>(rhs.lo); }
    bool operator<=(const AnyVal& rhs) const noexcept { return static_cast<int64_t>(lo) <= static_cast<int64_t>(rhs.lo); }
    bool operator>(const AnyVal& rhs) const noexcept { return static_cast<int64_t>(lo) > static_cast<int64_t>(rhs.lo); }
    bool operator>=(const AnyVal& rhs) const noexcept { return static_cast<int64_t>(lo) >= static_cast<int64_t>(rhs.lo); }
    bool operator!() const noexcept { return (lo | hi) == 0; }
    int64_t operator-() const noexcept { return -static_cast<int64_t>(lo); }
    uint64_t operator+() const noexcept { return lo; }
    uint64_t operator~() const noexcept { return ~lo; }
};

template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline uint64_t operator+(L lhs, const AnyVal& rhs) noexcept { return static_cast<uint64_t>(lhs) + rhs.lo; }
template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline uint64_t operator-(L lhs, const AnyVal& rhs) noexcept { return static_cast<uint64_t>(lhs) - rhs.lo; }
template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline uint64_t operator*(L lhs, const AnyVal& rhs) noexcept { return static_cast<uint64_t>(lhs) * rhs.lo; }
template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline uint64_t operator/(L lhs, const AnyVal& rhs) noexcept { return rhs.lo ? static_cast<uint64_t>(lhs) / rhs.lo : 0; }
template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline uint64_t operator&(L lhs, const AnyVal& rhs) noexcept { return static_cast<uint64_t>(lhs) & rhs.lo; }
template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline uint64_t operator|(L lhs, const AnyVal& rhs) noexcept { return static_cast<uint64_t>(lhs) | rhs.lo; }
template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline uint64_t operator^(L lhs, const AnyVal& rhs) noexcept { return static_cast<uint64_t>(lhs) ^ rhs.lo; }
template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline bool operator==(L lhs, const AnyVal& rhs) noexcept { return static_cast<uint64_t>(static_cast<int64_t>(lhs)) == rhs.lo; }
template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline bool operator!=(L lhs, const AnyVal& rhs) noexcept { return static_cast<uint64_t>(static_cast<int64_t>(lhs)) != rhs.lo; }
template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline bool operator<(L lhs, const AnyVal& rhs) noexcept { return static_cast<int64_t>(lhs) < static_cast<int64_t>(rhs.lo); }
template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline bool operator<=(L lhs, const AnyVal& rhs) noexcept { return static_cast<int64_t>(lhs) <= static_cast<int64_t>(rhs.lo); }
template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline bool operator>(L lhs, const AnyVal& rhs) noexcept { return static_cast<int64_t>(lhs) > static_cast<int64_t>(rhs.lo); }
template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline bool operator>=(L lhs, const AnyVal& rhs) noexcept { return static_cast<int64_t>(lhs) >= static_cast<int64_t>(rhs.lo); }

inline double operator+(uint128_t lhs, const AnyVal& rhs) noexcept { return to_f64(lhs) + static_cast<double>(rhs); }
inline double operator-(uint128_t lhs, const AnyVal& rhs) noexcept { return to_f64(lhs) - static_cast<double>(rhs); }
inline double operator*(uint128_t lhs, const AnyVal& rhs) noexcept { return to_f64(lhs) * static_cast<double>(rhs); }
inline double operator/(uint128_t lhs, const AnyVal& rhs) noexcept { return to_f64(lhs) / static_cast<double>(rhs); }
inline double operator+(const AnyVal& lhs, uint128_t rhs) noexcept { return static_cast<double>(lhs) + to_f64(rhs); }
inline double operator-(const AnyVal& lhs, uint128_t rhs) noexcept { return static_cast<double>(lhs) - to_f64(rhs); }
inline double operator*(const AnyVal& lhs, uint128_t rhs) noexcept { return static_cast<double>(lhs) * to_f64(rhs); }
inline double operator/(const AnyVal& lhs, uint128_t rhs) noexcept { return static_cast<double>(lhs) / to_f64(rhs); }
inline float operator+(float lhs, const AnyVal& rhs) noexcept { return lhs + static_cast<float>(rhs); }
inline float operator-(float lhs, const AnyVal& rhs) noexcept { return lhs - static_cast<float>(rhs); }
inline float operator*(float lhs, const AnyVal& rhs) noexcept { return lhs * static_cast<float>(rhs); }
inline float operator/(float lhs, const AnyVal& rhs) noexcept { return lhs / static_cast<float>(rhs); }
inline float operator+(const AnyVal& lhs, float rhs) noexcept { return static_cast<float>(lhs) + rhs; }
inline float operator-(const AnyVal& lhs, float rhs) noexcept { return static_cast<float>(lhs) - rhs; }
inline float operator*(const AnyVal& lhs, float rhs) noexcept { return static_cast<float>(lhs) * rhs; }
inline float operator/(const AnyVal& lhs, float rhs) noexcept { return static_cast<float>(lhs) / rhs; }
inline double operator+(double lhs, const AnyVal& rhs) noexcept { return lhs + static_cast<double>(rhs); }
inline double operator-(double lhs, const AnyVal& rhs) noexcept { return lhs - static_cast<double>(rhs); }
inline double operator*(double lhs, const AnyVal& rhs) noexcept { return lhs * static_cast<double>(rhs); }
inline double operator/(double lhs, const AnyVal& rhs) noexcept { return lhs / static_cast<double>(rhs); }
inline double operator+(const AnyVal& lhs, double rhs) noexcept { return static_cast<double>(lhs) + rhs; }
inline double operator-(const AnyVal& lhs, double rhs) noexcept { return static_cast<double>(lhs) - rhs; }
inline double operator*(const AnyVal& lhs, double rhs) noexcept { return static_cast<double>(lhs) * rhs; }
inline double operator/(const AnyVal& lhs, double rhs) noexcept { return static_cast<double>(lhs) / rhs; }

inline constexpr uint128_t make_u128(uint64_t hi, uint64_t lo) noexcept {
#if defined(__SIZEOF_INT128__)
    return (static_cast<uint128_t>(hi) << 64) | static_cast<uint128_t>(lo);
#else
    return uint128_t(lo, hi);
#endif
}
inline constexpr uint128_t make_u128(uint64_t lo) noexcept {
    return make_u128(0, lo);
}
inline uint128_t operator&(const AnyVal& lhs, uint128_t rhs) noexcept { return static_cast<uint128_t>(lhs) & rhs; }
inline uint128_t operator|(const AnyVal& lhs, uint128_t rhs) noexcept { return static_cast<uint128_t>(lhs) | rhs; }
inline uint128_t operator^(const AnyVal& lhs, uint128_t rhs) noexcept { return static_cast<uint128_t>(lhs) ^ rhs; }
inline uint128_t operator&(uint128_t lhs, const AnyVal& rhs) noexcept { return lhs & static_cast<uint128_t>(rhs); }
inline uint128_t operator|(uint128_t lhs, const AnyVal& rhs) noexcept { return lhs | static_cast<uint128_t>(rhs); }
inline uint128_t operator^(uint128_t lhs, const AnyVal& rhs) noexcept { return lhs ^ static_cast<uint128_t>(rhs); }

template <class To>
inline To ptr_cast(const AnyVal& val) noexcept {
    if constexpr (std::is_same_v<std::decay_t<To>, AnyVal>) {
        return val;
    } else if constexpr (std::is_pointer_v<To>) {
        return reinterpret_cast<To>(static_cast<uintptr_t>(val.lo));
    } else {
        return static_cast<To>(val.lo);
    }
}

/// Polymorphic struct-field lvalue reference (`obj->field_HEX` / `local.field_HEX`).
struct FieldRef {
    uintptr_t addr = 0;

    uint64_t raw_load() const noexcept {
        uint64_t v = 0;
        std::memcpy(&v, reinterpret_cast<const void*>(addr), sizeof(v));
        return v;
    }

    template <class T>
    const FieldRef& operator=(const T& val) const noexcept {
        if constexpr (std::is_array_v<std::remove_reference_t<T>>) {
            constexpr size_t n = sizeof(T) <= 16 ? sizeof(T) : 16;
            std::memcpy(reinterpret_cast<void*>(addr), val, n);
            return *this;
        } else if constexpr (std::is_same_v<std::decay_t<T>, uint128_t>) {
            std::memcpy(reinterpret_cast<void*>(addr), &val, sizeof(val));
            return *this;
        } else {
            uint64_t v = 0;
            if constexpr (std::is_same_v<std::decay_t<T>, FieldRef>) {
                v = val.raw_load();
            } else if constexpr (std::is_same_v<std::decay_t<T>, AnyVal>) {
                v = val.lo;
            } else if constexpr (std::is_same_v<std::decay_t<T>, double>) {
                v = bit_cast<uint64_t>(val);
            } else if constexpr (std::is_same_v<std::decay_t<T>, float>) {
                v = bit_cast<uint32_t>(val);
            } else if constexpr (std::is_pointer_v<std::decay_t<T>>) {
                v = reinterpret_cast<uintptr_t>(val);
            } else {
                v = static_cast<uint64_t>(val);
            }
            std::memcpy(reinterpret_cast<void*>(addr), &v, sizeof(v));
            return *this;
        }
    }
    const FieldRef& operator=(const FieldRef& val) const noexcept {
        uint64_t v = val.raw_load();
        std::memcpy(reinterpret_cast<void*>(addr), &v, sizeof(v));
        return *this;
    }

    operator uint64_t() const noexcept { return raw_load(); }
    operator int64_t() const noexcept { return static_cast<int64_t>(raw_load()); }
    operator uint32_t() const noexcept { return static_cast<uint32_t>(raw_load()); }
    operator int32_t() const noexcept { return static_cast<int32_t>(raw_load()); }
    operator uint16_t() const noexcept { return static_cast<uint16_t>(raw_load()); }
    operator int16_t() const noexcept { return static_cast<int16_t>(raw_load()); }
    operator uint8_t() const noexcept { return static_cast<uint8_t>(raw_load()); }
    operator int8_t() const noexcept { return static_cast<int8_t>(raw_load()); }
    operator float() const noexcept { return bit_cast<float>(static_cast<uint32_t>(raw_load())); }
    operator double() const noexcept { return bit_cast<double>(raw_load()); }
    operator uint128_t() const noexcept { return static_cast<uint128_t>(raw_load()); }
    explicit operator bool() const noexcept { return raw_load() != 0; }
    template <typename T>
    operator T*() const noexcept {
        return reinterpret_cast<T*>(static_cast<uintptr_t>(raw_load()));
    }

    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    bool operator==(R rhs) const noexcept { return raw_load() == static_cast<uint64_t>(static_cast<int64_t>(rhs)); }
    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    bool operator!=(R rhs) const noexcept { return raw_load() != static_cast<uint64_t>(static_cast<int64_t>(rhs)); }
    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    bool operator<(R rhs) const noexcept { return static_cast<int64_t>(raw_load()) < static_cast<int64_t>(rhs); }
    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    bool operator<=(R rhs) const noexcept { return static_cast<int64_t>(raw_load()) <= static_cast<int64_t>(rhs); }
    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    bool operator>(R rhs) const noexcept { return static_cast<int64_t>(raw_load()) > static_cast<int64_t>(rhs); }
    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    bool operator>=(R rhs) const noexcept { return static_cast<int64_t>(raw_load()) >= static_cast<int64_t>(rhs); }
    bool operator==(const FieldRef& rhs) const noexcept { return raw_load() == rhs.raw_load(); }
    bool operator!=(const FieldRef& rhs) const noexcept { return raw_load() != rhs.raw_load(); }
    bool operator<(const FieldRef& rhs) const noexcept { return raw_load() < rhs.raw_load(); }
    bool operator<=(const FieldRef& rhs) const noexcept { return raw_load() <= rhs.raw_load(); }
    bool operator>(const FieldRef& rhs) const noexcept { return raw_load() > rhs.raw_load(); }
    bool operator>=(const FieldRef& rhs) const noexcept { return raw_load() >= rhs.raw_load(); }

    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    uint64_t operator+(R rhs) const noexcept { return raw_load() + static_cast<uint64_t>(rhs); }
    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    uint64_t operator-(R rhs) const noexcept { return raw_load() - static_cast<uint64_t>(rhs); }
    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    uint64_t operator*(R rhs) const noexcept { return raw_load() * static_cast<uint64_t>(rhs); }
    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    uint64_t operator&(R rhs) const noexcept { return raw_load() & static_cast<uint64_t>(rhs); }
    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    uint64_t operator|(R rhs) const noexcept { return raw_load() | static_cast<uint64_t>(rhs); }
    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    uint64_t operator^(R rhs) const noexcept { return raw_load() ^ static_cast<uint64_t>(rhs); }
    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    uint64_t operator>>(R n) const noexcept { return raw_load() >> static_cast<unsigned>(n); }
    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    uint64_t operator<<(R n) const noexcept { return raw_load() << static_cast<unsigned>(n); }

    uint64_t operator+(const FieldRef& rhs) const noexcept { return raw_load() + rhs.raw_load(); }
    uint64_t operator-(const FieldRef& rhs) const noexcept { return raw_load() - rhs.raw_load(); }
    uint64_t operator*(const FieldRef& rhs) const noexcept { return raw_load() * rhs.raw_load(); }
    uint64_t operator/(const FieldRef& rhs) const noexcept { return rhs.raw_load() ? raw_load() / rhs.raw_load() : 0; }
    uint64_t operator&(const FieldRef& rhs) const noexcept { return raw_load() & rhs.raw_load(); }
    uint64_t operator|(const FieldRef& rhs) const noexcept { return raw_load() | rhs.raw_load(); }
    uint64_t operator^(const FieldRef& rhs) const noexcept { return raw_load() ^ rhs.raw_load(); }
    uint64_t& operator*() const noexcept { return *reinterpret_cast<uint64_t*>(static_cast<uintptr_t>(raw_load())); }
    float operator*(float rhs) const noexcept { return static_cast<float>(*this) * rhs; }
    float operator+(float rhs) const noexcept { return static_cast<float>(*this) + rhs; }
    float operator-(float rhs) const noexcept { return static_cast<float>(*this) - rhs; }
    float operator/(float rhs) const noexcept { return static_cast<float>(*this) / rhs; }
    double operator*(double rhs) const noexcept { return static_cast<double>(*this) * rhs; }
    double operator+(double rhs) const noexcept { return static_cast<double>(*this) + rhs; }
    double operator-(double rhs) const noexcept { return static_cast<double>(*this) - rhs; }
    double operator/(double rhs) const noexcept { return static_cast<double>(*this) / rhs; }
    bool operator==(float rhs) const noexcept { return static_cast<float>(*this) == rhs; }
    bool operator!=(float rhs) const noexcept { return static_cast<float>(*this) != rhs; }
    bool operator<(float rhs) const noexcept { return static_cast<float>(*this) < rhs; }
    bool operator<=(float rhs) const noexcept { return static_cast<float>(*this) <= rhs; }
    bool operator>(float rhs) const noexcept { return static_cast<float>(*this) > rhs; }
    bool operator>=(float rhs) const noexcept { return static_cast<float>(*this) >= rhs; }
    bool operator==(double rhs) const noexcept { return static_cast<double>(*this) == rhs; }
    bool operator!=(double rhs) const noexcept { return static_cast<double>(*this) != rhs; }
    bool operator<(double rhs) const noexcept { return static_cast<double>(*this) < rhs; }
    bool operator<=(double rhs) const noexcept { return static_cast<double>(*this) <= rhs; }
    bool operator>(double rhs) const noexcept { return static_cast<double>(*this) > rhs; }
    bool operator>=(double rhs) const noexcept { return static_cast<double>(*this) >= rhs; }
    bool operator!() const noexcept { return raw_load() == 0; }
    int64_t operator-() const noexcept { return -static_cast<int64_t>(raw_load()); }
    uint64_t operator+() const noexcept { return raw_load(); }
    uint64_t operator~() const noexcept { return ~raw_load(); }
};

// Cross-type AnyVal <-> FieldRef operators (eliminates overload ambiguity in mixed expressions)
inline uint64_t operator+(const AnyVal& a, const FieldRef& b) noexcept { return a.lo + b.raw_load(); }
inline uint64_t operator-(const AnyVal& a, const FieldRef& b) noexcept { return a.lo - b.raw_load(); }
inline uint64_t operator*(const AnyVal& a, const FieldRef& b) noexcept { return a.lo * b.raw_load(); }
inline uint64_t operator/(const AnyVal& a, const FieldRef& b) noexcept { return b.raw_load() ? a.lo / b.raw_load() : 0; }
inline uint64_t operator&(const AnyVal& a, const FieldRef& b) noexcept { return a.lo & b.raw_load(); }
inline uint64_t operator|(const AnyVal& a, const FieldRef& b) noexcept { return a.lo | b.raw_load(); }
inline uint64_t operator^(const AnyVal& a, const FieldRef& b) noexcept { return a.lo ^ b.raw_load(); }
inline bool operator==(const AnyVal& a, const FieldRef& b) noexcept { return a.lo == b.raw_load(); }
inline bool operator!=(const AnyVal& a, const FieldRef& b) noexcept { return a.lo != b.raw_load(); }
inline bool operator<(const AnyVal& a, const FieldRef& b) noexcept { return static_cast<int64_t>(a.lo) < static_cast<int64_t>(b.raw_load()); }
inline bool operator<=(const AnyVal& a, const FieldRef& b) noexcept { return static_cast<int64_t>(a.lo) <= static_cast<int64_t>(b.raw_load()); }
inline bool operator>(const AnyVal& a, const FieldRef& b) noexcept { return static_cast<int64_t>(a.lo) > static_cast<int64_t>(b.raw_load()); }
inline bool operator>=(const AnyVal& a, const FieldRef& b) noexcept { return static_cast<int64_t>(a.lo) >= static_cast<int64_t>(b.raw_load()); }
inline uint64_t operator+(const FieldRef& a, const AnyVal& b) noexcept { return a.raw_load() + b.lo; }
inline uint64_t operator-(const FieldRef& a, const AnyVal& b) noexcept { return a.raw_load() - b.lo; }
inline uint64_t operator*(const FieldRef& a, const AnyVal& b) noexcept { return a.raw_load() * b.lo; }
inline uint64_t operator/(const FieldRef& a, const AnyVal& b) noexcept { return b.lo ? a.raw_load() / b.lo : 0; }
inline uint64_t operator&(const FieldRef& a, const AnyVal& b) noexcept { return a.raw_load() & b.lo; }
inline uint64_t operator|(const FieldRef& a, const AnyVal& b) noexcept { return a.raw_load() | b.lo; }
inline uint64_t operator^(const FieldRef& a, const AnyVal& b) noexcept { return a.raw_load() ^ b.lo; }
inline bool operator==(const FieldRef& a, const AnyVal& b) noexcept { return a.raw_load() == b.lo; }
inline bool operator!=(const FieldRef& a, const AnyVal& b) noexcept { return a.raw_load() != b.lo; }
inline bool operator<(const FieldRef& a, const AnyVal& b) noexcept { return static_cast<int64_t>(a.raw_load()) < static_cast<int64_t>(b.lo); }
inline bool operator<=(const FieldRef& a, const AnyVal& b) noexcept { return static_cast<int64_t>(a.raw_load()) <= static_cast<int64_t>(b.lo); }
inline bool operator>(const FieldRef& a, const AnyVal& b) noexcept { return static_cast<int64_t>(a.raw_load()) > static_cast<int64_t>(b.lo); }
inline bool operator>=(const FieldRef& a, const AnyVal& b) noexcept { return static_cast<int64_t>(a.raw_load()) >= static_cast<int64_t>(b.lo); }

inline float operator*(float lhs, const FieldRef& rhs) noexcept { return lhs * static_cast<float>(rhs); }
inline float operator+(float lhs, const FieldRef& rhs) noexcept { return lhs + static_cast<float>(rhs); }
inline float operator-(float lhs, const FieldRef& rhs) noexcept { return lhs - static_cast<float>(rhs); }
inline float operator/(float lhs, const FieldRef& rhs) noexcept { return lhs / static_cast<float>(rhs); }
inline bool operator==(float lhs, const FieldRef& rhs) noexcept { return lhs == static_cast<float>(rhs); }
inline bool operator!=(float lhs, const FieldRef& rhs) noexcept { return lhs != static_cast<float>(rhs); }
inline bool operator<(float lhs, const FieldRef& rhs) noexcept { return lhs < static_cast<float>(rhs); }
inline bool operator<=(float lhs, const FieldRef& rhs) noexcept { return lhs <= static_cast<float>(rhs); }
inline bool operator>(float lhs, const FieldRef& rhs) noexcept { return lhs > static_cast<float>(rhs); }
inline bool operator>=(float lhs, const FieldRef& rhs) noexcept { return lhs >= static_cast<float>(rhs); }
inline double operator*(double lhs, const FieldRef& rhs) noexcept { return lhs * static_cast<double>(rhs); }
inline double operator+(double lhs, const FieldRef& rhs) noexcept { return lhs + static_cast<double>(rhs); }
inline double operator-(double lhs, const FieldRef& rhs) noexcept { return lhs - static_cast<double>(rhs); }
inline double operator/(double lhs, const FieldRef& rhs) noexcept { return lhs / static_cast<double>(rhs); }
inline bool operator==(double lhs, const FieldRef& rhs) noexcept { return lhs == static_cast<double>(rhs); }
inline bool operator!=(double lhs, const FieldRef& rhs) noexcept { return lhs != static_cast<double>(rhs); }
inline bool operator<(double lhs, const FieldRef& rhs) noexcept { return lhs < static_cast<double>(rhs); }
inline bool operator<=(double lhs, const FieldRef& rhs) noexcept { return lhs <= static_cast<double>(rhs); }
inline bool operator>(double lhs, const FieldRef& rhs) noexcept { return lhs > static_cast<double>(rhs); }
inline bool operator>=(double lhs, const FieldRef& rhs) noexcept { return lhs >= static_cast<double>(rhs); }
inline float operator*(uint128_t lhs, const FieldRef& rhs) noexcept { return static_cast<float>(static_cast<uint64_t>(lhs)) * static_cast<float>(rhs); }
inline float operator*(const FieldRef& lhs, uint128_t rhs) noexcept { return static_cast<float>(lhs) * static_cast<float>(static_cast<uint64_t>(rhs)); }
inline float operator+(uint128_t lhs, const FieldRef& rhs) noexcept { return static_cast<float>(static_cast<uint64_t>(lhs)) + static_cast<float>(rhs); }
inline float operator-(uint128_t lhs, const FieldRef& rhs) noexcept { return static_cast<float>(static_cast<uint64_t>(lhs)) - static_cast<float>(rhs); }

template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline uint64_t operator^(L lhs, const FieldRef& rhs) noexcept { return static_cast<uint64_t>(lhs) ^ rhs.raw_load(); }
template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline uint64_t operator&(L lhs, const FieldRef& rhs) noexcept { return static_cast<uint64_t>(lhs) & rhs.raw_load(); }
template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline uint64_t operator|(L lhs, const FieldRef& rhs) noexcept { return static_cast<uint64_t>(lhs) | rhs.raw_load(); }
template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline uint64_t operator+(L lhs, const FieldRef& rhs) noexcept { return static_cast<uint64_t>(lhs) + rhs.raw_load(); }
template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline uint64_t operator-(L lhs, const FieldRef& rhs) noexcept { return static_cast<uint64_t>(lhs) - rhs.raw_load(); }
template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline uint64_t operator*(L lhs, const FieldRef& rhs) noexcept { return static_cast<uint64_t>(lhs) * rhs.raw_load(); }
template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline uint64_t operator/(L lhs, const FieldRef& rhs) noexcept { return rhs.raw_load() ? static_cast<uint64_t>(lhs) / rhs.raw_load() : 0; }
template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline bool operator==(L lhs, const FieldRef& rhs) noexcept { return static_cast<uint64_t>(static_cast<int64_t>(lhs)) == rhs.raw_load(); }
template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline bool operator!=(L lhs, const FieldRef& rhs) noexcept { return static_cast<uint64_t>(static_cast<int64_t>(lhs)) != rhs.raw_load(); }
template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline bool operator<(L lhs, const FieldRef& rhs) noexcept { return static_cast<int64_t>(lhs) < static_cast<int64_t>(rhs.raw_load()); }
template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline bool operator<=(L lhs, const FieldRef& rhs) noexcept { return static_cast<int64_t>(lhs) <= static_cast<int64_t>(rhs.raw_load()); }
template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline bool operator>(L lhs, const FieldRef& rhs) noexcept { return static_cast<int64_t>(lhs) > static_cast<int64_t>(rhs.raw_load()); }
template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline bool operator>=(L lhs, const FieldRef& rhs) noexcept { return static_cast<int64_t>(lhs) >= static_cast<int64_t>(rhs.raw_load()); }

/// First-class callable stub object usable both as `fn(args...)` and as a callback value.
struct StubFn {
    template <class... Args>
    AnyVal operator()(Args&&...) const noexcept { return {}; }
    operator void*() const noexcept { return nullptr; }
    operator uintptr_t() const noexcept { return 0; }
};

template <class To>
inline To ptr_cast(const FieldRef& fr) noexcept {
    if constexpr (std::is_pointer_v<To>) {
        return reinterpret_cast<To>(static_cast<uintptr_t>(fr.raw_load()));
    } else {
        return static_cast<To>(fr.raw_load());
    }
}

/// Polymorphic global storage slot (`g_HEX`) supporting scalar, array, pointer,
/// and floating-point views across translation units without type conflicts.
struct alignas(16) GlobalSlot {
    using DtorFn = void (*)(void*);
    uint64_t data[32] = {};

    static GlobalSlot from_words(std::initializer_list<uint64_t> words) noexcept {
        GlobalSlot s{};
        size_t i = 0;
        for (uint64_t w : words) {
            if (i >= 32) break;
            s.data[i++] = w;
        }
        return s;
    }

    uint64_t& operator[](size_t i) noexcept { return data[i & 31]; }
    const uint64_t& operator[](size_t i) const noexcept { return data[i & 31]; }
    uint64_t& operator*() noexcept { return data[0]; }
    const uint64_t& operator*() const noexcept { return data[0]; }

    template <class T>
    GlobalSlot& operator=(const T& v) noexcept {
        if constexpr (std::is_array_v<std::remove_reference_t<T>>) {
            constexpr size_t n = sizeof(T) <= sizeof(data) ? sizeof(T) : sizeof(data);
            std::memcpy(data, v, n);
        } else if constexpr (std::is_same_v<std::decay_t<T>, uint128_t>) {
            std::memcpy(data, &v, sizeof(v));
        } else if constexpr (std::is_same_v<std::decay_t<T>, FieldRef>) {
            data[0] = v.raw_load();
        } else if constexpr (std::is_same_v<std::decay_t<T>, AnyVal>) {
            data[0] = v.lo;
        } else if constexpr (std::is_same_v<std::decay_t<T>, double>) {
            data[0] = bit_cast<uint64_t>(v);
        } else if constexpr (std::is_same_v<std::decay_t<T>, float>) {
            data[0] = bit_cast<uint32_t>(v);
        } else if constexpr (std::is_pointer_v<std::decay_t<T>>) {
            data[0] = reinterpret_cast<uintptr_t>(v);
        } else {
            data[0] = static_cast<uint64_t>(v);
        }
        return *this;
    }

    operator uint64_t() const noexcept { return data[0]; }
    operator int64_t() const noexcept { return static_cast<int64_t>(data[0]); }
    operator uint32_t() const noexcept { return static_cast<uint32_t>(data[0]); }
    operator int32_t() const noexcept { return static_cast<int32_t>(data[0]); }
    operator uint16_t() const noexcept { return static_cast<uint16_t>(data[0]); }
    operator uint8_t() const noexcept { return static_cast<uint8_t>(data[0]); }
    operator float() const noexcept { return bit_cast<float>(static_cast<uint32_t>(data[0])); }
    operator double() const noexcept { return bit_cast<double>(data[0]); }
    operator uint128_t() const noexcept {
        uint128_t out{};
        std::memcpy(&out, data, sizeof(out));
        return out;
    }
    template <typename T>
    operator T*() const noexcept {
        return reinterpret_cast<T*>(const_cast<uint64_t*>(data));
    }
    operator DtorFn() const noexcept {
        return reinterpret_cast<DtorFn>(static_cast<uintptr_t>(data[0]));
    }
    explicit operator bool() const noexcept { return data[0] != 0; }

    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    uint64_t operator+(R rhs) const noexcept { return data[0] + static_cast<uint64_t>(rhs); }
    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    uint64_t operator-(R rhs) const noexcept { return data[0] - static_cast<uint64_t>(rhs); }
    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    uint64_t operator*(R rhs) const noexcept { return data[0] * static_cast<uint64_t>(rhs); }
    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    uint64_t operator/(R rhs) const noexcept { return rhs ? data[0] / static_cast<uint64_t>(rhs) : 0; }
    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    uint64_t operator&(R rhs) const noexcept { return data[0] & static_cast<uint64_t>(rhs); }
    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    uint64_t operator|(R rhs) const noexcept { return data[0] | static_cast<uint64_t>(rhs); }
    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    uint64_t operator^(R rhs) const noexcept { return data[0] ^ static_cast<uint64_t>(rhs); }
    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    uint64_t operator>>(R n) const noexcept { return data[0] >> static_cast<unsigned>(n); }
    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    uint64_t operator<<(R n) const noexcept { return data[0] << static_cast<unsigned>(n); }
    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    bool operator==(R rhs) const noexcept { return data[0] == static_cast<uint64_t>(static_cast<int64_t>(rhs)); }
    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    bool operator!=(R rhs) const noexcept { return data[0] != static_cast<uint64_t>(static_cast<int64_t>(rhs)); }
    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    bool operator<(R rhs) const noexcept { return static_cast<int64_t>(data[0]) < static_cast<int64_t>(rhs); }
    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    bool operator<=(R rhs) const noexcept { return static_cast<int64_t>(data[0]) <= static_cast<int64_t>(rhs); }
    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    bool operator>(R rhs) const noexcept { return static_cast<int64_t>(data[0]) > static_cast<int64_t>(rhs); }
    template <class R, class = std::enable_if_t<std::is_integral_v<R>>>
    bool operator>=(R rhs) const noexcept { return static_cast<int64_t>(data[0]) >= static_cast<int64_t>(rhs); }
    uint64_t operator+(const GlobalSlot& rhs) const noexcept { return data[0] + rhs.data[0]; }
    uint64_t operator-(const GlobalSlot& rhs) const noexcept { return data[0] - rhs.data[0]; }
    uint64_t operator*(const GlobalSlot& rhs) const noexcept { return data[0] * rhs.data[0]; }
    uint64_t operator/(const GlobalSlot& rhs) const noexcept { return rhs.data[0] ? data[0] / rhs.data[0] : 0; }
    uint64_t operator&(const GlobalSlot& rhs) const noexcept { return data[0] & rhs.data[0]; }
    uint64_t operator|(const GlobalSlot& rhs) const noexcept { return data[0] | rhs.data[0]; }
    uint64_t operator^(const GlobalSlot& rhs) const noexcept { return data[0] ^ rhs.data[0]; }
    bool operator==(const GlobalSlot& rhs) const noexcept { return data[0] == rhs.data[0]; }
    bool operator!=(const GlobalSlot& rhs) const noexcept { return data[0] != rhs.data[0]; }
    bool operator<(const GlobalSlot& rhs) const noexcept { return static_cast<int64_t>(data[0]) < static_cast<int64_t>(rhs.data[0]); }
    bool operator<=(const GlobalSlot& rhs) const noexcept { return static_cast<int64_t>(data[0]) <= static_cast<int64_t>(rhs.data[0]); }
    bool operator>(const GlobalSlot& rhs) const noexcept { return static_cast<int64_t>(data[0]) > static_cast<int64_t>(rhs.data[0]); }
    bool operator>=(const GlobalSlot& rhs) const noexcept { return static_cast<int64_t>(data[0]) >= static_cast<int64_t>(rhs.data[0]); }
    bool operator!() const noexcept { return data[0] == 0; }
    int64_t operator-() const noexcept { return -static_cast<int64_t>(data[0]); }
    uint64_t operator+() const noexcept { return data[0]; }
    uint64_t operator~() const noexcept { return ~data[0]; }
};

// Cross-type AnyVal/FieldRef <-> GlobalSlot operators
inline uint64_t operator+(const AnyVal& a, const GlobalSlot& b) noexcept { return a.lo + b.data[0]; }
inline uint64_t operator-(const AnyVal& a, const GlobalSlot& b) noexcept { return a.lo - b.data[0]; }
inline uint64_t operator*(const AnyVal& a, const GlobalSlot& b) noexcept { return a.lo * b.data[0]; }
inline uint64_t operator/(const AnyVal& a, const GlobalSlot& b) noexcept { return b.data[0] ? a.lo / b.data[0] : 0; }
inline uint64_t operator&(const AnyVal& a, const GlobalSlot& b) noexcept { return a.lo & b.data[0]; }
inline uint64_t operator|(const AnyVal& a, const GlobalSlot& b) noexcept { return a.lo | b.data[0]; }
inline uint64_t operator^(const AnyVal& a, const GlobalSlot& b) noexcept { return a.lo ^ b.data[0]; }
inline bool operator==(const AnyVal& a, const GlobalSlot& b) noexcept { return a.lo == b.data[0]; }
inline bool operator!=(const AnyVal& a, const GlobalSlot& b) noexcept { return a.lo != b.data[0]; }
inline uint64_t operator+(const GlobalSlot& a, const AnyVal& b) noexcept { return a.data[0] + b.lo; }
inline uint64_t operator-(const GlobalSlot& a, const AnyVal& b) noexcept { return a.data[0] - b.lo; }
inline uint64_t operator*(const GlobalSlot& a, const AnyVal& b) noexcept { return a.data[0] * b.lo; }
inline uint64_t operator/(const GlobalSlot& a, const AnyVal& b) noexcept { return b.lo ? a.data[0] / b.lo : 0; }
inline uint64_t operator&(const GlobalSlot& a, const AnyVal& b) noexcept { return a.data[0] & b.lo; }
inline uint64_t operator|(const GlobalSlot& a, const AnyVal& b) noexcept { return a.data[0] | b.lo; }
inline uint64_t operator^(const GlobalSlot& a, const AnyVal& b) noexcept { return a.data[0] ^ b.lo; }
inline bool operator==(const GlobalSlot& a, const AnyVal& b) noexcept { return a.data[0] == b.lo; }
inline bool operator!=(const GlobalSlot& a, const AnyVal& b) noexcept { return a.data[0] != b.lo; }
inline uint64_t operator+(const FieldRef& a, const GlobalSlot& b) noexcept { return a.raw_load() + b.data[0]; }
inline uint64_t operator-(const FieldRef& a, const GlobalSlot& b) noexcept { return a.raw_load() - b.data[0]; }
inline uint64_t operator*(const FieldRef& a, const GlobalSlot& b) noexcept { return a.raw_load() * b.data[0]; }
inline uint64_t operator/(const FieldRef& a, const GlobalSlot& b) noexcept { return b.data[0] ? a.raw_load() / b.data[0] : 0; }
inline uint64_t operator&(const FieldRef& a, const GlobalSlot& b) noexcept { return a.raw_load() & b.data[0]; }
inline uint64_t operator|(const FieldRef& a, const GlobalSlot& b) noexcept { return a.raw_load() | b.data[0]; }
inline uint64_t operator^(const FieldRef& a, const GlobalSlot& b) noexcept { return a.raw_load() ^ b.data[0]; }
inline bool operator==(const FieldRef& a, const GlobalSlot& b) noexcept { return a.raw_load() == b.data[0]; }
inline bool operator!=(const FieldRef& a, const GlobalSlot& b) noexcept { return a.raw_load() != b.data[0]; }
inline uint64_t operator+(const GlobalSlot& a, const FieldRef& b) noexcept { return a.data[0] + b.raw_load(); }
inline uint64_t operator-(const GlobalSlot& a, const FieldRef& b) noexcept { return a.data[0] - b.raw_load(); }
inline uint64_t operator*(const GlobalSlot& a, const FieldRef& b) noexcept { return a.data[0] * b.raw_load(); }
inline uint64_t operator/(const GlobalSlot& a, const FieldRef& b) noexcept { return b.raw_load() ? a.data[0] / b.raw_load() : 0; }
inline uint64_t operator&(const GlobalSlot& a, const FieldRef& b) noexcept { return a.data[0] & b.raw_load(); }
inline uint64_t operator|(const GlobalSlot& a, const FieldRef& b) noexcept { return a.data[0] | b.raw_load(); }
inline uint64_t operator^(const GlobalSlot& a, const FieldRef& b) noexcept { return a.data[0] ^ b.raw_load(); }
inline bool operator==(const GlobalSlot& a, const FieldRef& b) noexcept { return a.data[0] == b.raw_load(); }
inline bool operator!=(const GlobalSlot& a, const FieldRef& b) noexcept { return a.data[0] != b.raw_load(); }

template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline uint64_t operator+(L lhs, const GlobalSlot& rhs) noexcept { return static_cast<uint64_t>(lhs) + rhs.data[0]; }
template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline uint64_t operator-(L lhs, const GlobalSlot& rhs) noexcept { return static_cast<uint64_t>(lhs) - rhs.data[0]; }
template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline uint64_t operator*(L lhs, const GlobalSlot& rhs) noexcept { return static_cast<uint64_t>(lhs) * rhs.data[0]; }
template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline uint64_t operator/(L lhs, const GlobalSlot& rhs) noexcept { return rhs.data[0] ? static_cast<uint64_t>(lhs) / rhs.data[0] : 0; }
template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline uint64_t operator&(L lhs, const GlobalSlot& rhs) noexcept { return static_cast<uint64_t>(lhs) & rhs.data[0]; }
template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline uint64_t operator|(L lhs, const GlobalSlot& rhs) noexcept { return static_cast<uint64_t>(lhs) | rhs.data[0]; }
template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline uint64_t operator^(L lhs, const GlobalSlot& rhs) noexcept { return static_cast<uint64_t>(lhs) ^ rhs.data[0]; }
template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline uint64_t operator>>(L lhs, const GlobalSlot& rhs) noexcept { return static_cast<uint64_t>(lhs) >> static_cast<unsigned>(rhs.data[0]); }
template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline uint64_t operator<<(L lhs, const GlobalSlot& rhs) noexcept { return static_cast<uint64_t>(lhs) << static_cast<unsigned>(rhs.data[0]); }
template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline bool operator<(L lhs, const GlobalSlot& rhs) noexcept { return static_cast<int64_t>(lhs) < static_cast<int64_t>(rhs.data[0]); }
template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline bool operator<=(L lhs, const GlobalSlot& rhs) noexcept { return static_cast<int64_t>(lhs) <= static_cast<int64_t>(rhs.data[0]); }
template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline bool operator>(L lhs, const GlobalSlot& rhs) noexcept { return static_cast<int64_t>(lhs) > static_cast<int64_t>(rhs.data[0]); }
template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline bool operator>=(L lhs, const GlobalSlot& rhs) noexcept { return static_cast<int64_t>(lhs) >= static_cast<int64_t>(rhs.data[0]); }

inline double operator*(double lhs, const GlobalSlot& rhs) noexcept { return lhs * static_cast<double>(rhs); }
inline double operator*(const GlobalSlot& lhs, double rhs) noexcept { return static_cast<double>(lhs) * rhs; }
inline double operator/(double lhs, const GlobalSlot& rhs) noexcept { return lhs / static_cast<double>(rhs); }
inline double operator/(const GlobalSlot& lhs, double rhs) noexcept { return static_cast<double>(lhs) / rhs; }
inline double operator+(double lhs, const GlobalSlot& rhs) noexcept { return lhs + static_cast<double>(rhs); }
inline double operator+(const GlobalSlot& lhs, double rhs) noexcept { return static_cast<double>(lhs) + rhs; }
inline double operator-(double lhs, const GlobalSlot& rhs) noexcept { return lhs - static_cast<double>(rhs); }
inline double operator-(const GlobalSlot& lhs, double rhs) noexcept { return static_cast<double>(lhs) - rhs; }
inline float operator*(float lhs, const GlobalSlot& rhs) noexcept { return lhs * static_cast<float>(rhs); }
inline float operator*(const GlobalSlot& lhs, float rhs) noexcept { return static_cast<float>(lhs) * rhs; }
inline float operator/(float lhs, const GlobalSlot& rhs) noexcept { return lhs / static_cast<float>(rhs); }
inline float operator/(const GlobalSlot& lhs, float rhs) noexcept { return static_cast<float>(lhs) / rhs; }
inline float operator+(float lhs, const GlobalSlot& rhs) noexcept { return lhs + static_cast<float>(rhs); }
inline float operator+(const GlobalSlot& lhs, float rhs) noexcept { return static_cast<float>(lhs) + rhs; }
inline float operator-(float lhs, const GlobalSlot& rhs) noexcept { return lhs - static_cast<float>(rhs); }
inline float operator-(const GlobalSlot& lhs, float rhs) noexcept { return static_cast<float>(lhs) - rhs; }
inline double operator*(uint128_t lhs, const GlobalSlot& rhs) noexcept { return static_cast<double>(static_cast<uint64_t>(lhs)) * static_cast<double>(rhs); }
inline double operator*(const GlobalSlot& lhs, uint128_t rhs) noexcept { return static_cast<double>(lhs) * static_cast<double>(static_cast<uint64_t>(rhs)); }
inline double operator/(uint128_t lhs, const GlobalSlot& rhs) noexcept { return static_cast<double>(static_cast<uint64_t>(lhs)) / static_cast<double>(rhs); }
inline double operator/(const GlobalSlot& lhs, uint128_t rhs) noexcept { return static_cast<double>(lhs) / static_cast<double>(static_cast<uint64_t>(rhs)); }
inline double operator+(uint128_t lhs, const GlobalSlot& rhs) noexcept { return static_cast<double>(static_cast<uint64_t>(lhs)) + static_cast<double>(rhs); }
inline double operator+(const GlobalSlot& lhs, uint128_t rhs) noexcept { return static_cast<double>(lhs) + static_cast<double>(static_cast<uint64_t>(rhs)); }
inline double operator-(uint128_t lhs, const GlobalSlot& rhs) noexcept { return static_cast<double>(static_cast<uint64_t>(lhs)) - static_cast<double>(rhs); }
inline double operator-(const GlobalSlot& lhs, uint128_t rhs) noexcept { return static_cast<double>(lhs) - static_cast<double>(static_cast<uint64_t>(rhs)); }
template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline bool operator==(L lhs, const GlobalSlot& rhs) noexcept { return static_cast<uint64_t>(static_cast<int64_t>(lhs)) == rhs.data[0]; }
template <class L, class = std::enable_if_t<std::is_integral_v<L>>>
inline bool operator!=(L lhs, const GlobalSlot& rhs) noexcept { return static_cast<uint64_t>(static_cast<int64_t>(lhs)) != rhs.data[0]; }

template <class To>
inline To ptr_cast(const GlobalSlot& slot) noexcept {
    if constexpr (std::is_pointer_v<To>) {
        return reinterpret_cast<To>(static_cast<uintptr_t>(slot.data[0]));
    } else {
        return static_cast<To>(slot.data[0]);
    }
}

template <class To>
inline To ptr_cast(GlobalSlot& slot) noexcept {
    if constexpr (std::is_pointer_v<To>) {
        return reinterpret_cast<To>(static_cast<uintptr_t>(slot.data[0]));
    } else {
        return static_cast<To>(slot.data[0]);
    }
}

template <class A, class B, class C>
inline double fma_d(const A& a, const B& b, const C& c) noexcept {
    return std::fma(to_f64(a), to_f64(b), to_f64(c));
}

template <class A, class B, class C>
inline float fma_f(const A& a, const B& b, const C& c) noexcept {
    return std::fmaf(to_f32(a), to_f32(b), to_f32(c));
}

/// Portable 128-bit 4xfloat SIMD vector (GLSL/GLM-style operators).
struct alignas(16) f32x4 {
    float v[4] = {0.0f, 0.0f, 0.0f, 0.0f};

    constexpr f32x4() = default;
    constexpr explicit f32x4(float s) : v{s, s, s, s} {}
    constexpr f32x4(float a, float b, float c, float d) : v{a, b, c, d} {}
    float& operator[](size_t i) { return v[i]; }
    const float& operator[](size_t i) const { return v[i]; }
    f32x4 operator+(const f32x4& o) const { return {v[0] + o.v[0], v[1] + o.v[1], v[2] + o.v[2], v[3] + o.v[3]}; }
    f32x4 operator-(const f32x4& o) const { return {v[0] - o.v[0], v[1] - o.v[1], v[2] - o.v[2], v[3] - o.v[3]}; }
    f32x4 operator*(const f32x4& o) const { return {v[0] * o.v[0], v[1] * o.v[1], v[2] * o.v[2], v[3] * o.v[3]}; }
    f32x4 operator/(const f32x4& o) const { return {v[0] / o.v[0], v[1] / o.v[1], v[2] / o.v[2], v[3] / o.v[3]}; }
    f32x4 operator-() const { return {-v[0], -v[1], -v[2], -v[3]}; }
    operator uint128_t() const noexcept {
        uint128_t r{};
        std::memcpy(&r, v, sizeof(r));
        return r;
    }
};

inline f32x4 load_f32x4(const float* p) noexcept {
    f32x4 r;
    std::memcpy(r.v, p, sizeof(r.v));
    return r;
}

inline f32x4 to_f32x4(const f32x4& x) noexcept { return x; }

template <class T>
inline f32x4 to_f32x4(const T& x) noexcept {
    f32x4 r{};
    std::memcpy(r.v, &x, sizeof(T) < sizeof(r.v) ? sizeof(T) : sizeof(r.v));
    return r;
}

template <class A, class B, class C>
inline f32x4 fma(const A& a_, const B& b_, const C& c_) noexcept {
    f32x4 a = to_f32x4(a_), b = to_f32x4(b_), c = to_f32x4(c_);
    return {
        std::fmaf(a.v[0], b.v[0], c.v[0]),
        std::fmaf(a.v[1], b.v[1], c.v[1]),
        std::fmaf(a.v[2], b.v[2], c.v[2]),
        std::fmaf(a.v[3], b.v[3], c.v[3]),
    };
}

template <class A, class B>
inline f32x4 vmin(const A& a_, const B& b_) noexcept {
    f32x4 a = to_f32x4(a_), b = to_f32x4(b_);
    return {std::fminf(a.v[0], b.v[0]), std::fminf(a.v[1], b.v[1]), std::fminf(a.v[2], b.v[2]), std::fminf(a.v[3], b.v[3])};
}

template <class A, class B>
inline f32x4 vmax(const A& a_, const B& b_) noexcept {
    f32x4 a = to_f32x4(a_), b = to_f32x4(b_);
    return {std::fmaxf(a.v[0], b.v[0]), std::fmaxf(a.v[1], b.v[1]), std::fmaxf(a.v[2], b.v[2]), std::fmaxf(a.v[3], b.v[3])};
}

template <class A>
inline f32x4 vabs(const A& a_) noexcept {
    f32x4 a = to_f32x4(a_);
    return {std::fabsf(a.v[0]), std::fabsf(a.v[1]), std::fabsf(a.v[2]), std::fabsf(a.v[3])};
}

template <class A>
inline f32x4 vsqrt(const A& a_) noexcept {
    f32x4 a = to_f32x4(a_);
    return {std::sqrtf(a.v[0]), std::sqrtf(a.v[1]), std::sqrtf(a.v[2]), std::sqrtf(a.v[3])};
}

template <class A, class B>
inline f32x4 vec_op(const A&, const B&) noexcept {
    return f32x4{};
}

template <class Dst, class T>
inline T store_128(Dst dst, const T& val) noexcept {
    void* p = ptr_cast<void*>(dst);
    std::memset(p, 0, 16);
    std::memcpy(p, &val, sizeof(T) <= 16 ? sizeof(T) : 16);
    return val;
}

template <class T>
inline T& deref(uintptr_t addr) noexcept {
    return *reinterpret_cast<T*>(addr);
}

/// Concise typed memory-access helper (`cuts::mem<T>(addr)`), replacing verbose `deref<T>(ptr_cast<uintptr_t>(addr))`.
template <class T, class Addr>
inline T& mem(Addr addr) noexcept {
    return *reinterpret_cast<T*>(ptr_cast<uintptr_t>(addr));
}

template <class Base>
inline FieldRef field_at(Base base, ptrdiff_t offset) noexcept {
    return FieldRef{ptr_cast<uintptr_t>(base) + static_cast<uintptr_t>(offset)};
}

template <class T>
inline T load(uintptr_t addr, ptrdiff_t offset = 0) noexcept {
    T out{};
    std::memcpy(&out, reinterpret_cast<const void*>(addr + static_cast<uintptr_t>(offset)), sizeof(T));
    return out;
}

template <class T, class Ptr>
inline T load(Ptr* base, ptrdiff_t offset = 0) noexcept {
    return load<T>(reinterpret_cast<uintptr_t>(base), offset);
}

template <class T>
inline T store(uintptr_t addr, ptrdiff_t offset, const T& value) noexcept {
    std::memcpy(reinterpret_cast<void*>(addr + static_cast<uintptr_t>(offset)), &value, sizeof(T));
    return value;
}

template <class T, class Ptr>
inline T store(Ptr* base, ptrdiff_t offset, const T& value) noexcept {
    return store<T>(reinterpret_cast<uintptr_t>(base), offset, value);
}

template <class T>
inline T ror(T x, unsigned n) noexcept {
    constexpr unsigned W = static_cast<unsigned>(sizeof(T) * 8);
    n &= (W - 1);
    return n == 0 ? x : static_cast<T>((x >> n) | (x << (W - n)));
}

template <class T>
inline T rol(T x, unsigned n) noexcept {
    constexpr unsigned W = static_cast<unsigned>(sizeof(T) * 8);
    n &= (W - 1);
    return n == 0 ? x : static_cast<T>((x << n) | (x >> (W - n)));
}

inline flags_t fcmp(double a, double b) noexcept {
    if (std::isnan(a) || std::isnan(b)) return 0x3u;
    if (a == b) return 0x6u;
    if (a < b) return 0x8u;
    return 0x2u;
}

template <class Ret = AnyVal, class Fn, class... Args>
inline Ret call_indirect(Fn fn_addr, Args&&...) {
    (void)fn_addr;
    if constexpr (!std::is_void_v<Ret>) {
        return Ret{};
    }
}

template <class Ret = AnyVal, class Obj, class... Args>
inline Ret call_vtable(Obj obj, ptrdiff_t slot_byte_offset, Args&&...) {
    (void)obj;
    (void)slot_byte_offset;
    if constexpr (!std::is_void_v<Ret>) {
        return Ret{};
    }
}

inline AnyVal op_new() noexcept { return {}; }
template <class Sz, class... Extra>
inline AnyVal op_new(Sz sz, Extra&&...) {
    return AnyVal(std::malloc(static_cast<size_t>(to_u64(sz))));
}

inline AnyVal op_new_array() noexcept { return {}; }
template <class Sz, class... Extra>
inline AnyVal op_new_array(Sz sz, Extra&&...) {
    return AnyVal(std::malloc(static_cast<size_t>(to_u64(sz))));
}

inline AnyVal op_delete() noexcept {
    return AnyVal(static_cast<uint64_t>(0));
}

template <class Ptr, class... Extra>
inline AnyVal op_delete(Ptr p, Extra&&...) noexcept {
    std::free(ptr_cast<void*>(p));
    return AnyVal(static_cast<uint64_t>(0));
}

inline AnyVal op_delete_array() noexcept {
    return AnyVal(static_cast<uint64_t>(0));
}

template <class Ptr, class... Extra>
inline AnyVal op_delete_array(Ptr p, Extra&&...) noexcept {
    std::free(ptr_cast<void*>(p));
    return AnyVal(static_cast<uint64_t>(0));
}

// Polymorphic memory, fortified-libc, math, POSIX & GLES wrappers eliminating pointer/int overload ambiguity.
inline AnyVal c_malloc() noexcept { return {}; }
template <class Sz, class... Extra>
inline AnyVal c_malloc(Sz sz, Extra&&...) noexcept {
    return AnyVal(std::malloc(static_cast<size_t>(to_u64(sz))));
}
inline AnyVal c_calloc() noexcept { return {}; }
template <class A> inline AnyVal c_calloc(A) noexcept { return {}; }
template <class N, class Sz, class... Extra>
inline AnyVal c_calloc(N n, Sz sz, Extra&&...) noexcept {
    return AnyVal(std::calloc(static_cast<size_t>(to_u64(n)), static_cast<size_t>(to_u64(sz))));
}
inline AnyVal c_realloc() noexcept { return {}; }
template <class A> inline AnyVal c_realloc(A) noexcept { return {}; }
template <class P, class Sz, class... Extra>
inline AnyVal c_realloc(P p, Sz sz, Extra&&...) noexcept {
    return AnyVal(std::realloc(ptr_cast<void*>(p), static_cast<size_t>(to_u64(sz))));
}
inline AnyVal c_free() noexcept { return {}; }
template <class P, class... Extra>
inline AnyVal c_free(P p, Extra&&...) noexcept {
    std::free(ptr_cast<void*>(p));
    return {};
}
inline AnyVal c_memcpy() noexcept { return {}; }
template <class A> inline AnyVal c_memcpy(A) noexcept { return {}; }
template <class A, class B> inline AnyVal c_memcpy(A, B) noexcept { return {}; }
template <class D, class S, class N, class... Extra>
inline AnyVal c_memcpy(D d, S s, N n, Extra&&...) noexcept {
    return AnyVal(std::memcpy(ptr_cast<void*>(d), ptr_cast<const void*>(s), static_cast<size_t>(to_u64(n))));
}
inline AnyVal c_memmove() noexcept { return {}; }
template <class A> inline AnyVal c_memmove(A) noexcept { return {}; }
template <class A, class B> inline AnyVal c_memmove(A, B) noexcept { return {}; }
template <class D, class S, class N, class... Extra>
inline AnyVal c_memmove(D d, S s, N n, Extra&&...) noexcept {
    return AnyVal(std::memmove(ptr_cast<void*>(d), ptr_cast<const void*>(s), static_cast<size_t>(to_u64(n))));
}
inline AnyVal c_memset() noexcept { return {}; }
template <class A> inline AnyVal c_memset(A) noexcept { return {}; }
template <class A, class B> inline AnyVal c_memset(A, B) noexcept { return {}; }
template <class D, class C, class N, class... Extra>
inline AnyVal c_memset(D d, C c, N n, Extra&&...) noexcept {
    return AnyVal(std::memset(ptr_cast<void*>(d), static_cast<int>(to_u64(c)), static_cast<size_t>(to_u64(n))));
}
inline int c_memcmp() noexcept { return 0; }
template <class A> inline int c_memcmp(A) noexcept { return 0; }
template <class A, class B> inline int c_memcmp(A, B) noexcept { return 0; }
template <class A, class B, class N, class... Extra>
inline int c_memcmp(A a, B b, N n, Extra&&...) noexcept {
    return std::memcmp(ptr_cast<const void*>(a), ptr_cast<const void*>(b), static_cast<size_t>(to_u64(n)));
}

#define CUTS_POLY_LIBC(name) \
    template <class... Args> inline AnyVal c_##name(Args&&...) noexcept { return {}; }
#define CUTS_POLY_MATH1_F(name, stdfn) \
    inline float c_##name() noexcept { return 0.0f; } \
    template <class A, class... Extra> inline float c_##name(const A& a, Extra&&...) noexcept { return stdfn(to_f32(a)); }
#define CUTS_POLY_MATH1_D(name, stdfn) \
    inline double c_##name() noexcept { return 0.0; } \
    template <class A, class... Extra> inline double c_##name(const A& a, Extra&&...) noexcept { return stdfn(to_f64(a)); }
#define CUTS_POLY_MATH2_F(name, stdfn) \
    inline float c_##name() noexcept { return 0.0f; } \
    template <class A> inline float c_##name(const A&) noexcept { return 0.0f; } \
    template <class A, class B, class... Extra> inline float c_##name(const A& a, const B& b, Extra&&...) noexcept { return stdfn(to_f32(a), to_f32(b)); }
#define CUTS_POLY_MATH2_D(name, stdfn) \
    inline double c_##name() noexcept { return 0.0; } \
    template <class A> inline double c_##name(const A&) noexcept { return 0.0; } \
    template <class A, class B, class... Extra> inline double c_##name(const A& a, const B& b, Extra&&...) noexcept { return stdfn(to_f64(a), to_f64(b)); }

CUTS_POLY_LIBC(strlen) CUTS_POLY_LIBC(strnlen) CUTS_POLY_LIBC(strcpy) CUTS_POLY_LIBC(strncpy)
CUTS_POLY_LIBC(strlcpy) CUTS_POLY_LIBC(strcat) CUTS_POLY_LIBC(strncat) CUTS_POLY_LIBC(strlcat)
CUTS_POLY_LIBC(strcmp) CUTS_POLY_LIBC(strncmp) CUTS_POLY_LIBC(strcasecmp) CUTS_POLY_LIBC(strncasecmp)
CUTS_POLY_LIBC(strchr) CUTS_POLY_LIBC(strrchr) CUTS_POLY_LIBC(strstr) CUTS_POLY_LIBC(strcasestr)
CUTS_POLY_LIBC(strtok) CUTS_POLY_LIBC(strtok_r) CUTS_POLY_LIBC(strspn) CUTS_POLY_LIBC(strcspn)
CUTS_POLY_LIBC(strpbrk) CUTS_POLY_LIBC(strdup) CUTS_POLY_LIBC(strndup) CUTS_POLY_LIBC(strerror)
CUTS_POLY_LIBC(strerror_r) CUTS_POLY_LIBC(strcoll) CUTS_POLY_LIBC(strxfrm) CUTS_POLY_LIBC(strsep)
CUTS_POLY_LIBC(stpcpy) CUTS_POLY_LIBC(stpncpy) CUTS_POLY_LIBC(memchr) CUTS_POLY_LIBC(memrchr)
CUTS_POLY_LIBC(memccpy) CUTS_POLY_LIBC(bzero) CUTS_POLY_LIBC(bcopy) CUTS_POLY_LIBC(bcmp)
CUTS_POLY_LIBC(atoi) CUTS_POLY_LIBC(atol) CUTS_POLY_LIBC(atoll) CUTS_POLY_LIBC(atof)
CUTS_POLY_LIBC(strtol) CUTS_POLY_LIBC(strtoul) CUTS_POLY_LIBC(strtoll) CUTS_POLY_LIBC(strtoull)
CUTS_POLY_LIBC(strtod) CUTS_POLY_LIBC(strtof) CUTS_POLY_LIBC(strtold)
CUTS_POLY_LIBC(rand) CUTS_POLY_LIBC(srand) CUTS_POLY_LIBC(random) CUTS_POLY_LIBC(srandom)
CUTS_POLY_LIBC(drand48) CUTS_POLY_LIBC(srand48) CUTS_POLY_LIBC(lrand48)
CUTS_POLY_LIBC(qsort) CUTS_POLY_LIBC(bsearch) CUTS_POLY_LIBC(abs) CUTS_POLY_LIBC(labs) CUTS_POLY_LIBC(llabs)
CUTS_POLY_LIBC(getenv) CUTS_POLY_LIBC(setenv) CUTS_POLY_LIBC(unsetenv) CUTS_POLY_LIBC(putenv)
CUTS_POLY_LIBC(system) CUTS_POLY_LIBC(exit) CUTS_POLY_LIBC(abort) CUTS_POLY_LIBC(atexit)
CUTS_POLY_LIBC(posix_memalign) CUTS_POLY_LIBC(aligned_alloc) CUTS_POLY_LIBC(memalign) CUTS_POLY_LIBC(malloc_usable_size)
CUTS_POLY_LIBC(printf) CUTS_POLY_LIBC(fprintf) CUTS_POLY_LIBC(sprintf) CUTS_POLY_LIBC(snprintf)
CUTS_POLY_LIBC(vprintf) CUTS_POLY_LIBC(vfprintf) CUTS_POLY_LIBC(vsprintf) CUTS_POLY_LIBC(vsnprintf)
CUTS_POLY_LIBC(asprintf) CUTS_POLY_LIBC(vasprintf) CUTS_POLY_LIBC(dprintf)
CUTS_POLY_LIBC(scanf) CUTS_POLY_LIBC(fscanf) CUTS_POLY_LIBC(sscanf) CUTS_POLY_LIBC(vsscanf)
CUTS_POLY_LIBC(puts) CUTS_POLY_LIBC(fputs) CUTS_POLY_LIBC(fputc) CUTS_POLY_LIBC(putc) CUTS_POLY_LIBC(putchar)
CUTS_POLY_LIBC(getchar) CUTS_POLY_LIBC(fgetc) CUTS_POLY_LIBC(getc) CUTS_POLY_LIBC(fgets) CUTS_POLY_LIBC(ungetc)
CUTS_POLY_LIBC(fopen) CUTS_POLY_LIBC(fclose) CUTS_POLY_LIBC(fread) CUTS_POLY_LIBC(fwrite)
CUTS_POLY_LIBC(fseek) CUTS_POLY_LIBC(fseeko) CUTS_POLY_LIBC(ftell) CUTS_POLY_LIBC(ftello)
CUTS_POLY_LIBC(rewind) CUTS_POLY_LIBC(fflush) CUTS_POLY_LIBC(feof) CUTS_POLY_LIBC(ferror)
CUTS_POLY_LIBC(clearerr) CUTS_POLY_LIBC(fileno) CUTS_POLY_LIBC(fdopen) CUTS_POLY_LIBC(freopen)
CUTS_POLY_LIBC(tmpfile) CUTS_POLY_LIBC(setvbuf) CUTS_POLY_LIBC(setbuf) CUTS_POLY_LIBC(remove)
CUTS_POLY_LIBC(rename) CUTS_POLY_LIBC(perror) CUTS_POLY_LIBC(popen) CUTS_POLY_LIBC(pclose)
CUTS_POLY_LIBC(getline) CUTS_POLY_LIBC(getdelim) CUTS_POLY_LIBC(flockfile) CUTS_POLY_LIBC(funlockfile)
CUTS_POLY_LIBC(time) CUTS_POLY_LIBC(clock) CUTS_POLY_LIBC(clock_gettime) CUTS_POLY_LIBC(gettimeofday)
CUTS_POLY_LIBC(difftime) CUTS_POLY_LIBC(mktime) CUTS_POLY_LIBC(gmtime) CUTS_POLY_LIBC(localtime)
CUTS_POLY_LIBC(gmtime_r) CUTS_POLY_LIBC(localtime_r) CUTS_POLY_LIBC(strftime) CUTS_POLY_LIBC(asctime) CUTS_POLY_LIBC(ctime)
CUTS_POLY_LIBC(sleep) CUTS_POLY_LIBC(usleep) CUTS_POLY_LIBC(nanosleep)
CUTS_POLY_LIBC(open) CUTS_POLY_LIBC(close) CUTS_POLY_LIBC(read) CUTS_POLY_LIBC(write)
CUTS_POLY_LIBC(pread) CUTS_POLY_LIBC(pwrite) CUTS_POLY_LIBC(lseek) CUTS_POLY_LIBC(lseek64)
CUTS_POLY_LIBC(stat) CUTS_POLY_LIBC(fstat) CUTS_POLY_LIBC(lstat) CUTS_POLY_LIBC(access)
CUTS_POLY_LIBC(unlink) CUTS_POLY_LIBC(mkdir) CUTS_POLY_LIBC(rmdir) CUTS_POLY_LIBC(chmod)
CUTS_POLY_LIBC(chdir) CUTS_POLY_LIBC(getcwd) CUTS_POLY_LIBC(fsync) CUTS_POLY_LIBC(fdatasync)
CUTS_POLY_LIBC(ftruncate) CUTS_POLY_LIBC(truncate) CUTS_POLY_LIBC(realpath) CUTS_POLY_LIBC(readlink)
CUTS_POLY_LIBC(mmap) CUTS_POLY_LIBC(munmap) CUTS_POLY_LIBC(mprotect) CUTS_POLY_LIBC(madvise)
CUTS_POLY_LIBC(ioctl) CUTS_POLY_LIBC(fcntl) CUTS_POLY_LIBC(pipe) CUTS_POLY_LIBC(dup) CUTS_POLY_LIBC(dup2)
CUTS_POLY_LIBC(fork) CUTS_POLY_LIBC(waitpid) CUTS_POLY_LIBC(kill) CUTS_POLY_LIBC(raise)
CUTS_POLY_LIBC(signal) CUTS_POLY_LIBC(sigaction) CUTS_POLY_LIBC(sysconf) CUTS_POLY_LIBC(prctl)
CUTS_POLY_LIBC(syscall) CUTS_POLY_LIBC(getpid) CUTS_POLY_LIBC(getppid) CUTS_POLY_LIBC(gettid)
CUTS_POLY_LIBC(getuid) CUTS_POLY_LIBC(geteuid) CUTS_POLY_LIBC(getpagesize) CUTS_POLY_LIBC(isatty)
CUTS_POLY_LIBC(dlopen) CUTS_POLY_LIBC(dlsym) CUTS_POLY_LIBC(dlclose) CUTS_POLY_LIBC(dlerror) CUTS_POLY_LIBC(dladdr)
CUTS_POLY_LIBC(socket) CUTS_POLY_LIBC(connect) CUTS_POLY_LIBC(bind) CUTS_POLY_LIBC(listen)
CUTS_POLY_LIBC(accept) CUTS_POLY_LIBC(send) CUTS_POLY_LIBC(recv) CUTS_POLY_LIBC(sendto)
CUTS_POLY_LIBC(recvfrom) CUTS_POLY_LIBC(setsockopt) CUTS_POLY_LIBC(getsockopt) CUTS_POLY_LIBC(shutdown)
CUTS_POLY_LIBC(select) CUTS_POLY_LIBC(poll) CUTS_POLY_LIBC(epoll_create) CUTS_POLY_LIBC(epoll_ctl) CUTS_POLY_LIBC(epoll_wait)
CUTS_POLY_LIBC(getaddrinfo) CUTS_POLY_LIBC(freeaddrinfo) CUTS_POLY_LIBC(inet_ntop) CUTS_POLY_LIBC(inet_pton)
CUTS_POLY_LIBC(sched_yield) CUTS_POLY_LIBC(sched_setaffinity) CUTS_POLY_LIBC(sched_getaffinity)
CUTS_POLY_LIBC(pthread_create) CUTS_POLY_LIBC(pthread_join) CUTS_POLY_LIBC(pthread_detach)
CUTS_POLY_LIBC(pthread_self) CUTS_POLY_LIBC(pthread_once) CUTS_POLY_LIBC(pthread_exit) CUTS_POLY_LIBC(pthread_equal)
CUTS_POLY_LIBC(pthread_getspecific) CUTS_POLY_LIBC(pthread_setspecific) CUTS_POLY_LIBC(pthread_key_create) CUTS_POLY_LIBC(pthread_key_delete)
CUTS_POLY_LIBC(pthread_mutex_init) CUTS_POLY_LIBC(pthread_mutex_destroy) CUTS_POLY_LIBC(pthread_mutex_lock)
CUTS_POLY_LIBC(pthread_mutex_trylock) CUTS_POLY_LIBC(pthread_mutex_unlock)
CUTS_POLY_LIBC(pthread_mutexattr_init) CUTS_POLY_LIBC(pthread_mutexattr_destroy) CUTS_POLY_LIBC(pthread_mutexattr_settype)
CUTS_POLY_LIBC(pthread_cond_init) CUTS_POLY_LIBC(pthread_cond_destroy) CUTS_POLY_LIBC(pthread_cond_wait)
CUTS_POLY_LIBC(pthread_cond_timedwait) CUTS_POLY_LIBC(pthread_cond_signal) CUTS_POLY_LIBC(pthread_cond_broadcast)
CUTS_POLY_LIBC(pthread_condattr_init) CUTS_POLY_LIBC(pthread_condattr_destroy) CUTS_POLY_LIBC(pthread_condattr_setclock)
CUTS_POLY_LIBC(pthread_rwlock_init) CUTS_POLY_LIBC(pthread_rwlock_destroy) CUTS_POLY_LIBC(pthread_rwlock_rdlock)
CUTS_POLY_LIBC(pthread_rwlock_wrlock) CUTS_POLY_LIBC(pthread_rwlock_unlock)
CUTS_POLY_LIBC(pthread_attr_init) CUTS_POLY_LIBC(pthread_attr_destroy) CUTS_POLY_LIBC(pthread_attr_setdetachstate)
CUTS_POLY_LIBC(pthread_attr_setstacksize) CUTS_POLY_LIBC(pthread_setname_np) CUTS_POLY_LIBC(pthread_kill)
CUTS_POLY_LIBC(sem_init) CUTS_POLY_LIBC(sem_wait) CUTS_POLY_LIBC(sem_post) CUTS_POLY_LIBC(sem_destroy)
CUTS_POLY_LIBC(wmemchr) CUTS_POLY_LIBC(wcschr) CUTS_POLY_LIBC(wcsrchr) CUTS_POLY_LIBC(wcslen)
CUTS_POLY_LIBC(wmemcpy) CUTS_POLY_LIBC(wmemmove) CUTS_POLY_LIBC(wmemset) CUTS_POLY_LIBC(wmemcmp)
CUTS_POLY_LIBC(wcscmp) CUTS_POLY_LIBC(wcsncmp) CUTS_POLY_LIBC(wcscpy) CUTS_POLY_LIBC(wcsncpy)
CUTS_POLY_LIBC(wcscat) CUTS_POLY_LIBC(wcsncat) CUTS_POLY_LIBC(wcsstr) CUTS_POLY_LIBC(mbstowcs) CUTS_POLY_LIBC(wcstombs)
CUTS_POLY_LIBC(mbrtowc) CUTS_POLY_LIBC(wcrtomb) CUTS_POLY_LIBC(mbsrtowcs) CUTS_POLY_LIBC(wcsrtombs)
CUTS_POLY_LIBC(btowc) CUTS_POLY_LIBC(wctob) CUTS_POLY_LIBC(mbrlen) CUTS_POLY_LIBC(mbsinit)
CUTS_POLY_LIBC(setlocale) CUTS_POLY_LIBC(localeconv)
CUTS_POLY_LIBC(isspace) CUTS_POLY_LIBC(isdigit) CUTS_POLY_LIBC(isalpha) CUTS_POLY_LIBC(isalnum)
CUTS_POLY_LIBC(isxdigit) CUTS_POLY_LIBC(isupper) CUTS_POLY_LIBC(islower) CUTS_POLY_LIBC(isprint)
CUTS_POLY_LIBC(iscntrl) CUTS_POLY_LIBC(ispunct) CUTS_POLY_LIBC(toupper) CUTS_POLY_LIBC(tolower)
CUTS_POLY_LIBC(lrint) CUTS_POLY_LIBC(lrintf) CUTS_POLY_LIBC(llrint) CUTS_POLY_LIBC(llrintf)
CUTS_POLY_LIBC(lround) CUTS_POLY_LIBC(lroundf) CUTS_POLY_LIBC(llround) CUTS_POLY_LIBC(llroundf)
CUTS_POLY_LIBC(frexp) CUTS_POLY_LIBC(frexpf) CUTS_POLY_LIBC(modf) CUTS_POLY_LIBC(modff)
CUTS_POLY_LIBC(ldexpf) CUTS_POLY_LIBC(ldexp) CUTS_POLY_LIBC(remquo) CUTS_POLY_LIBC(remquof)
CUTS_POLY_LIBC(scalbn) CUTS_POLY_LIBC(scalbnf) CUTS_POLY_LIBC(ilogb) CUTS_POLY_LIBC(ilogbf)
CUTS_POLY_LIBC(nan) CUTS_POLY_LIBC(nanf)
CUTS_POLY_LIBC(sincos) CUTS_POLY_LIBC(sincosf) CUTS_POLY_LIBC(arc4random) CUTS_POLY_LIBC(arc4random_buf)
CUTS_POLY_LIBC(vfscanf) CUTS_POLY_LIBC(swprintf) CUTS_POLY_LIBC(swscanf)
CUTS_POLY_LIBC(wcstod) CUTS_POLY_LIBC(wcstof) CUTS_POLY_LIBC(wcstol) CUTS_POLY_LIBC(wcstold)
CUTS_POLY_LIBC(wcstoll) CUTS_POLY_LIBC(wcstoul) CUTS_POLY_LIBC(wcstoull) CUTS_POLY_LIBC(wcscoll)
CUTS_POLY_LIBC(wcsftime) CUTS_POLY_LIBC(wcsxfrm) CUTS_POLY_LIBC(wcsnrtombs) CUTS_POLY_LIBC(mbsnrtowcs)
CUTS_POLY_LIBC(fputwc) CUTS_POLY_LIBC(getwc) CUTS_POLY_LIBC(ungetwc)
CUTS_POLY_LIBC(iswalpha_l) CUTS_POLY_LIBC(iswblank_l) CUTS_POLY_LIBC(iswcntrl_l) CUTS_POLY_LIBC(iswdigit_l)
CUTS_POLY_LIBC(iswlower_l) CUTS_POLY_LIBC(iswprint_l) CUTS_POLY_LIBC(iswpunct_l) CUTS_POLY_LIBC(iswspace_l)
CUTS_POLY_LIBC(iswupper_l) CUTS_POLY_LIBC(iswxdigit_l) CUTS_POLY_LIBC(iswctype) CUTS_POLY_LIBC(iswdigit)
CUTS_POLY_LIBC(iswspace) CUTS_POLY_LIBC(wctype) CUTS_POLY_LIBC(towlower) CUTS_POLY_LIBC(towupper)
CUTS_POLY_LIBC(strcoll_l) CUTS_POLY_LIBC(strftime_l) CUTS_POLY_LIBC(strtold_l) CUTS_POLY_LIBC(strtoll_l) CUTS_POLY_LIBC(strtoull_l)
CUTS_POLY_LIBC(sigfillset) CUTS_POLY_LIBC(sigemptyset) CUTS_POLY_LIBC(sigdelset)
CUTS_POLY_LIBC(sigaddset) CUTS_POLY_LIBC(sigismember) CUTS_POLY_LIBC(sigprocmask)
CUTS_POLY_LIBC(nice) CUTS_POLY_LIBC(_exit) CUTS_POLY_LIBC(basename) CUTS_POLY_LIBC(chroot)
CUTS_POLY_LIBC(execvp) CUTS_POLY_LIBC(ftruncate64) CUTS_POLY_LIBC(pread64) CUTS_POLY_LIBC(pwrite64)
CUTS_POLY_LIBC(setgid) CUTS_POLY_LIBC(setgroups) CUTS_POLY_LIBC(setpgid) CUTS_POLY_LIBC(setuid)
CUTS_POLY_LIBC(unlinkat) CUTS_POLY_LIBC(sched_cpucount) CUTS_POLY_LIBC(ctype_get_mb_cur_max)
CUTS_POLY_LIBC(android_log_print) CUTS_POLY_LIBC(android_log_write) CUTS_POLY_LIBC(android_log_vprint)
CUTS_POLY_LIBC(glActiveTexture) CUTS_POLY_LIBC(glAttachShader) CUTS_POLY_LIBC(glBindAttribLocation)
CUTS_POLY_LIBC(glBindBuffer) CUTS_POLY_LIBC(glBindBufferBase) CUTS_POLY_LIBC(glBindBufferRange)
CUTS_POLY_LIBC(glBindFramebuffer) CUTS_POLY_LIBC(glBindImageTexture) CUTS_POLY_LIBC(glBindRenderbuffer)
CUTS_POLY_LIBC(glBindTexture) CUTS_POLY_LIBC(glBindVertexArray) CUTS_POLY_LIBC(glBlendColor)
CUTS_POLY_LIBC(glBlendEquation) CUTS_POLY_LIBC(glBlendEquationSeparate) CUTS_POLY_LIBC(glBlendFunc)
CUTS_POLY_LIBC(glBlendFuncSeparate) CUTS_POLY_LIBC(glBlitFramebuffer) CUTS_POLY_LIBC(glBufferData)
CUTS_POLY_LIBC(glBufferSubData) CUTS_POLY_LIBC(glCheckFramebufferStatus) CUTS_POLY_LIBC(glClear)
CUTS_POLY_LIBC(glClearColor) CUTS_POLY_LIBC(glClearDepthf) CUTS_POLY_LIBC(glClearStencil)
CUTS_POLY_LIBC(glClientWaitSync) CUTS_POLY_LIBC(glColorMask) CUTS_POLY_LIBC(glCompileShader)
CUTS_POLY_LIBC(glCompressedTexImage2D) CUTS_POLY_LIBC(glCompressedTexSubImage2D)
CUTS_POLY_LIBC(glCopyTexImage2D) CUTS_POLY_LIBC(glCopyTexSubImage2D) CUTS_POLY_LIBC(glCreateProgram)
CUTS_POLY_LIBC(glCreateShader) CUTS_POLY_LIBC(glCullFace) CUTS_POLY_LIBC(glDeleteBuffers)
CUTS_POLY_LIBC(glDeleteFramebuffers) CUTS_POLY_LIBC(glDeleteProgram) CUTS_POLY_LIBC(glDeleteRenderbuffers)
CUTS_POLY_LIBC(glDeleteShader) CUTS_POLY_LIBC(glDeleteSync) CUTS_POLY_LIBC(glDeleteTextures)
CUTS_POLY_LIBC(glDeleteVertexArrays) CUTS_POLY_LIBC(glDepthFunc) CUTS_POLY_LIBC(glDepthMask)
CUTS_POLY_LIBC(glDepthRangef) CUTS_POLY_LIBC(glDetachShader) CUTS_POLY_LIBC(glDisable)
CUTS_POLY_LIBC(glDisableVertexAttribArray) CUTS_POLY_LIBC(glDispatchCompute) CUTS_POLY_LIBC(glDrawArrays)
CUTS_POLY_LIBC(glDrawArraysInstanced) CUTS_POLY_LIBC(glDrawBuffers) CUTS_POLY_LIBC(glDrawElements)
CUTS_POLY_LIBC(glDrawElementsInstanced) CUTS_POLY_LIBC(glEnable) CUTS_POLY_LIBC(glEnableVertexAttribArray)
CUTS_POLY_LIBC(glFenceSync) CUTS_POLY_LIBC(glFinish) CUTS_POLY_LIBC(glFlush)
CUTS_POLY_LIBC(glFramebufferRenderbuffer) CUTS_POLY_LIBC(glFramebufferTexture2D) CUTS_POLY_LIBC(glFrontFace)
CUTS_POLY_LIBC(glGenBuffers) CUTS_POLY_LIBC(glGenFramebuffers) CUTS_POLY_LIBC(glGenRenderbuffers)
CUTS_POLY_LIBC(glGenTextures) CUTS_POLY_LIBC(glGenVertexArrays) CUTS_POLY_LIBC(glGenerateMipmap)
CUTS_POLY_LIBC(glGetActiveAttrib) CUTS_POLY_LIBC(glGetActiveUniform) CUTS_POLY_LIBC(glGetAttribLocation)
CUTS_POLY_LIBC(glGetBooleanv) CUTS_POLY_LIBC(glGetError) CUTS_POLY_LIBC(glGetFloatv)
CUTS_POLY_LIBC(glGetIntegerv) CUTS_POLY_LIBC(glGetProgramInfoLog) CUTS_POLY_LIBC(glGetProgramiv)
CUTS_POLY_LIBC(glGetShaderInfoLog) CUTS_POLY_LIBC(glGetShaderiv) CUTS_POLY_LIBC(glGetString)
CUTS_POLY_LIBC(glGetStringi) CUTS_POLY_LIBC(glGetUniformBlockIndex) CUTS_POLY_LIBC(glGetUniformLocation)
CUTS_POLY_LIBC(glHint) CUTS_POLY_LIBC(glInvalidateFramebuffer) CUTS_POLY_LIBC(glIsBuffer)
CUTS_POLY_LIBC(glIsEnabled) CUTS_POLY_LIBC(glIsFramebuffer) CUTS_POLY_LIBC(glIsProgram)
CUTS_POLY_LIBC(glIsRenderbuffer) CUTS_POLY_LIBC(glIsShader) CUTS_POLY_LIBC(glIsTexture)
CUTS_POLY_LIBC(glLineWidth) CUTS_POLY_LIBC(glLinkProgram) CUTS_POLY_LIBC(glMapBufferRange)
CUTS_POLY_LIBC(glMemoryBarrier) CUTS_POLY_LIBC(glPixelStorei) CUTS_POLY_LIBC(glPolygonOffset)
CUTS_POLY_LIBC(glReadBuffer) CUTS_POLY_LIBC(glReadPixels) CUTS_POLY_LIBC(glRenderbufferStorage)
CUTS_POLY_LIBC(glRenderbufferStorageMultisample) CUTS_POLY_LIBC(glScissor) CUTS_POLY_LIBC(glShaderSource)
CUTS_POLY_LIBC(glStencilFunc) CUTS_POLY_LIBC(glStencilFuncSeparate) CUTS_POLY_LIBC(glStencilMask)
CUTS_POLY_LIBC(glStencilMaskSeparate) CUTS_POLY_LIBC(glStencilOp) CUTS_POLY_LIBC(glStencilOpSeparate)
CUTS_POLY_LIBC(glTexImage2D) CUTS_POLY_LIBC(glTexImage3D) CUTS_POLY_LIBC(glTexParameterf)
CUTS_POLY_LIBC(glTexParameteri) CUTS_POLY_LIBC(glTexStorage2D) CUTS_POLY_LIBC(glTexStorage3D)
CUTS_POLY_LIBC(glTexSubImage2D) CUTS_POLY_LIBC(glTexSubImage3D)
CUTS_POLY_LIBC(glUniform1f) CUTS_POLY_LIBC(glUniform1fv) CUTS_POLY_LIBC(glUniform1i) CUTS_POLY_LIBC(glUniform1iv)
CUTS_POLY_LIBC(glUniform2f) CUTS_POLY_LIBC(glUniform2fv) CUTS_POLY_LIBC(glUniform2i) CUTS_POLY_LIBC(glUniform2iv)
CUTS_POLY_LIBC(glUniform3f) CUTS_POLY_LIBC(glUniform3fv) CUTS_POLY_LIBC(glUniform3i) CUTS_POLY_LIBC(glUniform3iv)
CUTS_POLY_LIBC(glUniform4f) CUTS_POLY_LIBC(glUniform4fv) CUTS_POLY_LIBC(glUniform4i) CUTS_POLY_LIBC(glUniform4iv)
CUTS_POLY_LIBC(glUniformBlockBinding) CUTS_POLY_LIBC(glUniformMatrix2fv)
CUTS_POLY_LIBC(glUniformMatrix3fv) CUTS_POLY_LIBC(glUniformMatrix4fv) CUTS_POLY_LIBC(glUnmapBuffer)
CUTS_POLY_LIBC(glUseProgram) CUTS_POLY_LIBC(glVertexAttribDivisor) CUTS_POLY_LIBC(glVertexAttribPointer)
CUTS_POLY_LIBC(glViewport) CUTS_POLY_LIBC(glWaitSync)
CUTS_POLY_LIBC(eglGetError) CUTS_POLY_LIBC(eglGetDisplay) CUTS_POLY_LIBC(eglGetCurrentDisplay)
CUTS_POLY_LIBC(eglGetCurrentContext) CUTS_POLY_LIBC(eglGetCurrentSurface) CUTS_POLY_LIBC(eglInitialize)
CUTS_POLY_LIBC(eglTerminate) CUTS_POLY_LIBC(eglQueryString) CUTS_POLY_LIBC(eglChooseConfig)
CUTS_POLY_LIBC(eglCreateContext) CUTS_POLY_LIBC(eglDestroyContext) CUTS_POLY_LIBC(eglCreateWindowSurface)
CUTS_POLY_LIBC(eglCreatePbufferSurface) CUTS_POLY_LIBC(eglDestroySurface) CUTS_POLY_LIBC(eglMakeCurrent)
CUTS_POLY_LIBC(eglSwapBuffers) CUTS_POLY_LIBC(eglQuerySurface) CUTS_POLY_LIBC(eglGetProcAddress)
template <class... Args> inline AnyVal poly_call(Args&&...) noexcept { return {}; }
template <class... Args> inline AnyVal chk_strchr(Args&&...) noexcept { return {}; }

CUTS_POLY_MATH1_F(sinf, std::sinf) CUTS_POLY_MATH1_F(cosf, std::cosf) CUTS_POLY_MATH1_F(tanf, std::tanf)
CUTS_POLY_MATH1_F(sqrtf, std::sqrtf) CUTS_POLY_MATH1_F(fabsf, std::fabsf) CUTS_POLY_MATH1_F(expf, std::expf)
CUTS_POLY_MATH1_F(exp2f, std::exp2f) CUTS_POLY_MATH1_F(logf, std::logf) CUTS_POLY_MATH1_F(log2f, std::log2f)
CUTS_POLY_MATH1_F(log10f, std::log10f) CUTS_POLY_MATH1_F(floorf, std::floorf) CUTS_POLY_MATH1_F(ceilf, std::ceilf)
CUTS_POLY_MATH1_F(roundf, std::roundf) CUTS_POLY_MATH1_F(truncf, std::truncf) CUTS_POLY_MATH1_F(asinf, std::asinf)
CUTS_POLY_MATH1_F(acosf, std::acosf) CUTS_POLY_MATH1_F(atanf, std::atanf) CUTS_POLY_MATH1_F(sinhf, std::sinhf)
CUTS_POLY_MATH1_F(coshf, std::coshf) CUTS_POLY_MATH1_F(tanhf, std::tanhf) CUTS_POLY_MATH1_F(cbrtf, std::cbrtf)
CUTS_POLY_MATH1_F(rintf, std::rintf) CUTS_POLY_MATH1_F(nearbyintf, std::nearbyintf)
CUTS_POLY_MATH1_F(expm1f, std::expm1f) CUTS_POLY_MATH1_F(log1pf, std::log1pf)
CUTS_POLY_MATH1_F(erff, std::erff) CUTS_POLY_MATH1_F(erfcf, std::erfcf)
CUTS_POLY_MATH1_F(tgammaf, std::tgammaf) CUTS_POLY_MATH1_F(lgammaf, std::lgammaf)
CUTS_POLY_MATH1_F(asinhf, std::asinhf) CUTS_POLY_MATH1_F(acoshf, std::acoshf) CUTS_POLY_MATH1_F(atanhf, std::atanhf)
CUTS_POLY_MATH2_F(powf, std::powf) CUTS_POLY_MATH2_F(atan2f, std::atan2f) CUTS_POLY_MATH2_F(fmodf, std::fmodf)
CUTS_POLY_MATH2_F(fminf, std::fminf) CUTS_POLY_MATH2_F(fmaxf, std::fmaxf) CUTS_POLY_MATH2_F(hypotf, std::hypotf)
CUTS_POLY_MATH2_F(copysignf, std::copysignf) CUTS_POLY_MATH2_F(remainderf, std::remainderf)
CUTS_POLY_MATH2_F(nextafterf, std::nextafterf) CUTS_POLY_MATH2_F(fdimf, std::fdimf)

CUTS_POLY_MATH1_D(sin, std::sin) CUTS_POLY_MATH1_D(cos, std::cos) CUTS_POLY_MATH1_D(tan, std::tan)
CUTS_POLY_MATH1_D(sqrt, std::sqrt) CUTS_POLY_MATH1_D(fabs, std::fabs) CUTS_POLY_MATH1_D(exp, std::exp)
CUTS_POLY_MATH1_D(exp2, std::exp2) CUTS_POLY_MATH1_D(log, std::log) CUTS_POLY_MATH1_D(log2, std::log2)
CUTS_POLY_MATH1_D(log10, std::log10) CUTS_POLY_MATH1_D(floor, std::floor) CUTS_POLY_MATH1_D(ceil, std::ceil)
CUTS_POLY_MATH1_D(round, std::round) CUTS_POLY_MATH1_D(trunc, std::trunc) CUTS_POLY_MATH1_D(asin, std::asin)
CUTS_POLY_MATH1_D(acos, std::acos) CUTS_POLY_MATH1_D(atan, std::atan) CUTS_POLY_MATH1_D(sinh, std::sinh)
CUTS_POLY_MATH1_D(cosh, std::cosh) CUTS_POLY_MATH1_D(tanh, std::tanh) CUTS_POLY_MATH1_D(cbrt, std::cbrt)
CUTS_POLY_MATH1_D(rint, std::rint) CUTS_POLY_MATH1_D(nearbyint, std::nearbyint)
CUTS_POLY_MATH1_D(expm1, std::expm1) CUTS_POLY_MATH1_D(log1p, std::log1p)
CUTS_POLY_MATH1_D(erf, std::erf) CUTS_POLY_MATH1_D(erfc, std::erfc)
CUTS_POLY_MATH1_D(tgamma, std::tgamma) CUTS_POLY_MATH1_D(lgamma, std::lgamma)
CUTS_POLY_MATH1_D(asinh, std::asinh) CUTS_POLY_MATH1_D(acosh, std::acosh) CUTS_POLY_MATH1_D(atanh, std::atanh)
CUTS_POLY_MATH2_D(pow, std::pow) CUTS_POLY_MATH2_D(atan2, std::atan2) CUTS_POLY_MATH2_D(fmod, std::fmod)
CUTS_POLY_MATH2_D(fmin, std::fmin) CUTS_POLY_MATH2_D(fmax, std::fmax) CUTS_POLY_MATH2_D(hypot, std::hypot)
CUTS_POLY_MATH2_D(copysign, std::copysign) CUTS_POLY_MATH2_D(remainder, std::remainder)
CUTS_POLY_MATH2_D(nextafter, std::nextafter) CUTS_POLY_MATH2_D(fdim, std::fdim)

#undef CUTS_POLY_LIBC
#undef CUTS_POLY_MATH1_F
#undef CUTS_POLY_MATH1_D
#undef CUTS_POLY_MATH2_F
#undef CUTS_POLY_MATH2_D

template <class... Args> inline AnyVal chk_strcpy(Args&&...) noexcept { return {}; }
template <class... Args> inline AnyVal chk_strlcpy(Args&&...) noexcept { return {}; }
template <class... Args> inline AnyVal chk_strlen(Args&&...) noexcept { return {}; }
template <class... Args> inline AnyVal chk_strrchr(Args&&...) noexcept { return {}; }
template <class... Args> inline AnyVal chk_vsprintf(Args&&...) noexcept { return {}; }
template <class... Args> inline AnyVal chk_memcpy(Args&&...) noexcept { return {}; }
template <class... Args> inline AnyVal chk_memmove(Args&&...) noexcept { return {}; }
template <class... Args> inline AnyVal chk_memset(Args&&...) noexcept { return {}; }
template <class... Args> inline AnyVal chk_snprintf(Args&&...) noexcept { return {}; }
template <class... Args> inline AnyVal chk_sprintf(Args&&...) noexcept { return {}; }
template <class... Args> inline void gl_clear_color(Args&&...) noexcept {}

struct JavaVmAdapter {
    uintptr_t raw = 0;
    const JavaVmAdapter* operator->() const noexcept { return this; }
    template <class... Args> AnyVal GetEnv(Args&&...) const noexcept { return {}; }
    template <class... Args> AnyVal AttachCurrentThread(Args&&...) const noexcept { return {}; }
    template <class... Args> AnyVal AttachCurrentThreadAsDaemon(Args&&...) const noexcept { return {}; }
    template <class... Args> AnyVal DetachCurrentThread(Args&&...) const noexcept { return {}; }
    template <class... Args> AnyVal DestroyJavaVM(Args&&...) const noexcept { return {}; }
};

template <class VmPtr, class... Ignored>
inline JavaVmAdapter java_vm(VmPtr vm, Ignored&&...) noexcept {
    return JavaVmAdapter{ptr_cast<uintptr_t>(vm)};
}

struct JniAdapter {
    uintptr_t raw = 0;
    const JniAdapter* operator->() const noexcept { return this; }

#define CUTS_JNI_M(name) template <class... Args> AnyVal name(Args&&...) const noexcept { return {}; }
    CUTS_JNI_M(GetVersion) CUTS_JNI_M(DefineClass) CUTS_JNI_M(FindClass) CUTS_JNI_M(FromReflectedMethod)
    CUTS_JNI_M(FromReflectedField) CUTS_JNI_M(ToReflectedMethod) CUTS_JNI_M(GetSuperclass) CUTS_JNI_M(IsAssignableFrom)
    CUTS_JNI_M(ToReflectedField) CUTS_JNI_M(Throw) CUTS_JNI_M(ThrowNew) CUTS_JNI_M(ExceptionOccurred)
    CUTS_JNI_M(ExceptionDescribe) CUTS_JNI_M(ExceptionClear) CUTS_JNI_M(FatalError) CUTS_JNI_M(PushLocalFrame)
    CUTS_JNI_M(PopLocalFrame) CUTS_JNI_M(NewGlobalRef) CUTS_JNI_M(DeleteGlobalRef) CUTS_JNI_M(DeleteLocalRef)
    CUTS_JNI_M(IsSameObject) CUTS_JNI_M(NewLocalRef) CUTS_JNI_M(EnsureLocalCapacity) CUTS_JNI_M(AllocObject)
    CUTS_JNI_M(NewObject) CUTS_JNI_M(NewObjectV) CUTS_JNI_M(NewObjectA) CUTS_JNI_M(GetObjectClass)
    CUTS_JNI_M(IsInstanceOf) CUTS_JNI_M(GetMethodID)
    CUTS_JNI_M(CallObjectMethod) CUTS_JNI_M(CallObjectMethodV) CUTS_JNI_M(CallObjectMethodA)
    CUTS_JNI_M(CallBooleanMethod) CUTS_JNI_M(CallBooleanMethodV) CUTS_JNI_M(CallBooleanMethodA)
    CUTS_JNI_M(CallByteMethod) CUTS_JNI_M(CallByteMethodV) CUTS_JNI_M(CallByteMethodA)
    CUTS_JNI_M(CallCharMethod) CUTS_JNI_M(CallCharMethodV) CUTS_JNI_M(CallCharMethodA)
    CUTS_JNI_M(CallShortMethod) CUTS_JNI_M(CallShortMethodV) CUTS_JNI_M(CallShortMethodA)
    CUTS_JNI_M(CallIntMethod) CUTS_JNI_M(CallIntMethodV) CUTS_JNI_M(CallIntMethodA)
    CUTS_JNI_M(CallLongMethod) CUTS_JNI_M(CallLongMethodV) CUTS_JNI_M(CallLongMethodA)
    CUTS_JNI_M(CallFloatMethod) CUTS_JNI_M(CallFloatMethodV) CUTS_JNI_M(CallFloatMethodA)
    CUTS_JNI_M(CallDoubleMethod) CUTS_JNI_M(CallDoubleMethodV) CUTS_JNI_M(CallDoubleMethodA)
    CUTS_JNI_M(CallVoidMethod) CUTS_JNI_M(CallVoidMethodV) CUTS_JNI_M(CallVoidMethodA)
    CUTS_JNI_M(CallNonvirtualObjectMethod) CUTS_JNI_M(CallNonvirtualObjectMethodV) CUTS_JNI_M(CallNonvirtualObjectMethodA)
    CUTS_JNI_M(CallNonvirtualBooleanMethod) CUTS_JNI_M(CallNonvirtualBooleanMethodV) CUTS_JNI_M(CallNonvirtualBooleanMethodA)
    CUTS_JNI_M(CallNonvirtualByteMethod) CUTS_JNI_M(CallNonvirtualByteMethodV) CUTS_JNI_M(CallNonvirtualByteMethodA)
    CUTS_JNI_M(CallNonvirtualCharMethod) CUTS_JNI_M(CallNonvirtualCharMethodV) CUTS_JNI_M(CallNonvirtualCharMethodA)
    CUTS_JNI_M(CallNonvirtualShortMethod) CUTS_JNI_M(CallNonvirtualShortMethodV) CUTS_JNI_M(CallNonvirtualShortMethodA)
    CUTS_JNI_M(CallNonvirtualIntMethod) CUTS_JNI_M(CallNonvirtualIntMethodV) CUTS_JNI_M(CallNonvirtualIntMethodA)
    CUTS_JNI_M(CallNonvirtualLongMethod) CUTS_JNI_M(CallNonvirtualLongMethodV) CUTS_JNI_M(CallNonvirtualLongMethodA)
    CUTS_JNI_M(CallNonvirtualFloatMethod) CUTS_JNI_M(CallNonvirtualFloatMethodV) CUTS_JNI_M(CallNonvirtualFloatMethodA)
    CUTS_JNI_M(CallNonvirtualDoubleMethod) CUTS_JNI_M(CallNonvirtualDoubleMethodV) CUTS_JNI_M(CallNonvirtualDoubleMethodA)
    CUTS_JNI_M(CallNonvirtualVoidMethod) CUTS_JNI_M(CallNonvirtualVoidMethodV) CUTS_JNI_M(CallNonvirtualVoidMethodA)
    CUTS_JNI_M(GetFieldID)
    CUTS_JNI_M(GetObjectField) CUTS_JNI_M(GetBooleanField) CUTS_JNI_M(GetByteField) CUTS_JNI_M(GetCharField)
    CUTS_JNI_M(GetShortField) CUTS_JNI_M(GetIntField) CUTS_JNI_M(GetLongField) CUTS_JNI_M(GetFloatField) CUTS_JNI_M(GetDoubleField)
    CUTS_JNI_M(SetObjectField) CUTS_JNI_M(SetBooleanField) CUTS_JNI_M(SetByteField) CUTS_JNI_M(SetCharField)
    CUTS_JNI_M(SetShortField) CUTS_JNI_M(SetIntField) CUTS_JNI_M(SetLongField) CUTS_JNI_M(SetFloatField) CUTS_JNI_M(SetDoubleField)
    CUTS_JNI_M(GetStaticMethodID)
    CUTS_JNI_M(CallStaticObjectMethod) CUTS_JNI_M(CallStaticObjectMethodV) CUTS_JNI_M(CallStaticObjectMethodA)
    CUTS_JNI_M(CallStaticBooleanMethod) CUTS_JNI_M(CallStaticBooleanMethodV) CUTS_JNI_M(CallStaticBooleanMethodA)
    CUTS_JNI_M(CallStaticByteMethod) CUTS_JNI_M(CallStaticByteMethodV) CUTS_JNI_M(CallStaticByteMethodA)
    CUTS_JNI_M(CallStaticCharMethod) CUTS_JNI_M(CallStaticCharMethodV) CUTS_JNI_M(CallStaticCharMethodA)
    CUTS_JNI_M(CallStaticShortMethod) CUTS_JNI_M(CallStaticShortMethodV) CUTS_JNI_M(CallStaticShortMethodA)
    CUTS_JNI_M(CallStaticIntMethod) CUTS_JNI_M(CallStaticIntMethodV) CUTS_JNI_M(CallStaticIntMethodA)
    CUTS_JNI_M(CallStaticLongMethod) CUTS_JNI_M(CallStaticLongMethodV) CUTS_JNI_M(CallStaticLongMethodA)
    CUTS_JNI_M(CallStaticFloatMethod) CUTS_JNI_M(CallStaticFloatMethodV) CUTS_JNI_M(CallStaticFloatMethodA)
    CUTS_JNI_M(CallStaticDoubleMethod) CUTS_JNI_M(CallStaticDoubleMethodV) CUTS_JNI_M(CallStaticDoubleMethodA)
    CUTS_JNI_M(CallStaticVoidMethod) CUTS_JNI_M(CallStaticVoidMethodV) CUTS_JNI_M(CallStaticVoidMethodA)
    CUTS_JNI_M(GetStaticFieldID)
    CUTS_JNI_M(GetStaticObjectField) CUTS_JNI_M(GetStaticBooleanField) CUTS_JNI_M(GetStaticByteField) CUTS_JNI_M(GetStaticCharField)
    CUTS_JNI_M(GetStaticShortField) CUTS_JNI_M(GetStaticIntField) CUTS_JNI_M(GetStaticLongField) CUTS_JNI_M(GetStaticFloatField) CUTS_JNI_M(GetStaticDoubleField)
    CUTS_JNI_M(SetStaticObjectField) CUTS_JNI_M(SetStaticBooleanField) CUTS_JNI_M(SetStaticByteField) CUTS_JNI_M(SetStaticCharField)
    CUTS_JNI_M(SetStaticShortField) CUTS_JNI_M(SetStaticIntField) CUTS_JNI_M(SetStaticLongField) CUTS_JNI_M(SetStaticFloatField) CUTS_JNI_M(SetStaticDoubleField)
    CUTS_JNI_M(NewString) CUTS_JNI_M(GetStringLength) CUTS_JNI_M(GetStringChars) CUTS_JNI_M(ReleaseStringChars)
    CUTS_JNI_M(NewStringUTF) CUTS_JNI_M(GetStringUTFLength) CUTS_JNI_M(GetStringUTFChars) CUTS_JNI_M(ReleaseStringUTFChars)
    CUTS_JNI_M(GetArrayLength) CUTS_JNI_M(NewObjectArray) CUTS_JNI_M(GetObjectArrayElement) CUTS_JNI_M(SetObjectArrayElement)
    CUTS_JNI_M(NewBooleanArray) CUTS_JNI_M(NewByteArray) CUTS_JNI_M(NewCharArray) CUTS_JNI_M(NewShortArray)
    CUTS_JNI_M(NewIntArray) CUTS_JNI_M(NewLongArray) CUTS_JNI_M(NewFloatArray) CUTS_JNI_M(NewDoubleArray)
    CUTS_JNI_M(GetBooleanArrayElements) CUTS_JNI_M(GetByteArrayElements) CUTS_JNI_M(GetCharArrayElements) CUTS_JNI_M(GetShortArrayElements)
    CUTS_JNI_M(GetIntArrayElements) CUTS_JNI_M(GetLongArrayElements) CUTS_JNI_M(GetFloatArrayElements) CUTS_JNI_M(GetDoubleArrayElements)
    CUTS_JNI_M(ReleaseBooleanArrayElements) CUTS_JNI_M(ReleaseByteArrayElements) CUTS_JNI_M(ReleaseCharArrayElements) CUTS_JNI_M(ReleaseShortArrayElements)
    CUTS_JNI_M(ReleaseIntArrayElements) CUTS_JNI_M(ReleaseLongArrayElements) CUTS_JNI_M(ReleaseFloatArrayElements) CUTS_JNI_M(ReleaseDoubleArrayElements)
    CUTS_JNI_M(GetBooleanArrayRegion) CUTS_JNI_M(GetByteArrayRegion) CUTS_JNI_M(GetCharArrayRegion) CUTS_JNI_M(GetShortArrayRegion)
    CUTS_JNI_M(GetIntArrayRegion) CUTS_JNI_M(GetLongArrayRegion) CUTS_JNI_M(GetFloatArrayRegion) CUTS_JNI_M(GetDoubleArrayRegion)
    CUTS_JNI_M(SetBooleanArrayRegion) CUTS_JNI_M(SetByteArrayRegion) CUTS_JNI_M(SetCharArrayRegion) CUTS_JNI_M(SetShortArrayRegion)
    CUTS_JNI_M(SetIntArrayRegion) CUTS_JNI_M(SetLongArrayRegion) CUTS_JNI_M(SetFloatArrayRegion) CUTS_JNI_M(SetDoubleArrayRegion)
    CUTS_JNI_M(RegisterNatives) CUTS_JNI_M(UnregisterNatives) CUTS_JNI_M(MonitorEnter) CUTS_JNI_M(MonitorExit)
    CUTS_JNI_M(GetJavaVM) CUTS_JNI_M(GetStringRegion) CUTS_JNI_M(GetStringUTFRegion)
    CUTS_JNI_M(GetPrimitiveArrayCritical) CUTS_JNI_M(ReleasePrimitiveArrayCritical)
    CUTS_JNI_M(GetStringCritical) CUTS_JNI_M(ReleaseStringCritical)
    CUTS_JNI_M(NewWeakGlobalRef) CUTS_JNI_M(DeleteWeakGlobalRef) CUTS_JNI_M(ExceptionCheck)
    CUTS_JNI_M(NewDirectByteBuffer) CUTS_JNI_M(GetDirectBufferAddress) CUTS_JNI_M(GetDirectBufferCapacity) CUTS_JNI_M(GetObjectRefType)
#undef CUTS_JNI_M
};

template <class EnvPtr, class... Ignored>
inline JniAdapter jni_env(EnvPtr env, Ignored&&...) noexcept {
    return JniAdapter{ptr_cast<uintptr_t>(env)};
}

// Segment-base placeholders for reconstructed x86_64/x86 Windows TEB (`gs_base`) & TIB (`fs_base`) accesses.
inline thread_local uint64_t gs_base = 0;
inline thread_local uint64_t fs_base = 0;

template <class T>
inline void release_shared(T) noexcept {}

template <class T>
inline T tree_next(T node) noexcept {
    return node;
}

template <class... Args>
inline AnyVal unmodeled_op(const char*, Args&&...) noexcept {
    return AnyVal(static_cast<uint64_t>(0));
}

[[noreturn]] inline void pure_virtual_trap() noexcept { std::abort(); }
[[noreturn]] inline void unreachable() noexcept { std::abort(); }

} // namespace cuts

using cuts::gs_base;
using cuts::fs_base;

// C++17 integer-address overloads for standard libc memory/string/stdio helpers.
inline void free(uint64_t p) noexcept { std::free(cuts::ptr_cast<void*>(p)); }
inline void free(const cuts::FieldRef& p) noexcept { std::free(cuts::ptr_cast<void*>(p)); }
inline void* memcpy(void* d, uint64_t s, size_t n) noexcept { return std::memcpy(d, cuts::ptr_cast<const void*>(s), n); }
inline void* memcpy(uint64_t d, const void* s, size_t n) noexcept { return std::memcpy(cuts::ptr_cast<void*>(d), s, n); }
inline void* memcpy(uint64_t d, uint64_t s, size_t n) noexcept { return std::memcpy(cuts::ptr_cast<void*>(d), cuts::ptr_cast<const void*>(s), n); }
inline void* memmove(void* d, uint64_t s, size_t n) noexcept { return std::memmove(d, cuts::ptr_cast<const void*>(s), n); }
inline void* memmove(uint64_t d, const void* s, size_t n) noexcept { return std::memmove(cuts::ptr_cast<void*>(d), s, n); }
inline void* memmove(uint64_t d, uint64_t s, size_t n) noexcept { return std::memmove(cuts::ptr_cast<void*>(d), cuts::ptr_cast<const void*>(s), n); }
inline void* memset(uint64_t d, int c, size_t n) noexcept { return std::memset(cuts::ptr_cast<void*>(d), c, n); }
inline int memcmp(uint64_t a, const void* b, size_t n) noexcept { return std::memcmp(cuts::ptr_cast<const void*>(a), b, n); }
inline int memcmp(const void* a, uint64_t b, size_t n) noexcept { return std::memcmp(a, cuts::ptr_cast<const void*>(b), n); }
inline int memcmp(uint64_t a, uint64_t b, size_t n) noexcept { return std::memcmp(cuts::ptr_cast<const void*>(a), cuts::ptr_cast<const void*>(b), n); }
inline char* strcpy(uint64_t d, const char* s) noexcept { return std::strcpy(cuts::ptr_cast<char*>(d), s); }
inline char* strcpy(char* d, uint64_t s) noexcept { return std::strcpy(d, cuts::ptr_cast<const char*>(s)); }
inline char* strcpy(uint64_t d, uint64_t s) noexcept { return std::strcpy(cuts::ptr_cast<char*>(d), cuts::ptr_cast<const char*>(s)); }
inline char* strncpy(uint64_t d, const char* s, size_t n) noexcept { return std::strncpy(cuts::ptr_cast<char*>(d), s, n); }
inline size_t strlen(uint64_t s) noexcept { return std::strlen(cuts::ptr_cast<const char*>(s)); }
inline size_t strlen(const void* s) noexcept { return std::strlen(static_cast<const char*>(s)); }
inline size_t strlen(const cuts::FieldRef& s) noexcept { return std::strlen(cuts::ptr_cast<const char*>(s)); }
inline wchar_t* wmemchr(const cuts::FieldRef& p, wchar_t c, size_t n) noexcept {
    return const_cast<wchar_t*>(std::wmemchr(cuts::ptr_cast<const wchar_t*>(p), c, n));
}
inline wchar_t* wmemchr(uint64_t p, wchar_t c, size_t n) noexcept {
    return const_cast<wchar_t*>(std::wmemchr(cuts::ptr_cast<const wchar_t*>(p), c, n));
}
inline int strcmp(uint64_t a, const char* b) noexcept { return std::strcmp(cuts::ptr_cast<const char*>(a), b); }
inline int strcmp(const char* a, uint64_t b) noexcept { return std::strcmp(a, cuts::ptr_cast<const char*>(b)); }
inline int strcmp(uint64_t a, uint64_t b) noexcept { return std::strcmp(cuts::ptr_cast<const char*>(a), cuts::ptr_cast<const char*>(b)); }
inline int strncmp(uint64_t a, const char* b, size_t n) noexcept { return std::strncmp(cuts::ptr_cast<const char*>(a), b, n); }
inline cuts::AnyVal strstr(uint64_t a, const char* b) noexcept { return cuts::AnyVal(std::strstr(cuts::ptr_cast<const char*>(a), b)); }
inline cuts::AnyVal strrchr(uint64_t a, int c) noexcept { return cuts::AnyVal(std::strrchr(cuts::ptr_cast<const char*>(a), c)); }
inline cuts::AnyVal strchr(uint64_t a, int c) noexcept { return cuts::AnyVal(std::strchr(cuts::ptr_cast<const char*>(a), c)); }
inline int atoi(uint64_t s) noexcept { return std::atoi(cuts::ptr_cast<const char*>(s)); }
inline double atof(uint64_t s) noexcept { return std::atof(cuts::ptr_cast<const char*>(s)); }
inline FILE* fopen(uint64_t p, const char* m) noexcept { return std::fopen(cuts::ptr_cast<const char*>(p), m); }
inline int fclose(uint64_t f) noexcept { return std::fclose(cuts::ptr_cast<FILE*>(f)); }
inline int fseek(uint64_t f, long o, int w) noexcept { return std::fseek(cuts::ptr_cast<FILE*>(f), o, w); }
inline long ftell(uint64_t f) noexcept { return std::ftell(cuts::ptr_cast<FILE*>(f)); }
inline size_t fread(void* p, size_t s, size_t n, uint64_t f) noexcept { return std::fread(p, s, n, cuts::ptr_cast<FILE*>(f)); }
inline size_t fread(uint64_t p, size_t s, size_t n, uint64_t f) noexcept { return std::fread(cuts::ptr_cast<void*>(p), s, n, cuts::ptr_cast<FILE*>(f)); }
inline size_t fread(uint64_t p, size_t s, size_t n, FILE* f) noexcept { return std::fread(cuts::ptr_cast<void*>(p), s, n, f); }
inline size_t fwrite(const void* p, size_t s, size_t n, uint64_t f) noexcept { return std::fwrite(p, s, n, cuts::ptr_cast<FILE*>(f)); }
inline size_t fwrite(uint64_t p, size_t s, size_t n, uint64_t f) noexcept { return std::fwrite(cuts::ptr_cast<const void*>(p), s, n, cuts::ptr_cast<FILE*>(f)); }
inline cuts::AnyVal memchr(uint64_t p, int c, size_t n) noexcept { return cuts::AnyVal(std::memchr(cuts::ptr_cast<const void*>(p), c, n)); }
inline float ldexpf(uint64_t exp_arg, uint64_t x_bits) noexcept {
    return std::ldexpf(cuts::bit_cast<float>(static_cast<uint32_t>(x_bits)), static_cast<int>(exp_arg));
}

template <class... Args> inline cuts::AnyVal __cxa_atexit(Args&&...) noexcept { return {}; }
template <class... Args> inline void __cxa_finalize(Args&&...) noexcept {}

// Portable host stubs for POSIX/Android pthread/syscall helpers when compiling on Windows/non-POSIX hosts.
#if !defined(__ANDROID__) && !defined(__unix__) && !defined(__APPLE__)
using pthread_t = uint64_t;
using pthread_key_t = uint32_t;
using pthread_attr_t = uint64_t;
using pthread_mutex_t = uint64_t;
using pthread_mutexattr_t = uint64_t;
using pthread_rwlock_t = uint64_t;
using pthread_rwlockattr_t = uint64_t;
using pthread_cond_t = uint64_t;
using pthread_condattr_t = uint64_t;
using pthread_once_t = uint64_t;
using sigset_t = uint64_t;
using sem_t = uint64_t;
struct DIR {};
struct Dl_info {
    const char* dli_fname;
    void* dli_fbase;
    const char* dli_sname;
    void* dli_saddr;
};
using cpu_set_t = uint64_t;
using socklen_t = uint32_t;
using sighandler_t = void (*)(int);
struct stack_t {
    void* ss_sp;
    int ss_flags;
    size_t ss_size;
};
struct regex_t {
    uint64_t opaque[8];
};
struct regmatch_t {
    int64_t rm_so;
    int64_t rm_eo;
};
using gid_t = uint32_t;
using uid_t = uint32_t;
using locale_t = void*;
template <class... Args> inline cuts::AnyVal pthread_getspecific(Args&&...) noexcept { return {}; }
template <class... Args> inline cuts::AnyVal pthread_setspecific(Args&&...) noexcept { return {}; }
template <class... Args> inline cuts::AnyVal pthread_key_create(Args&&...) noexcept { return {}; }
template <class... Args> inline cuts::AnyVal pthread_self(Args&&...) noexcept { return {}; }
template <class... Args> inline cuts::AnyVal pthread_create(Args&&...) noexcept { return {}; }
template <class... Args> inline cuts::AnyVal pthread_join(Args&&...) noexcept { return {}; }
template <class... Args> inline cuts::AnyVal pthread_mutex_lock(Args&&...) noexcept { return {}; }
template <class... Args> inline cuts::AnyVal pthread_mutex_unlock(Args&&...) noexcept { return {}; }
template <class... Args> inline cuts::AnyVal pthread_attr_init(Args&&...) noexcept { return {}; }
template <class... Args> inline cuts::AnyVal pthread_attr_destroy(Args&&...) noexcept { return {}; }
template <class... Args> inline cuts::AnyVal gettimeofday(Args&&...) noexcept { return {}; }
template <class... Args> inline cuts::AnyVal sysconf(Args&&...) noexcept { return {}; }
template <class... Args> inline cuts::AnyVal prctl(Args&&...) noexcept { return {}; }
#else
inline int pthread_key_create(cuts::GlobalSlot* k, void (*dtor)(void*)) noexcept {
    return ::pthread_key_create(reinterpret_cast<pthread_key_t*>(k->data), dtor);
}
inline int pthread_setspecific(uint32_t k, uint64_t val) noexcept {
    return ::pthread_setspecific(static_cast<pthread_key_t>(k), cuts::ptr_cast<const void*>(val));
}
inline int pthread_setspecific(uint32_t k, const cuts::FieldRef& val) noexcept {
    return ::pthread_setspecific(static_cast<pthread_key_t>(k), cuts::ptr_cast<const void*>(val));
}
inline int gettimeofday(uint64_t tv, uint64_t tz) noexcept {
    return ::gettimeofday(cuts::ptr_cast<struct timeval*>(tv), cuts::ptr_cast<struct timezone*>(tz));
}
#endif

// Compatibility helpers for residual low-level predicates emitted in forensic/partial paths.
inline bool __a64_cond_eq(flags_t f) noexcept { return (f & 0x4u) != 0; }
inline bool __a64_cond_ne(flags_t f) noexcept { return (f & 0x4u) == 0; }
inline bool __a64_cond_lt(flags_t f) noexcept { return (f & 0x8u) != 0; }
inline bool __a64_cond_le(flags_t f) noexcept { return (f & 0xcu) != 0; }
inline bool __a64_cond_gt(flags_t f) noexcept { return (f & 0xcu) == 0; }
inline bool __a64_cond_ge(flags_t f) noexcept { return (f & 0x8u) == 0; }
inline bool __a64_cond_hi(flags_t f) noexcept { return (f & 0x2u) != 0 && (f & 0x4u) == 0; }
inline bool __a64_cond_hs(flags_t f) noexcept { return (f & 0x2u) != 0; }
inline bool __a64_cond_lo(flags_t f) noexcept { return (f & 0x2u) == 0; }
inline bool __a64_cond_ls(flags_t f) noexcept { return (f & 0x2u) == 0 || (f & 0x4u) != 0; }
inline bool __a64_cond_mi(flags_t f) noexcept { return (f & 0x8u) != 0; }
inline bool __a64_cond_pl(flags_t f) noexcept { return (f & 0x8u) == 0; }

inline flags_t __flags_aarch64_add_add64(uint64_t a, uint64_t b) noexcept {
    uint64_t r = a + b;
    return (r == 0 ? 0x4u : 0u) | ((r >> 63) ? 0x8u : 0u);
}

inline flags_t __flags_aarch64_sub_sub64(uint64_t a, uint64_t b) noexcept {
    uint64_t r = a - b;
    return (r == 0 ? 0x4u : 0u) | ((r >> 63) ? 0x8u : 0u) | (a >= b ? 0x2u : 0u);
}

inline void __stack_chk_fail() noexcept { std::abort(); }
"#;

pub const STUB_JNI_H: &str = r#"#pragma once
// Cuts Anything Wave 9.4 - Strict C++17 JNI Stub Header (for host compilation without Android NDK)
#include <cstdarg>
#include <cstdint>

using jboolean = uint8_t;
using jbyte = int8_t;
using jchar = uint16_t;
using jshort = int16_t;
using jint = int32_t;
using jlong = int64_t;
using jfloat = float;
using jdouble = double;
using jsize = jint;

struct _jobject {};
struct _jclass : _jobject {};
struct _jstring : _jobject {};
struct _jarray : _jobject {};
struct _jobjectArray : _jarray {};
struct _jbooleanArray : _jarray {};
struct _jbyteArray : _jarray {};
struct _jcharArray : _jarray {};
struct _jshortArray : _jarray {};
struct _jintArray : _jarray {};
struct _jlongArray : _jarray {};
struct _jfloatArray : _jarray {};
struct _jdoubleArray : _jarray {};
struct _jthrowable : _jobject {};

using jobject = _jobject*;
using jclass = _jclass*;
using jstring = _jstring*;
using jarray = _jarray*;
using jobjectArray = _jobjectArray*;
using jbooleanArray = _jbooleanArray*;
using jbyteArray = _jbyteArray*;
using jcharArray = _jcharArray*;
using jshortArray = _jshortArray*;
using jintArray = _jintArray*;
using jlongArray = _jlongArray*;
using jfloatArray = _jfloatArray*;
using jdoubleArray = _jdoubleArray*;
using jthrowable = _jthrowable*;
using jweak = jobject;
using jfieldID = struct _jfieldID*;
using jmethodID = struct _jmethodID*;

enum jobjectRefType {
    JNIInvalidRefType = 0,
    JNILocalRefType = 1,
    JNIGlobalRefType = 2,
    JNIWeakGlobalRefType = 3,
};

union jvalue {
    jboolean z;
    jbyte b;
    jchar c;
    jshort s;
    jint i;
    jlong j;
    jfloat f;
    jdouble d;
    jobject l;
};

struct JNINativeMethod {
    const char* name;
    const char* signature;
    void* fnPtr;
};

struct _JNIEnv;
using JNIEnv = _JNIEnv;

struct JNINativeInterface {
    void* GetVersion;
    void* FindClass;
    void* GetObjectClass;
    void* RegisterNatives;
    void* UnregisterNatives;
    void* GetMethodID;
    void* GetStaticMethodID;
    void* GetFieldID;
    void* GetStaticFieldID;
    void* NewObject;
    void* NewGlobalRef;
    void* DeleteGlobalRef;
    void* DeleteLocalRef;
    void* NewStringUTF;
    void* GetStringUTFChars;
    void* ReleaseStringUTFChars;
    void* GetStringUTFLength;
    void* GetArrayLength;
    void* NewFloatArray;
    void* NewIntArray;
    void* NewByteArray;
    void* NewBooleanArray;
    void* NewDoubleArray;
    void* NewLongArray;
    void* NewObjectArray;
    void* GetFloatArrayElements;
    void* ReleaseFloatArrayElements;
    void* GetFloatArrayRegion;
    void* SetFloatArrayRegion;
    void* GetIntArrayElements;
    void* ReleaseIntArrayElements;
    void* GetIntArrayRegion;
    void* SetIntArrayRegion;
    void* GetByteArrayElements;
    void* ReleaseByteArrayElements;
    void* GetByteArrayRegion;
    void* SetByteArrayRegion;
    void* GetObjectArrayElement;
    void* SetObjectArrayElement;
    void* GetObjectField;
    void* GetIntField;
    void* GetLongField;
    void* GetFloatField;
    void* GetBooleanField;
    void* GetStaticObjectField;
    void* SetObjectField;
    void* SetIntField;
    void* SetLongField;
    void* SetFloatField;
    void* SetBooleanField;
    void* CallVoidMethod;
    void* CallIntMethod;
    void* CallLongMethod;
    void* CallFloatMethod;
    void* CallBooleanMethod;
    void* CallObjectMethod;
    void* CallStaticObjectMethod;
    void* ExceptionCheck;
    void* ExceptionOccurred;
    void* ExceptionClear;
    void* ExceptionDescribe;
    void* Throw;
    void* ThrowNew;
    void* FatalError;
    void* PushLocalFrame;
    void* PopLocalFrame;
    void* IsSameObject;
    void* NewLocalRef;
    void* EnsureLocalCapacity;
    void* AllocObject;
    void* NewObjectV;
    void* NewObjectA;
    void* IsInstanceOf;
    void* MonitorEnter;
    void* MonitorExit;
    void* NewDirectByteBuffer;
    void* GetDirectBufferAddress;
    void* GetDirectBufferCapacity;
    void* DefineClass;
    void* FromReflectedMethod;
    void* FromReflectedField;
    void* ToReflectedMethod;
    void* ToReflectedField;
    void* GetSuperclass;
    void* IsAssignableFrom;
    void* NewWeakGlobalRef;
    void* DeleteWeakGlobalRef;
    void* GetObjectRefType;
    void* GetJavaVM;
};

struct JavaVM {
    jint DestroyJavaVM();
    jint AttachCurrentThread(JNIEnv** penv, void* args);
    jint DetachCurrentThread();
    jint GetEnv(void** penv, jint version);
    jint AttachCurrentThreadAsDaemon(JNIEnv** penv, void* args);
};

struct _JNIEnv {
    const JNINativeInterface* functions;
    jint GetVersion();
    jclass DefineClass(const char* name, jobject loader, const jbyte* buf, jsize bufLen);
    jclass FindClass(const char* name);
    jmethodID FromReflectedMethod(jobject method);
    jfieldID FromReflectedField(jobject field);
    jobject ToReflectedMethod(jclass cls, jmethodID methodID, jboolean isStatic);
    jclass GetSuperclass(jclass clazz);
    jboolean IsAssignableFrom(jclass clazz1, jclass clazz2);
    jobject ToReflectedField(jclass cls, jfieldID fieldID, jboolean isStatic);
    jint Throw(jthrowable obj);
    jint ThrowNew(jclass clazz, const char* msg);
    jthrowable ExceptionOccurred();
    void ExceptionDescribe();
    void ExceptionClear();
    void FatalError(const char* msg);
    jint PushLocalFrame(jint capacity);
    jobject PopLocalFrame(jobject result);
    jobject NewGlobalRef(jobject obj);
    void DeleteGlobalRef(jobject globalRef);
    void DeleteLocalRef(jobject localRef);
    jboolean IsSameObject(jobject ref1, jobject ref2);
    jobject NewLocalRef(jobject ref);
    jint EnsureLocalCapacity(jint capacity);
    jobject AllocObject(jclass clazz);
    jobject NewObject(jclass clazz, jmethodID methodID, ...);
    jobject NewObjectV(jclass clazz, jmethodID methodID, va_list args);
    jobject NewObjectA(jclass clazz, jmethodID methodID, const jvalue* args);
    jclass GetObjectClass(jobject obj);
    jboolean IsInstanceOf(jobject obj, jclass clazz);
    jmethodID GetMethodID(jclass clazz, const char* name, const char* sig);
    jobject CallObjectMethod(jobject obj, jmethodID methodID, ...);
    jobject CallObjectMethodV(jobject obj, jmethodID methodID, va_list args);
    jobject CallObjectMethodA(jobject obj, jmethodID methodID, const jvalue* args);
    jboolean CallBooleanMethod(jobject obj, jmethodID methodID, ...);
    jboolean CallBooleanMethodV(jobject obj, jmethodID methodID, va_list args);
    jboolean CallBooleanMethodA(jobject obj, jmethodID methodID, const jvalue* args);
    jbyte CallByteMethod(jobject obj, jmethodID methodID, ...);
    jbyte CallByteMethodV(jobject obj, jmethodID methodID, va_list args);
    jbyte CallByteMethodA(jobject obj, jmethodID methodID, const jvalue* args);
    jchar CallCharMethod(jobject obj, jmethodID methodID, ...);
    jchar CallCharMethodV(jobject obj, jmethodID methodID, va_list args);
    jchar CallCharMethodA(jobject obj, jmethodID methodID, const jvalue* args);
    jshort CallShortMethod(jobject obj, jmethodID methodID, ...);
    jshort CallShortMethodV(jobject obj, jmethodID methodID, va_list args);
    jshort CallShortMethodA(jobject obj, jmethodID methodID, const jvalue* args);
    jint CallIntMethod(jobject obj, jmethodID methodID, ...);
    jint CallIntMethodV(jobject obj, jmethodID methodID, va_list args);
    jint CallIntMethodA(jobject obj, jmethodID methodID, const jvalue* args);
    jlong CallLongMethod(jobject obj, jmethodID methodID, ...);
    jlong CallLongMethodV(jobject obj, jmethodID methodID, va_list args);
    jlong CallLongMethodA(jobject obj, jmethodID methodID, const jvalue* args);
    jfloat CallFloatMethod(jobject obj, jmethodID methodID, ...);
    jfloat CallFloatMethodV(jobject obj, jmethodID methodID, va_list args);
    jfloat CallFloatMethodA(jobject obj, jmethodID methodID, const jvalue* args);
    jdouble CallDoubleMethod(jobject obj, jmethodID methodID, ...);
    jdouble CallDoubleMethodV(jobject obj, jmethodID methodID, va_list args);
    jdouble CallDoubleMethodA(jobject obj, jmethodID methodID, const jvalue* args);
    void CallVoidMethod(jobject obj, jmethodID methodID, ...);
    void CallVoidMethodV(jobject obj, jmethodID methodID, va_list args);
    void CallVoidMethodA(jobject obj, jmethodID methodID, const jvalue* args);
    jobject CallNonvirtualObjectMethod(jobject obj, jclass clazz, jmethodID methodID, ...);
    jobject CallNonvirtualObjectMethodV(jobject obj, jclass clazz, jmethodID methodID, va_list args);
    jobject CallNonvirtualObjectMethodA(jobject obj, jclass clazz, jmethodID methodID, const jvalue* args);
    jboolean CallNonvirtualBooleanMethod(jobject obj, jclass clazz, jmethodID methodID, ...);
    jboolean CallNonvirtualBooleanMethodV(jobject obj, jclass clazz, jmethodID methodID, va_list args);
    jboolean CallNonvirtualBooleanMethodA(jobject obj, jclass clazz, jmethodID methodID, const jvalue* args);
    jbyte CallNonvirtualByteMethod(jobject obj, jclass clazz, jmethodID methodID, ...);
    jbyte CallNonvirtualByteMethodV(jobject obj, jclass clazz, jmethodID methodID, va_list args);
    jbyte CallNonvirtualByteMethodA(jobject obj, jclass clazz, jmethodID methodID, const jvalue* args);
    jchar CallNonvirtualCharMethod(jobject obj, jclass clazz, jmethodID methodID, ...);
    jchar CallNonvirtualCharMethodV(jobject obj, jclass clazz, jmethodID methodID, va_list args);
    jchar CallNonvirtualCharMethodA(jobject obj, jclass clazz, jmethodID methodID, const jvalue* args);
    jshort CallNonvirtualShortMethod(jobject obj, jclass clazz, jmethodID methodID, ...);
    jshort CallNonvirtualShortMethodV(jobject obj, jclass clazz, jmethodID methodID, va_list args);
    jshort CallNonvirtualShortMethodA(jobject obj, jclass clazz, jmethodID methodID, const jvalue* args);
    jint CallNonvirtualIntMethod(jobject obj, jclass clazz, jmethodID methodID, ...);
    jint CallNonvirtualIntMethodV(jobject obj, jclass clazz, jmethodID methodID, va_list args);
    jint CallNonvirtualIntMethodA(jobject obj, jclass clazz, jmethodID methodID, const jvalue* args);
    jlong CallNonvirtualLongMethod(jobject obj, jclass clazz, jmethodID methodID, ...);
    jlong CallNonvirtualLongMethodV(jobject obj, jclass clazz, jmethodID methodID, va_list args);
    jlong CallNonvirtualLongMethodA(jobject obj, jclass clazz, jmethodID methodID, const jvalue* args);
    jfloat CallNonvirtualFloatMethod(jobject obj, jclass clazz, jmethodID methodID, ...);
    jfloat CallNonvirtualFloatMethodV(jobject obj, jclass clazz, jmethodID methodID, va_list args);
    jfloat CallNonvirtualFloatMethodA(jobject obj, jclass clazz, jmethodID methodID, const jvalue* args);
    jdouble CallNonvirtualDoubleMethod(jobject obj, jclass clazz, jmethodID methodID, ...);
    jdouble CallNonvirtualDoubleMethodV(jobject obj, jclass clazz, jmethodID methodID, va_list args);
    jdouble CallNonvirtualDoubleMethodA(jobject obj, jclass clazz, jmethodID methodID, const jvalue* args);
    void CallNonvirtualVoidMethod(jobject obj, jclass clazz, jmethodID methodID, ...);
    void CallNonvirtualVoidMethodV(jobject obj, jclass clazz, jmethodID methodID, va_list args);
    void CallNonvirtualVoidMethodA(jobject obj, jclass clazz, jmethodID methodID, const jvalue* args);
    jfieldID GetFieldID(jclass clazz, const char* name, const char* sig);
    jobject GetObjectField(jobject obj, jfieldID fieldID);
    jboolean GetBooleanField(jobject obj, jfieldID fieldID);
    jbyte GetByteField(jobject obj, jfieldID fieldID);
    jchar GetCharField(jobject obj, jfieldID fieldID);
    jshort GetShortField(jobject obj, jfieldID fieldID);
    jint GetIntField(jobject obj, jfieldID fieldID);
    jlong GetLongField(jobject obj, jfieldID fieldID);
    jfloat GetFloatField(jobject obj, jfieldID fieldID);
    jdouble GetDoubleField(jobject obj, jfieldID fieldID);
    void SetObjectField(jobject obj, jfieldID fieldID, jobject value);
    void SetBooleanField(jobject obj, jfieldID fieldID, jboolean value);
    void SetByteField(jobject obj, jfieldID fieldID, jbyte value);
    void SetCharField(jobject obj, jfieldID fieldID, jchar value);
    void SetShortField(jobject obj, jfieldID fieldID, jshort value);
    void SetIntField(jobject obj, jfieldID fieldID, jint value);
    void SetLongField(jobject obj, jfieldID fieldID, jlong value);
    void SetFloatField(jobject obj, jfieldID fieldID, jfloat value);
    void SetDoubleField(jobject obj, jfieldID fieldID, jdouble value);
    jmethodID GetStaticMethodID(jclass clazz, const char* name, const char* sig);
    jobject CallStaticObjectMethod(jclass clazz, jmethodID methodID, ...);
    jobject CallStaticObjectMethodV(jclass clazz, jmethodID methodID, va_list args);
    jobject CallStaticObjectMethodA(jclass clazz, jmethodID methodID, const jvalue* args);
    jboolean CallStaticBooleanMethod(jclass clazz, jmethodID methodID, ...);
    jboolean CallStaticBooleanMethodV(jclass clazz, jmethodID methodID, va_list args);
    jboolean CallStaticBooleanMethodA(jclass clazz, jmethodID methodID, const jvalue* args);
    jbyte CallStaticByteMethod(jclass clazz, jmethodID methodID, ...);
    jbyte CallStaticByteMethodV(jclass clazz, jmethodID methodID, va_list args);
    jbyte CallStaticByteMethodA(jclass clazz, jmethodID methodID, const jvalue* args);
    jchar CallStaticCharMethod(jclass clazz, jmethodID methodID, ...);
    jchar CallStaticCharMethodV(jclass clazz, jmethodID methodID, va_list args);
    jchar CallStaticCharMethodA(jclass clazz, jmethodID methodID, const jvalue* args);
    jshort CallStaticShortMethod(jclass clazz, jmethodID methodID, ...);
    jshort CallStaticShortMethodV(jclass clazz, jmethodID methodID, va_list args);
    jshort CallStaticShortMethodA(jclass clazz, jmethodID methodID, const jvalue* args);
    jint CallStaticIntMethod(jclass clazz, jmethodID methodID, ...);
    jint CallStaticIntMethodV(jclass clazz, jmethodID methodID, va_list args);
    jint CallStaticIntMethodA(jclass clazz, jmethodID methodID, const jvalue* args);
    jlong CallStaticLongMethod(jclass clazz, jmethodID methodID, ...);
    jlong CallStaticLongMethodV(jclass clazz, jmethodID methodID, va_list args);
    jlong CallStaticLongMethodA(jclass clazz, jmethodID methodID, const jvalue* args);
    jfloat CallStaticFloatMethod(jclass clazz, jmethodID methodID, ...);
    jfloat CallStaticFloatMethodV(jclass clazz, jmethodID methodID, va_list args);
    jfloat CallStaticFloatMethodA(jclass clazz, jmethodID methodID, const jvalue* args);
    jdouble CallStaticDoubleMethod(jclass clazz, jmethodID methodID, ...);
    jdouble CallStaticDoubleMethodV(jclass clazz, jmethodID methodID, va_list args);
    jdouble CallStaticDoubleMethodA(jclass clazz, jmethodID methodID, const jvalue* args);
    void CallStaticVoidMethod(jclass clazz, jmethodID methodID, ...);
    void CallStaticVoidMethodV(jclass clazz, jmethodID methodID, va_list args);
    void CallStaticVoidMethodA(jclass clazz, jmethodID methodID, const jvalue* args);
    jfieldID GetStaticFieldID(jclass clazz, const char* name, const char* sig);
    jobject GetStaticObjectField(jclass clazz, jfieldID fieldID);
    jboolean GetStaticBooleanField(jclass clazz, jfieldID fieldID);
    jbyte GetStaticByteField(jclass clazz, jfieldID fieldID);
    jchar GetStaticCharField(jclass clazz, jfieldID fieldID);
    jshort GetStaticShortField(jclass clazz, jfieldID fieldID);
    jint GetStaticIntField(jclass clazz, jfieldID fieldID);
    jlong GetStaticLongField(jclass clazz, jfieldID fieldID);
    jfloat GetStaticFloatField(jclass clazz, jfieldID fieldID);
    jdouble GetStaticDoubleField(jclass clazz, jfieldID fieldID);
    void SetStaticObjectField(jclass clazz, jfieldID fieldID, jobject value);
    void SetStaticBooleanField(jclass clazz, jfieldID fieldID, jboolean value);
    void SetStaticByteField(jclass clazz, jfieldID fieldID, jbyte value);
    void SetStaticCharField(jclass clazz, jfieldID fieldID, jchar value);
    void SetStaticShortField(jclass clazz, jfieldID fieldID, jshort value);
    void SetStaticIntField(jclass clazz, jfieldID fieldID, jint value);
    void SetStaticLongField(jclass clazz, jfieldID fieldID, jlong value);
    void SetStaticFloatField(jclass clazz, jfieldID fieldID, jfloat value);
    void SetStaticDoubleField(jclass clazz, jfieldID fieldID, jdouble value);
    jstring NewString(const jchar* unicodeChars, jsize len);
    jsize GetStringLength(jstring str);
    const jchar* GetStringChars(jstring str, jboolean* isCopy);
    void ReleaseStringChars(jstring str, const jchar* chars);
    jstring NewStringUTF(const char* bytes);
    jsize GetStringUTFLength(jstring str);
    const char* GetStringUTFChars(jstring str, jboolean* isCopy);
    void ReleaseStringUTFChars(jstring str, const char* utf);
    jsize GetArrayLength(jarray array);
    jobjectArray NewObjectArray(jsize length, jclass elementClass, jobject initialElement);
    jobject GetObjectArrayElement(jobjectArray array, jsize index);
    void SetObjectArrayElement(jobjectArray array, jsize index, jobject value);
    jbooleanArray NewBooleanArray(jsize length);
    jbyteArray NewByteArray(jsize length);
    jcharArray NewCharArray(jsize length);
    jshortArray NewShortArray(jsize length);
    jintArray NewIntArray(jsize length);
    jlongArray NewLongArray(jsize length);
    jfloatArray NewFloatArray(jsize length);
    jdoubleArray NewDoubleArray(jsize length);
    jboolean* GetBooleanArrayElements(jbooleanArray array, jboolean* isCopy);
    jbyte* GetByteArrayElements(jbyteArray array, jboolean* isCopy);
    jchar* GetCharArrayElements(jcharArray array, jboolean* isCopy);
    jshort* GetShortArrayElements(jshortArray array, jboolean* isCopy);
    jint* GetIntArrayElements(jintArray array, jboolean* isCopy);
    jlong* GetLongArrayElements(jlongArray array, jboolean* isCopy);
    jfloat* GetFloatArrayElements(jfloatArray array, jboolean* isCopy);
    jdouble* GetDoubleArrayElements(jdoubleArray array, jboolean* isCopy);
    void ReleaseBooleanArrayElements(jbooleanArray array, jboolean* elems, jint mode);
    void ReleaseByteArrayElements(jbyteArray array, jbyte* elems, jint mode);
    void ReleaseCharArrayElements(jcharArray array, jchar* elems, jint mode);
    void ReleaseShortArrayElements(jshortArray array, jshort* elems, jint mode);
    void ReleaseIntArrayElements(jintArray array, jint* elems, jint mode);
    void ReleaseLongArrayElements(jlongArray array, jlong* elems, jint mode);
    void ReleaseFloatArrayElements(jfloatArray array, jfloat* elems, jint mode);
    void ReleaseDoubleArrayElements(jdoubleArray array, jdouble* elems, jint mode);
    void GetBooleanArrayRegion(jbooleanArray array, jsize start, jsize len, jboolean* buf);
    void GetByteArrayRegion(jbyteArray array, jsize start, jsize len, jbyte* buf);
    void GetCharArrayRegion(jcharArray array, jsize start, jsize len, jchar* buf);
    void GetShortArrayRegion(jshortArray array, jsize start, jsize len, jshort* buf);
    void GetIntArrayRegion(jintArray array, jsize start, jsize len, jint* buf);
    void GetLongArrayRegion(jlongArray array, jsize start, jsize len, jlong* buf);
    void GetFloatArrayRegion(jfloatArray array, jsize start, jsize len, jfloat* buf);
    void GetDoubleArrayRegion(jdoubleArray array, jsize start, jsize len, jdouble* buf);
    void SetBooleanArrayRegion(jbooleanArray array, jsize start, jsize len, const jboolean* buf);
    void SetByteArrayRegion(jbyteArray array, jsize start, jsize len, const jbyte* buf);
    void SetCharArrayRegion(jcharArray array, jsize start, jsize len, const jchar* buf);
    void SetShortArrayRegion(jshortArray array, jsize start, jsize len, const jshort* buf);
    void SetIntArrayRegion(jintArray array, jsize start, jsize len, const jint* buf);
    void SetLongArrayRegion(jlongArray array, jsize start, jsize len, const jlong* buf);
    void SetFloatArrayRegion(jfloatArray array, jsize start, jsize len, const jfloat* buf);
    void SetDoubleArrayRegion(jdoubleArray array, jsize start, jsize len, const jdouble* buf);
    jint RegisterNatives(jclass clazz, const JNINativeMethod* methods, jint nMethods);
    jint UnregisterNatives(jclass clazz);
    jint MonitorEnter(jobject obj);
    jint MonitorExit(jobject obj);
    jint GetJavaVM(JavaVM** vm);
    void GetStringRegion(jstring str, jsize start, jsize len, jchar* buf);
    void GetStringUTFRegion(jstring str, jsize start, jsize len, char* buf);
    void* GetPrimitiveArrayCritical(jarray array, jboolean* isCopy);
    void ReleasePrimitiveArrayCritical(jarray array, void* carray, jint mode);
    const jchar* GetStringCritical(jstring str, jboolean* isCopy);
    void ReleaseStringCritical(jstring str, const jchar* carray);
    jweak NewWeakGlobalRef(jobject obj);
    void DeleteWeakGlobalRef(jweak obj);
    jboolean ExceptionCheck();
    jobject NewDirectByteBuffer(void* address, jlong capacity);
    void* GetDirectBufferAddress(jobject buf);
    jlong GetDirectBufferCapacity(jobject buf);
    jobjectRefType GetObjectRefType(jobject obj);
};

#define JNIEXPORT
#define JNICALL
#define JNI_VERSION_1_6 0x00010006
#define JNI_OK 0
#define JNI_ERR (-1)
#define JNI_TRUE 1
#define JNI_FALSE 0
"#;

pub const STUB_ANDROID_LOG_H: &str = r#"#pragma once
#include <cstdarg>

enum android_LogPriority {
    ANDROID_LOG_UNKNOWN = 0,
    ANDROID_LOG_DEFAULT = 1,
    ANDROID_LOG_VERBOSE = 2,
    ANDROID_LOG_DEBUG = 3,
    ANDROID_LOG_INFO = 4,
    ANDROID_LOG_WARN = 5,
    ANDROID_LOG_ERROR = 6,
    ANDROID_LOG_FATAL = 7,
    ANDROID_LOG_SILENT = 8,
};

extern "C" {
int __android_log_write(int prio, const char* tag, const char* text);
int __android_log_print(int prio, const char* tag, const char* fmt, ...);
int __android_log_vprint(int prio, const char* tag, const char* fmt, va_list ap);
}
"#;

pub const STUB_GLES3_H: &str = r#"#pragma once
#include <cstdint>

using GLenum = uint32_t;
using GLboolean = uint8_t;
using GLbitfield = uint32_t;
using GLbyte = int8_t;
using GLshort = int16_t;
using GLint = int32_t;
using GLsizei = int32_t;
using GLubyte = uint8_t;
using GLushort = uint16_t;
using GLuint = uint32_t;
using GLfloat = float;
using GLclampf = float;
using GLchar = char;
using GLsizeiptr = intptr_t;
using GLintptr = intptr_t;

constexpr GLenum GL_POINTS = 0x0000;
constexpr GLenum GL_LINES = 0x0001;
constexpr GLenum GL_LINE_LOOP = 0x0002;
constexpr GLenum GL_LINE_STRIP = 0x0003;
constexpr GLenum GL_TRIANGLES = 0x0004;
constexpr GLenum GL_TRIANGLE_STRIP = 0x0005;
constexpr GLenum GL_TRIANGLE_FAN = 0x0006;
constexpr GLenum GL_NEVER = 0x0200;
constexpr GLenum GL_LESS = 0x0201;
constexpr GLenum GL_EQUAL = 0x0202;
constexpr GLenum GL_LEQUAL = 0x0203;
constexpr GLenum GL_GREATER = 0x0204;
constexpr GLenum GL_NOTEQUAL = 0x0205;
constexpr GLenum GL_GEQUAL = 0x0206;
constexpr GLenum GL_ALWAYS = 0x0207;
constexpr GLenum GL_SRC_COLOR = 0x0300;
constexpr GLenum GL_ONE_MINUS_SRC_COLOR = 0x0301;
constexpr GLenum GL_SRC_ALPHA = 0x0302;
constexpr GLenum GL_ONE_MINUS_SRC_ALPHA = 0x0303;
constexpr GLenum GL_DST_ALPHA = 0x0304;
constexpr GLenum GL_ONE_MINUS_DST_ALPHA = 0x0305;
constexpr GLenum GL_DST_COLOR = 0x0306;
constexpr GLenum GL_ONE_MINUS_DST_COLOR = 0x0307;
constexpr GLenum GL_FRONT = 0x0404;
constexpr GLenum GL_BACK = 0x0405;
constexpr GLenum GL_CULL_FACE = 0x0B44;
constexpr GLenum GL_DEPTH_TEST = 0x0B71;
constexpr GLenum GL_STENCIL_TEST = 0x0B90;
constexpr GLenum GL_BLEND = 0x0BE2;
constexpr GLenum GL_SCISSOR_TEST = 0x0C11;
constexpr GLenum GL_UNPACK_ALIGNMENT = 0x0CF5;
constexpr GLenum GL_PACK_ALIGNMENT = 0x0D05;
constexpr GLenum GL_TEXTURE_2D = 0x0DE1;
constexpr GLenum GL_BYTE = 0x1400;
constexpr GLenum GL_UNSIGNED_BYTE = 0x1401;
constexpr GLenum GL_SHORT = 0x1402;
constexpr GLenum GL_UNSIGNED_SHORT = 0x1403;
constexpr GLenum GL_INT = 0x1404;
constexpr GLenum GL_UNSIGNED_INT = 0x1405;
constexpr GLenum GL_FLOAT = 0x1406;
constexpr GLenum GL_HALF_FLOAT = 0x140B;
constexpr GLenum GL_DEPTH_COMPONENT = 0x1902;
constexpr GLenum GL_ALPHA = 0x1906;
constexpr GLenum GL_RGB = 0x1907;
constexpr GLenum GL_RGBA = 0x1908;
constexpr GLenum GL_LUMINANCE = 0x1909;
constexpr GLenum GL_LUMINANCE_ALPHA = 0x190A;
constexpr GLenum GL_NEAREST = 0x2600;
constexpr GLenum GL_LINEAR = 0x2601;
constexpr GLenum GL_NEAREST_MIPMAP_NEAREST = 0x2700;
constexpr GLenum GL_LINEAR_MIPMAP_NEAREST = 0x2701;
constexpr GLenum GL_NEAREST_MIPMAP_LINEAR = 0x2702;
constexpr GLenum GL_LINEAR_MIPMAP_LINEAR = 0x2703;
constexpr GLenum GL_TEXTURE_MAG_FILTER = 0x2800;
constexpr GLenum GL_TEXTURE_MIN_FILTER = 0x2801;
constexpr GLenum GL_TEXTURE_WRAP_S = 0x2802;
constexpr GLenum GL_TEXTURE_WRAP_T = 0x2803;
constexpr GLenum GL_REPEAT = 0x2901;
constexpr GLenum GL_COLOR_BUFFER_BIT = 0x4000;
constexpr GLenum GL_DEPTH_BUFFER_BIT = 0x0100;
constexpr GLenum GL_STENCIL_BUFFER_BIT = 0x0400;
constexpr GLenum GL_FUNC_ADD = 0x8006;
constexpr GLenum GL_RGB8 = 0x8051;
constexpr GLenum GL_RGBA8 = 0x8058;
constexpr GLenum GL_CLAMP_TO_EDGE = 0x812F;
constexpr GLenum GL_R8 = 0x8229;
constexpr GLenum GL_RG8 = 0x822B;
constexpr GLenum GL_MIRRORED_REPEAT = 0x8370;
constexpr GLenum GL_TEXTURE0 = 0x84C0;
constexpr GLenum GL_TEXTURE1 = 0x84C1;
constexpr GLenum GL_TEXTURE2 = 0x84C2;
constexpr GLenum GL_TEXTURE3 = 0x84C3;
constexpr GLenum GL_TEXTURE4 = 0x84C4;
constexpr GLenum GL_TEXTURE5 = 0x84C5;
constexpr GLenum GL_TEXTURE6 = 0x84C6;
constexpr GLenum GL_TEXTURE7 = 0x84C7;
constexpr GLenum GL_RGBA32F = 0x8814;
constexpr GLenum GL_RGBA16F = 0x881A;
constexpr GLenum GL_ARRAY_BUFFER = 0x8892;
constexpr GLenum GL_ELEMENT_ARRAY_BUFFER = 0x8893;
constexpr GLenum GL_STATIC_DRAW = 0x88E4;
constexpr GLenum GL_DYNAMIC_DRAW = 0x88E8;
constexpr GLenum GL_FRAGMENT_SHADER = 0x8B30;
constexpr GLenum GL_VERTEX_SHADER = 0x8B31;
constexpr GLenum GL_COMPILE_STATUS = 0x8B81;
constexpr GLenum GL_LINK_STATUS = 0x8B82;
constexpr GLenum GL_INFO_LOG_LENGTH = 0x8B84;
constexpr GLenum GL_FRAMEBUFFER_COMPLETE = 0x8CD5;
constexpr GLenum GL_COLOR_ATTACHMENT0 = 0x8CE0;
constexpr GLenum GL_COLOR_ATTACHMENT1 = 0x8CE1;
constexpr GLenum GL_COLOR_ATTACHMENT2 = 0x8CE2;
constexpr GLenum GL_COLOR_ATTACHMENT3 = 0x8CE3;
constexpr GLenum GL_DEPTH_ATTACHMENT = 0x8D00;
constexpr GLenum GL_FRAMEBUFFER = 0x8D40;
constexpr GLenum GL_RENDERBUFFER = 0x8D41;
constexpr GLenum GL_TEXTURE_EXTERNAL_OES = 0x8D65;

extern "C" {
void glActiveTexture(GLenum texture);
void glAttachShader(GLuint program, GLuint shader);
void glBindAttribLocation(GLuint program, GLuint index, const GLchar* name);
void glBindBuffer(GLenum target, GLuint buffer);
void glBindFramebuffer(GLenum target, GLuint framebuffer);
void glBindRenderbuffer(GLenum target, GLuint renderbuffer);
void glBindTexture(GLenum target, GLuint texture);
void glBlendColor(GLfloat red, GLfloat green, GLfloat blue, GLfloat alpha);
void glBlendEquation(GLenum mode);
void glBlendFunc(GLenum sfactor, GLenum dfactor);
void glBlendFuncSeparate(GLenum sfactorRGB, GLenum dfactorRGB, GLenum sfactorAlpha, GLenum dfactorAlpha);
void glBufferData(GLenum target, GLsizeiptr size, const void* data, GLenum usage);
GLenum glCheckFramebufferStatus(GLenum target);
void glClear(GLbitfield mask);
void glClearColor(GLfloat red, GLfloat green, GLfloat blue, GLfloat alpha);
void glCompileShader(GLuint shader);
GLuint glCreateProgram();
GLuint glCreateShader(GLenum type);
void glDeleteBuffers(GLsizei n, const GLuint* buffers);
void glDeleteFramebuffers(GLsizei n, const GLuint* framebuffers);
void glDeleteProgram(GLuint program);
void glDeleteRenderbuffers(GLsizei n, const GLuint* renderbuffers);
void glDeleteShader(GLuint shader);
void glDeleteTextures(GLsizei n, const GLuint* textures);
void glDepthFunc(GLenum func);
void glDisable(GLenum cap);
void glDisableVertexAttribArray(GLuint index);
void glDrawArrays(GLenum mode, GLint first, GLsizei count);
void glDrawElements(GLenum mode, GLsizei count, GLenum type, const void* indices);
void glEnable(GLenum cap);
void glEnableVertexAttribArray(GLuint index);
void glFinish();
void glFlush();
void glFramebufferTexture2D(GLenum target, GLenum attachment, GLenum textarget, GLuint texture, GLint level);
void glGenBuffers(GLsizei n, GLuint* buffers);
void glGenFramebuffers(GLsizei n, GLuint* framebuffers);
void glGenRenderbuffers(GLsizei n, GLuint* renderbuffers);
void glGenTextures(GLsizei n, GLuint* textures);
void glGenerateMipmap(GLenum target);
GLint glGetAttribLocation(GLuint program, const GLchar* name);
GLenum glGetError();
void glGetIntegerv(GLenum pname, GLint* data);
void glGetProgramInfoLog(GLuint program, GLsizei bufSize, GLsizei* length, GLchar* infoLog);
void glGetProgramiv(GLuint program, GLenum pname, GLint* params);
void glGetShaderInfoLog(GLuint shader, GLsizei bufSize, GLsizei* length, GLchar* infoLog);
void glGetShaderiv(GLuint shader, GLenum pname, GLint* params);
GLint glGetUniformLocation(GLuint program, const GLchar* name);
void glLinkProgram(GLuint program);
void glPixelStorei(GLenum pname, GLint param);
void glReadPixels(GLint x, GLint y, GLsizei width, GLsizei height, GLenum format, GLenum type, void* pixels);
void glScissor(GLint x, GLint y, GLsizei width, GLsizei height);
void glShaderSource(GLuint shader, GLsizei count, const GLchar* const* string, const GLint* length);
void glTexImage2D(GLenum target, GLint level, GLint internalformat, GLsizei width, GLsizei height, GLint border, GLenum format, GLenum type, const void* pixels);
void glTexParameterf(GLenum target, GLenum pname, GLfloat param);
void glTexParameteri(GLenum target, GLenum pname, GLint param);
void glTexSubImage2D(GLenum target, GLint level, GLint xoffset, GLint yoffset, GLsizei width, GLsizei height, GLenum format, GLenum type, const void* pixels);
void glUniform1f(GLint location, GLfloat v0);
void glUniform1fv(GLint location, GLsizei count, const GLfloat* value);
void glUniform1i(GLint location, GLint v0);
void glUniform2f(GLint location, GLfloat v0, GLfloat v1);
void glUniform2fv(GLint location, GLsizei count, const GLfloat* value);
void glUniform3f(GLint location, GLfloat v0, GLfloat v1, GLfloat v2);
void glUniform3fv(GLint location, GLsizei count, const GLfloat* value);
void glUniform4f(GLint location, GLfloat v0, GLfloat v1, GLfloat v2, GLfloat v3);
void glUniform4fv(GLint location, GLsizei count, const GLfloat* value);
void glUniformMatrix3fv(GLint location, GLsizei count, GLboolean transpose, const GLfloat* value);
void glUniformMatrix4fv(GLint location, GLsizei count, GLboolean transpose, const GLfloat* value);
void glUseProgram(GLuint program);
void glVertexAttribPointer(GLuint index, GLint size, GLenum type, GLboolean normalized, GLsizei stride, const void* pointer);
void glViewport(GLint x, GLint y, GLsizei width, GLsizei height);
GLboolean glIsTexture(GLuint texture);
GLboolean glIsBuffer(GLuint buffer);
GLboolean glIsFramebuffer(GLuint framebuffer);
GLboolean glIsRenderbuffer(GLuint renderbuffer);
GLboolean glIsProgram(GLuint program);
GLboolean glIsShader(GLuint shader);
const GLubyte* glGetString(GLenum name);
const GLubyte* glGetStringi(GLenum name, GLuint index);
void glBindVertexArray(GLuint array);
void glGenVertexArrays(GLsizei n, GLuint* arrays);
void glDeleteVertexArrays(GLsizei n, const GLuint* arrays);
void glFramebufferRenderbuffer(GLenum target, GLenum attachment, GLenum renderbuffertarget, GLuint renderbuffer);
void glRenderbufferStorage(GLenum target, GLenum internalformat, GLsizei width, GLsizei height);
void glCopyTexSubImage2D(GLenum target, GLint level, GLint xoffset, GLint yoffset, GLint x, GLint y, GLsizei width, GLsizei height);
void glCompressedTexImage2D(GLenum target, GLint level, GLenum internalformat, GLsizei width, GLsizei height, GLint border, GLsizei imageSize, const void* data);
void glUniformMatrix2fv(GLint location, GLsizei count, GLboolean transpose, const GLfloat* value);
void glUniform1iv(GLint location, GLsizei count, const GLint* value);
void glUniform2iv(GLint location, GLsizei count, const GLint* value);
void glUniform3iv(GLint location, GLsizei count, const GLint* value);
void glUniform4iv(GLint location, GLsizei count, const GLint* value);
using GLsync = struct __GLsync*;
using GLuint64 = uint64_t;
using GLint64 = int64_t;
GLsync glFenceSync(GLenum condition, GLbitfield flags);
void glDeleteSync(GLsync sync);
GLenum glClientWaitSync(GLsync sync, GLbitfield flags, GLuint64 timeout);
void glWaitSync(GLsync sync, GLbitfield flags, GLuint64 timeout);
void glBlitFramebuffer(GLint srcX0, GLint srcY0, GLint srcX1, GLint srcY1, GLint dstX0, GLint dstY0, GLint dstX1, GLint dstY1, GLbitfield mask, GLenum filter);
void glRenderbufferStorageMultisample(GLenum target, GLsizei samples, GLenum internalformat, GLsizei width, GLsizei height);
void glGetBooleanv(GLenum pname, GLboolean* data);
void glGetFloatv(GLenum pname, GLfloat* data);
void glClearDepthf(GLfloat d);
void glDepthMask(GLboolean flag);
void glClearStencil(GLint s);
void glFrontFace(GLenum mode);
void glCullFace(GLenum mode);
void glColorMask(GLboolean red, GLboolean green, GLboolean blue, GLboolean alpha);
void glStencilFunc(GLenum func, GLint ref, GLuint mask);
void glStencilFuncSeparate(GLenum face, GLenum func, GLint ref, GLuint mask);
void glStencilOp(GLenum fail, GLenum zfail, GLenum zpass);
void glStencilOpSeparate(GLenum face, GLenum sfail, GLenum dpfail, GLenum dppass);
void glStencilMask(GLuint mask);
void glStencilMaskSeparate(GLenum face, GLuint mask);
void glBlendEquationSeparate(GLenum modeRGB, GLenum modeAlpha);
void glDrawBuffers(GLsizei n, const GLenum* bufs);
}
"#;

pub const STUB_EGL_H: &str = r#"#pragma once
#include <cstdint>
using EGLDisplay = void*;
using EGLContext = void*;
using EGLSurface = void*;
using EGLConfig = void*;
using EGLClientBuffer = void*;
using EGLImageKHR = void*;
using EGLNativeWindowType = void*;
using EGLNativeDisplayType = void*;
using EGLBoolean = uint32_t;
using EGLint = int32_t;
using EGLenum = uint32_t;
using __eglMustCastToProperFunctionPointerType = void (*)();
#define EGL_FALSE 0
#define EGL_TRUE 1
#define EGL_SUCCESS 0x3000
#define EGL_NO_DISPLAY ((EGLDisplay)0)
#define EGL_NO_CONTEXT ((EGLContext)0)
#define EGL_NO_SURFACE ((EGLSurface)0)
#define EGL_NO_IMAGE_KHR ((EGLImageKHR)0)
#define EGL_DEFAULT_DISPLAY ((EGLNativeDisplayType)0)
extern "C" {
EGLint eglGetError();
EGLDisplay eglGetDisplay(EGLNativeDisplayType display_id);
EGLDisplay eglGetCurrentDisplay();
EGLContext eglGetCurrentContext();
EGLSurface eglGetCurrentSurface(EGLint readdraw);
EGLBoolean eglInitialize(EGLDisplay dpy, EGLint* major, EGLint* minor);
EGLBoolean eglTerminate(EGLDisplay dpy);
const char* eglQueryString(EGLDisplay dpy, EGLint name);
EGLBoolean eglChooseConfig(EGLDisplay dpy, const EGLint* attrib_list, EGLConfig* configs, EGLint config_size, EGLint* num_config);
EGLContext eglCreateContext(EGLDisplay dpy, EGLConfig config, EGLContext share_context, const EGLint* attrib_list);
EGLBoolean eglDestroyContext(EGLDisplay dpy, EGLContext ctx);
EGLSurface eglCreateWindowSurface(EGLDisplay dpy, EGLConfig config, EGLNativeWindowType win, const EGLint* attrib_list);
EGLSurface eglCreatePbufferSurface(EGLDisplay dpy, EGLConfig config, const EGLint* attrib_list);
EGLBoolean eglDestroySurface(EGLDisplay dpy, EGLSurface surface);
EGLBoolean eglMakeCurrent(EGLDisplay dpy, EGLSurface draw, EGLSurface read, EGLContext ctx);
EGLBoolean eglSwapBuffers(EGLDisplay dpy, EGLSurface surface);
EGLBoolean eglQuerySurface(EGLDisplay dpy, EGLSurface surface, EGLint attribute, EGLint* value);
__eglMustCastToProperFunctionPointerType eglGetProcAddress(const char* procname);
}
"#;

/// Portable Win32 / DirectX / COM SDK stub header for reconstructed Windows PE (`x86`/`x86_64`) projects.
/// Guarded so it never conflicts when compiling against real `<windows.h>`.
pub const STUB_WINDOWS_CUTS_H: &str = r#"#pragma once
#include <cstddef>
#include <cstdint>
#if !defined(_WINDOWS_) && !defined(_WINDEF_) && !defined(_INC_WINDOWS)
using HANDLE = void*;
using HWND = void*;
using HMODULE = void*;
using HINSTANCE = void*;
using HKEY = void*;
using HDC = void*;
using HGLRC = void*;
using DWORD = uint32_t;
using WORD = uint16_t;
using BYTE = uint8_t;
using BOOL = int32_t;
using LONG = int32_t;
using ULONG = uint32_t;
using UINT = uint32_t;
using HRESULT = int32_t;
using LRESULT = intptr_t;
using WPARAM = uintptr_t;
using LPARAM = intptr_t;
using LPCSTR = const char*;
using LPSTR = char*;
using LPCWSTR = const wchar_t*;
using LPWSTR = wchar_t*;
using LPVOID = void*;
using LPCVOID = const void*;
using PVOID = void*;
using PCVOID = const void*;
using PCSZ = char*;
using PCSTR = const char*;
using PCWSTR = const wchar_t*;
using PSTR = char*;
using PWSTR = wchar_t*;
using NTSTATUS = int32_t;
using LCID = uint32_t;
using LANGID = uint16_t;
using ATOM = uint16_t;
using COLORREF = uint32_t;
using SIZE_T = size_t;
using PSIZE_T = size_t*;
using ULONG_PTR = uintptr_t;
using LONG_PTR = intptr_t;
using UINT_PTR = uintptr_t;
using INT_PTR = intptr_t;
using DWORD_PTR = uintptr_t;
using ULONGLONG = uint64_t;
using LONGLONG = int64_t;
using PDWORD = uint32_t*;
using LPDWORD = uint32_t*;
using PULONG = uint32_t*;
using PBOOL = int32_t*;
using LPBOOL = int32_t*;
using PLONG = int32_t*;
using PBYTE = uint8_t*;
using LPBYTE = uint8_t*;
using PWORD = uint16_t*;
using LPWORD = uint16_t*;
using PUINT = uint32_t*;
using PHKEY = HKEY*;
using HICON = void*;
using HBRUSH = void*;
using HFONT = void*;
using HBITMAP = void*;
using HGLOBAL = void*;
using HLOCAL = void*;
using HRSRC = void*;
using HMENU = void*;
using HCURSOR = void*;
using FARPROC = intptr_t (*)();
using PROC = intptr_t (*)();
using _PVFV = void (*)();
using _PIFV = int (*)();
using PRUNTIME_FUNCTION = void*;
using RUNTIME_FUNCTION = struct { uint32_t BeginAddress; uint32_t EndAddress; uint32_t UnwindData; };
using UNICODE_STRING = struct { uint16_t Length; uint16_t MaximumLength; wchar_t* Buffer; };
using PUNICODE_STRING = UNICODE_STRING*;
using ANSI_STRING = struct { uint16_t Length; uint16_t MaximumLength; char* Buffer; };
using PANSI_STRING = ANSI_STRING*;
using LIST_ENTRY = struct _LIST_ENTRY { struct _LIST_ENTRY* Flink; struct _LIST_ENTRY* Blink; };
using PLIST_ENTRY = LIST_ENTRY*;
using CRITICAL_SECTION = struct { uint64_t _opaque[5]; };
using LPCRITICAL_SECTION = CRITICAL_SECTION*;
using SECURITY_ATTRIBUTES = struct { uint32_t nLength; void* lpSecurityDescriptor; int32_t bInheritHandle; };
using LPSECURITY_ATTRIBUTES = SECURITY_ATTRIBUTES*;
using OVERLAPPED = struct { uintptr_t Internal; uintptr_t InternalHigh; uint64_t Offset; void* hEvent; };
using LPOVERLAPPED = OVERLAPPED*;
using FILETIME = struct { uint32_t dwLowDateTime; uint32_t dwHighDateTime; };
using SYSTEMTIME = struct { uint16_t wYear; uint16_t wMonth; uint16_t wDayOfWeek; uint16_t wDay; uint16_t wHour; uint16_t wMinute; uint16_t wSecond; uint16_t wMilliseconds; };
using LARGE_INTEGER = union { int64_t QuadPart; struct { uint32_t LowPart; int32_t HighPart; }; };
using ULARGE_INTEGER = union { uint64_t QuadPart; struct { uint32_t LowPart; uint32_t HighPart; }; };
using PEXCEPTION_RECORD = void*;
using PCONTEXT = void*;
using PDISPATCHER_CONTEXT = void*;
using PUNWIND_HISTORY_TABLE = void*;
struct GUID { uint32_t Data1; uint16_t Data2; uint16_t Data3; uint8_t Data4[8]; };
using REFIID = const GUID&;
using REFCLSID = const GUID&;
#endif

// Common Win32 / Direct3D9 / COM symbolic constants (safe inline constexpr)
namespace cuts_win32 {
inline constexpr uint32_t kGenericRead = 0x80000000u;
inline constexpr uint32_t kGenericWrite = 0x40000000u;
inline constexpr uint32_t kFileShareRead = 0x00000001u;
inline constexpr uint32_t kOpenExisting = 3u;
inline constexpr uint32_t kCreateAlways = 2u;
inline constexpr uint32_t kPageReadWrite = 0x04u;
inline constexpr uint32_t kPageExecuteReadWrite = 0x40u;
inline constexpr uint32_t kMemCommit = 0x1000u;
inline constexpr uint32_t kMemReserve = 0x2000u;
inline constexpr uint32_t kMemRelease = 0x8000u;
inline constexpr uint32_t kInfinite = 0xFFFFFFFFu;
inline constexpr int32_t kSOk = 0;
inline constexpr int32_t kEFail = static_cast<int32_t>(0x80004005u);
}
"#;

/// Host-side no-op stub implementations for `extern "C"` SDK functions used only when
/// linking a reconstructed project into a standalone host shared library (`--verify-link`).
pub const SDK_STUBS_IMPL_CPP: &str = r#"// Auto-generated host link stubs for SDK extern "C" symbols (excluded on Android).
#include <cstdint>
#include <jni.h>
#include <android/log.h>
#include <GLES3/gl3.h>
#include <EGL/egl.h>

extern "C" {
int __android_log_write(int, const char*, const char*) { return 0; }
int __android_log_print(int, const char*, const char*, ...) { return 0; }
int __android_log_vprint(int, const char*, const char*, va_list) { return 0; }
void glActiveTexture(GLenum) {}
void glAttachShader(GLuint, GLuint) {}
void glBindAttribLocation(GLuint, GLuint, const GLchar*) {}
void glBindBuffer(GLenum, GLuint) {}
void glBindFramebuffer(GLenum, GLuint) {}
void glBindRenderbuffer(GLenum, GLuint) {}
void glBindTexture(GLenum, GLuint) {}
void glBlendColor(GLfloat, GLfloat, GLfloat, GLfloat) {}
void glBlendEquation(GLenum) {}
void glBlendFunc(GLenum, GLenum) {}
void glBlendFuncSeparate(GLenum, GLenum, GLenum, GLenum) {}
void glBufferData(GLenum, GLsizeiptr, const void*, GLenum) {}
GLenum glCheckFramebufferStatus(GLenum) { return GL_FRAMEBUFFER_COMPLETE; }
void glClear(GLbitfield) {}
void glClearColor(GLfloat, GLfloat, GLfloat, GLfloat) {}
void glCompileShader(GLuint) {}
GLuint glCreateProgram() { return 0; }
GLuint glCreateShader(GLenum) { return 0; }
void glDeleteBuffers(GLsizei, const GLuint*) {}
void glDeleteFramebuffers(GLsizei, const GLuint*) {}
void glDeleteProgram(GLuint) {}
void glDeleteRenderbuffers(GLsizei, const GLuint*) {}
void glDeleteShader(GLuint) {}
void glDeleteTextures(GLsizei, const GLuint*) {}
void glDepthFunc(GLenum) {}
void glDisable(GLenum) {}
void glDisableVertexAttribArray(GLuint) {}
void glDrawArrays(GLenum, GLint, GLsizei) {}
void glDrawElements(GLenum, GLsizei, GLenum, const void*) {}
void glEnable(GLenum) {}
void glEnableVertexAttribArray(GLuint) {}
void glFinish() {}
void glFlush() {}
void glFramebufferTexture2D(GLenum, GLenum, GLenum, GLuint, GLint) {}
void glGenBuffers(GLsizei, GLuint*) {}
void glGenFramebuffers(GLsizei, GLuint*) {}
void glGenRenderbuffers(GLsizei, GLuint*) {}
void glGenTextures(GLsizei, GLuint*) {}
void glGenerateMipmap(GLenum) {}
GLint glGetAttribLocation(GLuint, const GLchar*) { return -1; }
GLenum glGetError() { return 0; }
void glGetIntegerv(GLenum, GLint*) {}
void glGetProgramInfoLog(GLuint, GLsizei, GLsizei*, GLchar*) {}
void glGetProgramiv(GLuint, GLenum, GLint*) {}
void glGetShaderInfoLog(GLuint, GLsizei, GLsizei*, GLchar*) {}
void glGetShaderiv(GLuint, GLenum, GLint*) {}
GLint glGetUniformLocation(GLuint, const GLchar*) { return -1; }
void glLinkProgram(GLuint) {}
void glPixelStorei(GLenum, GLint) {}
void glReadPixels(GLint, GLint, GLsizei, GLsizei, GLenum, GLenum, void*) {}
void glScissor(GLint, GLint, GLsizei, GLsizei) {}
void glShaderSource(GLuint, GLsizei, const GLchar* const*, const GLint*) {}
void glTexImage2D(GLenum, GLint, GLint, GLsizei, GLsizei, GLint, GLenum, GLenum, const void*) {}
void glTexParameterf(GLenum, GLenum, GLfloat) {}
void glTexParameteri(GLenum, GLenum, GLint) {}
void glTexSubImage2D(GLenum, GLint, GLint, GLint, GLsizei, GLsizei, GLenum, GLenum, const void*) {}
void glUniform1f(GLint, GLfloat) {}
void glUniform1fv(GLint, GLsizei, const GLfloat*) {}
void glUniform1i(GLint, GLint) {}
void glUniform2f(GLint, GLfloat, GLfloat) {}
void glUniform2fv(GLint, GLsizei, const GLfloat*) {}
void glUniform3f(GLint, GLfloat, GLfloat, GLfloat) {}
void glUniform3fv(GLint, GLsizei, const GLfloat*) {}
void glUniform4f(GLint, GLfloat, GLfloat, GLfloat, GLfloat) {}
void glUniform4fv(GLint, GLsizei, const GLfloat*) {}
void glUniformMatrix2fv(GLint, GLsizei, GLboolean, const GLfloat*) {}
void glUniformMatrix3fv(GLint, GLsizei, GLboolean, const GLfloat*) {}
void glUniformMatrix4fv(GLint, GLsizei, GLboolean, const GLfloat*) {}
void glUniform1iv(GLint, GLsizei, const GLint*) {}
void glUniform2iv(GLint, GLsizei, const GLint*) {}
void glUniform3iv(GLint, GLsizei, const GLint*) {}
void glUniform4iv(GLint, GLsizei, const GLint*) {}
void glUseProgram(GLuint) {}
void glVertexAttribPointer(GLuint, GLint, GLenum, GLboolean, GLsizei, const void*) {}
void glViewport(GLint, GLint, GLsizei, GLsizei) {}
GLboolean glIsTexture(GLuint) { return 0; }
GLboolean glIsBuffer(GLuint) { return 0; }
GLboolean glIsFramebuffer(GLuint) { return 0; }
GLboolean glIsRenderbuffer(GLuint) { return 0; }
GLboolean glIsProgram(GLuint) { return 0; }
GLboolean glIsShader(GLuint) { return 0; }
const GLubyte* glGetString(GLenum) { return nullptr; }
const GLubyte* glGetStringi(GLenum, GLuint) { return nullptr; }
void glBindVertexArray(GLuint) {}
void glGenVertexArrays(GLsizei, GLuint*) {}
void glDeleteVertexArrays(GLsizei, const GLuint*) {}
void glFramebufferRenderbuffer(GLenum, GLenum, GLenum, GLuint) {}
void glRenderbufferStorage(GLenum, GLenum, GLsizei, GLsizei) {}
void glCopyTexSubImage2D(GLenum, GLint, GLint, GLint, GLint, GLint, GLsizei, GLsizei) {}
void glCompressedTexImage2D(GLenum, GLint, GLenum, GLsizei, GLsizei, GLint, GLsizei, const void*) {}
GLsync glFenceSync(GLenum, GLbitfield) { return nullptr; }
void glDeleteSync(GLsync) {}
GLenum glClientWaitSync(GLsync, GLbitfield, GLuint64) { return 0; }
void glWaitSync(GLsync, GLbitfield, GLuint64) {}
void glBlitFramebuffer(GLint, GLint, GLint, GLint, GLint, GLint, GLint, GLint, GLbitfield, GLenum) {}
void glRenderbufferStorageMultisample(GLenum, GLsizei, GLenum, GLsizei, GLsizei) {}
void glGetBooleanv(GLenum, GLboolean*) {}
void glGetFloatv(GLenum, GLfloat*) {}
void glClearDepthf(GLfloat) {}
void glDepthMask(GLboolean) {}
void glClearStencil(GLint) {}
void glFrontFace(GLenum) {}
void glCullFace(GLenum) {}
void glColorMask(GLboolean, GLboolean, GLboolean, GLboolean) {}
void glStencilFunc(GLenum, GLint, GLuint) {}
void glStencilFuncSeparate(GLenum, GLenum, GLint, GLuint) {}
void glStencilOp(GLenum, GLenum, GLenum) {}
void glStencilOpSeparate(GLenum, GLenum, GLenum, GLenum) {}
void glStencilMask(GLuint) {}
void glStencilMaskSeparate(GLenum, GLuint) {}
void glBlendEquationSeparate(GLenum, GLenum) {}
void glDrawBuffers(GLsizei, const GLenum*) {}
EGLint eglGetError() { return EGL_SUCCESS; }
EGLDisplay eglGetDisplay(EGLNativeDisplayType) { return EGL_NO_DISPLAY; }
EGLDisplay eglGetCurrentDisplay() { return EGL_NO_DISPLAY; }
EGLContext eglGetCurrentContext() { return EGL_NO_CONTEXT; }
EGLSurface eglGetCurrentSurface(EGLint) { return EGL_NO_SURFACE; }
EGLBoolean eglInitialize(EGLDisplay, EGLint*, EGLint*) { return EGL_FALSE; }
EGLBoolean eglTerminate(EGLDisplay) { return EGL_FALSE; }
const char* eglQueryString(EGLDisplay, EGLint) { return ""; }
EGLBoolean eglChooseConfig(EGLDisplay, const EGLint*, EGLConfig*, EGLint, EGLint*) { return EGL_FALSE; }
EGLContext eglCreateContext(EGLDisplay, EGLConfig, EGLContext, const EGLint*) { return EGL_NO_CONTEXT; }
EGLBoolean eglDestroyContext(EGLDisplay, EGLContext) { return EGL_FALSE; }
EGLSurface eglCreateWindowSurface(EGLDisplay, EGLConfig, EGLNativeWindowType, const EGLint*) { return EGL_NO_SURFACE; }
EGLSurface eglCreatePbufferSurface(EGLDisplay, EGLConfig, const EGLint*) { return EGL_NO_SURFACE; }
EGLBoolean eglDestroySurface(EGLDisplay, EGLSurface) { return EGL_FALSE; }
EGLBoolean eglMakeCurrent(EGLDisplay, EGLSurface, EGLSurface, EGLContext) { return EGL_FALSE; }
EGLBoolean eglSwapBuffers(EGLDisplay, EGLSurface) { return EGL_FALSE; }
EGLBoolean eglQuerySurface(EGLDisplay, EGLSurface, EGLint, EGLint*) { return EGL_FALSE; }
__eglMustCastToProperFunctionPointerType eglGetProcAddress(const char*) { return nullptr; }
}
"#;

/// Materialize `include/cuts_runtime.hpp` and `include/sdk_stubs/*` into a
/// generated C++17 project directory.
pub fn write_runtime_and_sdk_stubs(include_dir: &Path) -> Result<Vec<String>> {
    let mut written = Vec::new();
    let files: &[(&str, &str)] = &[
        ("cuts_runtime.hpp", CUTS_RUNTIME_HPP),
        ("sdk_stubs/jni.h", STUB_JNI_H),
        ("sdk_stubs/android/log.h", STUB_ANDROID_LOG_H),
        ("sdk_stubs/GLES3/gl3.h", STUB_GLES3_H),
        ("sdk_stubs/GLES2/gl2.h", STUB_GLES3_H),
        ("sdk_stubs/EGL/egl.h", STUB_EGL_H),
        ("windows_cuts.h", STUB_WINDOWS_CUTS_H),
    ];
    for &(rel, content) in files {
        let dest = include_dir.join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&dest, content)?;
        written.push(format!("include/{rel}"));
    }
    Ok(written)
}
