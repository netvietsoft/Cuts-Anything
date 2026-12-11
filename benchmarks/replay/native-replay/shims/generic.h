/* Shim for any other tool's C-like text in the peer comparison (translate.generic_unit).
   Borer's shim plus the Ghidra-style types and helpers several peers print. One header
   for every peer tool; nothing here is specific to one of them. */
#ifndef ZR_GENERIC_H
#define ZR_GENERIC_H
#include "borer.h"
typedef uint8_t undefined;
typedef uint8_t undefined1;
typedef uint16_t undefined2;
typedef uint32_t undefined3;
typedef uint32_t undefined4;
typedef uint64_t undefined5;
typedef uint64_t undefined6;
typedef uint64_t undefined7;
typedef uint64_t undefined8;
typedef uint8_t byte;
typedef uint8_t uchar;
typedef int8_t sbyte;
typedef uint16_t ushort;
typedef uint16_t word;
typedef uint32_t uint;
typedef uint32_t dword;
typedef uint64_t ulong;
typedef uint64_t qword;
typedef int64_t longlong;
typedef uint64_t ulonglong;
typedef uint16_t wchar16;
typedef uint32_t wchar32;
typedef long double float10;
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int8_t i8;
typedef int16_t i16;
typedef int32_t i32;
typedef int64_t i64;
typedef int8_t s8;
typedef int16_t s16;
typedef int32_t s32;
typedef int64_t s64;
typedef zr_u64 code();
#define halt_baddata() zr_stop("halt_baddata")
#define halt_unimplemented() zr_stop("halt_unimplemented")
#define POPCOUNT(x) __builtin_popcountll((uint64_t)(x))
#define CONCAT11(x, y) ((((uint64_t)(x) & 0xffULL) << 8) | ((uint64_t)(y) & 0xffULL))
#define CONCAT12(x, y) ((((uint64_t)(x) & 0xffULL) << 16) | ((uint64_t)(y) & 0xffffULL))
#define CONCAT13(x, y) ((((uint64_t)(x) & 0xffULL) << 24) | ((uint64_t)(y) & 0xffffffULL))
#define CONCAT14(x, y) ((((uint64_t)(x) & 0xffULL) << 32) | ((uint64_t)(y) & 0xffffffffULL))
#define CONCAT15(x, y) ((((uint64_t)(x) & 0xffULL) << 40) | ((uint64_t)(y) & 0xffffffffffULL))
#define CONCAT16(x, y) ((((uint64_t)(x) & 0xffULL) << 48) | ((uint64_t)(y) & 0xffffffffffffULL))
#define CONCAT17(x, y) ((((uint64_t)(x) & 0xffULL) << 56) | ((uint64_t)(y) & 0xffffffffffffffULL))
#define CONCAT21(x, y) ((((uint64_t)(x) & 0xffffULL) << 8) | ((uint64_t)(y) & 0xffULL))
#define CONCAT22(x, y) ((((uint64_t)(x) & 0xffffULL) << 16) | ((uint64_t)(y) & 0xffffULL))
#define CONCAT23(x, y) ((((uint64_t)(x) & 0xffffULL) << 24) | ((uint64_t)(y) & 0xffffffULL))
#define CONCAT24(x, y) ((((uint64_t)(x) & 0xffffULL) << 32) | ((uint64_t)(y) & 0xffffffffULL))
#define CONCAT25(x, y) ((((uint64_t)(x) & 0xffffULL) << 40) | ((uint64_t)(y) & 0xffffffffffULL))
#define CONCAT26(x, y) ((((uint64_t)(x) & 0xffffULL) << 48) | ((uint64_t)(y) & 0xffffffffffffULL))
#define CONCAT31(x, y) ((((uint64_t)(x) & 0xffffffULL) << 8) | ((uint64_t)(y) & 0xffULL))
#define CONCAT32(x, y) ((((uint64_t)(x) & 0xffffffULL) << 16) | ((uint64_t)(y) & 0xffffULL))
#define CONCAT33(x, y) ((((uint64_t)(x) & 0xffffffULL) << 24) | ((uint64_t)(y) & 0xffffffULL))
#define CONCAT34(x, y) ((((uint64_t)(x) & 0xffffffULL) << 32) | ((uint64_t)(y) & 0xffffffffULL))
#define CONCAT35(x, y) ((((uint64_t)(x) & 0xffffffULL) << 40) | ((uint64_t)(y) & 0xffffffffffULL))
#define CONCAT41(x, y) ((((uint64_t)(x) & 0xffffffffULL) << 8) | ((uint64_t)(y) & 0xffULL))
#define CONCAT42(x, y) ((((uint64_t)(x) & 0xffffffffULL) << 16) | ((uint64_t)(y) & 0xffffULL))
#define CONCAT43(x, y) ((((uint64_t)(x) & 0xffffffffULL) << 24) | ((uint64_t)(y) & 0xffffffULL))
#define CONCAT44(x, y) ((((uint64_t)(x) & 0xffffffffULL) << 32) | ((uint64_t)(y) & 0xffffffffULL))
#define CONCAT51(x, y) ((((uint64_t)(x) & 0xffffffffffULL) << 8) | ((uint64_t)(y) & 0xffULL))
#define CONCAT52(x, y) ((((uint64_t)(x) & 0xffffffffffULL) << 16) | ((uint64_t)(y) & 0xffffULL))
#define CONCAT53(x, y) ((((uint64_t)(x) & 0xffffffffffULL) << 24) | ((uint64_t)(y) & 0xffffffULL))
#define CONCAT61(x, y) ((((uint64_t)(x) & 0xffffffffffffULL) << 8) | ((uint64_t)(y) & 0xffULL))
#define CONCAT62(x, y) ((((uint64_t)(x) & 0xffffffffffffULL) << 16) | ((uint64_t)(y) & 0xffffULL))
#define CONCAT71(x, y) ((((uint64_t)(x) & 0xffffffffffffffULL) << 8) | ((uint64_t)(y) & 0xffULL))
#define SUB21(x, o) ((uint64_t)(((uint64_t)(x) >> ((o) * 8)) & 0xffULL))
#define SUB31(x, o) ((uint64_t)(((uint64_t)(x) >> ((o) * 8)) & 0xffULL))
#define SUB32(x, o) ((uint64_t)(((uint64_t)(x) >> ((o) * 8)) & 0xffffULL))
#define SUB41(x, o) ((uint64_t)(((uint64_t)(x) >> ((o) * 8)) & 0xffULL))
#define SUB42(x, o) ((uint64_t)(((uint64_t)(x) >> ((o) * 8)) & 0xffffULL))
#define SUB43(x, o) ((uint64_t)(((uint64_t)(x) >> ((o) * 8)) & 0xffffffULL))
#define SUB51(x, o) ((uint64_t)(((uint64_t)(x) >> ((o) * 8)) & 0xffULL))
#define SUB52(x, o) ((uint64_t)(((uint64_t)(x) >> ((o) * 8)) & 0xffffULL))
#define SUB53(x, o) ((uint64_t)(((uint64_t)(x) >> ((o) * 8)) & 0xffffffULL))
#define SUB54(x, o) ((uint64_t)(((uint64_t)(x) >> ((o) * 8)) & 0xffffffffULL))
#define SUB61(x, o) ((uint64_t)(((uint64_t)(x) >> ((o) * 8)) & 0xffULL))
#define SUB62(x, o) ((uint64_t)(((uint64_t)(x) >> ((o) * 8)) & 0xffffULL))
#define SUB63(x, o) ((uint64_t)(((uint64_t)(x) >> ((o) * 8)) & 0xffffffULL))
#define SUB64(x, o) ((uint64_t)(((uint64_t)(x) >> ((o) * 8)) & 0xffffffffULL))
#define SUB65(x, o) ((uint64_t)(((uint64_t)(x) >> ((o) * 8)) & 0xffffffffffULL))
#define SUB71(x, o) ((uint64_t)(((uint64_t)(x) >> ((o) * 8)) & 0xffULL))
#define SUB72(x, o) ((uint64_t)(((uint64_t)(x) >> ((o) * 8)) & 0xffffULL))
#define SUB73(x, o) ((uint64_t)(((uint64_t)(x) >> ((o) * 8)) & 0xffffffULL))
#define SUB74(x, o) ((uint64_t)(((uint64_t)(x) >> ((o) * 8)) & 0xffffffffULL))
#define SUB75(x, o) ((uint64_t)(((uint64_t)(x) >> ((o) * 8)) & 0xffffffffffULL))
#define SUB76(x, o) ((uint64_t)(((uint64_t)(x) >> ((o) * 8)) & 0xffffffffffffULL))
#define SUB81(x, o) ((uint64_t)(((uint64_t)(x) >> ((o) * 8)) & 0xffULL))
#define SUB82(x, o) ((uint64_t)(((uint64_t)(x) >> ((o) * 8)) & 0xffffULL))
#define SUB83(x, o) ((uint64_t)(((uint64_t)(x) >> ((o) * 8)) & 0xffffffULL))
#define SUB84(x, o) ((uint64_t)(((uint64_t)(x) >> ((o) * 8)) & 0xffffffffULL))
#define SUB85(x, o) ((uint64_t)(((uint64_t)(x) >> ((o) * 8)) & 0xffffffffffULL))
#define SUB86(x, o) ((uint64_t)(((uint64_t)(x) >> ((o) * 8)) & 0xffffffffffffULL))
#define SUB87(x, o) ((uint64_t)(((uint64_t)(x) >> ((o) * 8)) & 0xffffffffffffffULL))
#define ZEXT12(x) ((uint16_t)(uint8_t)(x))
#define SEXT12(x) ((uint16_t)(int16_t)(int8_t)(x))
#define ZEXT14(x) ((uint32_t)(uint8_t)(x))
#define SEXT14(x) ((uint32_t)(int32_t)(int8_t)(x))
#define ZEXT18(x) ((uint64_t)(uint8_t)(x))
#define SEXT18(x) ((uint64_t)(int64_t)(int8_t)(x))
#define ZEXT24(x) ((uint32_t)(uint16_t)(x))
#define SEXT24(x) ((uint32_t)(int32_t)(int16_t)(x))
#define ZEXT28(x) ((uint64_t)(uint16_t)(x))
#define SEXT28(x) ((uint64_t)(int64_t)(int16_t)(x))
#define ZEXT48(x) ((uint64_t)(uint32_t)(x))
#define SEXT48(x) ((uint64_t)(int64_t)(int32_t)(x))
#define CARRY1(a, b) (((uint8_t)(a) + (uint8_t)(b)) < (uint8_t)(a))
#define SCARRY1(a, b) (((int8_t)((uint8_t)(a) + (uint8_t)(b)) < 0) != (((int8_t)(a) < 0) && ((int8_t)(b) < 0)) && (((int8_t)(a) < 0) == ((int8_t)(b) < 0)))
#define SBORROW1(a, b) ((((int8_t)(a) < 0) != ((int8_t)(b) < 0)) && (((int8_t)((uint8_t)(a) - (uint8_t)(b)) < 0) != ((int8_t)(a) < 0)))
#define CARRY2(a, b) (((uint16_t)(a) + (uint16_t)(b)) < (uint16_t)(a))
#define SCARRY2(a, b) (((int16_t)((uint16_t)(a) + (uint16_t)(b)) < 0) != (((int16_t)(a) < 0) && ((int16_t)(b) < 0)) && (((int16_t)(a) < 0) == ((int16_t)(b) < 0)))
#define SBORROW2(a, b) ((((int16_t)(a) < 0) != ((int16_t)(b) < 0)) && (((int16_t)((uint16_t)(a) - (uint16_t)(b)) < 0) != ((int16_t)(a) < 0)))
#define CARRY4(a, b) (((uint32_t)(a) + (uint32_t)(b)) < (uint32_t)(a))
#define SCARRY4(a, b) (((int32_t)((uint32_t)(a) + (uint32_t)(b)) < 0) != (((int32_t)(a) < 0) && ((int32_t)(b) < 0)) && (((int32_t)(a) < 0) == ((int32_t)(b) < 0)))
#define SBORROW4(a, b) ((((int32_t)(a) < 0) != ((int32_t)(b) < 0)) && (((int32_t)((uint32_t)(a) - (uint32_t)(b)) < 0) != ((int32_t)(a) < 0)))
#define CARRY8(a, b) (((uint64_t)(a) + (uint64_t)(b)) < (uint64_t)(a))
#define SCARRY8(a, b) (((int64_t)((uint64_t)(a) + (uint64_t)(b)) < 0) != (((int64_t)(a) < 0) && ((int64_t)(b) < 0)) && (((int64_t)(a) < 0) == ((int64_t)(b) < 0)))
#define SBORROW8(a, b) ((((int64_t)(a) < 0) != ((int64_t)(b) < 0)) && (((int64_t)((uint64_t)(a) - (uint64_t)(b)) < 0) != ((int64_t)(a) < 0)))
#endif
