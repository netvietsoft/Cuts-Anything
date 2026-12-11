/* Prelude for Ghidra-decompiler text (radare2 `pdg` = r2ghidra, rizin `pdg` = rz-ghidra,
   GhidraMCP = Ghidra 12.1.4), included after shims/generic.h. Only Ghidra's own helper
   conventions that generic.h does not already define, each with Ghidra's documented meaning
   (Ghidra's decompiler "pcode op" helpers and its in_/unaff_ register inputs). */
#ifndef ZM_GHIDRA_FAMILY_H
#define ZM_GHIDRA_FAMILY_H
#include "windows_extra.h"
/* Ghidra's odd-width integer types (intN / uintN: N bytes), held in the next C width. */
typedef uint32_t uint3, undefined3_t;
typedef int32_t int3;
typedef uint64_t uint5, uint6, uint7, unkuint9, unkbyte9;
typedef int64_t int5, int6, int7;
typedef int8_t sbyte_t;
typedef int16_t sword;
typedef int32_t sdword;
typedef int64_t sqword;
typedef uint8_t unkbyte1, unkbyte2_t;
typedef uint32_t unkbyte3, unkuint3, unkint3;
typedef uint64_t unkbyte5, unkbyte6, unkbyte7, unkuint5, unkuint6, unkuint7;
/* Ghidra's type for a pointer into a stack it could not resolve. */
typedef uint8_t BADSPACEBASE;
/* The thread pointer registers Ghidra prints as inputs: the harness's fs/gs bases. */
#define in_FS_OFFSET (zr_entry.fs_base)
#define in_GS_OFFSET (zr_entry.gs_base)
typedef uint128_t undefined16;
/* 128-bit pieces (CONCATxy: x bytes high, y bytes low; SUBxy(v, o): y bytes from byte o). */
#define CONCAT88(x, y) ((((uint128_t)(uint64_t)(x)) << 64) | (uint128_t)(uint64_t)(y))
#define CONCAT412(x, y) ((((uint128_t)(uint32_t)(x)) << 96) | ((uint128_t)(y) & (((uint128_t)1 << 96) - 1)))
#define CONCAT124(x, y) ((((uint128_t)(x)) << 32) | (uint128_t)(uint32_t)(y))
#define SUB161(x, o) ((uint64_t)(uint8_t)((uint128_t)(x) >> ((o) * 8)))
#define SUB162(x, o) ((uint64_t)(uint16_t)((uint128_t)(x) >> ((o) * 8)))
#define SUB164(x, o) ((uint64_t)(uint32_t)((uint128_t)(x) >> ((o) * 8)))
#define SUB168(x, o) ((uint64_t)((uint128_t)(x) >> ((o) * 8)))
#define ZEXT816(x) ((uint128_t)(uint64_t)(x))
#define ZEXT416(x) ((uint128_t)(uint32_t)(x))
#define SEXT816(x) ((uint128_t)(int128_t)(int64_t)(x))
#define ZEXT38(x) ((uint64_t)((uint32_t)(x) & 0xffffffu))
#define ZEXT58(x) ((uint64_t)(x) & 0xffffffffffULL)
#define ZEXT68(x) ((uint64_t)(x) & 0xffffffffffffULL)
#define ZEXT78(x) ((uint64_t)(x) & 0xffffffffffffffULL)
#define ZEXT34(x) ((uint32_t)((uint32_t)(x) & 0xffffffu))
#define SEXT24(x) ((uint32_t)(int32_t)(int16_t)(x))
/* Ghidra marks a locked instruction prefix with LOCK()/UNLOCK(): no value. */
#define LOCK() ((void)0)
#define UNLOCK() ((void)0)
/* Ghidra prints trap instructions as calls through swi(n) / software_bkpt(n); the text
   claims nothing about what follows, so the run stops there (like cuts's __opaque). */
#define swi(n) (zr_stop("ghidra swi"), (code *)0)
#define software_bkpt(n) zr_stop("ghidra software_bkpt")
#define software_udf(n, a) zr_stop("ghidra software_udf")
#define SYNC(n) ((void)0)
#define DataMemoryBarrier(n) ((void)0)
#define DataSynchronizationBarrier(n) ((void)0)
#define InstructionSynchronizationBarrier(n) ((void)0)
#endif
