/* Prelude for angr's structured C (angr 10.0.7 Decompiler, default options), included
   after shims/generic.h. Only angr's own helper names, with angr's meaning. */
#ifndef ZM_ANGR_H
#define ZM_ANGR_H
#include "windows_extra.h"
static inline uint64_t zm_rotl(uint64_t x, uint64_t n, unsigned bits) {
    uint64_t m = bits >= 64 ? ~0ULL : ((1ULL << bits) - 1);
    n %= bits; x &= m;
    return n ? (((x << n) | (x >> (bits - n))) & m) : x;
}
/* __ROL__(x, n) / __ROR__(x, n): rotate x by n within x's own width (angr's Rol/Ror). */
#define __ROL__(x, n) ((__typeof__(x))zm_rotl((uint64_t)(x), (uint64_t)(n), sizeof(x) * 8))
#define __ROR__(x, n) ((__typeof__(x))zm_rotl((uint64_t)(x), (sizeof(x) * 8) - ((uint64_t)(n) % (sizeof(x) * 8)), sizeof(x) * 8))
/* trap and serialising intrinsics: the text claims nothing past a trap, so the run stops
   there; a fence has no value. */
#define __debugbreak() zr_stop("angr __debugbreak")
#define __fastfail(code) zr_stop("angr __fastfail")
#define __rdtsc() (zr_stop("angr __rdtsc"), (uint64_t)0)
#define _mm_mfence() ((void)0)
#define _mm_lfence() ((void)0)
#define _mm_sfence() ((void)0)
#endif
