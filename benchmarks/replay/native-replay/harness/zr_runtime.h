/* Runtime interface shared by the replay harness and every generated
 * translation unit. The harness is freestanding (no libc): it runs the
 * original machine code of one function, or a decompiler's C text for it,
 * on one input vector and prints what it observed.
 *
 * Fixed addresses below are the same in both runs, so a pointer the
 * original code passes or stores compares equal to the one the C text
 * computes. They are duplicated in replay/layout.py. */
#ifndef ZR_RUNTIME_H
#define ZR_RUNTIME_H

typedef unsigned char zr_u8;
typedef unsigned short zr_u16;
typedef unsigned int zr_u32;
typedef unsigned long long zr_u64;
typedef long long zr_i64;

#define ZR_BUF_BASE 0x3e00000000ULL   /* input buffers, one 64 KiB slot each */
#define ZR_BUF_COUNT 4
#define ZR_BUF_SLOT 0x10000ULL
#define ZR_BUF_DATA 0x1000ULL         /* data starts one guard page into a slot */
#define ZR_BUF_SIZE 0x4000ULL         /* 16 KiB of data, guard page after */
#define ZR_BUF_ARG 0x2000ULL          /* a pointer argument points this far into the data */
#define ZR_STK_BASE 0x3e10000000ULL   /* fake entry stack */
#define ZR_STK_SIZE 0x40000ULL
#define ZR_STK_ENTRY (ZR_STK_BASE + 0x30000ULL) /* stack pointer at function entry */
#define ZR_TEB_BASE 0x3e20000000ULL   /* x86-64 PE: gs base (TEB); 0x1000 later the PEB */
#define ZR_TLS_BASE 0x3e30000000ULL   /* x86-64 ELF: fs base sits 0x10000 into this */
#define ZR_TLS_SIZE 0x11000ULL
#define ZR_G_BASE 0x3e40000000ULL     /* AArch64 Go: x28 (g) points here */
#define ZR_ALT_BASE 0x3e50000000ULL   /* signal stack */
#define ZR_TRAP_BASE 0x3e60000000ULL  /* import trap page, laid out by image.py */
#define ZR_HSTK_BASE 0x3e70000000ULL  /* the stack a C text runs on: fresh (zero) in every run */
#define ZR_HSTK_SIZE 0x800000ULL
#define ZR_ARENA_BASE 0x3e80000000ULL /* the buffers of the harness (file contents, snapshots) */
#define ZR_ARENA_SIZE 0x1000000000ULL

/* The descriptor on which the launcher (launch.c) leaves the instruction
 * counter of the run, when the host has one. */
#define ZR_COUNTER_FD 200

#define ZR_ABI_MS 1
#define ZR_ABI_SYSV 2
#define ZR_ABI_A64 3

/* Entry register state: the same values seed the original code's registers
 * and the C text's register variables. */
struct zr_regs {
    zr_u64 gpr[32]; /* x86-64: rax rcx rdx rbx rsp rbp rsi rdi r8..r15 (encoding order);
                       AArch64: x0..x30, sp at [31] */
    zr_u64 pc;
    zr_u64 fs_base, gs_base;
};

extern struct zr_regs zr_entry;
extern int zr_abi; /* ZR_ABI_MS, ZR_ABI_SYSV or ZR_ABI_A64: the image's convention */
extern zr_u64 zr_call_return;
/* Set by a text's `return;` in a function declared to return a value: the
 * text claims no result on that path, so the result is not compared. */
extern int zr_result_unclaimed;
#define ZR_NO_RESULT (zr_result_unclaimed = 1, 0)

/* A call the C text makes to a named or numbered function. `id` indexes
 * the generated callee table; args[1..n] are the arguments. */
zr_u64 zr_call(zr_u64 id, zr_u64 n, const zr_u64 *args);
/* The same for a callee that does not return (exit, abort, a failed
 * check): the run ends after the call is recorded. */
zr_u64 zr_call_exit(zr_u64 id, zr_u64 n, const zr_u64 *args) __attribute__((noreturn));
/* A call through a pointer, with the image's calling convention, so a
 * trap at the target records it the way the original call is recorded. */
zr_u64 zr_icall(zr_u64 target, zr_u64 n, const zr_u64 *args);
#define ZR_NARGS(...) ZR_NARGS_(0, ##__VA_ARGS__, 16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0)
#define ZR_NARGS_(_0, _1, _2, _3, _4, _5, _6, _7, _8, _9, _10, _11, _12, _13, _14, _15, _16, N, ...) N
/* The C text reached something it cannot express (unknown continuation,
 * raw fallback, invalid statement): the run stops with that reason. */
void zr_stop(const char *reason) __attribute__((noreturn));
zr_u64 zr_read_unknown(zr_u64 id);

void *memcpy(void *d, const void *s, unsigned long n);
void *memset(void *d, int c, unsigned long n);
void *memmove(void *d, const void *s, unsigned long n);
int memcmp(const void *a, const void *b, unsigned long n);

/* Provided by the generated wrapper of a C-text run. */
extern const int zr_has_text;
zr_u64 zr_invoke(void);
extern const int zr_return_bits; /* 0: the text returns nothing */

#endif
