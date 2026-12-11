/* Freestanding replay harness (x86-64 and AArch64 Linux, no libc).
 *
 *   harness <image> <run>
 *
 * <image> holds the binary's memory as image.py laid it out (regions at their
 * own addresses, relocations and import slots already resolved), <run> one
 * input vector. In native mode the original machine code at the entry runs
 * on a fake stack with every register seeded from the vector; in text mode
 * the decompiler's C text (linked into this executable) runs with the same
 * memory and the same register values visible as variables.
 *
 * Calls leave through traps: every known function entry other than the one
 * under test holds a breakpoint, every import slot points into a page of
 * breakpoints. A trap records the target and the argument registers, sets
 * the return register to the vector's chosen value and returns to the
 * caller. Calls the C text makes by name go through zr_call and are recorded
 * the same way. Output is line-oriented text on stdout:
 *
 *   S <status> [detail]           status: ok fault timeout calls stopped error
 *                                 (timeout detail: instructions, cpu-time)
 *   E <seq> <target-hex|@id> <n> <arg>...   one call, in order
 *   R <ret0> <ret1>               return registers (native) or the C value
 *   D <addr> <old> <new>          one changed byte in a compared region
 *   H <changed-bytes> <fnv64>     summary of all compared regions
 *   I <instructions>              user-mode instructions of the process when
 *                                 the run ended (with an instruction budget)
 *
 * Nothing a run observes depends on where the host put this process or on
 * what the harness left on its own stack. A C text runs on a stack of its
 * own at a fixed address (ZR_HSTK_BASE), fresh and therefore zero, so a
 * local the text never sets reads as zero in every run. Every buffer the
 * harness allocates comes from a fixed arena (ZR_ARENA_BASE), and fresh
 * mappings are zero. On x86-64 the time-stamp counter is a controlled input
 * like the registers: RDTSC and RDTSCP trap and return a fixed sequence (see
 * on_fault). The run ends as a timeout when the instruction counter the
 * launcher armed overflows (SIGXCPU, launch.c) or, as a backstop, after the
 * CPU time the run file gives (SIGPROF).
 */
#include "zr_runtime.h"

#define NULL ((void *)0)
#define MAX_EVENTS 256
#define MAX_DIFF_LINES 1500
#define MAX_REGIONS 64
#define MAX_AUTH 200000

/* ---------------------------------------------------------------- syscalls */
#if defined(__x86_64__)
static long sc(long n, long a, long b, long c, long d, long e, long f) {
    long ret;
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    register long r9 __asm__("r9") = f;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
}
#define SYS_read 0
#define SYS_write 1
#define SYS_close 3
#define SYS_mmap 9
#define SYS_mprotect 10
#define SYS_rt_sigaction 13
#define SYS_pipe2 293
#define SYS_setitimer 38
#define SYS_exit_group 231
#define SYS_arch_prctl 158
#define SYS_sigaltstack 131
#define SYS_openat 257
#define SYS_setgroups 116
#define SYS_setresuid 117
#define SYS_setresgid 119
#define SYS_prctl 157
#define SYS_munmap 11
#elif defined(__aarch64__)
static long sc(long n, long a, long b, long c, long d, long e, long f) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    __asm__ volatile("svc 0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory");
    return x0;
}
#define SYS_read 63
#define SYS_write 64
#define SYS_close 57
#define SYS_mmap 222
#define SYS_mprotect 226
#define SYS_rt_sigaction 134
#define SYS_pipe2 59
#define SYS_setitimer 103
#define SYS_exit_group 94
#define SYS_sigaltstack 132
#define SYS_openat 56
#define SYS_setgroups 159
#define SYS_setresuid 147
#define SYS_setresgid 149
#define SYS_prctl 167
#define SYS_munmap 215
#else
#error "unsupported host architecture"
#endif

#define PROT_READ 1
#define PROT_WRITE 2
#define PROT_EXEC 4
#define MAP_PRIVATE 2
#define MAP_FIXED 0x10
#define MAP_ANON 0x20
#define MAP_FIXED_NOREPLACE 0x100000

static void sys_exit(int code) {
    for (;;) sc(SYS_exit_group, code, 0, 0, 0, 0, 0);
}

/* ------------------------------------------------------------ freestanding */
/* Eight bytes at a time where they can: the image is copied and compared
 * whole in every run, and under qemu a byte loop is most of a run's time. */
typedef zr_u64 __attribute__((may_alias, aligned(1))) zr_word;
void *memcpy(void *d, const void *s, unsigned long n) {
    unsigned char *dd = d;
    const unsigned char *ss = s;
    for (; n >= 8; n -= 8, dd += 8, ss += 8) *(zr_word *)dd = *(const zr_word *)ss;
    while (n--) *dd++ = *ss++;
    return d;
}
void *memmove(void *d, const void *s, unsigned long n) {
    unsigned char *dd = d;
    const unsigned char *ss = s;
    if (dd < ss) {
        /* Forward by bytes: the regions may overlap by less than a word. */
        while (n--) *dd++ = *ss++;
    } else {
        dd += n;
        ss += n;
        while (n--) *--dd = *--ss;
    }
    return d;
}
void *memset(void *d, int c, unsigned long n) {
    unsigned char *dd = d;
    while (n--) *dd++ = (unsigned char)c;
    return d;
}
int memcmp(const void *a, const void *b, unsigned long n) {
    const unsigned char *x = a, *y = b;
    for (; n; n--, x++, y++)
        if (*x != *y) return *x < *y ? -1 : 1;
    return 0;
}

/* ------------------------------------------------------------------ output */
static char out_buf[1 << 16];
static unsigned long out_len;

static void flush(void) {
    unsigned long off = 0;
    while (off < out_len) {
        long w = sc(SYS_write, 1, (long)(out_buf + off), (long)(out_len - off), 0, 0, 0);
        if (w <= 0) break;
        off += (unsigned long)w;
    }
    out_len = 0;
}
static void put(const char *s) {
    while (*s) {
        if (out_len == sizeof out_buf) flush();
        out_buf[out_len++] = *s++;
    }
}
static void put_hex(zr_u64 v) {
    char tmp[19];
    int i = 18;
    tmp[i] = 0;
    do {
        tmp[--i] = "0123456789abcdef"[v & 15];
        v >>= 4;
    } while (v && i > 2);
    tmp[--i] = 'x';
    tmp[--i] = '0';
    put(tmp + i);
}
static void put_dec(zr_u64 v) {
    char tmp[24];
    int i = 23;
    tmp[i] = 0;
    do {
        tmp[--i] = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    put(tmp + i);
}

/* ------------------------------------------------------------------- state */
struct region {
    zr_u64 addr, size, prot;
    unsigned char *pristine; /* copy of the initial bytes of a compared region */
};

struct zr_regs zr_entry;
zr_u64 zr_call_return;
int zr_result_unclaimed;
static struct region regions[MAX_REGIONS];
static int region_count;
int zr_abi;
#define abi zr_abi
static zr_u64 entry_pc;
static int mode_text;
static int pipe_fd[2];

struct event {
    zr_u64 target;
    int named; /* target is a callee-table id of the C text */
    int n;
    zr_u64 args[8];
    char canon[8][160];
    /* Where a breakpoint was reached from: the return address the call left
     * (x86-64 [rsp], AArch64 x30), and whether the code jumped there with the
     * entry's own stack and return address (a tail jump, not a call). */
    zr_u64 site;
    int tail;
};
static struct event events[MAX_EVENTS];
static int event_count;
static int finished;

/* Native call bookkeeping, written by the trampoline. */
zr_u64 zr_saved_sp;
zr_u64 zr_saved_regs[16];
zr_u64 zr_result[2];
zr_u64 zr_target;

/* --------------------------------------------------------------- safe read */
/* Copies n bytes at p into out without faulting: the kernel reports an
 * unreadable source as EFAULT instead of raising a signal. */
static int safe_read(zr_u64 p, void *out, unsigned long n) {
    long w = sc(SYS_write, pipe_fd[1], (long)p, (long)n, 0, 0, 0);
    if (w != (long)n) {
        if (w > 0) {
            char sink[256];
            sc(SYS_read, pipe_fd[0], (long)sink, w, 0, 0, 0);
        }
        return 0;
    }
    return sc(SYS_read, pipe_fd[0], (long)out, (long)n, 0, 0, 0) == (long)n;
}

static char *hex_into(char *o, zr_u64 v) {
    int s = 60;
    *o++ = '0';
    *o++ = 'x';
    while (s > 0 && !((v >> s) & 15)) s -= 4;
    for (; s >= 0; s -= 4) *o++ = "0123456789abcdef"[(v >> s) & 15];
    *o = 0;
    return o;
}

/* A byte a string literal can hold: printable ASCII, or a tab, line feed or
 * carriage return ("O%s\n", L"\r\n"), which either tool may spell as an
 * escape in a literal. */
static int text_byte(unsigned char b) { return (b >= 0x20 && b < 0x7f) || b == '\t' || b == '\n' || b == '\r'; }

/* An argument as compared: a pointer into an input buffer by buffer and
 * offset, any stack address as "stk", a pointer to a string by its bytes,
 * anything else by value. */
static void canon_value(zr_u64 v, char *out) {
    int i, len = 0;
    unsigned char bytes[64];
    char *o = out;
    for (i = 0; i < ZR_BUF_COUNT; i++) {
        zr_u64 base = ZR_BUF_BASE + (zr_u64)i * ZR_BUF_SLOT + ZR_BUF_DATA;
        if (v >= base - 0x1000 && v < base + ZR_BUF_SIZE + 0x1000) {
            *o++ = 'b';
            *o++ = (char)('0' + i);
            *o++ = '+';
            hex_into(o, v - base + 0x1000);
            return;
        }
    }
    if ((v >= ZR_STK_BASE && v < ZR_STK_BASE + ZR_STK_SIZE) ||
        (v >= ZR_HSTK_BASE && v <= ZR_HSTK_BASE + ZR_HSTK_SIZE)) {
        out[0] = 's';
        out[1] = 't';
        out[2] = 'k';
        out[3] = 0;
        return;
    }
    int readable = v >= 0x10000 && safe_read(v, bytes, 2);
    if (readable) {
        /* An 8-bit or UTF-16 string of at least two characters. */
        int wide = bytes[1] == 0 && text_byte(bytes[0]);
        int got = 2;
        while (got < 64 && safe_read(v + (zr_u64)got, bytes + got, 1)) got++;
        if (!wide) {
            for (len = 0; len < got && text_byte(bytes[len]); len++)
                ;
            if (len >= 2 && len < got && bytes[len] == 0) {
                *o++ = 's';
                *o++ = ':';
                for (i = 0; i < len && i < 32; i++) {
                    *o++ = "0123456789abcdef"[bytes[i] >> 4];
                    *o++ = "0123456789abcdef"[bytes[i] & 15];
                }
                *o = 0;
                return;
            }
        } else {
            for (len = 0; len + 1 < got && text_byte(bytes[len]) && bytes[len + 1] == 0; len += 2)
                ;
            if (len >= 4 && len + 1 < got && bytes[len] == 0 && bytes[len + 1] == 0) {
                *o++ = 'w';
                *o++ = ':';
                for (i = 0; i < len && i < 64; i += 2) {
                    *o++ = "0123456789abcdef"[bytes[i] >> 4];
                    *o++ = "0123456789abcdef"[bytes[i] & 15];
                }
                *o = 0;
                return;
            }
        }
    }
    o = hex_into(o, v);
    if (readable) {
        /* The bytes it points to, for a string the text spells as a literal
         * that the original does not end with a zero byte (Go). */
        int got = 0;
        while (got < 32 && safe_read(v + (zr_u64)got, bytes + got, 1)) got++;
        *o++ = '@';
        for (i = 0; i < got; i++) {
            *o++ = "0123456789abcdef"[bytes[i] >> 4];
            *o++ = "0123456789abcdef"[bytes[i] & 15];
        }
        *o = 0;
    }
}

/* ------------------------------------------------------------------ report */
static void emit_report(const char *status, const char *detail, zr_u64 detail_value, zr_u64 r0, zr_u64 r1,
                        int have_return) {
    int i, j;
    /* How much of the instruction budget the run used, read before the
     * report adds its own work. Not compared: it tells the reader how far
     * from the budget the run ended. */
    zr_u64 instructions = 0;
    int counted = sc(SYS_read, ZR_COUNTER_FD, (long)&instructions, 8, 0, 0, 0) == 8;
    put("S ");
    put(status);
    if (detail) {
        put(" ");
        for (const char *c = detail; *c; c++) {
            char one[2] = {(*c > ' ' && *c < 0x7f) ? *c : '_', 0};
            put(one);
        }
        put(" ");
        put_hex(detail_value);
    }
    put("\n");
    for (i = 0; i < event_count; i++) {
        put("E ");
        put_dec((zr_u64)i);
        put(" ");
        if (events[i].named) {
            put("@");
            put_dec(events[i].target);
        } else {
            put_hex(events[i].target);
        }
        put(" ");
        put_dec((zr_u64)events[i].n);
        for (j = 0; j < events[i].n; j++) {
            put(" ");
            put(events[i].canon[j]);
            put("/");
            put_hex(events[i].args[j]);
        }
        put("\n");
    }
    for (i = 0; i < event_count; i++) {
        if (events[i].named) continue;
        put("C ");
        put_dec((zr_u64)i);
        put(" ");
        put_hex(events[i].site);
        put(events[i].tail ? " 1\n" : " 0\n");
    }
    if (have_return) {
        put("R ");
        put_hex(r0);
        put(" ");
        put_hex(r1);
        put("\n");
    }
    {
        zr_u64 changed = 0, hash = 0xcbf29ce484222325ULL;
        int lines = 0;
        for (i = 0; i < region_count; i++) {
            struct region *r = &regions[i];
            if (!r->pristine) continue;
            const unsigned char *now = (const unsigned char *)r->addr;
            for (zr_u64 k = 0; k < r->size; k++) {
                while (k + 8 <= r->size && *(const zr_word *)(now + k) == *(const zr_word *)(r->pristine + k)) k += 8;
                if (k < r->size && now[k] != r->pristine[k]) {
                    changed++;
                    hash = (hash ^ (r->addr + k)) * 0x100000001b3ULL;
                    hash = (hash ^ now[k]) * 0x100000001b3ULL;
                    if (lines < MAX_DIFF_LINES) {
                        put("D ");
                        put_hex(r->addr + k);
                        put(" ");
                        put_hex(r->pristine[k]);
                        put(" ");
                        put_hex(now[k]);
                        put("\n");
                        lines++;
                    }
                }
            }
        }
        put("H ");
        put_dec(changed);
        put(" ");
        put_hex(hash);
        put("\n");
    }
    if (counted) {
        put("I ");
        put_dec(instructions);
        put("\n");
    }
    flush();
}

static void finish(const char *status, const char *detail, zr_u64 value) {
    if (finished) sys_exit(3);
    finished = 1;
    emit_report(status, detail, value, 0, 0, 0);
    sys_exit(0);
}

void zr_stop(const char *reason) {
    if (finished) sys_exit(3);
    finished = 1;
    emit_report("stopped", reason, 0, 0, 0, 0);
    sys_exit(0);
}

zr_u64 zr_read_unknown(zr_u64 id) {
    (void)id;
    return 0x5a5a5a5a5a5a5a5aULL;
}

static void record(zr_u64 target, int named, int n, const zr_u64 *args) {
    if (event_count >= MAX_EVENTS) finish("calls", "limit", MAX_EVENTS);
    struct event *e = &events[event_count++];
    e->target = target;
    e->named = named;
    e->n = n > 8 ? 8 : n;
    e->site = 0;
    e->tail = 0;
    for (int i = 0; i < e->n; i++) {
        e->args[i] = args[i];
        canon_value(args[i], e->canon[i]);
    }
}

zr_u64 zr_call(zr_u64 id, zr_u64 n, const zr_u64 *args) {
    record(id, 1, (int)n, args + 1);
    return zr_call_return;
}

zr_u64 zr_call_exit(zr_u64 id, zr_u64 n, const zr_u64 *args) {
    record(id, 1, (int)n, args + 1);
    finish("exit", NULL, 0);
    for (;;) {
    }
}

static const zr_u64 *patch_list, *exit_list, *keep_list;
static zr_u64 patch_count, exit_count, keep_count;
static int icall_n = -1;

static int in_sorted(const zr_u64 *list, zr_u64 count, zr_u64 value) {
    zr_u64 lo = 0, hi = count;
    while (lo < hi) {
        zr_u64 mid = (lo + hi) / 2;
        if (list[mid] < value) lo = mid + 1;
        else hi = mid;
    }
    return lo < count && list[lo] == value;
}

zr_u64 zr_icall(zr_u64 target, zr_u64 n, const zr_u64 *args) {
    zr_u64 a[8] = {0};
    for (zr_u64 i = 0; i < n && i < 8; i++) a[i] = args[1 + i];
    icall_n = (int)(n > 8 ? 8 : n);
    zr_u64 r;
#if defined(__x86_64__)
    if (abi == ZR_ABI_MS)
        r = ((zr_u64(__attribute__((ms_abi)) *)(zr_u64, zr_u64, zr_u64, zr_u64, zr_u64, zr_u64, zr_u64,
                                               zr_u64))target)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]);
    else
#endif
        r = ((zr_u64(*)(zr_u64, zr_u64, zr_u64, zr_u64, zr_u64, zr_u64, zr_u64, zr_u64))target)(
            a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]);
    icall_n = -1;
    return r;
}

/* ----------------------------------------------------------------- signals */
struct kstack {
    void *sp;
    int flags;
    unsigned long size;
};
struct ksigaction {
    void (*handler)(int, void *, void *);
    unsigned long flags;
    void (*restorer)(void);
    unsigned long mask;
};
#define SA_SIGINFO 4
#define SA_ONSTACK 0x08000000
#define SA_RESTORER 0x04000000
#define SA_NODEFER 0x40000000

#if defined(__x86_64__)
/* struct ucontext: uc_flags, uc_link, uc_stack (24 bytes), then sigcontext. */
struct mctx {
    zr_u64 r8, r9, r10, r11, r12, r13, r14, r15, rdi, rsi, rbp, rbx, rdx, rax, rcx, rsp, rip, eflags;
};
#define MCTX(uc) ((struct mctx *)((char *)(uc) + 40))
void zr_restorer(void);
__asm__(".text\n.globl zr_restorer\nzr_restorer:\n mov $15, %eax\n syscall\n hlt\n");
#else
struct mctx {
    zr_u64 fault_address;
    zr_u64 regs[31];
    zr_u64 sp, pc, pstate;
};
#define MCTX(uc) ((struct mctx *)((char *)(uc) + 176))
#endif

#if defined(__x86_64__)
#define ZR_TSC_FIRST 0x0000012345678000ULL /* the first RDTSC of a run reads this */
#define ZR_TSC_STEP 0x10000ULL             /* and each later one this much more */
static int tsc_trapped;
static zr_u64 tsc_reads;
#endif

static zr_u64 si_addr(void *info) {
    return *(zr_u64 *)((char *)info + 16);
}

extern char zr_native_return[];

/* A breakpoint: the return of the function under test, a call into an
 * import slot or another function's entry, or a breakpoint the code itself
 * executes (a fault). */
static void trap_call(struct mctx *m, zr_u64 at);

static void on_trap(int sig, void *info, void *uc) {
    (void)sig;
    (void)info;
    struct mctx *m = MCTX(uc);
#if defined(__x86_64__)
    trap_call(m, m->rip - 1);
#else
    trap_call(m, m->pc);
#endif
}

/* The call that reached `at`: recorded, then returned from. */
static void trap_call(struct mctx *m, zr_u64 at) {
    zr_u64 args[8];
    if (at == ZR_TRAP_BASE) {
        if (mode_text) finish("fault", "return-trap", at);
#if defined(__x86_64__)
        m->rip = (zr_u64)zr_native_return;
#else
        m->pc = (zr_u64)zr_native_return;
#endif
        return;
    }
    int known = (at > ZR_TRAP_BASE && at < ZR_TRAP_BASE + 0x40000) || in_sorted(patch_list, patch_count, at);
    if (!known) finish("fault", "breakpoint", at);
    int exits = in_sorted(exit_list, exit_count, at);
#if defined(__x86_64__)
    zr_u64 sp = m->rsp;
    if (abi == ZR_ABI_MS) {
        args[0] = m->rcx, args[1] = m->rdx, args[2] = m->r8, args[3] = m->r9;
        for (int i = 0; i < 4; i++)
            if (!safe_read(sp + 0x28 + 8 * (zr_u64)i, &args[4 + i], 8)) args[4 + i] = 0;
    } else {
        args[0] = m->rdi, args[1] = m->rsi, args[2] = m->rdx, args[3] = m->rcx, args[4] = m->r8, args[5] = m->r9;
        for (int i = 0; i < 2; i++)
            if (!safe_read(sp + 8 + 8 * (zr_u64)i, &args[6 + i], 8)) args[6 + i] = 0;
    }
    record(at, 0, icall_n >= 0 ? icall_n : 8, args);
    zr_u64 ret;
    int have_ret = safe_read(sp, &ret, 8);
    if (have_ret) {
        events[event_count - 1].site = ret;
        events[event_count - 1].tail = sp == ZR_STK_ENTRY && ret == ZR_TRAP_BASE;
    }
    if (exits) finish("exit", NULL, 0);
    if (!have_ret) finish("fault", "trap-return", sp);
    m->rip = ret;
    m->rsp = sp + 8;
    if (!in_sorted(keep_list, keep_count, at)) m->rax = zr_call_return;
#else
    for (int i = 0; i < 8; i++) args[i] = m->regs[i];
    record(at, 0, icall_n >= 0 ? icall_n : 8, args);
    events[event_count - 1].site = m->regs[30];
    events[event_count - 1].tail = m->sp == ZR_STK_ENTRY && m->regs[30] == ZR_TRAP_BASE;
    if (exits) finish("exit", NULL, 0);
    m->pc = m->regs[30];
    m->regs[0] = zr_call_return;
#endif
}

static void on_fault(int sig, void *info, void *uc) {
    struct mctx *m = MCTX(uc);
#if defined(__x86_64__)
    zr_u64 pc = m->rip;
#else
    zr_u64 pc = m->pc;
#endif
    /* A jump to a known entry the harness could not map (an ELF PLT entry
     * below the lowest mappable page) is a call like any other. */
    if (sig == 11 && pc == si_addr(info) && in_sorted(patch_list, patch_count, pc)) {
        trap_call(m, pc);
        return;
    }
#if defined(__x86_64__)
    /* RDTSC (0f 31) and RDTSCP (0f 01 f9) trap (PR_SET_TSC in zr_main): the
     * time-stamp counter is not an input a run can repeat, so every read
     * gets the next value of a fixed sequence, in the original run and in a
     * text run alike (the helper in cuts.h executes the instruction itself). */
    if (sig == 11 && tsc_trapped) {
        unsigned char op[3] = {0, 0, 0};
        if (safe_read(pc, op, 3) && op[0] == 0x0f && (op[1] == 0x31 || (op[1] == 0x01 && op[2] == 0xf9))) {
            zr_u64 t = ZR_TSC_FIRST + tsc_reads++ * ZR_TSC_STEP;
            m->rax = t & 0xffffffffULL;
            m->rdx = t >> 32;
            if (op[1] == 0x01) m->rcx = 0; /* IA32_TSC_AUX: processor 0 */
            m->rip = pc + (op[1] == 0x31 ? 2 : 3);
            return;
        }
    }
#endif
    const char *name = sig == 11 ? "segv" : sig == 7 ? "bus" : sig == 4 ? "ill" : sig == 8 ? "fpe" : "signal";
    put("P ");
    put_hex(pc);
    put(" ");
    put_hex(si_addr(info));
    put("\n");
    finish("fault", name, pc);
}

static void on_syscall(int sig, void *info, void *uc) {
    (void)sig;
    (void)uc;
    /* siginfo of SIGSYS: si_syscall at offset 24 (after call address). */
    finish("fault", "syscall", (zr_u64)*(int *)((char *)info + 24));
}

/* The code under test must not reach the host: after the inputs are read,
 * the process gives up root, and on x86-64 a seccomp filter turns every
 * system call but read, write, exit and sigreturn into SIGSYS. (AArch64
 * code runs under qemu-user, which cannot install a guest filter; the
 * driver does not run a function that contains a system call instruction.) */
static void confine(void) {
    sc(SYS_setgroups, 0, 0, 0, 0, 0, 0);
    sc(SYS_setresgid, 65534, 65534, 65534, 0, 0, 0);
    sc(SYS_setresuid, 65534, 65534, 65534, 0, 0, 0); /* fails only when not root, which is fine */
#if defined(__x86_64__)
    struct filter {
        zr_u16 code;
        zr_u8 jt, jf;
        zr_u32 k;
    } prog[] = {
        {0x20, 0, 0, 4},              /* ld arch */
        {0x15, 1, 0, 0xc000003e},     /* x86-64? */
        {0x06, 0, 0, 0x80000000},     /* kill the process */
        {0x20, 0, 0, 0},              /* ld nr */
        {0x15, 5, 0, SYS_read},
        {0x15, 4, 0, SYS_write},
        {0x15, 3, 0, 15},             /* rt_sigreturn */
        {0x15, 2, 0, 60},             /* exit */
        {0x15, 1, 0, SYS_exit_group},
        {0x06, 0, 0, 0x00030000},     /* trap: SIGSYS */
        {0x06, 0, 0, 0x7fff0000},     /* allow */
    };
    struct {
        unsigned short len;
        struct filter *filter;
    } fprog = {sizeof prog / sizeof prog[0], prog};
    if (sc(SYS_prctl, 38 /* PR_SET_NO_NEW_PRIVS */, 1, 0, 0, 0, 0) != 0) finish("error", "no-new-privs", 0);
    if (sc(SYS_prctl, 22 /* PR_SET_SECCOMP */, 2, (long)&fprog, 0, 0, 0) != 0) finish("error", "seccomp", 0);
#endif
}

/* The budget of a run. SIGXCPU: the instruction counter the launcher armed
 * overflowed (launch.c), the same point of the run on every host and under
 * any load. SIGPROF: the CPU-time backstop of the run file, which depends on
 * how fast the host ran this process. */
static void on_timer(int sig, void *info, void *uc) {
    (void)info;
    (void)uc;
    finish("timeout", sig == 24 ? "instructions" : "cpu-time", 0);
}

static void handle(int sig, void (*fn)(int, void *, void *)) {
    struct ksigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.handler = fn;
    sa.flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER;
#if defined(__x86_64__)
    sa.flags |= SA_RESTORER;
    sa.restorer = zr_restorer;
#endif
    sc(SYS_rt_sigaction, sig, (long)&sa, 0, 8, 0, 0);
}

/* -------------------------------------------------------------- native run */
#if defined(__x86_64__)
/* zr_native(regs): seeds every general register from regs (rsp included),
 * zeroes the vector registers (they are not seeded, so a floating-point
 * parameter is 0.0 in both runs), jumps to zr_target with zr_native_return
 * as the return address at [rsp], and comes back with rax and the low 64
 * bits of xmm0 (a floating-point result) in zr_result. */
zr_u64 zr_native(struct zr_regs *regs);
__asm__(".text\n.globl zr_native\nzr_native:\n"
        " mov %rbx, zr_saved_regs+0(%rip)\n mov %rbp, zr_saved_regs+8(%rip)\n"
        " mov %r12, zr_saved_regs+16(%rip)\n mov %r13, zr_saved_regs+24(%rip)\n"
        " mov %r14, zr_saved_regs+32(%rip)\n mov %r15, zr_saved_regs+40(%rip)\n"
        " mov %rsp, zr_saved_sp(%rip)\n"
        " mov %rdi, %r11\n"
        " mov 32(%r11), %rsp\n"
        " mov 0(%r11), %rax\n mov 8(%r11), %rcx\n mov 16(%r11), %rdx\n mov 24(%r11), %rbx\n"
        " mov 40(%r11), %rbp\n mov 48(%r11), %rsi\n mov 56(%r11), %rdi\n"
        " mov 64(%r11), %r8\n mov 72(%r11), %r9\n mov 80(%r11), %r10\n"
        " mov 96(%r11), %r12\n mov 104(%r11), %r13\n mov 112(%r11), %r14\n mov 120(%r11), %r15\n"
        " mov 88(%r11), %r11\n"
        " cld\n"
        " pxor %xmm0, %xmm0\n pxor %xmm1, %xmm1\n pxor %xmm2, %xmm2\n pxor %xmm3, %xmm3\n"
        " pxor %xmm4, %xmm4\n pxor %xmm5, %xmm5\n pxor %xmm6, %xmm6\n pxor %xmm7, %xmm7\n"
        " pxor %xmm8, %xmm8\n pxor %xmm9, %xmm9\n pxor %xmm10, %xmm10\n pxor %xmm11, %xmm11\n"
        " pxor %xmm12, %xmm12\n pxor %xmm13, %xmm13\n pxor %xmm14, %xmm14\n pxor %xmm15, %xmm15\n"
        " jmp *zr_target(%rip)\n"
        ".globl zr_native_return\nzr_native_return:\n"
        " mov %rax, zr_result+0(%rip)\n movq %xmm0, zr_result+8(%rip)\n"
        " mov zr_saved_sp(%rip), %rsp\n"
        " mov zr_saved_regs+0(%rip), %rbx\n mov zr_saved_regs+8(%rip), %rbp\n"
        " mov zr_saved_regs+16(%rip), %r12\n mov zr_saved_regs+24(%rip), %r13\n"
        " mov zr_saved_regs+32(%rip), %r14\n mov zr_saved_regs+40(%rip), %r15\n"
        " mov zr_result(%rip), %rax\n ret\n");
#else
zr_u64 zr_native(struct zr_regs *regs);
__asm__(".text\n.globl zr_native\nzr_native:\n"
        " adrp x9, zr_saved_regs\n add x9, x9, :lo12:zr_saved_regs\n"
        " stp x19, x20, [x9, #0]\n stp x21, x22, [x9, #16]\n stp x23, x24, [x9, #32]\n"
        " stp x25, x26, [x9, #48]\n stp x27, x28, [x9, #64]\n stp x29, x30, [x9, #80]\n"
        " mov x10, sp\n adrp x9, zr_saved_sp\n str x10, [x9, :lo12:zr_saved_sp]\n"
        " mov x17, x0\n"
        " ldr x10, [x17, #248]\n mov sp, x10\n"
        " ldp x0, x1, [x17, #0]\n ldp x2, x3, [x17, #16]\n ldp x4, x5, [x17, #32]\n ldp x6, x7, [x17, #48]\n"
        " ldp x8, x9, [x17, #64]\n ldp x10, x11, [x17, #80]\n ldp x12, x13, [x17, #96]\n ldp x14, x15, [x17, #112]\n"
        " ldp x18, x19, [x17, #144]\n ldp x20, x21, [x17, #160]\n ldp x22, x23, [x17, #176]\n"
        " ldp x24, x25, [x17, #192]\n ldp x26, x27, [x17, #208]\n ldp x28, x29, [x17, #224]\n"
        " ldr x30, [x17, #240]\n"
        " movi v0.2d, #0\n movi v1.2d, #0\n movi v2.2d, #0\n movi v3.2d, #0\n"
        " movi v4.2d, #0\n movi v5.2d, #0\n movi v6.2d, #0\n movi v7.2d, #0\n"
        " movi v8.2d, #0\n movi v9.2d, #0\n movi v10.2d, #0\n movi v11.2d, #0\n"
        " movi v12.2d, #0\n movi v13.2d, #0\n movi v14.2d, #0\n movi v15.2d, #0\n"
        " movi v16.2d, #0\n movi v17.2d, #0\n movi v18.2d, #0\n movi v19.2d, #0\n"
        " movi v20.2d, #0\n movi v21.2d, #0\n movi v22.2d, #0\n movi v23.2d, #0\n"
        " movi v24.2d, #0\n movi v25.2d, #0\n movi v26.2d, #0\n movi v27.2d, #0\n"
        " movi v28.2d, #0\n movi v29.2d, #0\n movi v30.2d, #0\n movi v31.2d, #0\n"
        " adrp x16, zr_target\n ldr x16, [x16, :lo12:zr_target]\n"
        " ldr x17, [x17, #136]\n"
        " br x16\n"
        ".globl zr_native_return\nzr_native_return:\n"
        " adrp x9, zr_result\n add x9, x9, :lo12:zr_result\n str x0, [x9]\n str d0, [x9, #8]\n"
        " adrp x9, zr_saved_sp\n ldr x10, [x9, :lo12:zr_saved_sp]\n mov sp, x10\n"
        " adrp x9, zr_saved_regs\n add x9, x9, :lo12:zr_saved_regs\n"
        " ldp x19, x20, [x9, #0]\n ldp x21, x22, [x9, #16]\n ldp x23, x24, [x9, #32]\n"
        " ldp x25, x26, [x9, #48]\n ldp x27, x28, [x9, #64]\n ldp x29, x30, [x9, #80]\n"
        " ret\n");
#endif

/* ------------------------------------------------------------------ inputs */
static long open_read(const char *path) {
    return sc(SYS_openat, -100, (long)path, 0, 0, 0, 0);
}

static void map_fixed(zr_u64 addr, zr_u64 size) {
    long p = sc(SYS_mmap, (long)addr, (long)size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_FIXED_NOREPLACE,
                -1, 0);
    if (p != (long)addr) finish("error", "map-fixed", addr);
}

/* Zeroed memory for the data of the harness itself (file contents,
 * snapshots), from an arena at a fixed address: the same request gets the
 * same address in every run, wherever the host would have put an unplaced
 * mapping. */
static zr_u64 arena_next = ZR_ARENA_BASE;

static void *map_anywhere(zr_u64 size) {
    zr_u64 at = arena_next;
    size = (size + 0xffffULL) & ~0xffffULL;
    if (at + size > ZR_ARENA_BASE + ZR_ARENA_SIZE) finish("error", "arena", size);
    map_fixed(at, size);
    arena_next = at + size + 0x10000ULL; /* an unmapped gap after each block */
    return (void *)at;
}

static void unmap(void *p, zr_u64 size) {
    sc(SYS_munmap, (long)p, (long)((size + 0xffffULL) & ~0xffffULL), 0, 0, 0, 0);
}

static unsigned char *read_file(const char *path, zr_u64 *size_out) {
    long fd = open_read(path);
    if (fd < 0) finish("error", "open", (zr_u64)(-fd));
    zr_u64 cap = 1 << 20, len = 0;
    unsigned char *buf = map_anywhere(cap);
    for (;;) {
        if (len == cap) {
            unsigned char *bigger = map_anywhere(cap * 2);
            memcpy(bigger, buf, len);
            unmap(buf, cap);
            cap *= 2;
            buf = bigger;
        }
        long got = sc(SYS_read, fd, (long)(buf + len), (long)(cap - len), 0, 0, 0);
        if (got < 0) finish("error", "read", (zr_u64)(-got));
        if (got == 0) break;
        len += (zr_u64)got;
    }
    sc(SYS_close, fd, 0, 0, 0, 0, 0);
    *size_out = len;
    return buf;
}

static void add_region(zr_u64 addr, zr_u64 size, zr_u64 prot, int compare) {
    if (region_count >= MAX_REGIONS) finish("error", "regions", (zr_u64)region_count);
    struct region *r = &regions[region_count++];
    r->addr = addr;
    r->size = size;
    r->prot = prot;
    r->pristine = NULL;
    (void)compare;
}

static void snapshot(struct region *r) {
    r->pristine = map_anywhere(r->size);
    memcpy(r->pristine, (void *)r->addr, r->size);
}

#if defined(__aarch64__)
/* Signs value with the given key and modifier in this process, so code that
 * authenticates a pointer from the image finds a valid signature. */
static zr_u64 pac_sign(zr_u64 value, zr_u64 key, zr_u64 modifier) {
    register zr_u64 x17 __asm__("x17") = value;
    register zr_u64 x16 __asm__("x16") = modifier;
    switch (key) {
    /* PAC* Xd, Xn: 0xdac10000 | op << 10 | Rn << 5 | Rd, here Rd = x17, Rn = x16. */
    case 0: __asm__ volatile(".inst 0xdac10211" : "+r"(x17) : "r"(x16)); break; /* pacia x17, x16 */
    case 1: __asm__ volatile(".inst 0xdac10611" : "+r"(x17) : "r"(x16)); break; /* pacib x17, x16 */
    case 2: __asm__ volatile(".inst 0xdac10a11" : "+r"(x17) : "r"(x16)); break; /* pacda x17, x16 */
    default: __asm__ volatile(".inst 0xdac10e11" : "+r"(x17) : "r"(x16)); break; /* pacdb x17, x16 */
    }
    return x17;
}
#endif

static zr_u64 rd64(const unsigned char *p) {
    zr_u64 v;
    memcpy(&v, p, 8);
    return v;
}

static void load_image(const unsigned char *img, zr_u64 len) {
    zr_u64 off = 0;
    if (len < 16 || rd64(img) != 0x313030474d49525aULL) finish("error", "image-magic", 0);
    zr_u64 count = rd64(img + 8);
    off = 16;
    struct pending {
        zr_u64 addr, size, prot;
    } pend[MAX_REGIONS];
    if (count > MAX_REGIONS - 8) finish("error", "image-regions", count);
    for (zr_u64 i = 0; i < count; i++) {
        if (off + 24 > len) finish("error", "image-truncated", off);
        zr_u64 addr = rd64(img + off), size = rd64(img + off + 8), prot = rd64(img + off + 16);
        off += 24;
        zr_u64 data = (size + 7) & ~7ULL;
        if (off + data > len) finish("error", "image-truncated", off);
        map_fixed(addr, size);
        memcpy((void *)addr, img + off, size);
        off += data;
        pend[i].addr = addr;
        pend[i].size = size;
        pend[i].prot = prot;
        add_region(addr, size, prot, (prot & PROT_WRITE) != 0);
    }
    if (off + 8 <= len) {
        zr_u64 n = rd64(img + off);
        off += 8;
        for (zr_u64 i = 0; i < n && off + 40 <= len; i++, off += 40) {
            zr_u64 addr = rd64(img + off), value = rd64(img + off + 8), key = rd64(img + off + 16);
            zr_u64 diversity = rd64(img + off + 24), addr_div = rd64(img + off + 32);
            zr_u64 modifier = diversity;
            if (addr_div) modifier = (addr & 0x0000ffffffffffffULL) | (diversity << 48);
#if defined(__aarch64__)
            value = pac_sign(value, key, modifier);
#else
            (void)key;
            (void)modifier;
#endif
            memcpy((void *)addr, &value, 8);
        }
    }
    (void)pend;
}

static void finalize_protection(const zr_u64 *patches, zr_u64 npatch) {
    /* Breakpoints at the entries of other functions, then final protections. */
    for (zr_u64 i = 0; i < npatch; i++) {
        zr_u64 at = patches[i];
        int inside = 0;
        for (int r = 0; r < region_count; r++)
            if (at >= regions[r].addr && at + 4 <= regions[r].addr + regions[r].size) inside = 1;
        if (!inside) continue;
#if defined(__x86_64__)
        *(volatile unsigned char *)at = 0xcc;
#else
        zr_u32 brk = 0xd4200000;
        memcpy((void *)at, &brk, 4);
#endif
    }
    for (int r = 0; r < region_count; r++) {
        if (regions[r].prot & PROT_WRITE) snapshot(&regions[r]);
        sc(SYS_mprotect, (long)regions[r].addr, (long)regions[r].size, (long)regions[r].prot, 0, 0, 0);
    }
}

struct itimerval {
    long interval_sec, interval_usec, value_sec, value_usec;
};

/* ------------------------------------------------------------------- main */
/* zr_on_stack(fn, top): calls fn on the stack that ends at top and returns
 * its result. A C text runs this way on the stack at ZR_HSTK_BASE instead of
 * the stack of the harness: the addresses of its locals are the same in
 * every run (wherever the host put the process stack, and whatever the
 * lengths of the arguments above it), and what its locals hold before it
 * sets them is zero, not what the harness happened to leave on its own
 * stack while loading (addresses and sizes of the image's regions, until
 * batch 9). */
zr_u64 zr_on_stack(zr_u64 (*fn)(void), zr_u64 top);
#if defined(__x86_64__)
__asm__(".text\n.globl zr_on_stack\nzr_on_stack:\n push %rbp\n mov %rsp, %rbp\n mov %rsi, %rsp\n call *%rdi\n"
        " mov %rbp, %rsp\n pop %rbp\n ret\n");
#else
__asm__(".text\n.globl zr_on_stack\nzr_on_stack:\n stp x29, x30, [sp, #-16]!\n mov x29, sp\n mov sp, x1\n blr x0\n"
        " mov sp, x29\n ldp x29, x30, [sp], #16\n ret\n");
#endif

void zr_main(long *sp) {
    long argc = sp[0];
    char **argv = (char **)(sp + 1);
    if (argc < 3) finish("error", "usage", 0);
    if (sc(SYS_pipe2, (long)pipe_fd, 0, 0, 0, 0, 0) < 0) finish("error", "pipe", 0);

    zr_u64 img_len, run_len;
    unsigned char *img = read_file(argv[1], &img_len);
    unsigned char *run = read_file(argv[2], &run_len);
    if (run_len < 8 * 8 || rd64(run) != 0x3130304e5552525aULL) finish("error", "run-magic", 0);
    const zr_u64 *w = (const zr_u64 *)run;
    abi = (int)w[1];
    entry_pc = w[2];
    mode_text = (int)w[3];
    zr_call_return = w[4];
    zr_u64 npatch = w[7];
    const zr_u64 *patches = w + 8;
    patch_list = patches;
    patch_count = npatch;
    exit_count = patches[npatch];
    exit_list = patches + npatch + 1;
    keep_count = exit_list[exit_count];
    keep_list = exit_list + exit_count + 1;
    const zr_u64 *regs = keep_list + keep_count;
    const zr_u64 *stack_words = regs + 35;
    zr_u64 nstack = stack_words[0];
    const unsigned char *buffers = (const unsigned char *)(stack_words + 1 + nstack);
    if ((zr_u64)((const unsigned char *)buffers - run) + ZR_BUF_COUNT * ZR_BUF_SIZE > run_len)
        finish("error", "run-truncated", run_len);

    /* Signal stack first: a fault while loading is still reported. */
    map_fixed(ZR_ALT_BASE, 0x40000);
    struct kstack alt = {(void *)ZR_ALT_BASE, 0, 0x40000};
    sc(SYS_sigaltstack, (long)&alt, 0, 0, 0, 0, 0);
    handle(5, on_trap);
    handle(11, on_fault);
    handle(7, on_fault);
    handle(4, on_fault);
    handle(8, on_fault);
    handle(27, on_timer); /* SIGPROF from ITIMER_PROF */
    handle(24, on_timer); /* SIGXCPU from the instruction counter of the launcher */

    int image_regions = region_count;
    load_image(img, img_len);
    if (w[5]) {
        /* Controlled globals: every zero word of the image's writable memory
         * points into an input buffer, so code that tests a global pointer
         * takes its other path. */
        for (int r = image_regions; r < region_count; r++) {
            if (!(regions[r].prot & PROT_WRITE)) continue;
            zr_u64 *word = (zr_u64 *)regions[r].addr;
            for (zr_u64 i = 0; i < regions[r].size / 8; i++)
                if (!word[i])
                    word[i] = ZR_BUF_BASE + (i % ZR_BUF_COUNT) * ZR_BUF_SLOT + ZR_BUF_DATA + 0x100 + (i * 8) % 0x1000;
        }
    }

    /* Input buffers, each between guard pages. */
    for (int i = 0; i < ZR_BUF_COUNT; i++) {
        zr_u64 base = ZR_BUF_BASE + (zr_u64)i * ZR_BUF_SLOT + ZR_BUF_DATA;
        map_fixed(base, ZR_BUF_SIZE);
        memcpy((void *)base, buffers + (zr_u64)i * ZR_BUF_SIZE, ZR_BUF_SIZE);
        add_region(base, ZR_BUF_SIZE, PROT_READ | PROT_WRITE, 1);
    }
    /* Fake entry stack, not compared: it holds the callee's locals. */
    map_fixed(ZR_STK_BASE, ZR_STK_SIZE);
    /* The stack a C text runs on. */
    map_fixed(ZR_HSTK_BASE, ZR_HSTK_SIZE);
    for (zr_u64 i = 0; i < nstack; i++) ((zr_u64 *)ZR_STK_ENTRY)[i] = stack_words[1 + i];
    /* Thread blocks: TEB and PEB for PE code, a TLS block for ELF code, a
     * goroutine block for Go code. All compared. */
    map_fixed(ZR_TEB_BASE, 0x2000);
    ((zr_u64 *)ZR_TEB_BASE)[1] = ZR_STK_BASE + ZR_STK_SIZE; /* StackBase */
    ((zr_u64 *)ZR_TEB_BASE)[2] = ZR_STK_BASE;               /* StackLimit */
    ((zr_u64 *)ZR_TEB_BASE)[6] = ZR_TEB_BASE;               /* Self */
    ((zr_u64 *)ZR_TEB_BASE)[12] = ZR_TEB_BASE + 0x1000;     /* ProcessEnvironmentBlock */
    add_region(ZR_TEB_BASE, 0x2000, PROT_READ | PROT_WRITE, 1);
    map_fixed(ZR_TLS_BASE, ZR_TLS_SIZE);
    ((zr_u64 *)(ZR_TLS_BASE + 0x10000))[0] = ZR_TLS_BASE + 0x10000;
    ((zr_u64 *)(ZR_TLS_BASE + 0x10000))[2] = ZR_TLS_BASE + 0x10000;
    ((zr_u64 *)(ZR_TLS_BASE + 0x10000))[5] = 0x2f8a3c4d5e6f7000ULL; /* stack guard */
    add_region(ZR_TLS_BASE, ZR_TLS_SIZE, PROT_READ | PROT_WRITE, 1);
    map_fixed(ZR_G_BASE, 0x1000);
    add_region(ZR_G_BASE, 0x1000, PROT_READ | PROT_WRITE, 1);

    finalize_protection(patches, npatch);

    for (int i = 0; i < 32; i++) zr_entry.gpr[i] = regs[i];
    zr_entry.pc = regs[32];
    zr_entry.fs_base = regs[33];
    zr_entry.gs_base = regs[34];
#if defined(__x86_64__)
    sc(SYS_arch_prctl, 0x1001 /* ARCH_SET_GS */, (long)zr_entry.gs_base, 0, 0, 0, 0);
    sc(SYS_arch_prctl, 0x1002 /* ARCH_SET_FS */, (long)zr_entry.fs_base, 0, 0, 0, 0);
#endif
    /* CPU-time limit in milliseconds (0: two seconds). */
    zr_u64 cpu_ms = w[6] ? w[6] : 2000;
    struct itimerval timer = {0, 0, (long)(cpu_ms / 1000), (long)(cpu_ms % 1000) * 1000};
    sc(SYS_setitimer, 2 /* ITIMER_PROF */, (long)&timer, 0, 0, 0, 0);
    handle(31, on_syscall);
#if defined(__x86_64__)
    tsc_trapped = sc(SYS_prctl, 26 /* PR_SET_TSC */, 2 /* PR_TSC_SIGSEGV */, 0, 0, 0, 0) == 0;
#endif
    confine();

    if (!mode_text) {
        zr_target = entry_pc;
        zr_native(&zr_entry);
        finished = 1;
        emit_report("ok", NULL, 0, zr_result[0], zr_result[1], 1);
    } else {
        if (!zr_has_text) finish("error", "no-text", 0);
        zr_u64 value = zr_on_stack(zr_invoke, ZR_HSTK_BASE + ZR_HSTK_SIZE);
        finished = 1;
        /* A `return;` in a function that returns a value claims no result
         * on that path: the result is not compared. */
        emit_report("ok", NULL, 0, value, zr_result_unclaimed ? 0 : (zr_u64)zr_return_bits, 1);
    }
    sys_exit(0);
}

#if defined(__x86_64__)
__asm__(".text\n.globl _start\n_start:\n xor %rbp, %rbp\n mov %rsp, %rdi\n and $-16, %rsp\n call zr_main\n hlt\n");
#else
__asm__(".text\n.globl _start\n_start:\n mov x0, sp\n bl zr_main\n brk #1\n");
#endif
