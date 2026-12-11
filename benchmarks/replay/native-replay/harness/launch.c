/* Launcher of one replay run (freestanding, no libc; built for the host).
 *
 *   launch <aslr: 0|1> <instruction budget, 0 for none> <program> [arguments...]
 *   launch spin        loops for ever (the driver's check that a budget ends a run)
 *
 * It makes the conditions of a run the same on every start and under any
 * host load, then becomes the program (the harness, or qemu running it):
 *
 *   - aslr 0 turns address-space randomization off for the program
 *     (personality ADDR_NO_RANDOMIZE), so the host places the program, and
 *     under qemu qemu itself and everything it maps, at the same addresses in
 *     every run. aslr 1 leaves the host's randomization on: the driver uses
 *     it for the second execution of an original run, whose result must not
 *     depend on the layout.
 *   - A budget arms a counter of the user-mode instructions this process
 *     executes from here on (perf_event_open, PERF_COUNT_HW_INSTRUCTIONS).
 *     When it overflows the kernel sends SIGXCPU, which the harness reports
 *     as "timeout instructions". Unlike a limit on CPU or wall time, the
 *     count at which a run ends does not depend on how fast the host ran it.
 *     Under qemu the count is qemu's own instructions, which for the same
 *     guest run are the same from run to run. The counter is descriptor 200
 *     of the program: the harness reads it into its report (`I <count>`), so
 *     every result says how far from the budget the run ended.
 *   - The program starts with an empty environment.
 *
 * Exit status when the program could not be started: 125 the counter is not
 * available (the reason on stderr), 126 exec failed, 124 usage.
 */
typedef unsigned long long u64;
typedef unsigned int u32;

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
#define SYS_write 1
#define SYS_close 3
#define SYS_ioctl 16
#define SYS_dup3 292
#define SYS_getpid 39
#define SYS_execve 59
#define SYS_fcntl 72
#define SYS_personality 135
#define SYS_exit_group 231
#define SYS_perf_event_open 298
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
#define SYS_write 64
#define SYS_close 57
#define SYS_ioctl 29
#define SYS_dup3 24
#define SYS_getpid 172
#define SYS_execve 221
#define SYS_fcntl 25
#define SYS_personality 92
#define SYS_exit_group 94
#define SYS_perf_event_open 241
#else
#error "unsupported host architecture"
#endif

#define ADDR_NO_RANDOMIZE 0x0040000
#define F_SETFL 4
#define F_SETOWN 8
#define F_SETSIG 10
#define O_ASYNC 020000
#define PERF_EVENT_IOC_REFRESH 0x2402
#define SIGXCPU 24
#define COUNTER_FD 200 /* ZR_COUNTER_FD of zr_runtime.h: where the harness reads the count */

/* struct perf_event_attr, PERF_ATTR_SIZE_VER0 (64 bytes). */
struct perf_attr {
    u32 type, size;
    u64 config, sample_period, sample_type, read_format, flags;
    u32 wakeup_events, bp_type;
    u64 config1;
};
#define PERF_TYPE_HARDWARE 0
#define PERF_COUNT_HW_INSTRUCTIONS 1
#define ATTR_DISABLED (1ULL << 0)
#define ATTR_EXCLUDE_KERNEL (1ULL << 5)
#define ATTR_EXCLUDE_HV (1ULL << 6)

void *memset(void *d, int c, unsigned long n) {
    unsigned char *dd = d;
    while (n--) *dd++ = (unsigned char)c;
    return d;
}

static void leave(int code) {
    for (;;) sc(SYS_exit_group, code, 0, 0, 0, 0, 0);
}

static void say(const char *s) {
    unsigned long n = 0;
    while (s[n]) n++;
    sc(SYS_write, 2, (long)s, (long)n, 0, 0, 0);
}

static void say_number(long v) {
    char tmp[24];
    int i = 23;
    tmp[i] = 0;
    do {
        tmp[--i] = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    say(tmp + i);
}

static int same(const char *a, const char *b) {
    while (*a && *a == *b) a++, b++;
    return *a == *b;
}

static int number(const char *s, u64 *out) {
    u64 v = 0;
    if (!*s) return 0;
    for (; *s; s++) {
        if (*s < '0' || *s > '9') return 0;
        v = v * 10 + (u64)(*s - '0');
    }
    *out = v;
    return 1;
}

void zr_launch(long *sp) {
    long argc = sp[0];
    char **argv = (char **)(sp + 1);
    u64 aslr, budget;
    if (argc == 2 && same(argv[1], "spin")) {
        for (volatile u64 i = 0;; i++) {
        }
    }
    if (argc < 4 || !number(argv[1], &aslr) || !number(argv[2], &budget)) {
        say("usage: launch <aslr 0|1> <instruction budget> <program> [arguments...]\n");
        leave(124);
    }
    if (!aslr) {
        long persona = sc(SYS_personality, 0xffffffffL, 0, 0, 0, 0, 0);
        if (persona < 0 || sc(SYS_personality, persona | ADDR_NO_RANDOMIZE, 0, 0, 0, 0, 0) < 0) {
            say("launch: personality(ADDR_NO_RANDOMIZE) failed\n");
            leave(125);
        }
    }
    if (budget) {
        struct perf_attr attr = {0};
        attr.type = PERF_TYPE_HARDWARE;
        attr.size = sizeof attr;
        attr.config = PERF_COUNT_HW_INSTRUCTIONS;
        attr.sample_period = budget;
        attr.flags = ATTR_DISABLED | ATTR_EXCLUDE_KERNEL | ATTR_EXCLUDE_HV;
        attr.wakeup_events = 1;
        /* This thread on any CPU. The descriptor stays open across exec, so
         * the counter lives exactly as long as the program. */
        long fd = sc(SYS_perf_event_open, (long)&attr, 0, -1, -1, 0, 0);
        long err = fd;
        if (fd >= 0 && fd != COUNTER_FD) {
            err = sc(SYS_dup3, fd, COUNTER_FD, 0, 0, 0, 0);
            sc(SYS_close, fd, 0, 0, 0, 0, 0);
            fd = COUNTER_FD;
        }
        if (fd >= 0) err = sc(SYS_fcntl, fd, F_SETFL, O_ASYNC, 0, 0, 0);
        if (err >= 0) err = sc(SYS_fcntl, fd, F_SETSIG, SIGXCPU, 0, 0, 0);
        if (err >= 0) err = sc(SYS_fcntl, fd, F_SETOWN, sc(SYS_getpid, 0, 0, 0, 0, 0, 0), 0, 0, 0);
        /* One overflow: the counter starts now and stops when it fires. */
        if (err >= 0) err = sc(SYS_ioctl, fd, PERF_EVENT_IOC_REFRESH, 1, 0, 0, 0);
        if (err < 0) {
            say("launch: no instruction counter (errno ");
            say_number(-err);
            say(")\n");
            leave(125);
        }
    }
    char *none[1] = {0};
    sc(SYS_execve, (long)argv[3], (long)(argv + 3), (long)none, 0, 0, 0);
    say("launch: exec failed\n");
    leave(126);
}

#if defined(__x86_64__)
__asm__(".text\n.globl _start\n_start:\n xor %rbp, %rbp\n mov %rsp, %rdi\n and $-16, %rsp\n call zr_launch\n hlt\n");
#else
__asm__(".text\n.globl _start\n_start:\n mov x0, sp\n bl zr_launch\n brk #1\n");
#endif
