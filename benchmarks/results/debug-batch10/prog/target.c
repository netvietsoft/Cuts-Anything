/* A freestanding test program for zword's debugger tests: known values at
   known breakpoints. No libc; exits with a system call. */
#if defined(__aarch64__)
static inline void sys_exit(long code) {
    register long x8 __asm__("x8") = 93;
    register long x0 __asm__("x0") = code;
    __asm__ volatile("svc 0" : : "r"(x8), "r"(x0) : "memory");
}
#else
static inline void sys_exit(long code) {
    __asm__ volatile("syscall" : : "a"(60L), "D"(code) : "rcx", "r11", "memory");
}
#endif

volatile long result;
static const char message[] = "zword-debug";

__attribute__((noinline)) long add3(long a, long b, long c) {
    return a + b * 2 + c * 3;
}

__attribute__((noinline)) long checksum(const unsigned char *p, long n) {
    long s = 0;
    for (long i = 0; i < n; i++) {
        s = s * 31 + p[i];
    }
    return s;
}

void _start(void) {
    long r = add3(1, 2, 3);
    result = r + checksum((const unsigned char *)message, 11);
    sys_exit(result & 0x7f);
    for (;;) {
    }
}
