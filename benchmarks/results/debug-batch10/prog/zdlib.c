/* The shared library of the dynamic test program: the same functions and
   known values as target.c, in libzd.so, so a debugger session on the
   library needs its load address from the svr4 list. */
const char zd_message[] = "zword-debug";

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
