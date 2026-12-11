/* The dynamic test program: calls libzd.so and exits with the same code as
   target.c, (14 + checksum("zword-debug")) & 0x7f. */
extern const char zd_message[];
long add3(long a, long b, long c);
long checksum(const unsigned char *p, long n);

volatile long result;

int main(void) {
    long r = add3(1, 2, 3);
    result = r + checksum((const unsigned char *)zd_message, 11);
    return (int)(result & 0x7f);
}
