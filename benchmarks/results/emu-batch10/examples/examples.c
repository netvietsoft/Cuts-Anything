/* Hand-written functions with known results for the emulator check
 * (benchmarks/results/emu-batch10/NOTES.md). No headers: the prototypes of
 * the C library functions used are declared here, so the file builds for
 * any target without a sysroot. Built as a shared library with -O2 (and
 * -O0) for x86-64 ELF, AArch64 ELF and x86-64 PE. */

typedef __SIZE_TYPE__ size_t;
typedef unsigned long long u64;
typedef unsigned char u8;
typedef unsigned int u32;

void *malloc(size_t);
size_t strlen(const char *);
void *memcpy(void *, const void *, size_t);
int puts(const char *);

/* 1. A string decoder: xor in place. */
void xor_decode(u8 *buf, size_t n, u8 key) {
    for (size_t i = 0; i < n; i++)
        buf[i] ^= key;
}

/* 2. A decoder into an output buffer with a rolling key: returns length. */
size_t rolling_decode(const u8 *in, size_t n, char *out) {
    u8 key = 0x5a;
    for (size_t i = 0; i < n; i++) {
        out[i] = (char)(in[i] ^ key);
        key = (u8)(key * 33 + 7);
    }
    out[n] = 0;
    return n;
}

/* 3. A checksum: bitwise CRC-32 (IEEE, reflected). */
u32 crc32_bitwise(const u8 *p, size_t n) {
    u32 crc = 0xffffffffu;
    for (size_t i = 0; i < n; i++) {
        crc ^= p[i];
        for (int b = 0; b < 8; b++)
            crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1)));
    }
    return ~crc;
}

/* 4. A hash: FNV-1a 64 over a NUL-terminated string. */
u64 fnv1a64(const char *s) {
    u64 h = 0xcbf29ce484222325ull;
    while (*s) {
        h ^= (u8)*s++;
        h *= 0x100000001b3ull;
    }
    return h;
}

/* 5. A table lookup: base64 decode through a 256-byte table in .rodata. */
static const signed char B64[256] = {
    ['A'] = 0,  ['B'] = 1,  ['C'] = 2,  ['D'] = 3,  ['E'] = 4,  ['F'] = 5,  ['G'] = 6,
    ['H'] = 7,  ['I'] = 8,  ['J'] = 9,  ['K'] = 10, ['L'] = 11, ['M'] = 12, ['N'] = 13,
    ['O'] = 14, ['P'] = 15, ['Q'] = 16, ['R'] = 17, ['S'] = 18, ['T'] = 19, ['U'] = 20,
    ['V'] = 21, ['W'] = 22, ['X'] = 23, ['Y'] = 24, ['Z'] = 25, ['a'] = 26, ['b'] = 27,
    ['c'] = 28, ['d'] = 29, ['e'] = 30, ['f'] = 31, ['g'] = 32, ['h'] = 33, ['i'] = 34,
    ['j'] = 35, ['k'] = 36, ['l'] = 37, ['m'] = 38, ['n'] = 39, ['o'] = 40, ['p'] = 41,
    ['q'] = 42, ['r'] = 43, ['s'] = 44, ['t'] = 45, ['u'] = 46, ['v'] = 47, ['w'] = 48,
    ['x'] = 49, ['y'] = 50, ['z'] = 51, ['0'] = 52, ['1'] = 53, ['2'] = 54, ['3'] = 55,
    ['4'] = 56, ['5'] = 57, ['6'] = 58, ['7'] = 59, ['8'] = 60, ['9'] = 61, ['+'] = 62,
    ['/'] = 63,
};

int base64_decode(const char *in, u8 *out) {
    int n = 0;
    u32 acc = 0;
    int bits = 0;
    for (; *in && *in != '='; in++) {
        acc = (acc << 6) | (u32)B64[(u8)*in];
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out[n++] = (u8)(acc >> bits);
        }
    }
    return n;
}

/* 6. A dense switch (a jump table at -O2). */
int classify(int c) {
    switch (c) {
    case 0: return 10;
    case 1: return 11;
    case 2: return 13;
    case 3: return 17;
    case 4: return 19;
    case 5: return 23;
    case 6: return 29;
    case 7: return 31;
    default: return -1;
    }
}

/* 7. A pointer table in .data.rel.ro: relocations at load time. */
static const char *const NAMES[] = {"zero", "one", "two", "three"};
const char *name_of(unsigned i) { return i < 4 ? NAMES[i] : "many"; }

/* 8. Library calls: strlen, malloc and memcpy (the emulator's built-ins). */
char *upper_dup(const char *s) {
    size_t n = strlen(s);
    char *d = malloc(n + 1);
    if (!d)
        return 0;
    memcpy(d, s, n + 1);
    for (size_t i = 0; i < n; i++)
        if (d[i] >= 'a' && d[i] <= 'z')
            d[i] -= 32;
    return d;
}

/* 9. Recursion through the image's own function. */
unsigned fib(unsigned n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }

/* 10. A call the emulator cannot run (an import with no built-in). */
int greet(const char *who) {
    char line[64];
    size_t n = strlen(who);
    if (n > 40)
        n = 40;
    memcpy(line, "hello, ", 7);
    memcpy(line + 7, who, n);
    line[7 + n] = 0;
    return puts(line);
}
