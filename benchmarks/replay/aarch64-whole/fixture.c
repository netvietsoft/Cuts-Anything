__attribute__((noreturn)) void _start(void) { for (;;) {} }
unsigned bench_constant_01(unsigned x, unsigned y, volatile unsigned *p) { return 41; }
unsigned bench_constant_02(unsigned x, unsigned y, volatile unsigned *p) { return 43; }
unsigned bench_constant_03(unsigned x, unsigned y, volatile unsigned *p) { return 45; }
unsigned bench_constant_04(unsigned x, unsigned y, volatile unsigned *p) { return 47; }
unsigned bench_constant_05(unsigned x, unsigned y, volatile unsigned *p) { return 49; }
unsigned bench_constant_06(unsigned x, unsigned y, volatile unsigned *p) { return 51; }
unsigned bench_constant_07(unsigned x, unsigned y, volatile unsigned *p) { return 53; }
unsigned bench_constant_08(unsigned x, unsigned y, volatile unsigned *p) { return 55; }
unsigned bench_constant_09(unsigned x, unsigned y, volatile unsigned *p) { return 57; }
unsigned bench_constant_10(unsigned x, unsigned y, volatile unsigned *p) { return 59; }
unsigned bench_constant_11(unsigned x, unsigned y, volatile unsigned *p) { return 61; }
unsigned bench_constant_12(unsigned x, unsigned y, volatile unsigned *p) { return 63; }
unsigned bench_add_01(unsigned x, unsigned y, volatile unsigned *p) { return x + 41; }
unsigned bench_add_02(unsigned x, unsigned y, volatile unsigned *p) { return x + 43; }
unsigned bench_add_03(unsigned x, unsigned y, volatile unsigned *p) { return x + 45; }
unsigned bench_add_04(unsigned x, unsigned y, volatile unsigned *p) { return x + 47; }
unsigned bench_add_05(unsigned x, unsigned y, volatile unsigned *p) { return x + 49; }
unsigned bench_add_06(unsigned x, unsigned y, volatile unsigned *p) { return x + 51; }
unsigned bench_add_07(unsigned x, unsigned y, volatile unsigned *p) { return x + 53; }
unsigned bench_add_08(unsigned x, unsigned y, volatile unsigned *p) { return x + 55; }
unsigned bench_add_09(unsigned x, unsigned y, volatile unsigned *p) { return x + 57; }
unsigned bench_add_10(unsigned x, unsigned y, volatile unsigned *p) { return x + 59; }
unsigned bench_add_11(unsigned x, unsigned y, volatile unsigned *p) { return x + 61; }
unsigned bench_add_12(unsigned x, unsigned y, volatile unsigned *p) { return x + 63; }
unsigned bench_xor_01(unsigned x, unsigned y, volatile unsigned *p) { return x ^ 41; }
unsigned bench_xor_02(unsigned x, unsigned y, volatile unsigned *p) { return x ^ 43; }
unsigned bench_xor_03(unsigned x, unsigned y, volatile unsigned *p) { return x ^ 45; }
unsigned bench_xor_04(unsigned x, unsigned y, volatile unsigned *p) { return x ^ 47; }
unsigned bench_xor_05(unsigned x, unsigned y, volatile unsigned *p) { return x ^ 49; }
unsigned bench_xor_06(unsigned x, unsigned y, volatile unsigned *p) { return x ^ 51; }
unsigned bench_xor_07(unsigned x, unsigned y, volatile unsigned *p) { return x ^ 53; }
unsigned bench_xor_08(unsigned x, unsigned y, volatile unsigned *p) { return x ^ 55; }
unsigned bench_xor_09(unsigned x, unsigned y, volatile unsigned *p) { return x ^ 57; }
unsigned bench_xor_10(unsigned x, unsigned y, volatile unsigned *p) { return x ^ 59; }
unsigned bench_xor_11(unsigned x, unsigned y, volatile unsigned *p) { return x ^ 61; }
unsigned bench_xor_12(unsigned x, unsigned y, volatile unsigned *p) { return x ^ 63; }
unsigned bench_multiply_01(unsigned x, unsigned y, volatile unsigned *p) { return x * 2055; }
unsigned bench_multiply_02(unsigned x, unsigned y, volatile unsigned *p) { return x * 2057; }
unsigned bench_multiply_03(unsigned x, unsigned y, volatile unsigned *p) { return x * 2059; }
unsigned bench_multiply_04(unsigned x, unsigned y, volatile unsigned *p) { return x * 2061; }
unsigned bench_multiply_05(unsigned x, unsigned y, volatile unsigned *p) { return x * 2063; }
unsigned bench_multiply_06(unsigned x, unsigned y, volatile unsigned *p) { return x * 2065; }
unsigned bench_multiply_07(unsigned x, unsigned y, volatile unsigned *p) { return x * 2067; }
unsigned bench_multiply_08(unsigned x, unsigned y, volatile unsigned *p) { return x * 2069; }
unsigned bench_multiply_09(unsigned x, unsigned y, volatile unsigned *p) { return x * 2071; }
unsigned bench_multiply_10(unsigned x, unsigned y, volatile unsigned *p) { return x * 2073; }
unsigned bench_multiply_11(unsigned x, unsigned y, volatile unsigned *p) { return x * 2075; }
unsigned bench_multiply_12(unsigned x, unsigned y, volatile unsigned *p) { return x * 2077; }
unsigned bench_shift_01(unsigned x, unsigned y, volatile unsigned *p) { return x >> 1; }
unsigned bench_shift_02(unsigned x, unsigned y, volatile unsigned *p) { return x >> 2; }
unsigned bench_shift_03(unsigned x, unsigned y, volatile unsigned *p) { return x >> 3; }
unsigned bench_shift_04(unsigned x, unsigned y, volatile unsigned *p) { return x >> 4; }
unsigned bench_shift_05(unsigned x, unsigned y, volatile unsigned *p) { return x >> 5; }
unsigned bench_shift_06(unsigned x, unsigned y, volatile unsigned *p) { return x >> 6; }
unsigned bench_shift_07(unsigned x, unsigned y, volatile unsigned *p) { return x >> 7; }
unsigned bench_shift_08(unsigned x, unsigned y, volatile unsigned *p) { return x >> 8; }
unsigned bench_shift_09(unsigned x, unsigned y, volatile unsigned *p) { return x >> 9; }
unsigned bench_shift_10(unsigned x, unsigned y, volatile unsigned *p) { return x >> 10; }
unsigned bench_shift_11(unsigned x, unsigned y, volatile unsigned *p) { return x >> 11; }
unsigned bench_shift_12(unsigned x, unsigned y, volatile unsigned *p) { return x >> 12; }
unsigned bench_choose_01(unsigned x, unsigned y, volatile unsigned *p) { return x < 41 ? y : x; }
unsigned bench_choose_02(unsigned x, unsigned y, volatile unsigned *p) { return x < 43 ? y : x; }
unsigned bench_choose_03(unsigned x, unsigned y, volatile unsigned *p) { return x < 45 ? y : x; }
unsigned bench_choose_04(unsigned x, unsigned y, volatile unsigned *p) { return x < 47 ? y : x; }
unsigned bench_choose_05(unsigned x, unsigned y, volatile unsigned *p) { return x < 49 ? y : x; }
unsigned bench_choose_06(unsigned x, unsigned y, volatile unsigned *p) { return x < 51 ? y : x; }
unsigned bench_choose_07(unsigned x, unsigned y, volatile unsigned *p) { return x < 53 ? y : x; }
unsigned bench_choose_08(unsigned x, unsigned y, volatile unsigned *p) { return x < 55 ? y : x; }
unsigned bench_choose_09(unsigned x, unsigned y, volatile unsigned *p) { return x < 57 ? y : x; }
unsigned bench_choose_10(unsigned x, unsigned y, volatile unsigned *p) { return x < 59 ? y : x; }
unsigned bench_choose_11(unsigned x, unsigned y, volatile unsigned *p) { return x < 61 ? y : x; }
unsigned bench_choose_12(unsigned x, unsigned y, volatile unsigned *p) { return x < 63 ? y : x; }
unsigned bench_load_01(unsigned x, unsigned y, volatile unsigned *p) { return *p + 41; }
unsigned bench_load_02(unsigned x, unsigned y, volatile unsigned *p) { return *p + 43; }
unsigned bench_load_03(unsigned x, unsigned y, volatile unsigned *p) { return *p + 45; }
unsigned bench_load_04(unsigned x, unsigned y, volatile unsigned *p) { return *p + 47; }
unsigned bench_load_05(unsigned x, unsigned y, volatile unsigned *p) { return *p + 49; }
unsigned bench_load_06(unsigned x, unsigned y, volatile unsigned *p) { return *p + 51; }
unsigned bench_load_07(unsigned x, unsigned y, volatile unsigned *p) { return *p + 53; }
unsigned bench_load_08(unsigned x, unsigned y, volatile unsigned *p) { return *p + 55; }
unsigned bench_load_09(unsigned x, unsigned y, volatile unsigned *p) { return *p + 57; }
unsigned bench_load_10(unsigned x, unsigned y, volatile unsigned *p) { return *p + 59; }
unsigned bench_load_11(unsigned x, unsigned y, volatile unsigned *p) { return *p + 61; }
unsigned bench_load_12(unsigned x, unsigned y, volatile unsigned *p) { return *p + 63; }
unsigned bench_store_01(unsigned x, unsigned y, volatile unsigned *p) { *p = x + 41; return x; }
unsigned bench_store_02(unsigned x, unsigned y, volatile unsigned *p) { *p = x + 43; return x; }
unsigned bench_store_03(unsigned x, unsigned y, volatile unsigned *p) { *p = x + 45; return x; }
unsigned bench_store_04(unsigned x, unsigned y, volatile unsigned *p) { *p = x + 47; return x; }
unsigned bench_store_05(unsigned x, unsigned y, volatile unsigned *p) { *p = x + 49; return x; }
unsigned bench_store_06(unsigned x, unsigned y, volatile unsigned *p) { *p = x + 51; return x; }
unsigned bench_store_07(unsigned x, unsigned y, volatile unsigned *p) { *p = x + 53; return x; }
unsigned bench_store_08(unsigned x, unsigned y, volatile unsigned *p) { *p = x + 55; return x; }
unsigned bench_store_09(unsigned x, unsigned y, volatile unsigned *p) { *p = x + 57; return x; }
unsigned bench_store_10(unsigned x, unsigned y, volatile unsigned *p) { *p = x + 59; return x; }
unsigned bench_store_11(unsigned x, unsigned y, volatile unsigned *p) { *p = x + 61; return x; }
unsigned bench_store_12(unsigned x, unsigned y, volatile unsigned *p) { *p = x + 63; return x; }
