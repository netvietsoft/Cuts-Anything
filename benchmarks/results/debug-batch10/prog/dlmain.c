/* Loads libzd.so with dlopen after the program's entry, then calls it: the
   library is not in the svr4 list at the entry, only after dlopen. Exits
   with the same code as target.c, (14 + checksum("zword-debug")) & 0x7f. */
#include <dlfcn.h>

volatile long result;

int main(int argc, char **argv) {
    (void)argc;
    (void)argv;
    void *library = dlopen(ZD_PATH, RTLD_NOW);
    if (!library) {
        return 120;
    }
    long (*add3)(long, long, long) = (long (*)(long, long, long))dlsym(library, "add3");
    long (*checksum)(const unsigned char *, long) =
        (long (*)(const unsigned char *, long))dlsym(library, "checksum");
    const char *message = (const char *)dlsym(library, "zd_message");
    if (!add3 || !checksum || !message) {
        return 121;
    }
    result = add3(1, 2, 3) + checksum((const unsigned char *)message, 11);
    return (int)(result & 0x7f);
}
