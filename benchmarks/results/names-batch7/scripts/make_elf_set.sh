#!/bin/bash
# Builds the ELF precision set: small C and C++ programs with several
# compilers and options, each kept with its symbols and stripped.
set -e
cd "$(dirname "$0")"
cat > prog.c <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static int counter;
static void bye(void) { printf("bye %d\n", counter); }
int work(const char *s) { counter += (int)strlen(s); return counter; }
int main(int argc, char **argv) {
    atexit(bye);
    for (int i = 0; i < argc; i++) work(argv[i]);
    char *p = malloc(64);
    snprintf(p, 64, "%s", argv[0]);
    puts(p);
    free(p);
    return 0;
}
EOF
cat > prog.cc <<'EOF'
#include <cstdio>
#include <string>
#include <vector>
struct Base { virtual ~Base() {} virtual int f() { return 1; } };
struct Derived : Base { int f() override { return 2; } };
int main(int argc, char **argv) {
    std::vector<std::string> v(argv, argv + argc);
    Base *b = argc > 1 ? new Derived : new Base;
    int r = b->f();
    delete b;
    std::printf("%zu %d\n", v.size(), r);
    return 0;
}
EOF
for cc in gcc clang; do
  for opt in O0 O2; do
    $cc -$opt -o c-$cc-$opt prog.c
    strip -o c-$cc-$opt.stripped c-$cc-$opt
  done
done
g++ -O2 -o cc-gxx-O2 prog.cc && strip -o cc-gxx-O2.stripped cc-gxx-O2
clang++ -O2 -o cc-clangxx-O2 prog.cc && strip -o cc-clangxx-O2.stripped cc-clangxx-O2
gcc -O2 -no-pie -o c-gcc-O2-nopie prog.c && strip -o c-gcc-O2-nopie.stripped c-gcc-O2-nopie
gcc -O2 -static -o c-gcc-O2-static prog.c && strip -o c-gcc-O2-static.stripped c-gcc-O2-static
ls -la
