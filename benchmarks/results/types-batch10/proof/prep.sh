#!/bin/bash
# Inputs for the real-program DWARF proof: sqlite 3 (amalgamation) built by
# the DWARF sub-agent with gcc -O0 -g -shared, its separate debug file and a
# stripped copy, and the llvm-dwarfdump reference dump.
set -e
B=~/zword-bench/b10-types-dwarf/big
O=/mnt/c/zb10-types/proof
cd $B
gcc --version | head -1 > $O/toolchain.txt
llvm-dwarfdump --version | head -2 >> $O/toolchain.txt
objcopy --only-keep-debug sqlite_O0.so $O/sqlite_O0.debug
strip --strip-debug sqlite_O0.so -o $O/sqlite_O0.stripped.so
cp sqlite_O0.so $O/sqlite_O0.so
llvm-dwarfdump --debug-info sqlite_O0.so > $O/sqlite_O0.dump.txt
readelf -n sqlite_O0.so | grep -i "build id" >> $O/toolchain.txt
readelf -n $O/sqlite_O0.stripped.so | grep -i "build id" >> $O/toolchain.txt
ls -la $O
