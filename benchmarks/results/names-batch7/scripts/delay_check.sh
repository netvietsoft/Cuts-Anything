#!/bin/bash
# delay_check.sh: zword's `// name:` for every PDB-named delay-load thunk.
S=${SCRATCH:-/tmp}/names
Z=${ZWORD_ROOT:-$PWD}/target/release/zword.exe
cd $S
agree=0; wrong=0; none=0
for p in conpty conpty_console_list; do
  while read -r addr name; do
    got=$($Z decompile pdbset/$p.dll $addr --text --store st-delay 2>/dev/null | grep -o '^// name: [A-Za-z0-9_]*' | head -1 | cut -d' ' -f3)
    if [ "$got" = "$name" ]; then agree=$((agree+1)); elif [ -z "$got" ]; then none=$((none+1)); echo "$p $addr $name: no name"; else wrong=$((wrong+1)); echo "$p $addr $name: WRONG $got"; fi
  done < $p-delay.txt
done
echo "delay thunks: $agree agree, $wrong wrong, $none unnamed"
