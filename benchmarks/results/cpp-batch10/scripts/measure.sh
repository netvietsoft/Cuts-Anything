#!/bin/bash
# Time and peak RSS of the class tools on shell32 (and two more binaries), Linux release build.
# usage: measure.sh <build dir name> <function with virtual calls in hier-gcc-O0 style binaries>
set -u
Z=~/zword-bench/b10-cpp-$1/target/release/zword
OUT=/mnt/c/zb10-cpp/out-$1/measure.txt
S=~/zword-bench/b10-cpp-measure-store
rm -rf $S; mkdir -p $(dirname $OUT)
: > $OUT
m() {  # label, command...
  local label=$1; shift
  /usr/bin/time -f "%e %M" -o /tmp/b10cpp.time taskset -c 7 "$@" > /tmp/b10cpp.out 2>/dev/null
  printf "%s | %s s | %s KiB | %s B\n" "$label" $(cat /tmp/b10cpp.time) $(wc -c < /tmp/b10cpp.out) >> $OUT
}
for b in pe-x64-shell32.dll macho-arm64-BootabilityBrain pe-x64-notepad.exe; do
  f=/root/zword-bench/corpus/$b
  m "$b import+index (decompile entry cold, reference)" $Z find-function --store $S $f DllMain
  id=$(python3 -c "import hashlib,sys; print(hashlib.sha256(open('$f','rb').read()).hexdigest())")
  m "$b classes cold (builds reference index)" $Z classes --store $S $id --budget-ms 600000
  m "$b classes warm" $Z classes --store $S $id
  m "$b classes --detail full --limit 500" $Z classes --store $S $id --detail full --limit 500
  first=$(taskset -c 7 $Z classes --store $S $id --limit 1 | python3 -c "import json,sys; print(json.load(sys.stdin)['classes'][0]['name'])")
  m "$b class '$first'" $Z class --store $S $id "$first"
done
# Decompile with and without classes, and callers as the reference.
for pair in "macho-arm64-BootabilityBrain 0x18d538" "pe-x64-shell32.dll DllGetClassObject" "pe-x64-notepad.exe 0x140001000"; do
  set -- $pair
  f=/root/zword-bench/corpus/$1
  id=$(python3 -c "import hashlib; print(hashlib.sha256(open('$f','rb').read()).hexdigest())")
  m "$1 decompile $2 first (stored artifacts made)" $Z decompile --store $S $id $2
  for i in 1 2 3 4 5; do
    m "$1 decompile $2 with classes" $Z decompile --store $S $id $2
    m "$1 decompile $2 --no-classes" $Z decompile --store $S $id $2 --no-classes
    m "$1 callers $2 (reference)" $Z callers --store $S $id $2 --no-classes
  done
  taskset -c 7 $Z decompile --store $S $id $2 | python3 -c "import json,sys; d=json.load(sys.stdin); c=d.get('classes') or {}; print('  classes:', len(c.get('virtual_calls',[])), 'resolved', len(c.get('unresolved',[])), 'unresolved')" >> $OUT
done
f=/mnt/c/zb10-cpp/real/cmake
m "cmake classes cold (import, index, references)" $Z classes --store $S $f --budget-ms 600000
m "cmake classes warm" $Z classes --store $S $f
df -h / | tail -1 >> $OUT
cat $OUT
