#!/bin/bash
# usage: t.sh <binary-name> <addr> [pattern] [labels...]   stored sweep text of one function at several builds
b=$1; a=$2; pat=${3:-.}; shift 3
labels=${@:-a95527c e2ba425}
declare -A Z
Z[a95527c]=/root/zword-bench/b9-macho-a95527c/target/release/zword
Z[e2ba425]=/root/zword-bench/base-e2ba425/target/release/zword
Z[dev]=/root/zword-bench/b9-macho-dev/target/release/zword
for l in $labels; do
  z=${Z[$l]:-/root/zword-bench/b9-macho-bisect/bin/$l/zword}
  python3 /mnt/c/zb9-macho/scripts/text.py $l $z $b $a "$pat"
done
