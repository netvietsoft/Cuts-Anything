# xref.sh <exe> <symbol substring>...: functions whose code takes the address of the named data objects
E=$1; shift
for s in "$@"; do
  a=$(nm -C $E | grep "$s" | head -1 | cut -d' ' -f1)
  echo "== $s at $a"
  objdump -d --no-show-raw-insn -C $E | awk -v A="$(echo $a | sed 's/^0*//')" '/^[0-9a-f]+ <.*>:$/{fn=$0} index($0, A) && /lea|mov/ {print fn; print "   " $0}' | head -20
done
