# xref2.sh <exe> <hex address>: code that calls or takes the address, and relocations that store it
E=$1; A=$2
objdump -d --no-show-raw-insn -C $E | awk -v A="$A" '/^[0-9a-f]+ <.*>:$/{fn=$0} index($0, A) && !/^[0-9a-f]+ </ {print fn; print "   " $0}' | head -20
echo "-- relocations with addend $A"
readelf -r -W $E | grep -i " $A\$" | head
