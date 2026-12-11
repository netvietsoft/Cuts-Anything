#!/bin/bash
# fuzz_one.sh <zword> <file> <outdir>
# Runs the one-call preparation stages on one input, each under a hard wall
# limit, and prints one TSV row per stage: file stage exit wall_ms status.
Z=$1; F=$2; OUT=$3
LIMIT=${LIMIT:-60}
BUDGET=${BUDGET:-2000}
name=$(basename "$F")
store=$(mktemp -d "$OUT/st.XXXXXX")
run() {
  local stage=$1; shift
  local t0=$(date +%s%N)
  timeout -s KILL "$LIMIT" "$@" > "$store/$stage.out" 2> "$store/$stage.err"
  local code=$?
  local t1=$(date +%s%N)
  local status=$(python3 -I -c 'import json,sys
try:
    d=json.load(open(sys.argv[1]))
    s=d.get("status","?")
    if s=="preparing": s+=":"+str(d.get("preparing",{}).get("stage"))
    print(s)
except Exception: print("nojson")' "$store/$stage.out")
  if grep -q "panicked" "$store/$stage.err"; then status="PANIC"; fi
  printf '%s\t%s\t%s\t%s\t%s\n' "$name" "$stage" "$code" "$(( (t1 - t0) / 1000000 ))" "${status:-none}"
  if [ "$code" -ne 0 ] && [ "$code" -ne 1 ]; then
    cp "$store/$stage.err" "$OUT/$name.$stage.err" 2>/dev/null
  fi
}
# Separate stores so that each stage builds from nothing.
run prepare_wait "$Z" prepare --store "$store/a" --wait --no-strings "$F"
run find_string "$Z" find-string --store "$store/b" --budget-ms "$BUDGET" "$F" "error"
run prepare "$Z" prepare --store "$store/c" --budget-ms "$BUDGET" "$F"
id=$("$Z" import --store "$store/d" "$F" 2>/dev/null | grep -o '"binary_id": *"[^"]*"' | head -1 | sed 's/.*"\([^"]*\)"$/\1/')
if [ -n "$id" ]; then
  run sweep_prepare "$Z" sweep-prepare --store "$store/d" "$id"
else
  printf '%s\t%s\t%s\t%s\t%s\n' "$name" sweep_prepare - 0 import_failed
fi
rm -rf "$store"
