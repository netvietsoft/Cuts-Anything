#!/bin/bash
# mcp_repro.sh <build dir> : xrefs and list_classes over MCP on the hostile file
B=$1
W=~/zword-bench/b10-xrefhang-mcp
mkdir -p $W/root
cp /mnt/c/zb10-xrefhang/2-hier-gcc-O2 $W/root/
for tool in xrefs list_classes; do
  rm -rf $W/store
  if [ $tool = xrefs ]; then args='{"path":"2-hier-gcc-O2","address":"0x20c0"}'; else args='{"path":"2-hier-gcc-O2"}'; fi
  echo "== $tool"
  taskset -c 6-9 python3 /mnt/c/zb10-xrefhang/mcp_call.py $B/target/release/zword-mcp $W/store $W/root $tool "$args" 30
done
