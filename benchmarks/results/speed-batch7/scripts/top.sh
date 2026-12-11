#!/bin/bash
# usage: top.sh <perf.data> [n]: comm split, then top inclusive (children) and self symbols
PERF=/usr/lib/linux-tools/6.8.0-151-generic/perf
$PERF report -i $1 --no-children --stdio --sort comm -g none 2>/dev/null | grep -E "^ +[0-9]" | head -5
echo "-- self"
$PERF report -i $1 --no-children --stdio --sort sym -g none 2>/dev/null | grep -E "^ +[0-9]" | head -${2:-40} | cut -c1-160
echo "-- children"
$PERF report -i $1 --children --stdio --sort sym -g none 2>/dev/null | grep -E "^ +[0-9]" | head -${3:-80} | cut -c1-200
