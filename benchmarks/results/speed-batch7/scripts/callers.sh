#!/bin/bash
# usage: callers.sh <perf.data> <symbol> : who calls <symbol> (caller graph, percent of all samples)
PERF=/usr/lib/linux-tools/6.8.0-151-generic/perf
$PERF report -i $1 --no-children --stdio --sort sym --symbol-filter="$2" -g caller,0.3,callee,function,percent --percent-limit 0.2 2>/dev/null | grep -v "^$" | head -${3:-80}
