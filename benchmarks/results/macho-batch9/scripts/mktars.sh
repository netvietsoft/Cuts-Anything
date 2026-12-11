#!/bin/bash
# Run in Git Bash from the worktree: archive commits (without benchmarks/results) for the scan.
mkdir -p /c/zb9-macho/tars
for c in "$@"; do
  [ -f /c/zb9-macho/tars/src-$c.tar ] || git -c core.autocrlf=false archive --format=tar -o /c/zb9-macho/tars/src-$c.tar $c -- . ':(exclude)benchmarks/results' || echo "archive $c failed"
done
ls /c/zb9-macho/tars | wc -l
