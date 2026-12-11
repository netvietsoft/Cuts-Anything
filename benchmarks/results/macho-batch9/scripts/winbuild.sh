#!/bin/bash
# Git Bash: build zword.exe (Windows GNU) of each commit in one reused tree under C:\zb9-macho\win.
# usage (from the worktree): bash /c/zb9-macho/scripts/winbuild.sh <commit>...
export PATH=${WIN_HOME:-$HOME}/winlibs/mingw64/bin:$PATH
W=/c/zb9-macho/win
mkdir -p $W/tree $W/bin $W/logs
for c in "$@"; do
  [ -f /c/zb9-macho/tars/src-$c.tar ] || git -c core.autocrlf=false archive --format=tar -o /c/zb9-macho/tars/src-$c.tar $c -- . ':(exclude)benchmarks/results'
  ( cd $W/tree && find . -mindepth 1 -maxdepth 1 ! -name target -exec rm -rf {} + && tar -xf /c/zb9-macho/tars/src-$c.tar ) || { echo "extract $c failed"; continue; }
  start=$(date +%s)
  ( cd $W/tree && ZWORD_BUILD_COMMIT=$c cmd //c "start /b /wait /affinity 3FF00000 cargo +stable-x86_64-pc-windows-gnu build --release --locked --offline -j 10 --bin zword" > $W/logs/build-$c.log 2>&1 )
  rc=$?
  echo "windows build $c exit $rc in $(( $(date +%s) - start ))s"
  tail -2 $W/logs/build-$c.log
  if [ -f $W/tree/target/release/zword.exe ]; then mkdir -p $W/bin/$c && cp $W/tree/target/release/zword.exe $W/bin/$c/ && $W/bin/$c/zword.exe --version; fi
done
