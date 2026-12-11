#!/bin/bash
# Git Bash: full Windows GNU test suite of a dev commit in the reused tree under C:\zb9-macho\win.
# usage (from the worktree): bash /c/zb9-macho/scripts/wintest.sh <commit>
export PATH=${WIN_HOME:-$HOME}/winlibs/mingw64/bin:$PATH
c=$1
W=/c/zb9-macho/win
( cd $W/tree && find . -mindepth 1 -maxdepth 1 ! -name target -exec rm -rf {} + && tar -xf /c/zb9-macho/src-dev-$c.tar ) || { echo "extract failed"; exit 1; }
start=$(date +%s)
( cd $W/tree && ZWORD_BUILD_COMMIT=$c cmd //c "start /b /wait /affinity 3FF00000 cargo +stable-x86_64-pc-windows-gnu test --release --locked --offline -j 10 --no-fail-fast" > $W/logs/test-$c.log 2>&1 )
echo "windows tests $c exit $? in $(( $(date +%s) - start ))s"
grep -E "^test result|^test .* FAILED|^error" $W/logs/test-$c.log | awk '/test result/{p+=$4;f+=$6;i+=$8} !/test result/{print} END{print "passed",p,"failed",f,"ignored",i}'
