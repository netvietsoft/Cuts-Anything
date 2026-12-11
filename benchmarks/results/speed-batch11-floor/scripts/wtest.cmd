@echo off
rem usage: wtest.cmd <log file> ; full Windows GNU suite of the worktree (debug), run under affinity FF (CPUs 0-7)
set PATH=%USERPROFILE%\winlibs\mingw64\bin;%PATH%
set CARGO_TARGET_DIR=C:\zb11-floor\target-win
if not defined ZWORD_ROOT set ZWORD_ROOT=%CD%
cd /d %ZWORD_ROOT%
cargo +stable-x86_64-pc-windows-gnu test --offline -j 8 --no-fail-fast > %1 2>&1
echo exit %ERRORLEVEL% >> %1
