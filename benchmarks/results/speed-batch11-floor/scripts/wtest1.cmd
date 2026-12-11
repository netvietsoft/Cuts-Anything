@echo off
rem usage: wtest1.cmd <log file> <test filter> ; one test of the zword bin, Windows GNU, debug
set PATH=%USERPROFILE%\winlibs\mingw64\bin;%PATH%
set CARGO_TARGET_DIR=C:\zb11-floor\target-win
if not defined ZWORD_ROOT set ZWORD_ROOT=%CD%
cd /d %ZWORD_ROOT%
cargo +stable-x86_64-pc-windows-gnu test --offline -j 8 --bin zword %2 > %1 2>&1
echo exit %ERRORLEVEL% >> %1
