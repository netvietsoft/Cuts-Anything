# Robustness sweep 1

## Conditions

- host: AMD Ryzen 9 9950X3D (16 cores / 32 threads), 61 GiB RAM, WSL2 Ubuntu 24.04, Linux 6.18.58.1-microsoft-standard-WSL2, work directory on ext4
- builds: before: worktree base 6bac40e (zword code of 9eb9aa2); final: 8bb45fd (this branch). Both built in WSL with cargo build --release --locked --offline
- jobs: 8 files at a time, each job pinned with taskset to one CPU of 3-10; every zword process of a job runs on that one CPU; sweeps use sweep-run --all --workers 1
- limits: 20 min wall per file (all steps), 4 GiB resident-memory cap per process (watchdog over /proc VmRSS, SIGKILL on crossing). Final run passes --time-budget to sweep-run (remaining time minus 120 s, minus 360 s for files over 32 MiB) so zword stops itself with stop_reason time_budget
- measurement: wall: around each process; CPU: wait4 rusage of GNU time and its child; peak RSS: GNU time %M (max with sampled VmHWM). Other agents ran builds and benchmarks on CPUs 0-2 and 11-31 at the same time, and the before run shared the disk with them: wall times are noisy, CPU times are the comparable figure. Sweep wall is often 1.5-4x its CPU: per-result publication is storage-bound with 8 concurrent sweeps on one disk
- steps per file: inspect; import into a fresh store; sweep-prepare; sweep-run --all --workers 1; sweep-progress; reopen and warm reads in new processes: functions pages at offsets 0, mid and end; find-function (a name the index lists, then an exact lookup of it); decompile of a mid function; callers; function-at. MCP subset (60 files, round-robin over strata): zword-mcp --jobs 1 --sweep-jobs 1 on a fresh store, import_artifact, inspect_artifact, start_sweep + sweep_job_status (long poll) to the end, find_function, decompile, callers
- silent-problem checks (independent of zword status): architecture versus the header (classify.py), zero candidates with executable bytes, sweep counts that do not add up, function addresses outside every segment, empty pseudocode with a complete or partial status, a name lookup that does not round-trip, a computed PE entry outside every section, and (independent_counts.py) candidate counts against .pdata RUNTIME_FUNCTION starts (chained entries excluded) and ELF STT_FUNC symbols
- corpus: 632 inputs: 607 files copied from this machine (Windows System32, SysWOW64, drivers, .NET, Program Files apps, the six ARM PE found on the host, WSL /usr/bin, /usr/sbin, shared objects, static, Go, Rust, kernel modules, JVM, wasm, peer tool binaries as data, AArch64 ELF and objects, qemu-aarch64; Apple IM4P payloads, the kernelcache and restore ramdisks materialized from the iOS 27.2.1 IPSW with zword itself; 40 synthetic hostile files), 24 kext views pinned from the kernelcache with fileset-select, and the decrypted dyld shared cache main file. Nothing was downloaded
- before-run table: the 9 silent_problem rows of the before run are a runner false positive (a CPU type unknown to both the header classifier and zword was counted as a mismatch; fixed in the runner); its 4 timeouts are the runner's hard limit killing one-worker sweeps of the four largest images, which the final run gives zword's own --time-budget instead. R1 shows there as a failed_explicit select (id 607), R2 and R3 were found in triage of the step records
- runner bug in the before run: the MCP find_function call of the before run passed its name argument twice (Python TypeError), so the before run's MCP rows cover import, inspect and the sweep job only. Fixed in the runner before the final run
- gate: benchmarks/replay/borer-compare run_gate.sh manifest m1_sweep inventory summarize on the eight gate binaries, BENCH_CPU=3, build 8bb45fd: see gate-m1-inventory.md beside this file

## Corpus

632 distinct inputs (41 strata). Per stratum:

| stratum | files | producer | why |
| --- | ---: | --- | --- |
| win-system32-exe | 40 | Microsoft MSVC | System32 x64 executable, size-stratified |
| win-system32-dll | 60 | Microsoft MSVC | System32 x64 DLL, size-stratified |
| win-system32-largest-dll | 11 | Microsoft MSVC | one of the largest System32 DLLs |
| win-drivers-sys | 30 | Microsoft MSVC | kernel driver (.sys, native subsystem) |
| win-syswow64-x86 | 45 | Microsoft MSVC | 32-bit x86 PE from SysWOW64 |
| win-dotnet | 25 | Microsoft .NET (C#/mixed) | managed .NET assembly (CLR header) |
| win-system32-clr | 5 | Microsoft .NET | managed or mixed-mode PE in System32 |
| win-pf-go | 10 | Go toolchain | installed application (Go) |
| win-pf-mozilla-firefox | 10 | Clang+Rust (Firefox) | installed application (Mozilla Firefox) |
| win-pf-git | 12 | MinGW-w64 GCC | installed application (Git) |
| win-pf-tailscale | 4 | Go | installed application (Tailscale) |
| win-pf-mullvad-vpn | 8 | Rust/Electron | installed application (Mullvad VPN) |
| win-pf-7-zip | 3 | MSVC | installed application (7-Zip) |
| win-pf-winrar | 3 | MSVC/Delphi | installed application (WinRAR) |
| win-pf-wireshark | 6 | MSVC (Qt) | installed application (Wireshark) |
| win-pf-google | 6 | Clang (Chromium) | installed application (Google) |
| win-pf-nvidia-corporation | 4 | MSVC | installed application (NVIDIA Corporation) |
| win-arm-pe | 6 | MSVC (ARM) | ARM64/ARM64EC/ARM32 PE found on this x64 host |
| win-pe-tls | 6 | Microsoft MSVC | PE with a TLS directory (TLS callbacks) |
| win-pe-delayload | 6 | Microsoft MSVC | PE with delay-load imports |
| win-pe-no-pdata | 6 | Microsoft MSVC | x64 PE without an exception directory (.pdata) |
| win-pe-resource-only | 6 | Microsoft MSVC | PE with no executable section (resource-only) |
| linux-usr-bin | 45 | GCC (Ubuntu) | /usr/bin ELF executable, size-stratified |
| linux-usr-sbin | 12 | GCC (Ubuntu) | /usr/sbin ELF executable |
| linux-shared-object | 45 | GCC (Ubuntu) | x86-64 shared library |
| linux-static | 12 | various | statically linked ELF (no PT_INTERP/PT_DYNAMIC) |
| linux-non-pie | 6 | various | non-PIE ET_EXEC |
| linux-kernel-module | 30 | GCC (Linux kernel) | relocatable ELF kernel module (ET_REL) |
| linux-go | 7 | Go toolchain | Go-built ELF |
| linux-rust | 10 | rustc | Rust-built ELF (cargo/rustup tools, rustc driver) |
| linux-peer-tools | 15 | rustc (peer RE tools) | peer reverse-engineering tool binary (input data only) |
| aarch64-elf-bench | 12 | various | AArch64/ARM ELF found under ~/zword-bench |
| linux-qemu | 1 | GCC | qemu-aarch64 user emulator (large static ELF) |
| jvm | 7 | javac | Java archive / class / modules image |
| wasm | 6 | various | WebAssembly module |
| linux-jdk-native | 6 | GCC (OpenJDK) | OpenJDK native launcher/library |
| apple-ios-macho | 21 | Apple clang (iOS 27.2.1) | Mach-O materialized from the iOS IPSW with zword |
| apple-ios-other | 20 | Apple | non-Mach-O IPSW payload (IM4P, firmware, dyld cache) materialized with zword |
| hostile-synthetic | 40 | make_hostile.py | 40 different reasons, one per file (manifest.json) |
| apple-kernelcache-kext | 24 | Apple clang (XNU kernelcache) | 24 different reasons, one per file (manifest.json) |
| apple-dyld-main | 1 | Apple dyld cache builder | main file of the iOS 27.2.1 dyld shared cache (decrypted cryptex), given alone |

## Outcomes: before fixes run (632 files)

Totals: complete 1, failed_explicit 66, partial 489, silent_problem 9, timeout 4, unsupported 63

Files with a defect class outcome or a silent-problem check: 13

| id | stratum | outcome | problems / message |
| ---: | --- | --- | --- |
| 235 | win-pf-mozilla-firefox | timeout | run: timeout wall-time limit |
| 258 | win-pf-mullvad-vpn | timeout | run: timeout wall-time limit |
| 277 | win-pf-google | timeout | run: timeout wall-time limit |
| 281 | win-pf-nvidia-corporation | timeout | run: timeout wall-time limit |
| 526 | apple-ios-macho | silent_problem | architecture_mismatch: zword unknown, header macho-cpu-0x18 |
| 527 | apple-ios-macho | silent_problem | architecture_mismatch: zword unknown, header macho-cpu-0x18 |
| 528 | apple-ios-macho | silent_problem | architecture_mismatch: zword unknown, header macho-cpu-0x18 |
| 529 | apple-ios-macho | silent_problem | architecture_mismatch: zword unknown, header macho-cpu-0x18 |
| 530 | apple-ios-macho | silent_problem | architecture_mismatch: zword unknown, header macho-cpu-0x18 |
| 531 | apple-ios-macho | silent_problem | architecture_mismatch: zword unknown, header macho-cpu-0x18 |
| 532 | apple-ios-macho | silent_problem | architecture_mismatch: zword unknown, header macho-cpu-0x18 |
| 533 | apple-ios-macho | silent_problem | architecture_mismatch: zword unknown, header macho-cpu-0x18 |
| 534 | apple-ios-macho | silent_problem | architecture_mismatch: zword unknown, header macho-cpu-0x18 |

## Outcomes: final run (632 files)

Totals: complete 1, failed_explicit 65, partial 490, partial_budget 4, unsupported 72

Files with a defect class outcome or a silent-problem check: 0

## Final run by class

### Outcomes by format

| format | files | complete | failed_explicit | partial | partial_budget | unsupported |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| dex | 1 |  | 1 |  |  |  |
| dyld_cache | 1 |  | 1 |  |  |  |
| elf | 210 | 1 | 8 | 157 |  | 44 |
| empty | 1 |  | 1 |  |  |  |
| jar | 6 |  | 6 |  |  |  |
| jvm-class | 1 |  | 1 |  |  |  |
| macho | 51 |  | 5 | 34 |  | 12 |
| macho-fat | 1 |  | 1 |  |  |  |
| mz | 3 |  | 3 |  |  |  |
| other | 26 |  | 26 |  |  |  |
| pe | 323 |  | 4 | 299 | 4 | 16 |
| wasm | 7 |  | 7 |  |  |  |
| zip | 1 |  | 1 |  |  |  |

### Outcomes by architecture

| architecture | files | complete | failed_explicit | partial | partial_budget | unsupported |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| None | 31 |  | 31 |  |  |  |
| aarch64 | 22 | 1 | 3 | 13 |  | 5 |
| aarch64+x86_64+aarch64 | 1 |  | 1 |  |  |  |
| aarch64e | 33 |  | 3 | 30 |  |  |
| arm32 | 11 |  |  | 1 |  | 10 |
| dalvik | 1 |  | 1 |  |  |  |
| jvm | 7 |  | 7 |  |  |  |
| macho-cpu-0x18 | 9 |  |  |  |  | 9 |
| wasm | 7 |  | 7 |  |  |  |
| x86 | 81 |  |  | 78 |  | 3 |
| x86_64 | 429 |  | 12 | 368 | 4 | 45 |

### Outcomes by size class

| size class | files | complete | failed_explicit | partial | partial_budget | unsupported |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| fileset-view | 24 |  |  | 24 |  |  |
| hostile | 40 |  | 29 | 10 |  | 1 |
| huge(>=128M) | 11 |  | 3 | 4 | 4 |  |
| large(<128M) | 27 |  | 4 | 22 |  | 1 |
| medium(<16M) | 102 |  | 10 | 91 |  | 1 |
| small(<1M) | 219 |  | 6 | 193 |  | 20 |
| tiny(<64K) | 209 | 1 | 13 | 146 |  | 49 |

### Outcomes by stratum

| stratum | files | complete | failed_explicit | partial | partial_budget | unsupported |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| aarch64-elf-bench | 12 | 1 |  | 6 |  | 5 |
| apple-dyld-main | 1 |  | 1 |  |  |  |
| apple-ios-macho | 21 |  | 2 | 7 |  | 12 |
| apple-ios-other | 20 |  | 20 |  |  |  |
| apple-kernelcache-kext | 24 |  |  | 24 |  |  |
| hostile-synthetic | 40 |  | 29 | 10 |  | 1 |
| jvm | 7 |  | 7 |  |  |  |
| linux-go | 7 |  |  | 7 |  |  |
| linux-jdk-native | 6 |  |  | 6 |  |  |
| linux-kernel-module | 30 |  |  |  |  | 30 |
| linux-non-pie | 6 |  |  | 6 |  |  |
| linux-peer-tools | 15 |  |  | 15 |  |  |
| linux-qemu | 1 |  |  | 1 |  |  |
| linux-rust | 10 |  |  | 10 |  |  |
| linux-shared-object | 45 |  |  | 45 |  |  |
| linux-static | 12 |  |  | 4 |  | 8 |
| linux-usr-bin | 45 |  |  | 45 |  |  |
| linux-usr-sbin | 12 |  |  | 12 |  |  |
| wasm | 6 |  | 6 |  |  |  |
| win-arm-pe | 6 |  |  | 6 |  |  |
| win-dotnet | 25 |  |  | 25 |  |  |
| win-drivers-sys | 30 |  |  | 30 |  |  |
| win-pe-delayload | 6 |  |  | 6 |  |  |
| win-pe-no-pdata | 6 |  |  | 6 |  |  |
| win-pe-resource-only | 6 |  |  |  |  | 6 |
| win-pe-tls | 6 |  |  | 6 |  |  |
| win-pf-7-zip | 3 |  |  | 3 |  |  |
| win-pf-git | 12 |  |  | 12 |  |  |
| win-pf-go | 10 |  |  | 10 |  |  |
| win-pf-google | 6 |  |  | 5 | 1 |  |
| win-pf-mozilla-firefox | 10 |  |  | 9 | 1 |  |
| win-pf-mullvad-vpn | 8 |  |  | 7 | 1 |  |
| win-pf-nvidia-corporation | 4 |  |  | 2 | 1 | 1 |
| win-pf-tailscale | 4 |  |  | 4 |  |  |
| win-pf-winrar | 3 |  |  | 3 |  |  |
| win-pf-wireshark | 6 |  |  | 6 |  |  |
| win-system32-clr | 5 |  |  | 5 |  |  |
| win-system32-dll | 60 |  |  | 53 |  | 7 |
| win-system32-exe | 40 |  |  | 40 |  |  |
| win-system32-largest-dll | 11 |  |  | 11 |  |  |
| win-syswow64-x86 | 45 |  |  | 43 |  | 2 |

## Slowest 20 files (final run, one worker thread, one pinned CPU)

| id | stratum | size | outcome | wall s | CPU s | peak RSS MiB | functions | sweep stop |
| ---: | --- | ---: | --- | ---: | ---: | ---: | ---: | --- |
| 277 | win-pf-google | 313662616 | partial_budget | 859.5 | 569.6 | 516.9 | 718425 | time_budget |
| 281 | win-pf-nvidia-corporation | 222910064 | partial_budget | 851.6 | 566.0 | 430.5 | 581672 | time_budget |
| 258 | win-pf-mullvad-vpn | 232534488 | partial_budget | 850.6 | 544.3 | 390.6 | 497232 | time_budget |
| 235 | win-pf-mozilla-firefox | 180460160 | partial_budget | 849.6 | 553.4 | 331.0 | 257521 | time_budget |
| 478 | linux-rust | 164092624 | partial | 636.6 | 566.3 | 273.2 | 106726 | finished |
| 413 | linux-shared-object | 143545784 | partial | 550.0 | 475.9 | 131.4 | 127038 | finished |
| 109 | win-system32-largest-dll | 26030080 | partial | 322.9 | 121.2 | 105.6 | 98233 | finished |
| 506 | linux-qemu | 6245816 | partial | 303.4 | 283.0 | 51.8 | 13304 | finished |
| 271 | win-pf-wireshark | 94091944 | partial | 257.4 | 146.9 | 96.0 | 127821 | finished |
| 108 | win-system32-largest-dll | 24023040 | partial | 243.5 | 101.9 | 100.1 | 74045 | finished |
| 607 | apple-kernelcache-kext | 78512128 | partial | 240.1 | 230.1 | 42.0 | 21849 | finished |
| 107 | win-system32-largest-dll | 17944576 | partial | 239.8 | 88.2 | 89.1 | 73238 | finished |
| 356 | linux-usr-bin | 32915152 | partial | 184.1 | 128.9 | 64.4 | 45883 | finished |
| 103 | win-system32-largest-dll | 10084352 | partial | 161.2 | 47.1 | 53.0 | 50790 | finished |
| 280 | win-pf-nvidia-corporation | 2902640 | partial | 145.7 | 25.4 | 28.1 | 30650 | finished |
| 477 | linux-rust | 36100400 | partial | 138.3 | 86.1 | 78.2 | 43260 | finished |
| 102 | win-system32-largest-dll | 9248064 | partial | 136.7 | 38.7 | 51.2 | 44256 | finished |
| 106 | win-system32-largest-dll | 10675424 | partial | 114.4 | 43.8 | 45.5 | 30200 | finished |
| 105 | win-system32-largest-dll | 10629120 | partial | 112.5 | 42.5 | 49.6 | 34559 | finished |
| 184 | win-syswow64-x86 | 3440128 | partial | 111.5 | 24.7 | 21.6 | 17637 | finished |

## Largest peak RSS 20 files (final run)

| id | stratum | size | outcome | peak RSS MiB | step | wall s | functions |
| ---: | --- | ---: | --- | ---: | --- | ---: | ---: |
| 277 | win-pf-google | 313662616 | partial_budget | 516.9 | find_any_name | 859.5 | 718425 |
| 281 | win-pf-nvidia-corporation | 222910064 | partial_budget | 430.5 | find_any_name | 851.6 | 581672 |
| 258 | win-pf-mullvad-vpn | 232534488 | partial_budget | 390.6 | callers_mid | 850.6 | 497232 |
| 235 | win-pf-mozilla-firefox | 180460160 | partial_budget | 331.0 | callers_mid | 849.6 | 257521 |
| 478 | linux-rust | 164092624 | partial | 273.2 | callers_mid | 636.6 | 106726 |
| 413 | linux-shared-object | 143545784 | partial | 131.4 | callers_mid | 550.0 | 127038 |
| 109 | win-system32-largest-dll | 26030080 | partial | 105.6 | find_any_name | 322.9 | 98233 |
| 108 | win-system32-largest-dll | 24023040 | partial | 100.1 | find_any_name | 243.5 | 74045 |
| 271 | win-pf-wireshark | 94091944 | partial | 96.0 | find_any_name | 257.4 | 127821 |
| 107 | win-system32-largest-dll | 17944576 | partial | 89.1 | find_any_name | 239.8 | 73238 |
| 477 | linux-rust | 36100400 | partial | 78.2 | find_any_name | 138.3 | 43260 |
| 225 | win-pf-go | 28730880 | partial | 66.3 | find_any_name | 66.1 | 21146 |
| 250 | win-pf-tailscale | 26131960 | partial | 66.0 | find_any_name | 77.2 | 26532 |
| 251 | win-pf-tailscale | 29654008 | partial | 64.5 | find_any_name | 90.3 | 32458 |
| 356 | linux-usr-bin | 32915152 | partial | 64.4 | find_any_name | 184.1 | 45883 |
| 98 | win-system32-dll | 4835048 | partial | 63.6 | callers_mid | 9.3 | 3274 |
| 545 | apple-ios-macho | 29622272 | partial | 59.9 | run | 12.9 | 2341 |
| 492 | linux-peer-tools | 73451544 | partial | 59.9 | find_any_name | 104.1 | 31654 |
| 490 | linux-peer-tools | 29911472 | partial | 53.3 | callers_mid | 106.6 | 33879 |
| 103 | win-system32-largest-dll | 10084352 | partial | 53.0 | find_any_name | 161.2 | 50790 |

## MCP subset (60 files)

Outcomes: ok 60

Sweep job end states: finished 59, still_running_at_limit 1

## Partial causes (final run, files reporting each discovery warning)

| warning | files |
| --- | ---: |
| control flow has unresolved successors | 485 |
| indirect calls have unresolved targets | 451 |
| undecoded gaps that decode as code were decoded speculatively | 116 |
| trap has unresolved successors | 42 |
| reachable instruction is invalid or truncated | 36 |
| control flow enters a previously decoded instruction | 29 |
| direct call target is outside executable mappings or unrepresentable | 29 |
| instruction overlaps a previously decoded instruction | 26 |
| ELF lifecycle arrays skipped: unsupported ELF lifecycle relocation encoding | 20 |
| reachable instruction has unsupported control flow | 9 |
| control flow reaches bytes outside executable mappings | 8 |
| PE control-flow guard table discovery skipped: PE load configuration outside section data | 8 |
| runtime function table skipped: reading PE unwind record within metadata budget | 6 |
| ELF lifecycle arrays skipped: invalid, unsupported or excessive ELF lifecycle relocation table | 6 |
| decode read budget reached | 5 |
| image has no supported executable entry or function metadata seed | 5 |
| Mach-O header has no unique file-backed mapping | 5 |
| Go runtime function names unavailable or invalid | 3 |
| direct call target is outside Mach-O discovery code ranges or unrepresentable | 2 |
| unusable Mach-O symbol table ignored | 2 |
| PE Go discovery metadata skipped: invalid PE section bounds | 2 |
| ELF symbol table skipped: reading linked ELF sections and symbol tables: Invalid ELF section header offset/size/alignment | 2 |
| Go runtime table returned 20000 of 20404 entries within discovery limits | 1 |
| runtime function table skipped: invalid or unsorted PE exception function address | 1 |
| Go runtime table returned 20000 of 26483 entries within discovery limits | 1 |

Function results over all swept files: complete 2149108, partial 639838, unsupported 0, failed 0, pending 1227986

## Defects found and their fixes

### R1. XNU could not be selected from the iOS kernelcache fileset

- found in: id 607 (kernelcache.release.v53, fileset ordinal 0, com.apple.kernel): fileset-select exited 1 with 'selected fileset entry point is outside file-backed executable memory'
- root cause: the kernel image's LC_UNIXTHREAD pc is 0xfffffc000ebb4000, outside every segment of the image; image.rs fileset_entry refused the whole selection
- fix: src/image.rs fileset_entry: an LC_UNIXTHREAD pc that maps to no file-backed segment is left out (entry null) instead of failing; LC_MAIN keeps its check. Commit 9844e17
- after: the kernel selects and sweeps: 21849 candidates, partial, 238 s on one CPU
- regression test: tests/robustness_sweep.rs fileset_image_with_unmapped_thread_pc_opens_without_entry and fileset_image_with_mapped_thread_pc_keeps_entry (synthetic MH_FILESET built from loader.h)

### R2. PE without an entry point reported entry = ImageBase (silent wrong value)

- found in: 24 sampled PE files (resource-only and /NOENTRY DLLs, for example Windows.UI.Xaml.Resources.win8rtm.dll, kbd*.dll, mfc*enu.dll, Chrome eventlog_provider.dll): inspect reported entry 0x180000000 (the DOS header). Found by an entry-versus-segment check over every inspect result of the before build during triage; the check was then added to the runner, so it does not appear in the before run's table
- root cause: object::File::entry() returns ImageBase + AddressOfEntryPoint even when the field is 0, which the PE/COFF specification defines as no entry point
- fix: src/image.rs parse_object/pe_entry: AddressOfEntryPoint 0 gives entry null. Discovery already ignored the non-executable value, so sweep artifacts do not change. Commit 9844e17
- after: zero PE entries outside every section in the final run
- regression test: tests/robustness_sweep.rs pe_without_entry_point_reports_none (PE32+ built from the PE/COFF layout)

### R3. An unfiltered functions page read the whole sweep (7 s to 58 s per 32-row page)

- found in: warm reads of large images: functions --offset N --limit 32 took 6-9 s of CPU at 127k candidates (libwireshark, a 136 MiB shared object) and 23-58 s at 257k-718k (xul.dll, Mullvad VPN.exe, chrome.dll), so an agent paging the function list saw minutes of latency and the runner's hard limit killed later reads (counted as timeouts in the first pass of the fixed build)
- root cause: lookup::find_functions visits every candidate page (read_sweep_page over the whole sweep) before applying offset and limit, even when no filter is given
- fix: src/lookup.rs find_functions: with no filter every candidate matches in index order, so it reads only the sweep page at the requested offset and reports the candidate count as total. Filtered queries are unchanged. Commit 8bb45fd
- after: 0.08-0.20 s of CPU per page at 127k-718k candidates (final run ids 271, 413, 235, 258, 277)
- regression test: tests/robustness_sweep.rs unfiltered_function_pages_match_the_sweep_pages (pages equal the sweep pages, total = candidate count, every called leaf of a synthetic PE listed, offset past total refused)

## Left open (documented)

- Very large images do not finish a one-worker sweep in 20 minutes: chrome.dll (299 MiB, 718425 candidates, 103184 published), libcef.dll (213 MiB, 581672), Mullvad VPN.exe (Electron, 222 MiB, 497232), xul.dll (172 MiB, 257521). zword stops with status partial, stop_reason time_budget, pending counted, published rows readable, and every warm read answers; a rerun of sweep-run resumes. Out of scope for a single pinned CPU; the default sweep uses all cores.
- MCP sweeps with --jobs 1 are 1.3x to 5.3x slower than the CLI with one worker on the same CPU (final run: 7-Zip 2825 candidates 7.3 s CLI vs 31.9 s MCP; a 32196-candidate System32 DLL 91 s vs 484 s; a 73238-candidate DLL 237 s vs 885 s; qemu-aarch64 303 s vs 399 s). The --jobs 1 mode runs the job in one-second slices; the per-slice cost looks like reopening and rescanning sweep state. Not fixed here (src/bin/zword-mcp.rs and the sweep job driver belong to other tracks).
- Relocatable ELF objects (30 Linux kernel modules, 5 AArch64 .o files) are an explicit unsupported state, 'image has no file-backed executable ranges': ET_REL has no program headers, and zword has no section-based mapping with relocations for objects.
- A managed .NET assembly under the native sweep yields one candidate (the CLR stub, partial) and no pointer to the CIL tools (prepare_cil_sweep over MCP). The state is partial, not complete, but the user is not told the code is CIL. Recommendation: a response-level note in sweep-prepare/start_sweep when the image has a CLI header, without changing persisted discovery documents (v45 compatibility).
- wasm modules, the JDK jimage (lib/modules), IM4P payloads with unknown contents and the dyld cache main file given alone return sweep status failed with 'Unknown file magic' or 'Unsupported file format', although inspect identifies wasm and dyld caches. Explicit, but unsupported plus the matching tool name would be more accurate.
- The sealed APFS volumes of the IPSW (restore ramdisks and the decrypted SystemCryptex) return an explicit unsupported state from apfs-directory, so no Mach-O executable could be extracted from a filesystem with zword; the Apple sample is IM4P firmware payloads, the kernelcache and 24 kexts. dyld cache images were not swept per image (81 subcaches; the dyld track owns that path).
- Firmware Mach-O with CPU type 0x18 (Apple AVE video encoder) reports architecture unknown and an explicit unsupported sweep; ARM32 firmware Mach-O is an explicit unsupported discovery ('function discovery does not support macho images for arm').


## Review (after 526bd20)

- R2 was narrowed: the PE/COFF rule that a zero AddressOfEntryPoint means no entry point is specified for DLLs only. An EXE with AddressOfEntryPoint zero is started by the Windows loader at ImageBase, so commit f53dcc5 keeps ImageBase as its entry and drops the entry only when IMAGE_FILE_DLL is set. All 24 R2 files are DLLs, so the corpus outcome is unchanged. Regression test: tests/robustness_sweep.rs `pe_exe_with_zero_entry_point_keeps_image_base`.
- R3 re-measured on the gate store of shell32.dll (34,280 candidates, CPU 4): an unfiltered `functions` page at offsets 0, 17000 and 34270 costs 0.39-0.43 s of CPU with build 9eb9aa2 and 0.01-0.02 s with this branch, and the output is byte-identical (same MD5) at all three offsets.
- Gate m1_sweep and inventory re-run on this branch with BENCH_CPU=4: candidate, processed and inventory counts are identical to batch 4 on all eight binaries; summarize tally zword 47, Borer 8, other 1.
