# Robustness sweep 3: batch 6 integration (int6 313c5b7), plus 154 object, archive and unsupported-object inputs

## Conditions

- host: AMD Ryzen 9 9950X3D (16 cores / 32 threads), 61 GiB RAM, WSL2 Ubuntu 24.04, work directory on ext4
- corpus: ids 0-631: the 632 inputs of robustness-1, rebuilt with restore_corpus.py copy, extract_apple.py (same IPSW), make_hostile.py and add_views.py 24; restore_corpus.py verify: 632 ids, every stratum and reason equal; 8 SHA-256 differences, all OpenJDK files (ids 512, 513, 520-525) that the host's JDK package update changed since robustness-1 (environment, not zword). ids 632-785: 154 inputs appended by add_objects.py: the 9 formats-track fixtures, 14 GCC/glibc ELF objects, 8 MinGW/Rust COFF objects, 22 ar archives (glibc, libgcc, libc++, MinGW import and static libraries, Rust rlibs and an MSVC import library, a mixed-architecture llvm-ar archive and a thin archive), 53 archive members materialized with zword materialize, 17 objects of demo.c built by clang 18 for other targets (i386, ARM32, RISC-V, PPC64LE and big-endian AArch64 ELF; i386, ARMNT, ARM64EC, bigobj and CodeView COFF; x86-64 and arm64 Mach-O MH_OBJECT; LLVM bitcode) and 31 hostile objects and archives
- builds: 313c5b7 (int6), built in WSL with cargo build --release --locked --offline
- runner: benchmarks/robustness/run_sweep.py with one fix: since e3bb873 (agent track) `zword inspect` prints image entry and segment addresses as hexadecimal strings, which made the unmodified runner fail with TypeError (runner_error) on every native file; the runner now converts them back to integers before its address checks
- jobs: 8 files at a time, each job pinned with taskset to one CPU of 3-10; sweeps use sweep-run --all --workers 1
- limits: 20 min wall per file (all steps), 4 GiB resident-memory cap per process; sweep-run gets --time-budget (remaining time minus 120 s, minus 360 s for files over 32 MiB)
- load: 07:08:39 to 07:33:39 +07 (25 min); load average 19.0 at the start and 4.7 at the end (other jobs on other CPUs); wall times are noisy, counts are the comparable figures
- steps per file: as robustness-1 and -2: inspect, import, sweep-prepare, sweep-run, sweep-progress, warm reads; MCP route for a stratified subset of 60 (the subset differs from robustness-2 because the new strata take part in the round robin)
- files: summary.md, manifest.json, results.json, independent-counts.json, comparison-robustness-2.md, comparison-robustness-1.md, triage.json

## Corpus

786 distinct inputs (48 strata). Per stratum:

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
| extra-fixture | 9 | tests/fixtures/relocatable/build.sh | formats-track fixture |
| extra-elf-object | 14 | GCC/glibc (Ubuntu) | x86-64 ELF relocatable object from the toolchain |
| extra-ar-archive | 22 | GCC/glibc (Ubuntu) | 5 different reasons, one per file (manifest.json) |
| extra-coff-object | 8 | MinGW-w64 (winlibs) | 2 different reasons, one per file (manifest.json) |
| extra-ar-member | 53 | zword materialize | 52 different reasons, one per file (manifest.json) |
| extra-cross-object | 17 | clang 18 --target=x86_64-linux-gnu -O2 -fPIC -g -ffunction-sections | 17 different reasons, one per file (manifest.json) |
| extra-hostile | 31 | rob3_extras.py | 31 different reasons, one per file (manifest.json) |

## Outcomes: final run (786 files)

Totals at 313c5b7: complete 1, failed_explicit 30, partial 595, partial_budget 5, silent_problem 1, unsupported 154

Totals after the int6 repair (61e9ae7; `results.json` holds these rows, see "Rerun after the int6 repair"): complete 1, failed_explicit 29, partial 594, partial_budget 5, silent_problem 1, unsupported 156

Files with a defect class outcome or a silent-problem check: 1

| id | stratum | outcome | problems / message |
| ---: | --- | --- | --- |
| 743 | extra-cross-object | silent_problem | architecture_mismatch: zword machine_21, header ppc64 |

## Final run by class

### Outcomes by format

| format | files | complete | failed_explicit | partial | partial_budget | silent_problem | unsupported |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| ar | 33 |  |  |  |  |  | 33 |
| coff | 53 |  | 3 | 29 |  |  | 21 |
| coff-bigobj-or-import | 2 |  |  |  |  |  | 2 |
| dex | 1 |  |  |  |  |  | 1 |
| dyld_cache | 1 |  |  |  |  |  | 1 |
| elf | 269 | 1 | 14 | 231 | 1 | 1 | 21 |
| empty | 1 |  |  |  |  |  | 1 |
| jar | 6 |  |  |  |  |  | 6 |
| jvm-class | 1 |  |  |  |  |  | 1 |
| llvm-bitcode | 1 |  |  |  |  |  | 1 |
| macho | 53 |  | 3 | 36 |  |  | 14 |
| macho-fat | 1 |  | 1 |  |  |  |  |
| mz | 3 |  | 3 |  |  |  |  |
| other | 30 |  | 1 |  |  |  | 29 |
| pe | 323 |  | 4 | 299 | 4 |  | 16 |
| wasm | 7 |  |  |  |  |  | 7 |
| zip | 1 |  | 1 |  |  |  |  |

### Outcomes by architecture

| architecture | files | complete | failed_explicit | partial | partial_budget | silent_problem | unsupported |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| None | 124 |  | 8 | 29 |  |  | 87 |
| aarch64 | 26 | 1 | 3 | 21 |  |  | 1 |
| aarch64+x86_64+aarch64 | 1 |  | 1 |  |  |  |  |
| aarch64e | 33 |  |  | 30 |  |  | 3 |
| arm32 | 12 |  |  | 1 |  |  | 11 |
| dalvik | 1 |  |  |  |  |  | 1 |
| jvm | 7 |  |  |  |  |  | 7 |
| macho-cpu-0x18 | 9 |  |  |  |  |  | 9 |
| ppc64 | 1 |  |  |  |  | 1 |  |
| riscv | 1 |  |  |  |  |  | 1 |
| wasm | 7 |  |  |  |  |  | 7 |
| x86 | 82 |  |  | 78 |  |  | 4 |
| x86_64 | 482 |  | 18 | 436 | 5 |  | 23 |

### Outcomes by size class

| size class | files | complete | failed_explicit | partial | partial_budget | silent_problem | unsupported |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| extra | 154 |  | 9 | 72 |  | 1 | 72 |
| fileset-view | 24 |  |  | 24 |  |  |  |
| hostile | 40 |  | 21 | 10 |  |  | 9 |
| huge(>=128M) | 11 |  |  | 3 | 5 |  | 3 |
| large(<128M) | 27 |  |  | 22 |  |  | 5 |
| medium(<16M) | 102 |  |  | 92 |  |  | 10 |
| small(<1M) | 219 |  |  | 200 |  |  | 19 |
| tiny(<64K) | 209 | 1 |  | 172 |  |  | 36 |

### Outcomes by stratum

| stratum | files | complete | failed_explicit | partial | partial_budget | silent_problem | unsupported |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| aarch64-elf-bench | 12 | 1 |  | 11 |  |  |  |
| apple-dyld-main | 1 |  |  |  |  |  | 1 |
| apple-ios-macho | 21 |  |  | 7 |  |  | 14 |
| apple-ios-other | 20 |  |  |  |  |  | 20 |
| apple-kernelcache-kext | 24 |  |  | 24 |  |  |  |
| extra-ar-archive | 22 |  |  |  |  |  | 22 |
| extra-ar-member | 53 |  | 1 | 37 |  |  | 15 |
| extra-coff-object | 8 |  |  | 4 |  |  | 4 |
| extra-cross-object | 17 |  |  | 8 |  | 1 | 8 |
| extra-elf-object | 14 |  |  | 10 |  |  | 4 |
| extra-fixture | 9 |  |  | 6 |  |  | 3 |
| extra-hostile | 31 |  | 8 | 7 |  |  | 16 |
| hostile-synthetic | 40 |  | 21 | 10 |  |  | 9 |
| jvm | 7 |  |  |  |  |  | 7 |
| linux-go | 7 |  |  | 7 |  |  |  |
| linux-jdk-native | 6 |  |  | 6 |  |  |  |
| linux-kernel-module | 30 |  |  | 29 |  |  | 1 |
| linux-non-pie | 6 |  |  | 6 |  |  |  |
| linux-peer-tools | 15 |  |  | 15 |  |  |  |
| linux-qemu | 1 |  |  | 1 |  |  |  |
| linux-rust | 10 |  |  | 10 |  |  |  |
| linux-shared-object | 45 |  |  | 44 | 1 |  |  |
| linux-static | 12 |  |  | 4 |  |  | 8 |
| linux-usr-bin | 45 |  |  | 45 |  |  |  |
| linux-usr-sbin | 12 |  |  | 12 |  |  |  |
| wasm | 6 |  |  |  |  |  | 6 |
| win-arm-pe | 6 |  |  | 6 |  |  |  |
| win-dotnet | 25 |  |  | 25 |  |  |  |
| win-drivers-sys | 30 |  |  | 30 |  |  |  |
| win-pe-delayload | 6 |  |  | 6 |  |  |  |
| win-pe-no-pdata | 6 |  |  | 6 |  |  |  |
| win-pe-resource-only | 6 |  |  |  |  |  | 6 |
| win-pe-tls | 6 |  |  | 6 |  |  |  |
| win-pf-7-zip | 3 |  |  | 3 |  |  |  |
| win-pf-git | 12 |  |  | 12 |  |  |  |
| win-pf-go | 10 |  |  | 10 |  |  |  |
| win-pf-google | 6 |  |  | 5 | 1 |  |  |
| win-pf-mozilla-firefox | 10 |  |  | 9 | 1 |  |  |
| win-pf-mullvad-vpn | 8 |  |  | 7 | 1 |  |  |
| win-pf-nvidia-corporation | 4 |  |  | 2 | 1 |  | 1 |
| win-pf-tailscale | 4 |  |  | 4 |  |  |  |
| win-pf-winrar | 3 |  |  | 3 |  |  |  |
| win-pf-wireshark | 6 |  |  | 6 |  |  |  |
| win-system32-clr | 5 |  |  | 5 |  |  |  |
| win-system32-dll | 60 |  |  | 53 |  |  | 7 |
| win-system32-exe | 40 |  |  | 40 |  |  |  |
| win-system32-largest-dll | 11 |  |  | 11 |  |  |  |
| win-syswow64-x86 | 45 |  |  | 43 |  |  | 2 |

## Slowest 20 files (final run, one worker thread, one pinned CPU)

| id | stratum | size | outcome | wall s | CPU s | peak RSS MiB | functions | sweep stop |
| ---: | --- | ---: | --- | ---: | ---: | ---: | ---: | --- |
| 258 | win-pf-mullvad-vpn | 232534488 | partial_budget | 852.3 | 523.2 | 392.5 | 497232 | time_budget |
| 277 | win-pf-google | 313662616 | partial_budget | 851.8 | 718.8 | 518.9 | 718425 | time_budget |
| 281 | win-pf-nvidia-corporation | 222910064 | partial_budget | 851.5 | 534.1 | 432.5 | 581672 | time_budget |
| 235 | win-pf-mozilla-firefox | 180460160 | partial_budget | 849.9 | 543.1 | 332.9 | 257521 | time_budget |
| 413 | linux-shared-object | 143545784 | partial_budget | 845.1 | 420.7 | 133.1 | 127038 | time_budget |
| 478 | linux-rust | 164092624 | partial | 829.8 | 655.5 | 274.9 | 106726 | finished |
| 607 | apple-kernelcache-kext | 78512128 | partial | 447.3 | 269.6 | 87.3 | 21849 | finished |
| 271 | win-pf-wireshark | 94091944 | partial | 363.3 | 171.2 | 97.6 | 127821 | finished |
| 109 | win-system32-largest-dll | 26030080 | partial | 263.7 | 110.8 | 107.4 | 98233 | finished |
| 506 | linux-qemu | 6245816 | partial | 223.8 | 206.0 | 56.2 | 13304 | finished |
| 356 | linux-usr-bin | 32915152 | partial | 206.1 | 122.9 | 89.2 | 45883 | finished |
| 108 | win-system32-largest-dll | 24023040 | partial | 195.0 | 91.8 | 102.2 | 74045 | finished |
| 107 | win-system32-largest-dll | 17944576 | partial | 192.8 | 78.5 | 91.3 | 73238 | finished |
| 477 | linux-rust | 36100400 | partial | 149.8 | 87.9 | 85.0 | 43260 | finished |
| 103 | win-system32-largest-dll | 10084352 | partial | 129.2 | 42.1 | 66.6 | 50790 | finished |
| 492 | linux-peer-tools | 73451544 | partial | 126.0 | 79.0 | 68.6 | 31654 | finished |
| 490 | linux-peer-tools | 29911472 | partial | 114.1 | 62.1 | 54.8 | 33879 | finished |
| 102 | win-system32-largest-dll | 9248064 | partial | 108.3 | 37.3 | 61.1 | 44256 | finished |
| 251 | win-pf-tailscale | 29654008 | partial | 100.3 | 38.7 | 65.8 | 32458 | finished |
| 105 | win-system32-largest-dll | 10629120 | partial | 87.2 | 35.2 | 51.8 | 34559 | finished |

## Largest peak RSS 20 files (final run)

| id | stratum | size | outcome | peak RSS MiB | step | wall s | functions |
| ---: | --- | ---: | --- | ---: | --- | ---: | ---: |
| 277 | win-pf-google | 313662616 | partial_budget | 518.9 | find_any_name | 851.8 | 718425 |
| 281 | win-pf-nvidia-corporation | 222910064 | partial_budget | 432.5 | find_any_name | 851.5 | 581672 |
| 258 | win-pf-mullvad-vpn | 232534488 | partial_budget | 392.5 | callers_mid | 852.3 | 497232 |
| 235 | win-pf-mozilla-firefox | 180460160 | partial_budget | 332.9 | callers_mid | 849.9 | 257521 |
| 478 | linux-rust | 164092624 | partial | 274.9 | callers_mid | 829.8 | 106726 |
| 413 | linux-shared-object | 143545784 | partial_budget | 133.1 | callers_mid | 845.1 | 127038 |
| 109 | win-system32-largest-dll | 26030080 | partial | 107.4 | find_any_name | 263.7 | 98233 |
| 108 | win-system32-largest-dll | 24023040 | partial | 102.2 | find_any_name | 195.0 | 74045 |
| 271 | win-pf-wireshark | 94091944 | partial | 97.6 | find_any_name | 363.3 | 127821 |
| 107 | win-system32-largest-dll | 17944576 | partial | 91.3 | find_any_name | 192.8 | 73238 |
| 356 | linux-usr-bin | 32915152 | partial | 89.2 | run | 206.1 | 45883 |
| 607 | apple-kernelcache-kext | 78512128 | partial | 87.3 | find_any_name | 447.3 | 21849 |
| 477 | linux-rust | 36100400 | partial | 85.0 | run | 149.8 | 43260 |
| 619 | apple-kernelcache-kext | 78512128 | partial | 83.4 | find_any_name | 4.9 | 1558 |
| 614 | apple-kernelcache-kext | 78512128 | partial | 83.3 | find_any_name | 1.6 | 219 |
| 609 | apple-kernelcache-kext | 78512128 | partial | 83.3 | find_any_name | 2.8 | 708 |
| 617 | apple-kernelcache-kext | 78512128 | partial | 83.2 | find_any_name | 3.9 | 1121 |
| 628 | apple-kernelcache-kext | 78512128 | partial | 83.2 | find_any_name | 2.5 | 92 |
| 620 | apple-kernelcache-kext | 78512128 | partial | 83.2 | find_any_name | 1.1 | 44 |
| 613 | apple-kernelcache-kext | 78512128 | partial | 83.2 | find_any_name | 1.5 | 160 |

## MCP subset (60 files)

Outcomes: ok 60

Sweep job end states: finished 60

## Partial causes (final run, files reporting each discovery warning)

| warning | files |
| --- | ---: |
| control flow has unresolved successors | 573 |
| indirect calls have unresolved targets | 467 |
| undecoded gaps that decode as code were decoded speculatively | 135 |
| relocatable xN_N ELF object laid out by zword (layout vN): N allocated sections were given synthetic addresses from N (code, read-only data, writable data, zero-fill) and copied into one region per kind; the layout report gives each section | 76 |
| N undefined symbols are imports of this layout: N called ones are reached through import stubs (.plt.got) at N, N others through zero-filled data cells (.zword.extern) at N, each with an import slot (.got) at N; zword synthesized these, the | 64 |
| image has no file-backed executable ranges | 50 |
| trap has unresolved successors | 44 |
| xN_N COFF object laid out by zword as a PEN+ image (layout vN): N object sections were merged into .text, .rdata, .pdata, .data and .bss at synthetic addresses from image base N; N relocations were applied, so bytes at relocation sites are  | 39 |
| reachable instruction is invalid or truncated | 36 |
| this is a static archive (ar: .a or .lib): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize <archive> <index>, MCP materialize_member) and analyze that object; an import library's members  | 35 |
| direct call target is outside executable mappings or unrepresentable | 29 |
| control flow enters a previously decoded instruction | 29 |
| unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware select (MCP apple_firm | 29 |
| N function symbols are listed in an export directory zword synthesized, so the PE readers name them; they are not exports of any DLL | 27 |
| instruction overlaps a previously decoded instruction | 26 |
| N undefined symbols are reached through import slots of the synthesized library 'object-externals' and stubs (.stubs) that zword synthesized; those bytes are not in the object. N of them are only read as data: a direct reference to one reso | 23 |
| ELF lifecycle arrays skipped: unsupported ELF lifecycle relocation encoding | 20 |
| control flow reaches bytes outside executable mappings | 9 |
| reachable instruction has unsupported control flow | 9 |
| function discovery does not support macho images for unknown | 9 |
| PE control-flow guard table discovery skipped: PE load configuration outside section data | 8 |
| image has no supported executable entry or function metadata seed | 8 |
| relocatable aarchN ELF object laid out by zword (layout vN): N allocated sections were given synthetic addresses from N (code, read-only data, writable data, zero-fill) and copied into one region per kind; the layout report gives each secti | 7 |
| this is a ZIP archive (JAR, APK, IPA, IPSW or plain ZIP): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize, MCP materialize_member) and analyze that member. Java classes of a JAR or JMOD a | 7 |
| this is a WebAssembly module: the native sweep reads ELF, PE and Mach-O machine code. Use the WebAssembly tools: CLI wasm-sweep-prepare, wasm-sweep-run and wasm-decompile; MCP prepare_wasm_sweep, run_wasm_sweep_slice, read_wasm_sweep and de | 7 |

Function results over all swept files: complete 2197897, partial 435857, unsupported 0, failed 0, pending 1386166

## Defects found and their fixes

### R3-1. Unmodified robustness runner cannot run on int6 (semantic conflict, agent x formats)

- found in: first run attempt: id 39 (MRT.exe) runner_error TypeError("'<=' not supported between instances of 'str' and 'int'")
- cause: e3bb873 changed CLI inspect to the MCP shape (addresses as hex strings, segments paged); run_sweep.py (formats track) compares segment addresses as integers
- fix in this run: run_sweep.py as_int() normalisation (this worktree only)

### R3-2. Mach-O MH_OBJECT files are analyzed as linked images, with no layout, no relocations and no warning

- found in: ids 750 (x86-64 macOS .o) and 751 (arm64 iOS .o)
- effect: 751: 6 of 6 functions complete; add_scaled decompiles as `sub_14();` (the unrelocated bl to itself, inside add_scaled) and greeting as `sub_88(0)` instead of puts("hello from demo"); fabricated direct_call functions at 0x14, 0x88, 0xa8, 0xc0; 750: call to next instruction gives fabricated sub_11, sub_90, sub_ab, sub_bf

### R3-3. A relocation that fails for range keeps the stored branch, so calls go to the next instruction or to themselves

- found in: 0765 (hostile 64 TiB NOBITS .text) and real compiler output: big64-clang-aarch64.o (clang --target=aarch64-linux-gnu -O2, 200 MiB static .bss) and big-gcc-medium.o (gcc -O2 -mcmodel=medium, 3 GiB .lbss)
- effect: the layout places the import stubs and GOT after zero-fill, out of CALL26 (+-128 MiB) or PLT32 (+-2 GiB) range; the call relocation is not applied and is not pointed at __zword_unresolved_relocation (also out of range); aarch64: touch() decompiles complete as `sub_10010();` and report(i) is lost, fabricated function 0x10010 complete

- fixed in 61e9ae7 (R3-1): run_sweep.py converts inspect's hexadecimal entry and segment addresses back to integers (as_int)
- fixed in 61e9ae7 (R3-2): a Mach-O MH_OBJECT (thin, or a slice of a universal file) is an explicit unsupported relocatable object for analysis (sweep-prepare, decompile, find-function, MCP analyze_function); its symbol table is still listed. Ids 750 and 751 are now unsupported with that reason instead of partial with fabricated functions (tests/relocatable_objects.rs macho_objects_are_unsupported_not_analyzed)
- fixed in 61e9ae7 (R3-3): layout v2 (object-layout-v2.id) puts the stubs, import slots, the marker page and the data cells of data externs right after the code, before data and zero-fill; a branch the marker is still out of reach of is replaced by a trap instruction where it stands. big64-clang-aarch64.o and big-gcc-medium.o are now test fixtures: every relocation applies and touch() calls report through its stub (large_zero_fill_does_not_push_stubs_out_of_reach). Id 765 went from 4 candidates (3 complete, including the fabricated 0x10025) to 3 of 3 complete
- fixed in 61e9ae7 (R3-4, id 732): a layout report larger than the trailer's 256 KiB keeps its first section and extern rows, counts the rest and says so (bounded_report_json); id 732 is now partial with 556 candidates (488 complete) instead of failed_explicit

## Rerun after the int6 repair

- build: 61e9ae7 (int6 repair), cargo build --release --locked --offline in WSL Ubuntu 24.04
- inputs rerun: 189 (`rerun-61e9ae7/rerun-ids.txt`): the 35 relocatable ELF inputs of the main corpus (30 kernel modules and 5 AArch64 objects, copied again from their source paths, every SHA-256 equal to this manifest) and the 154 extras, rebuilt by add_objects.py from the 313c5b7 fixture set so that every id names the same input (`rerun-61e9ae7/rob-prep.py`). 10 extras built by clang with debug information or from a scratch path have other SHA-256 than in the first run (the build path is embedded); their reasons and ids are the same (`rerun-61e9ae7/sha-diff.json`)
- not rerun: the other 597 inputs of the main corpus. The repair changes object layout (ELF and COFF relocatable objects only), Mach-O MH_OBJECT routing, the test evaluator, the bit-count text, string sections of ELF objects and one-call/MCP messages; none of these decides a sweep outcome of a linked image
- conditions: same runner and limits (8 jobs, taskset CPUs 3-10, sweep-run --workers 1, 1200 s wall and 4 GiB RSS per file, MCP subset 60); 08:30:13 to 08:30:19 +07; load average 4.45 at the start (other jobs on other CPUs)
- transitions against the 313c5b7 run: 732 failed_explicit to partial; 750 and 751 partial to unsupported; 765 partial to partial with 3 instead of 4 candidates; every other rerun input has the same outcome and the same candidate and complete counts. Peak RSS 33 MiB; summed job CPU 11.3 s
- extras now: partial 71, unsupported 74, failed_explicit 8, silent_problem 1 (the runner's ppc64 name check on id 743); main 632 unchanged: complete 1, failed_explicit 21, partial 523, partial_budget 5, unsupported 82
- files: `rerun-61e9ae7/results.jsonl` (the rerun), `rerun-61e9ae7/results-313c5b7-replaced.json` (the rows it replaced), run.log, run-started.txt, run-finished.txt

## Left open (documented)

- id 743 (PPC64LE object): runner reports architecture_mismatch because zword names EM_PPC64 'machine_21' and the classifier 'ppc64'; zword's own state is an explicit unsupported
- ids 768-771, 774 (hostile COFF objects): not recognised as COFF, so they end with the generic 'unrecognized input format' message (explicit unsupported)
- id 478 (linux-rust) went from partial_budget to partial: a timing difference, the candidate count is the same

