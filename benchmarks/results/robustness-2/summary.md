# Robustness sweep 2: relocatable objects and explicit unsupported states

## Conditions

- host: AMD Ryzen 9 9950X3D (16 cores / 32 threads), 61 GiB RAM, WSL2 Ubuntu 24.04, Linux 6.18.58.1-microsoft-standard-WSL2, work directory on ext4
- corpus: the 632 inputs of robustness-1 (benchmarks/results/robustness-1/manifest.json), rebuilt with benchmarks/robustness/restore_corpus.py: 567 files copied from their recorded source paths (one fixture from this source tree), the Apple payloads extracted again from the same IPSW with extract_apple.py, make_hostile.py and add_views.py appended the 40 hostile files and 25 views; restore_corpus.py verify: 632 ids, every stratum, reason and SHA-256 equal to robustness-1 (0 differences; views and the dyld main file have no recorded SHA-256)
- builds: main run: 1b8a9fc (this branch), built in WSL with cargo build --release --locked --offline. Re-runs with the final code: 924455d..bfa1a85 (build bfa1a85) for the 137 inputs whose plan was unsupported or failed plus every relocatable object, so that their full explicit state is recorded (the runner now keeps the plan's discovery warnings when there is no sweep) and the objects use the final layout (empty sections fix); 5e04f85 for ids 526, 535, 544, 602 (MH_PRELOAD routing). results.json marks each row's run (main, rerun, rerun2). Code between 1b8a9fc and 5e04f85 changes only relocatable objects, symbol and string listings of objects, unsupported-input messages and tests
- jobs: 8 files at a time, each job pinned with taskset to one CPU of 3-10; sweeps use sweep-run --all --workers 1
- limits: 20 min wall per file (all steps), 4 GiB resident-memory cap per process; sweep-run gets --time-budget (remaining time minus 120 s, minus 360 s for files over 32 MiB), as in robustness-1
- load: load average 6.5 at the start of the main run (03:16 to 03:49 +07, 34 minutes); other agents built and benchmarked on other CPUs, and a gate run of this branch used CPU 24 (SMT sibling of CPU 8) during the first 20 minutes. Wall times are noisy; CPU times and counts are the comparable figures
- steps per file: as robustness-1 (run_sweep.py): inspect, import, sweep-prepare, sweep-run, sweep-progress, warm reads; MCP route for a stratified subset of 60
- independent checks: independent_counts.py: PE .pdata starts and ELF STT_FUNC symbols, now also for ET_REL objects (distinct section and offset pairs) and AArch64 ELF: 330 files with a floor, 0 below it
- files: summary.md (this file), comparison.md (robustness-1 against this run: totals, transitions, every changed file with its explicit state, relocatable objects against their symbol floor, every earlier failed_explicit input), comparison-main-run.md (the same for the main run alone, before the re-runs), results.json (per file; field run names main, rerun or rerun2), manifest.json, independent-counts.json, gate-m1-inventory.md (gate m1_sweep and inventory against batch 5)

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

Totals: complete 1, failed_explicit 65, partial 490, partial_budget 4, unsupported 72

Files with a defect class outcome or a silent-problem check: 0

## Outcomes: final run (632 files)

Totals: complete 1, failed_explicit 21, partial 522, partial_budget 6, unsupported 82

Files with a defect class outcome or a silent-problem check: 0

## Final run by class

### Outcomes by format

| format | files | complete | failed_explicit | partial | partial_budget | unsupported |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| dex | 1 |  |  |  |  | 1 |
| dyld_cache | 1 |  |  |  |  | 1 |
| elf | 210 | 1 | 8 | 189 | 2 | 10 |
| empty | 1 |  |  |  |  | 1 |
| jar | 6 |  |  |  |  | 6 |
| jvm-class | 1 |  |  |  |  | 1 |
| macho | 51 |  | 3 | 34 |  | 14 |
| macho-fat | 1 |  | 1 |  |  |  |
| mz | 3 |  | 3 |  |  |  |
| other | 26 |  | 1 |  |  | 25 |
| pe | 323 |  | 4 | 299 | 4 | 16 |
| wasm | 7 |  |  |  |  | 7 |
| zip | 1 |  | 1 |  |  |  |

### Outcomes by architecture

| architecture | files | complete | failed_explicit | partial | partial_budget | unsupported |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| None | 31 |  | 5 |  |  | 26 |
| aarch64 | 22 | 1 | 3 | 18 |  |  |
| aarch64+x86_64+aarch64 | 1 |  | 1 |  |  |  |
| aarch64e | 33 |  |  | 30 |  | 3 |
| arm32 | 11 |  |  | 1 |  | 10 |
| dalvik | 1 |  |  |  |  | 1 |
| jvm | 7 |  |  |  |  | 7 |
| macho-cpu-0x18 | 9 |  |  |  |  | 9 |
| wasm | 7 |  |  |  |  | 7 |
| x86 | 81 |  |  | 78 |  | 3 |
| x86_64 | 429 |  | 12 | 395 | 6 | 16 |

### Outcomes by size class

| size class | files | complete | failed_explicit | partial | partial_budget | unsupported |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| fileset-view | 24 |  |  | 24 |  |  |
| hostile | 40 |  | 21 | 10 |  | 9 |
| huge(>=128M) | 11 |  |  | 2 | 6 | 3 |
| large(<128M) | 27 |  |  | 22 |  | 5 |
| medium(<16M) | 102 |  |  | 92 |  | 10 |
| small(<1M) | 219 |  |  | 200 |  | 19 |
| tiny(<64K) | 209 | 1 |  | 172 |  | 36 |

### Outcomes by stratum

| stratum | files | complete | failed_explicit | partial | partial_budget | unsupported |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| aarch64-elf-bench | 12 | 1 |  | 11 |  |  |
| apple-dyld-main | 1 |  |  |  |  | 1 |
| apple-ios-macho | 21 |  |  | 7 |  | 14 |
| apple-ios-other | 20 |  |  |  |  | 20 |
| apple-kernelcache-kext | 24 |  |  | 24 |  |  |
| hostile-synthetic | 40 |  | 21 | 10 |  | 9 |
| jvm | 7 |  |  |  |  | 7 |
| linux-go | 7 |  |  | 7 |  |  |
| linux-jdk-native | 6 |  |  | 6 |  |  |
| linux-kernel-module | 30 |  |  | 29 |  | 1 |
| linux-non-pie | 6 |  |  | 6 |  |  |
| linux-peer-tools | 15 |  |  | 15 |  |  |
| linux-qemu | 1 |  |  | 1 |  |  |
| linux-rust | 10 |  |  | 9 | 1 |  |
| linux-shared-object | 45 |  |  | 44 | 1 |  |
| linux-static | 12 |  |  | 4 |  | 8 |
| linux-usr-bin | 45 |  |  | 45 |  |  |
| linux-usr-sbin | 12 |  |  | 12 |  |  |
| wasm | 6 |  |  |  |  | 6 |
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
| 277 | win-pf-google | 313662616 | partial_budget | 866.9 | 649.5 | 518.6 | 718425 | time_budget |
| 258 | win-pf-mullvad-vpn | 232534488 | partial_budget | 862.0 | 516.5 | 392.5 | 497232 | time_budget |
| 281 | win-pf-nvidia-corporation | 222910064 | partial_budget | 861.8 | 513.6 | 432.7 | 581672 | time_budget |
| 235 | win-pf-mozilla-firefox | 180460160 | partial_budget | 858.4 | 501.5 | 332.9 | 257521 | time_budget |
| 478 | linux-rust | 164092624 | partial_budget | 852.1 | 665.2 | 275.2 | 106726 | time_budget |
| 413 | linux-shared-object | 143545784 | partial_budget | 845.6 | 578.0 | 133.4 | 127038 | time_budget |
| 271 | win-pf-wireshark | 94091944 | partial | 682.5 | 248.1 | 98.2 | 127821 | finished |
| 607 | apple-kernelcache-kext | 78512128 | partial | 493.7 | 365.4 | 87.7 | 21849 | finished |
| 109 | win-system32-largest-dll | 26030080 | partial | 297.8 | 124.5 | 107.5 | 98233 | finished |
| 506 | linux-qemu | 6245816 | partial | 235.9 | 218.1 | 56.1 | 13304 | finished |
| 108 | win-system32-largest-dll | 24023040 | partial | 226.2 | 107.0 | 102.0 | 74045 | finished |
| 356 | linux-usr-bin | 32915152 | partial | 211.2 | 135.8 | 80.7 | 45883 | finished |
| 107 | win-system32-largest-dll | 17944576 | partial | 206.3 | 88.2 | 91.2 | 73238 | finished |
| 477 | linux-rust | 36100400 | partial | 184.3 | 103.7 | 83.7 | 43260 | finished |
| 492 | linux-peer-tools | 73451544 | partial | 138.7 | 78.8 | 63.8 | 31654 | finished |
| 103 | win-system32-largest-dll | 10084352 | partial | 137.7 | 44.8 | 64.6 | 50790 | finished |
| 102 | win-system32-largest-dll | 9248064 | partial | 121.2 | 42.3 | 59.9 | 44256 | finished |
| 493 | linux-peer-tools | 226122936 | partial | 117.3 | 78.4 | 68.4 | 18195 | finished |
| 490 | linux-peer-tools | 29911472 | partial | 109.2 | 64.4 | 54.7 | 33879 | finished |
| 251 | win-pf-tailscale | 29654008 | partial | 92.5 | 41.8 | 66.1 | 32458 | finished |

## Largest peak RSS 20 files (final run)

| id | stratum | size | outcome | peak RSS MiB | step | wall s | functions |
| ---: | --- | ---: | --- | ---: | --- | ---: | ---: |
| 277 | win-pf-google | 313662616 | partial_budget | 518.6 | find_any_name | 866.9 | 718425 |
| 281 | win-pf-nvidia-corporation | 222910064 | partial_budget | 432.7 | find_any_name | 861.8 | 581672 |
| 258 | win-pf-mullvad-vpn | 232534488 | partial_budget | 392.5 | callers_mid | 862.0 | 497232 |
| 235 | win-pf-mozilla-firefox | 180460160 | partial_budget | 332.9 | callers_mid | 858.4 | 257521 |
| 478 | linux-rust | 164092624 | partial_budget | 275.2 | callers_mid | 852.1 | 106726 |
| 413 | linux-shared-object | 143545784 | partial_budget | 133.4 | callers_mid | 845.6 | 127038 |
| 109 | win-system32-largest-dll | 26030080 | partial | 107.5 | find_any_name | 297.8 | 98233 |
| 108 | win-system32-largest-dll | 24023040 | partial | 102.0 | prepare | 226.2 | 74045 |
| 271 | win-pf-wireshark | 94091944 | partial | 98.2 | find_any_name | 682.5 | 127821 |
| 107 | win-system32-largest-dll | 17944576 | partial | 91.2 | find_any_name | 206.3 | 73238 |
| 607 | apple-kernelcache-kext | 78512128 | partial | 87.7 | find_any_name | 493.7 | 21849 |
| 477 | linux-rust | 36100400 | partial | 83.7 | find_any_name | 184.3 | 43260 |
| 619 | apple-kernelcache-kext | 78512128 | partial | 83.7 | find_any_name | 8.3 | 1558 |
| 616 | apple-kernelcache-kext | 78512128 | partial | 83.4 | find_any_name | 17.2 | 929 |
| 609 | apple-kernelcache-kext | 78512128 | partial | 83.2 | find_any_name | 6.8 | 708 |
| 625 | apple-kernelcache-kext | 78512128 | partial | 83.2 | find_any_name | 1.7 | 289 |
| 614 | apple-kernelcache-kext | 78512128 | partial | 83.2 | find_any_name | 2.8 | 219 |
| 615 | apple-kernelcache-kext | 78512128 | partial | 83.1 | find_any_name | 24.7 | 1168 |
| 621 | apple-kernelcache-kext | 78512128 | partial | 83.1 | find_any_name | 1.8 | 271 |
| 623 | apple-kernelcache-kext | 78512128 | partial | 83.1 | find_any_name | 3.5 | 259 |

## MCP subset (60 files)

Outcomes: ok 60

Sweep job end states: finished 59, still_running_at_limit 1

## Partial causes (final run, files reporting each discovery warning)

| warning | files |
| --- | ---: |
| control flow has unresolved successors | 517 |
| indirect calls have unresolved targets | 451 |
| undecoded gaps that decode as code were decoded speculatively | 131 |
| trap has unresolved successors | 43 |
| reachable instruction is invalid or truncated | 36 |
| relocatable xN_N ELF object laid out by zword (layout vN): N allocated sections were given synthetic addresses from N (code, read-only data, writable data, zero-fill) and copied into one region per kind; the layout report gives each section | 30 |
| control flow enters a previously decoded instruction | 29 |
| direct call target is outside executable mappings or unrepresentable | 29 |
| N undefined symbols are imports of this layout: N called ones are reached through import stubs (.plt.got) at N, N others through zero-filled data cells (.zword.extern) at N, each with an import slot (.got) at N; zword synthesized these, the | 29 |
| image has no file-backed executable ranges | 26 |
| instruction overlaps a previously decoded instruction | 26 |
| unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware select (MCP apple_firm | 21 |
| ELF lifecycle arrays skipped: unsupported ELF lifecycle relocation encoding | 20 |
| reachable instruction has unsupported control flow | 9 |
| function discovery does not support macho images for unknown | 9 |
| control flow reaches bytes outside executable mappings | 8 |
| PE control-flow guard table discovery skipped: PE load configuration outside section data | 8 |
| this is a ZIP archive (JAR, APK, IPA, IPSW or plain ZIP): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize, MCP materialize_member) and analyze that member. Java classes of a JAR or JMOD a | 7 |
| this is a WebAssembly module: the native sweep reads ELF, PE and Mach-O machine code. Use the WebAssembly tools: CLI wasm-sweep-prepare, wasm-sweep-run and wasm-decompile; MCP prepare_wasm_sweep, run_wasm_sweep_slice, read_wasm_sweep and de | 7 |
| runtime function table skipped: reading PE unwind record within metadata budget | 6 |
| ELF lifecycle arrays skipped: invalid, unsupported or excessive ELF lifecycle relocation table | 6 |
| decode read budget reached | 5 |
| relocatable aarchN ELF object laid out by zword (layout vN): N allocated sections were given synthetic addresses from N (code, read-only data, writable data, zero-fill) and copied into one region per kind; the layout report gives each secti | 5 |
| image has no supported executable entry or function metadata seed | 5 |
| Mach-O header has no unique file-backed mapping | 5 |

Function results over all swept files: complete 1927225, partial 411881, unsupported 0, failed 0, pending 1679866

## Defects found and their fixes

### D1. Relocatable ELF objects and kernel modules had no code layout (robustness-1 open item)

- found in: robustness-1: 30 Linux kernel modules and 5 AArch64 objects ended unsupported, 'image has no file-backed executable ranges'
- fix: src/elf_rel.rs lays out ET_REL x86-64 and AArch64 objects (allocated sections by kind at synthetic addresses from 0x10000, relocations applied with the psABI formulas, function and data symbols moved, undefined symbols as imports: called ones through synthesized stubs and slots named like PLT imports, data ones through zero-filled cells), writes a linked ELF image with a trailer that reports everything synthesized; src/image.rs object_layout_snapshot stores it once as a store object recorded by objects/<id>/object-layout-v1.id; native_view resolves a stored object to it for analysis, while symbol and string listings keep reading the stored object
- after: 29 of 30 kernel modules and all 5 AArch64 objects partial with functions (13 to 386 candidates per module, every candidate at or above the module's STT_FUNC floor); nls_ucs2_utils.ko has an empty .text and stays unsupported with the layout report and 'image has no file-backed executable ranges'. Every installed kernel module of this WSL (748) lays out with every relocation of its sections applied (ignored test real_kernel_modules_lay_out)
- regression test: tests/relocatable_objects.rs (expected bytes and addresses from readelf, objdump and llvm-objdump dumps of objects compiled by tests/fixtures/relocatable/build.sh)

### D2. COFF objects and static archives were unknown inputs

- found in: not in the robustness corpus (no .obj, .a or .lib inputs); task scope
- fix: src/coff_obj.rs lays out AMD64 and ARM64 COFF objects (MSVC, Clang, MinGW; /bigobj; IMAGE_REL_AMD64_* and IMAGE_REL_ARM64_* with in-place addends) as a PE32+ DLL with a synthesized export directory for function symbols and an import directory plus stubs for undefined symbols; src/ar_archive.rs lists GNU, BSD and MSVC ar members (long names, symbol index, short import objects decoded into symbol and DLL) and materialize copies a member out like a ZIP member
- regression test: tests/relocatable_objects.rs mingw_coff_object_is_laid_out_as_a_pe_image, stored_objects_sweep_and_decompile_with_symbol_names, ar_archives_list_members_and_import_libraries_list_imports, ar_members_materialize_like_zip_members

### D3. Inputs of other kinds failed with 'Unknown file magic' (robustness-1 open item)

- found in: robustness-1: 65 failed_explicit inputs, among them wasm modules, the JDK jimage, JAR files, IM4P payloads with unknown contents, the dyld cache main file, the kernelcache (MH_FILESET), MH_PRELOAD firmware, DEX and empty inputs
- fix: src/sweep.rs unsupported_input: when the native image cannot be opened and the input is another kind of artifact, the plan is unsupported with a message naming what it is and the CLI command and MCP tool for it (wasm, JVM, jimage, ZIP/JAR, DEX, dyld cache, Mach-O fileset, MH_PRELOAD, IMG4, DMG, HFS/APFS, SLB2, ar archives, COFF import objects, empty and unrecognized inputs). A damaged native image stays failed with its parse error. lookup and the one-call tools use the same routing message
- after: 44 of 65 robustness-1 failed_explicit inputs are now unsupported with a routing message; the 21 still failed are 20 damaged native images among the hostile inputs (truncated or overlapping ELF, PE, Mach-O, fat headers) with their parse errors, and the damaged ZIP whose inspect step fails (its plan is unsupported with the ZIP routing message)
- regression test: tests/relocatable_objects.rs inputs_of_other_kinds_are_unsupported_with_a_route

### D4. Managed .NET assemblies under the native sweep did not point to the CIL tools (robustness-1 open item)

- fix: SweepProgress.input_notes (response only, not persisted; omitted when empty) names the CIL tools when the PE has a CLI header; persisted discovery documents of supported inputs are unchanged
- regression test: tests/relocatable_objects.rs managed_pe_sweep_names_the_cil_tools

### D5. Empty allocated sections named by relocations (found by this track's kernel module test)

- found in: ipvlan.ko: R_X86_64_32S against the section symbol of a zero-size .bss had no laid-out address
- fix: src/elf_rel.rs gives an empty allocated section the end address of the last section of its kind as a label. Commit 924455d; the 35 objects of this corpus were re-run with it
- regression test: tests/relocatable_objects.rs real_kernel_modules_lay_out (ignored; reads /lib/modules)

## Left open (documented)

- A laid-out object's addresses are synthetic and its stub, slot, cell, export and import bytes are synthesized; every analysis reports this through the layout warnings, so a laid-out object is never complete (status partial at best).
- Distribution kernel modules keep few symbols (4 STT_FUNC in most of this corpus), so most of their functions come from code discovery and are unnamed except imports; DWARF and BTF names are not read.
- Data externs of COFF objects resolve to their stub address (the ELF layout gives them zero-filled cells); the PE readers have no symbol table, so COFF data symbols are not named.
- Relocation types outside the implemented x86-64, AArch64, AMD64 and ARM64 sets (TLS models, REL tables, i386 and ARM32 objects, RISC-V) are not applied; the layout counts and reports them (partial), and i386/ARM32/other ELF objects are an explicit unsupported state. A function whose code holds an unapplied site is not itself marked partial; only the image is.
- String listings of a relocatable object keep the object's section offsets (no addresses), so string references are not linked to the laid-out code.
- Function results over all swept files count more pending rows than robustness-1 (1679866 against 1227986) because six images, not four, stopped at the time budget. The four images over 170 MiB still stop at the one-worker time budget (partial_budget, as in robustness-1); libwireshark (413) and the rustc driver library (478) did as well in this run under higher host load, both resumable.
- MH_PRELOAD firmware that the Mach-O reader cannot open is routed to the raw firmware view, whose load base is inferred with low confidence; ARM32 and CPU type 0x18 firmware Mach-O stay unsupported as in robustness-1.

