# Robustness sweep 4: all 786 robustness-3 inputs plus 39 IPSW-derived inputs, int6 bbf46c8 and the fix 04988ae

## Conditions

- date: 2026-11-21 (+07)
- host: AMD Ryzen 9 9950X3D (16 cores / 32 threads), 61 GiB RAM, WSL2 Ubuntu 24.04, work directory on ext4; other jobs ran on CPUs 0-2, 11-31 throughout (load average 19-31 during the final run)
- corpus: ids 0-631: the 632 inputs of robustness-1, rebuilt with extract_apple.py (same IPSW), restore_corpus.py copy, make_hostile.py and add_views.py 24; restore_corpus.py verify against robustness-1: 632 ids, every stratum and reason equal, 8 SHA-256 differences, the same OpenJDK files (ids 512, 513, 520-525) robustness-3 reported. ids 632-785: add_objects.py with the 313c5b7 fixture set (tests/fixtures/relocatable of 313c5b7, as in the robustness-3 rerun); restore_corpus.py verify against the robustness-3 manifest: 786 ids, every stratum and reason equal, 10 SHA-256 differences, exactly the 10 clang objects with an embedded build path that the robustness-3 rerun listed in rerun-61e9ae7/sha-diff.json (736, 738, 744, 746-749, 752-754). ids 786-824: 39 IPSW-derived inputs robustness-1..3 lacked, from add_apple_inputs.py: 13 dyld shared cache images (12 spread over the 4,770-image table plus CoreFoundation) pinned with `dyld-cache <main> select` with all 83 subcaches of the decrypted cryptex, 16 raw boot-chain and coprocessor firmware payloads pinned with `firmware select` (iBoot, LLB, iBSS, iBEC, iBootData, SEP firmware and patches, AOP, AOP2, DCP, two AGX, AppleLPM, Multitouch, WirelessPower, exclavecore bundle), 9 IM4P wrappers as the IPSW stores them (size-stratified, with the kernelcache) and the 13.2 GB IPSW itself. Already present before: the decoded kernelcache (546), 24 of its kexts (607-630), the dyld cache main file alone (631), 21 Mach-O and 20 non-Mach-O decoded IM4P payloads (526-566)
- builds: bbf46c8 (int6, batch 6 merged and repaired) and 04988ae (robustness4: bbf46c8 plus the fix below), each built in WSL from `git archive` with ZWORD_BUILD_COMMIT=<commit> cargo build --release --locked --offline (build-bbf46c8.log, build-04988ae.log)
- runner: benchmarks/robustness/run_sweep.py as in robustness-3, plus: zword's raw machine names (ELF machine_21, PE/COFF machine_0x...) are translated with classify.py's own table before the architecture check (the id 743 false positive: EM_PPC64 is 21 on both sides); find-function gets the name after `--` (Objective-C names start with '-[', which the bbf46c8 run passed as a flag on ids 788, 794, 795); select kinds dyld_path and firmware for the new inputs. The bbf46c8 run used the runner without the `--` change
- jobs: 8 files at a time, each job pinned with taskset to one CPU of 3-10; sweeps use sweep-run --all --workers 1
- limits: 20 min wall per file (all steps), 4 GiB resident-memory cap per process; sweep-run gets --time-budget (remaining time minus 120 s, minus 360 s for files over 32 MiB); MCP route for a stratified subset of 60
- run bbf46c8: 08:47:14 to 09:13:03 +07 (25.8 min); load average 6.75 at the start and 18.32 at the end (run-bbf46c8/)
- run 04988ae (final, results.json): 09:29:14 to 10:00:50 +07 (31.6 min); load average 19.92 at the start and 19.60 at the end, 31 in between; CPUs 3-10 ran this sweep only, but their SMT siblings and the disk were busy with other jobs (iowait up to 47% on CPUs 1-2), so the final run is slower than the bbf46c8 run on unchanged code paths: wall times are noisy, counts are the comparable figures
- rerun of id 824: 10:01:32 to 10:03:55 +07, 04988ae, load average 18.85 / 19.63 (rerun-824/)
- tests: 04988ae: cargo fmt; cargo +stable-x86_64-pc-windows-gnu test --release on Windows: 1380 passed, 0 failed, 19 ignored (44 test binaries)
- adversarial check: 2026-11-21 10:10 to 10:24 +07. Build: 04988ae built again in WSL from `git archive` with ZWORD_BUILD_COMMIT=04988ae cargo build --release --locked --offline (taskset 3-10, load average 16.52 at the start and 21.05 at the end); the zword binary is byte-identical to the one the sweep used (sha256 8fded42a...). Rerun: run_sweep.py of 41b7265, --cpus 3-10 --wall-s 1200 --rss-gib 4 --mcp-subset 60, ids 0, 39, 261, 414, 426, 506, 573, 743, 755, 768, 788, 794, 799, 800, 801, 806, 811, 813, 814, 815, 824; 10:13:35 to 10:24:02 +07, load average 19.86 at the start and 18.16 at the end; a Windows cargo test ran on CPUs 3-10 at the same time, so these wall times are not comparable (adversarial-check/). Result: 20 of 21 rows reproduce the published outcome, binary_id and candidate/complete/partial/pending counts exactly; id 824 ended unsupported (import 113.7 s, 11 MiB) as in the bbf46c8 run and rerun-824, so the ENOMEM row is 1 of 4 runs. Recomputed from results.json and results-before.json: the outcome totals, the 4,020,459 candidates, the complete totals 2,198,374 / 2,403,537 / 2,234,163, CPU 6,274 / 5,872 / 7,625 s, peak RSS (id 277) and the MCP subset difference (261 out, 815 in) all match. Windows at 41b7265: cargo fmt --check clean; cargo +stable-x86_64-pc-windows-gnu test --release -j 8 under start /affinity 7F8, 10:14:37 to 10:22:20 +07: 1380 passed, 0 failed, 19 ignored (44 test binaries)
- MCP subset: 60 files; differs from robustness-3 by one file (261 out, 815 in) because the new apple-im4p-wrapped stratum takes part in the round robin (views, the IPSW and files over 1 GiB are CLI-only)
- files: summary.md, adversarial-check/, manifest.json, results.json (04988ae), results-before.json (bbf46c8), comparison-robustness-3.md, comparison-bbf46c8.md, independent-counts.json, restore-report-robustness-1.json, restore-report-robustness-3.json, run-started.txt, run-finished.txt, run.log, run-bbf46c8/, rerun-824/, build logs, triage.json

## Corpus

825 distinct inputs (52 strata). Per stratum:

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
| apple-dyld-image | 13 | Apple dyld cache builder | 13 different reasons, one per file (manifest.json) |
| apple-firmware-view | 16 | Apple | 16 different reasons, one per file (manifest.json) |
| apple-im4p-wrapped | 9 | Apple (IMG4 IM4P) | 9 different reasons, one per file (manifest.json) |
| apple-ipsw | 1 | Apple | the iOS 27.2.1 restore IPSW itself (ZIP), read in place |

## Outcomes: before fixes run (825 files)

Totals: complete 1, failed_explicit 40, partial 613, partial_budget 4, unsupported 167

Files with a defect class outcome or a silent-problem check: 0

## Outcomes: final run (825 files)

Totals: complete 1, failed_explicit 37, partial 616, partial_budget 5, unsupported 166

Files with a defect class outcome or a silent-problem check: 0

## Explicit states of refused inputs (final run)

203 files ended unsupported or failed_explicit; 0 of them carry no discovery warning and no step message.

## Final run by class

### Outcomes by format

| format | files | complete | failed_explicit | partial | partial_budget | unsupported |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ar | 33 |  |  |  |  | 33 |
| coff | 53 |  | 2 | 30 |  | 21 |
| coff-bigobj-or-import | 2 |  |  |  |  | 2 |
| dex | 1 |  |  |  |  | 1 |
| dyld_cache | 1 |  |  |  |  | 1 |
| elf | 269 | 1 | 14 | 231 | 1 | 22 |
| empty | 1 |  |  |  |  | 1 |
| img4 | 9 |  |  |  |  | 9 |
| jar | 6 |  |  |  |  | 6 |
| jvm-class | 1 |  |  |  |  | 1 |
| llvm-bitcode | 1 |  |  |  |  | 1 |
| macho | 66 |  | 3 | 47 |  | 16 |
| macho-fat | 1 |  | 1 |  |  |  |
| mz | 3 |  | 3 |  |  |  |
| other | 46 |  | 8 | 9 |  | 29 |
| pe | 323 |  | 4 | 299 | 4 | 16 |
| wasm | 7 |  |  |  |  | 7 |
| zip | 2 |  | 2 |  |  |  |

### Outcomes by architecture

| architecture | files | complete | failed_explicit | partial | partial_budget | unsupported |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| None | 150 |  | 15 | 39 |  | 96 |
| aarch64 | 26 | 1 | 3 | 20 |  | 2 |
| aarch64+x86_64+aarch64 | 1 |  | 1 |  |  |  |
| aarch64e | 46 |  |  | 43 |  | 3 |
| arm32 | 12 |  |  | 1 |  | 11 |
| dalvik | 1 |  |  |  |  | 1 |
| jvm | 7 |  |  |  |  | 7 |
| macho-cpu-0x18 | 9 |  |  |  |  | 9 |
| ppc64 | 1 |  |  |  |  | 1 |
| riscv | 1 |  |  |  |  | 1 |
| wasm | 7 |  |  |  |  | 7 |
| x86 | 82 |  |  | 78 |  | 4 |
| x86_64 | 482 |  | 18 | 435 | 5 | 24 |

### Outcomes by size class

| size class | files | complete | failed_explicit | partial | partial_budget | unsupported |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| dyld-view | 13 |  |  | 13 |  |  |
| extra | 154 |  | 8 | 71 |  | 75 |
| fileset-view | 24 |  |  | 24 |  |  |
| firmware-view | 16 |  | 7 | 9 |  |  |
| hostile | 40 |  | 21 | 10 |  | 9 |
| huge(>=128M) | 12 |  | 1 | 3 | 5 | 3 |
| im4p | 9 |  |  |  |  | 9 |
| large(<128M) | 27 |  |  | 22 |  | 5 |
| medium(<16M) | 102 |  |  | 92 |  | 10 |
| small(<1M) | 219 |  |  | 200 |  | 19 |
| tiny(<64K) | 209 | 1 |  | 172 |  | 36 |

### Outcomes by stratum

| stratum | files | complete | failed_explicit | partial | partial_budget | unsupported |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| aarch64-elf-bench | 12 | 1 |  | 11 |  |  |
| apple-dyld-image | 13 |  |  | 13 |  |  |
| apple-dyld-main | 1 |  |  |  |  | 1 |
| apple-firmware-view | 16 |  | 7 | 9 |  |  |
| apple-im4p-wrapped | 9 |  |  |  |  | 9 |
| apple-ios-macho | 21 |  |  | 7 |  | 14 |
| apple-ios-other | 20 |  |  |  |  | 20 |
| apple-ipsw | 1 |  | 1 |  |  |  |
| apple-kernelcache-kext | 24 |  |  | 24 |  |  |
| extra-ar-archive | 22 |  |  |  |  | 22 |
| extra-ar-member | 53 |  |  | 38 |  | 15 |
| extra-coff-object | 8 |  |  | 4 |  | 4 |
| extra-cross-object | 17 |  |  | 6 |  | 11 |
| extra-elf-object | 14 |  |  | 10 |  | 4 |
| extra-fixture | 9 |  |  | 6 |  | 3 |
| extra-hostile | 31 |  | 8 | 7 |  | 16 |
| hostile-synthetic | 40 |  | 21 | 10 |  | 9 |
| jvm | 7 |  |  |  |  | 7 |
| linux-go | 7 |  |  | 7 |  |  |
| linux-jdk-native | 6 |  |  | 6 |  |  |
| linux-kernel-module | 30 |  |  | 29 |  | 1 |
| linux-non-pie | 6 |  |  | 6 |  |  |
| linux-peer-tools | 15 |  |  | 15 |  |  |
| linux-qemu | 1 |  |  | 1 |  |  |
| linux-rust | 10 |  |  | 9 | 1 |  |
| linux-shared-object | 45 |  |  | 45 |  |  |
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
| 277 | win-pf-google | 313662616 | partial_budget | 855.2 | 748.0 | 519.1 | 718425 | time_budget |
| 478 | linux-rust | 164092624 | partial_budget | 852.9 | 715.2 | 275.3 | 106726 | time_budget |
| 281 | win-pf-nvidia-corporation | 222910064 | partial_budget | 852.8 | 581.1 | 432.7 | 581672 | time_budget |
| 258 | win-pf-mullvad-vpn | 232534488 | partial_budget | 851.3 | 572.6 | 392.7 | 497232 | time_budget |
| 235 | win-pf-mozilla-firefox | 180460160 | partial_budget | 851.1 | 577.8 | 333.1 | 257521 | time_budget |
| 413 | linux-shared-object | 143545784 | partial | 766.9 | 627.8 | 133.1 | 127038 | finished |
| 271 | win-pf-wireshark | 94091944 | partial | 442.1 | 153.6 | 98.4 | 127821 | finished |
| 506 | linux-qemu | 6245816 | partial | 350.8 | 324.9 | 52.2 | 13304 | finished |
| 109 | win-system32-largest-dll | 26030080 | partial | 310.8 | 149.2 | 107.5 | 98233 | finished |
| 607 | apple-kernelcache-kext | 78512128 | partial | 293.8 | 263.8 | 87.5 | 21849 | finished |
| 356 | linux-usr-bin | 32915152 | partial | 236.3 | 177.9 | 89.7 | 45883 | finished |
| 108 | win-system32-largest-dll | 24023040 | partial | 232.6 | 125.0 | 102.1 | 74045 | finished |
| 107 | win-system32-largest-dll | 17944576 | partial | 225.3 | 106.5 | 91.2 | 73238 | finished |
| 787 | apple-dyld-image | 7510940157 | partial | 182.3 | 90.2 | 51.7 | 8642 | finished |
| 477 | linux-rust | 36100400 | partial | 175.2 | 126.5 | 84.8 | 43260 | finished |
| 103 | win-system32-largest-dll | 10084352 | partial | 151.4 | 54.8 | 66.1 | 50790 | finished |
| 490 | linux-peer-tools | 29911472 | partial | 133.7 | 87.4 | 54.8 | 33879 | finished |
| 102 | win-system32-largest-dll | 9248064 | partial | 130.9 | 49.9 | 61.5 | 44256 | finished |
| 492 | linux-peer-tools | 73451544 | partial | 130.4 | 96.2 | 68.7 | 31654 | finished |
| 792 | apple-dyld-image | 7510940157 | partial | 128.1 | 68.3 | 38.3 | 1489 | finished |

## Largest peak RSS 20 files (final run)

| id | stratum | size | outcome | peak RSS MiB | step | wall s | functions |
| ---: | --- | ---: | --- | ---: | --- | ---: | ---: |
| 277 | win-pf-google | 313662616 | partial_budget | 519.1 | find_any_name | 855.2 | 718425 |
| 281 | win-pf-nvidia-corporation | 222910064 | partial_budget | 432.7 | find_any_name | 852.8 | 581672 |
| 258 | win-pf-mullvad-vpn | 232534488 | partial_budget | 392.7 | callers_mid | 851.3 | 497232 |
| 235 | win-pf-mozilla-firefox | 180460160 | partial_budget | 333.1 | callers_mid | 851.1 | 257521 |
| 478 | linux-rust | 164092624 | partial_budget | 275.3 | callers_mid | 852.9 | 106726 |
| 413 | linux-shared-object | 143545784 | partial | 133.1 | callers_mid | 766.9 | 127038 |
| 109 | win-system32-largest-dll | 26030080 | partial | 107.5 | find_any_name | 310.8 | 98233 |
| 108 | win-system32-largest-dll | 24023040 | partial | 102.1 | find_any_name | 232.6 | 74045 |
| 271 | win-pf-wireshark | 94091944 | partial | 98.4 | find_any_name | 442.1 | 127821 |
| 107 | win-system32-largest-dll | 17944576 | partial | 91.2 | find_any_name | 225.3 | 73238 |
| 356 | linux-usr-bin | 32915152 | partial | 89.7 | run | 236.3 | 45883 |
| 607 | apple-kernelcache-kext | 78512128 | partial | 87.5 | find_any_name | 293.8 | 21849 |
| 477 | linux-rust | 36100400 | partial | 84.8 | run | 175.2 | 43260 |
| 617 | apple-kernelcache-kext | 78512128 | partial | 84.3 | find_any_name | 4.3 | 1121 |
| 627 | apple-kernelcache-kext | 78512128 | partial | 83.4 | find_any_name | 3.2 | 694 |
| 616 | apple-kernelcache-kext | 78512128 | partial | 83.3 | find_any_name | 4.3 | 929 |
| 619 | apple-kernelcache-kext | 78512128 | partial | 83.2 | find_any_name | 6.3 | 1558 |
| 625 | apple-kernelcache-kext | 78512128 | partial | 83.2 | find_any_name | 2.5 | 289 |
| 608 | apple-kernelcache-kext | 78512128 | partial | 83.2 | find_any_name | 2.3 | 325 |
| 614 | apple-kernelcache-kext | 78512128 | partial | 83.1 | find_any_name | 2.1 | 219 |

## MCP subset (60 files)

Outcomes: ok 60

Sweep job end states: finished 60

## Partial causes (final run, files reporting each discovery warning)

| warning | files |
| --- | ---: |
| control flow has unresolved successors | 590 |
| indirect calls have unresolved targets | 487 |
| undecoded gaps that decode as code were decoded speculatively | 142 |
| relocatable xN_N ELF object laid out by zword (layout vN): N allocated sections were given synthetic addresses from N (code, read-only data, writable data, zero-fill) and copied into one region per kind; the layout report gives each section | 76 |
| trap has unresolved successors | 65 |
| N undefined symbols are imports of this layout: N called ones are reached through import stubs (.plt.got) at N, N others through zero-filled data cells (.zword.extern) at N, each with an import slot (.got) at N; zword synthesized these, the | 64 |
| image has no file-backed executable ranges | 50 |
| xN_N COFF object laid out by zword as a PEN+ image (layout vN): N object sections were merged into .text, .rdata, .pdata, .data and .bss at synthetic addresses from image base N; N relocations were applied, so bytes at relocation sites are  | 40 |
| reachable instruction is invalid or truncated | 36 |
| direct call target is outside executable mappings or unrepresentable | 36 |
| this is a static archive (ar: .a or .lib): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize <archive> <index>, MCP materialize_member) and analyze that object; an import library's members  | 35 |
| control flow enters a previously decoded instruction | 29 |
| unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware select (MCP apple_firm | 29 |
| N function symbols are listed in an export directory zword synthesized, so the PE readers name them; they are not exports of any DLL | 28 |
| instruction overlaps a previously decoded instruction | 26 |
| N undefined symbols are reached through import slots of the synthesized library 'object-externals' and stubs (.stubs) that zword synthesized; those bytes are not in the object. N of them are only read as data: a direct reference to one reso | 24 |
| ELF lifecycle arrays skipped: unsupported ELF lifecycle relocation encoding | 20 |
| reachable instruction has unsupported control flow | 17 |
| control flow reaches bytes outside executable mappings | 16 |
| direct call target is outside Mach-O discovery code ranges or unrepresentable | 15 |
| direct branch target is outside Mach-O discovery code ranges | 12 |
| function discovery does not support macho images for unknown | 9 |
| raw firmware view: the code/data split is an inferred layout (page classification) | 9 |
| this is an IMGN/IMNP container: extract its payload with CLI materialize-imgN-payload or decode-imgN-payload (MCP materialize_imgN_payload, decode_imgN_payload) and analyze the payload | 9 |
| PE control-flow guard table discovery skipped: PE load configuration outside section data | 8 |

Function results over all swept files: complete 2265593, partial 459556, unsupported 0, failed 0, pending 1354247

## Comparison with the previous sweep

- robustness-3 results.json mixes two builds (597 inputs at 313c5b7, 189 rerun at 61e9ae7); robustness-4 ran all 825 inputs on one build per run (bbf46c8, then 04988ae). Full tables: comparison-robustness-3.md (robustness-3 against the final run) and comparison-bbf46c8.md (the bbf46c8 run against the final run)
- defect-class outcomes (crash, panic, OOM, timeout or hang, unbounded or bad output, silent failure, runner error, MCP failures): robustness-3 1 (id 743, the runner's naming false positive), robustness-4 bbf46c8 run 0, final run 0. Silent-problem checks raised: 1, 0, 0. MCP subset: 60 of 60 ok with every sweep job finished in all three
- the 786 robustness-3 inputs: outcome totals robustness-3 / final: complete 1/1, partial 594/594, partial_budget 5/5, failed_explicit 29/29, unsupported 156/157, silent_problem 1/0; transitions: 743 silent_problem to unsupported (runner fix), 413 partial_budget to partial and 478 partial to partial_budget (time budget, load); every other input has the same outcome
- swept candidate counts are identical for all 786 inputs in robustness-3, the bbf46c8 run and the final run (4,020,459 in total). Complete functions over the 786: 2,198,374 / 2,403,537 / 2,234,163, pending 1,386,166 / 1,149,224 / 1,354,247: the difference is entirely in the six time-budget files (235, 258, 277, 281, 413, 478), whose completed share follows host load
- summed job CPU over the 786: 6,273.8 s / 5,872.0 s / 7,624.9 s; summed job wall 10,654 s / 10,149 s / 11,572 s; largest peak RSS 518.9 / 519.0 / 519.1 MiB (id 277, find_any_name). The final run's higher CPU time on unchanged code paths is host contention (load 19-31, busy SMT siblings and disk), not a regression: 04988ae changes only raw firmware inference
- the 39 new IPSW-derived inputs (final run): 13 dyld images partial (12 to 8,642 candidates, 31.6-51.7 MiB peak RSS, 42-182 s wall per image including the import of the 7.0 GiB cache), 4 boot-chain images partial after R4-1, 5 more firmware views partial, 7 firmware views failed_explicit, 9 IM4P wrappers unsupported with the extract-the-payload message, the IPSW failed_explicit once (ENOMEM, see Left open) and unsupported in the bbf46c8 run and the rerun

## Defects found and their fixes

### R4-1. Current iBoot images (iBoot-20457) are refused as an unknown format

- found in: ids 799, 801, 802, 803 (iBoot, LLB, iBSS, iBEC of iOS 27.2.1; the four payloads are byte-identical) at bbf46c8: firmware select failed_explicit 'the image architecture is unknown; pass --arch aarch64 or --arch arm'; firmware inspect 'The payload matches no supported firmware format'
- cause: iboot.rs read the banner only at 0x200 and the architecture only from a branch at offset 0. Current images carry the banner at 0x280 ('iBoot for v53 Copyright 2007-2026, Apple Inc.'), style at 0x2c0, tag at 0x300, and start with reset code (msr; isb; mrs ...)
- fix: 04988ae: the banner is read at 0x200 or 0x280 (style and tag at +0x40 and +0x80; the target is the first word after 'for'); a system register move followed by a DSB/DMB/ISB in the first eight instructions identifies AArch64 with architecture_basis 'reset_sequence'. Regression test iboot::tests::current_iboot_layout_is_recognized
- after: ids 799, 801-803: partial, 11,200 candidates, 6,054 complete, 5,146 partial; payload_kind iboot_family, build tag observed; the load base 0xfffffc01fc08c000 is inferred with confidence low (string_pointer_vote only; 56,618 in-image pointers) and is not verified against an independent source

### R4-2. Instruction words and text vote for non-canonical AArch64 load bases

- found in: ids 814 (exclavecore bundle, base 0xd503201fd4172000, whose high half is the NOP encoding), 806 (AOP, 0x4b43415452ff0000, ASCII), 811 (AppleLPM, 0xa9017bfda9be2000, stp instruction words) at bbf46c8: partial sweeps of functions at addresses no AArch64 CPU can hold, labelled confidence low
- cause: firmware_base.rs let every aligned 64-bit word vote for `word - string_start`; a self-relocation literal or header word was not checked either
- fix: 04988ae: firmware_base::loadable: every inferred candidate and every voting pointer must be a canonical AArch64 virtual address range (bits 63..48 all clear or all set at both ends) or, on ARM32, fit in 32 bits. Regression test firmware_base::tests::instruction_words_do_not_vote_for_a_non_canonical_base
- after: 814: base 0x7ff9d0000 (121 candidates, 26 complete), 806: 0x3ffb6f000 (204 candidates), 811: 0xcd65ba000 (946 candidates); all canonical but still confidence low and probably not the link address (see Left open)

### R4-3 (runner). id 743 architecture_mismatch false positive

- found in: robustness-3 id 743 (PPC64LE object): 'zword machine_21, header ppc64'
- cause: a runner naming bug: zword names an architecture it does not support by its raw e_machine number, the classifier by name; both say EM_PPC64 (21)
- fix: run_sweep.py norm_arch translates machine_N with classify.py's ELF and PE tables; a different number still mismatches
- after: id 743: unsupported with zword's explicit message ('relocatable ELF object (ET_REL) for PowerPC (ELF64, little-endian): zword lays out and relocates ... x86-64 and AArch64 objects only')

### R4-4 (runner). Objective-C names passed to find-function as flags

- found in: bbf46c8 run, ids 788, 794, 795 (dyld images): find_by_name failed_explicit "unexpected argument '-[' found"
- cause: the runner put the name where clap reads options
- fix: the runner passes `find-function [options] BID -- NAME`
- after: 04988ae run: no find_by_name failure; every name round-trips

## Left open (documented)

- id 824 (the IPSW itself): the full 04988ae run reports failed_explicit 'import: Cannot allocate memory (os error 12)' after 83 s with 8 MiB peak RSS; the bbf46c8 run and a rerun with 04988ae (rerun-824/) import the 13.2 GB file from /mnt/c in 99 s and 149 s and end unsupported with the explicit ZIP message. The ENOMEM came from the host while the machine was under heavy memory and disk pressure (swap 13 of 16 GiB in use when checked right after the run); it was not reproduced and its source (drvfs read or store write) was not traced. results.json keeps the failed row
- ids 800, 804, 805, 809, 810, 812, 813 (raw firmware through firmware select): failed_explicit 'the image architecture is unknown; pass --arch aarch64 or --arch arm'. 800 iBootData and 812 Multitouch (an XML plist) are data, 804 and 805 (SEP firmware and patches) look encrypted (uniformly random bytes; decode-img4-payload refused them and extract_apple.py kept the raw payload, which no longer carries the IM4P's encryption metadata),809 and 810 are AGX RTKit containers ('rkosftab'), 813 WirelessPower is ARMv7-M Thumb with a Cortex-M vector table, which raw firmware select does not support. The message is explicit but names the architecture instead of 'encrypted' or 'not code'
- raw firmware load bases are still weak without a declared base: 806, 811, 814 get canonical but probably wrong bases from string votes with confidence low, while the RTKit header words of 806 and 814 (0x2d8000, 0x1058000) lose; the iBoot base 0xfffffc01fc08c000 is low confidence. Functions of these views are inferred at those addresses and labelled so
- raw firmware views of RTKit coprocessor firmware cover a small part of their code: firmware select marks only a prefix executable (layout code_end) although most pages classify as code: 806 AOP 15 of 1,262 pages executable with 672 code-like, 807 AOP2 15 of 1,732 (379 code-like), 808 DCP 15 of 4,148 (1,355 code-like), 814 exclavecore 20 of 4,396 (3,785 code-like), 811 AppleLPM 49 of 311 (232 code-like); the iBoot views 494 of 1,042 (734 code-like). 806, 807 and 808 are three different files of 5.2, 7.1 and 17.0 MB and all three sweep exactly 204 candidates with 92 complete: every candidate lies in the 0xf000-byte executable prefix. Their 'partial' outcome is therefore mostly a statement about the first 60 KiB, not about the firmware; the result rows do not show this, the layout is labelled inferred_layout in the view. 807 and 808 get confidence high from the two RTKit header words although the string-vote candidate has far more in-image pointers (1,173 versus 91 and 941 versus 62). Found by the adversarial check, not fixed
- the MCP subset is 'ok 60' by the runner's rule, which records but does not count a tool result with isError: 7 of the 60 have one (414, 426, 432, 462, 469, 641 decompile; 755 find_function), the same 7 as in robustness-3. Probed with zword-mcp at 04988ae: each decompile is an explicit refusal ('... is not in file-backed executable memory', '0xeb74 has no verified ARM32 code mode') because the runner's find_function pick skips only kind 'import' and so chose a data symbol (__bss_end__, __environ, _GLOBAL_OFFSET_TABLE_ and similar); the MCP decompile route was therefore not exercised on code for those 6 files. Runner weakness, not a zword failure; not fixed
- ids 768-771, 774 (hostile COFF objects): still the generic 'unrecognized input format' message (explicit unsupported), as in robustness-3
- time-budget files: 235, 258, 277, 281 stop at the time budget in every run, and 478 did in this final run but not in the bbf46c8 run (413 the other way round in robustness-3); candidate counts of all 786 robustness-3 inputs are identical in robustness-3, the bbf46c8 run and the final run, only the complete/pending split of these budget-limited files moves with host load (e.g. 277: 115,256 complete at bbf46c8, 70,344 in the final run under load 20-31; 04988ae changes no PE or ELF code path)
- reproducing a row needs the WSL manifest with local_path (/root/zword-bench/work/rob4/manifest-final.json); the committed manifest.json omits local_path, so run_sweep.py given that file ends every row as runner_error

