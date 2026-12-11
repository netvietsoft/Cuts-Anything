| outcome | before | after |
| --- | ---: | ---: |
| complete | 1 | 1 |
| failed_explicit | 65 | 21 |
| partial | 490 | 522 |
| partial_budget | 4 | 6 |
| unsupported | 72 | 82 |
| total | 632 | 632 |

Files with a defect class outcome (crash, panic, oom, timeout, unbounded or bad output, silent failure, runner error) or a silent-problem check after: 0

### Outcome transitions

| before | after | files |
| --- | --- | ---: |
| complete | complete | 1 |
| failed_explicit | failed_explicit | 21 |
| failed_explicit | unsupported | 44 |
| partial | partial | 488 |
| partial | partial_budget | 2 |
| partial_budget | partial_budget | 4 |
| unsupported | partial | 34 |
| unsupported | unsupported | 38 |

### Files whose outcome changed

| id | stratum | before | after | candidates | explicit state after |
| ---: | --- | --- | --- | ---: | --- |
| 413 | linux-shared-object | partial | partial_budget | 127038 | ELF lifecycle arrays skipped: invalid, unsupported or excessive ELF lifecycle relocation table |
| 433 | linux-kernel-module | unsupported | partial | 13 | control flow has unresolved successors |
| 434 | linux-kernel-module | unsupported | partial | 16 | control flow has unresolved successors |
| 435 | linux-kernel-module | unsupported | partial | 16 | control flow has unresolved successors |
| 436 | linux-kernel-module | unsupported | partial | 20 | control flow has unresolved successors |
| 437 | linux-kernel-module | unsupported | partial | 23 | control flow has unresolved successors |
| 438 | linux-kernel-module | unsupported | partial | 23 | control flow has unresolved successors |
| 439 | linux-kernel-module | unsupported | partial | 28 | control flow has unresolved successors |
| 440 | linux-kernel-module | unsupported | partial | 22 | control flow has unresolved successors |
| 441 | linux-kernel-module | unsupported | partial | 34 | control flow has unresolved successors |
| 442 | linux-kernel-module | unsupported | partial | 37 | control flow has unresolved successors |
| 443 | linux-kernel-module | unsupported | partial | 17 | control flow has unresolved successors |
| 444 | linux-kernel-module | unsupported | partial | 50 | control flow has unresolved successors |
| 445 | linux-kernel-module | unsupported | partial | 33 | control flow has unresolved successors |
| 446 | linux-kernel-module | unsupported | partial | 37 | control flow has unresolved successors |
| 447 | linux-kernel-module | unsupported | partial | 17 | control flow has unresolved successors |
| 448 | linux-kernel-module | unsupported | partial | 73 | control flow has unresolved successors |
| 449 | linux-kernel-module | unsupported | partial | 71 | control flow has unresolved successors |
| 450 | linux-kernel-module | unsupported | partial | 61 | control flow has unresolved successors |
| 451 | linux-kernel-module | unsupported | partial | 108 | control flow has unresolved successors |
| 452 | linux-kernel-module | unsupported | partial | 116 | control flow has unresolved successors |
| 453 | linux-kernel-module | unsupported | partial | 8 | control flow has unresolved successors |
| 454 | linux-kernel-module | unsupported | partial | 29 | control flow has unresolved successors |
| 455 | linux-kernel-module | unsupported | partial | 107 | control flow has unresolved successors |
| 456 | linux-kernel-module | unsupported | partial | 155 | control flow has unresolved successors |
| 457 | linux-kernel-module | unsupported | partial | 65 | control flow has unresolved successors |
| 458 | linux-kernel-module | unsupported | partial | 325 | control flow has unresolved successors |
| 459 | linux-kernel-module | unsupported | partial | 386 | control flow has unresolved successors |
| 460 | linux-kernel-module | unsupported | partial | 130 | control flow has unresolved successors |
| 461 | linux-kernel-module | unsupported | partial | 8 | control flow has unresolved successors |
| 478 | linux-rust | partial | partial_budget | 106726 | ELF symbol table skipped: ELF section, symbol or string table exceeds the metadata read budget (8 MiB per table, 64 MiB and 65,536 reads per image), so no symbol names or symbol addresses were read: Invalid ELF string se |
| 494 | aarch64-elf-bench | unsupported | partial | 2 | relocatable aarch64 ELF object laid out by zword (layout v1): 1 allocated sections were given synthetic addresses from 0x10000 (code, read-only data, writable data, zero-fill) and copied into one region per kind; the lay |
| 495 | aarch64-elf-bench | unsupported | partial | 2 | control flow has unresolved successors |
| 502 | aarch64-elf-bench | unsupported | partial | 1 | relocatable aarch64 ELF object laid out by zword (layout v1): 2 allocated sections were given synthetic addresses from 0x10000 (code, read-only data, writable data, zero-fill) and copied into one region per kind; the lay |
| 503 | aarch64-elf-bench | unsupported | partial | 2 | control flow has unresolved successors |
| 505 | aarch64-elf-bench | unsupported | partial | 5 | control flow has unresolved successors |
| 507 | jvm | failed_explicit | unsupported | None | this is a ZIP archive (JAR, APK, IPA, IPSW or plain ZIP): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize, MCP materialize_member) and analyze that member. Java classe |
| 508 | jvm | failed_explicit | unsupported | None | this is a ZIP archive (JAR, APK, IPA, IPSW or plain ZIP): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize, MCP materialize_member) and analyze that member. Java classe |
| 509 | jvm | failed_explicit | unsupported | None | this is a ZIP archive (JAR, APK, IPA, IPSW or plain ZIP): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize, MCP materialize_member) and analyze that member. Java classe |
| 510 | jvm | failed_explicit | unsupported | None | this is a ZIP archive (JAR, APK, IPA, IPSW or plain ZIP): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize, MCP materialize_member) and analyze that member. Java classe |
| 511 | jvm | failed_explicit | unsupported | None | this is a ZIP archive (JAR, APK, IPA, IPSW or plain ZIP): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize, MCP materialize_member) and analyze that member. Java classe |
| 512 | jvm | failed_explicit | unsupported | None | this is a ZIP archive (JAR, APK, IPA, IPSW or plain ZIP): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize, MCP materialize_member) and analyze that member. Java classe |
| 513 | jvm | failed_explicit | unsupported | None | this is a JDK runtime image (jimage, lib/modules): zword does not read the jimage container. Analyze Java classes from .class files, JAR or JMOD archives with the JVM tools: CLI jvm-sweep-prepare and jvm-decompile; MCP p |
| 514 | wasm | failed_explicit | unsupported | None | this is a WebAssembly module: the native sweep reads ELF, PE and Mach-O machine code. Use the WebAssembly tools: CLI wasm-sweep-prepare, wasm-sweep-run and wasm-decompile; MCP prepare_wasm_sweep, run_wasm_sweep_slice, re |
| 515 | wasm | failed_explicit | unsupported | None | this is a WebAssembly module: the native sweep reads ELF, PE and Mach-O machine code. Use the WebAssembly tools: CLI wasm-sweep-prepare, wasm-sweep-run and wasm-decompile; MCP prepare_wasm_sweep, run_wasm_sweep_slice, re |
| 516 | wasm | failed_explicit | unsupported | None | this is a WebAssembly module: the native sweep reads ELF, PE and Mach-O machine code. Use the WebAssembly tools: CLI wasm-sweep-prepare, wasm-sweep-run and wasm-decompile; MCP prepare_wasm_sweep, run_wasm_sweep_slice, re |
| 517 | wasm | failed_explicit | unsupported | None | this is a WebAssembly module: the native sweep reads ELF, PE and Mach-O machine code. Use the WebAssembly tools: CLI wasm-sweep-prepare, wasm-sweep-run and wasm-decompile; MCP prepare_wasm_sweep, run_wasm_sweep_slice, re |
| 518 | wasm | failed_explicit | unsupported | None | this is a WebAssembly module: the native sweep reads ELF, PE and Mach-O machine code. Use the WebAssembly tools: CLI wasm-sweep-prepare, wasm-sweep-run and wasm-decompile; MCP prepare_wasm_sweep, run_wasm_sweep_slice, re |
| 519 | wasm | failed_explicit | unsupported | None | this is a WebAssembly module: the native sweep reads ELF, PE and Mach-O machine code. Use the WebAssembly tools: CLI wasm-sweep-prepare, wasm-sweep-run and wasm-decompile; MCP prepare_wasm_sweep, run_wasm_sweep_slice, re |
| 544 | apple-ios-macho | failed_explicit | unsupported | None | this is a Mach-O MH_PRELOAD firmware image whose segments do not map as an ordinary Mach-O file. Map it as raw firmware: CLI firmware select <file> --arch aarch64 [--base <load address>] (MCP apple_firmware with operatio |
| 546 | apple-ios-macho | failed_explicit | unsupported | None | this is a Mach-O fileset (MH_FILESET, such as a kernelcache): it holds many images. List them with CLI inspect (MCP inspect_artifact), pin one with CLI fileset-select <binary_id> <ordinal> or the kernelcache tools (MCP s |
| 547 | apple-ios-other | failed_explicit | unsupported | None | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware se |
| 548 | apple-ios-other | failed_explicit | unsupported | None | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware se |
| 549 | apple-ios-other | failed_explicit | unsupported | None | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware se |
| 550 | apple-ios-other | failed_explicit | unsupported | None | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware se |
| 551 | apple-ios-other | failed_explicit | unsupported | None | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware se |
| 552 | apple-ios-other | failed_explicit | unsupported | None | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware se |
| 553 | apple-ios-other | failed_explicit | unsupported | None | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware se |
| 554 | apple-ios-other | failed_explicit | unsupported | None | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware se |
| 555 | apple-ios-other | failed_explicit | unsupported | None | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware se |
| 556 | apple-ios-other | failed_explicit | unsupported | None | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware se |
| 557 | apple-ios-other | failed_explicit | unsupported | None | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware se |
| 558 | apple-ios-other | failed_explicit | unsupported | None | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware se |
| 559 | apple-ios-other | failed_explicit | unsupported | None | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware se |
| 560 | apple-ios-other | failed_explicit | unsupported | None | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware se |
| 561 | apple-ios-other | failed_explicit | unsupported | None | this is a file system volume (HFS Plus or APFS): list it with CLI hfs-catalog or apple ... list (MCP read_hfs_catalog, read_apfs_directory, apple_platform), materialize a file and analyze that |
| 562 | apple-ios-other | failed_explicit | unsupported | None | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware se |
| 563 | apple-ios-other | failed_explicit | unsupported | None | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware se |
| 564 | apple-ios-other | failed_explicit | unsupported | None | this is a file system volume (HFS Plus or APFS): list it with CLI hfs-catalog or apple ... list (MCP read_hfs_catalog, read_apfs_directory, apple_platform), materialize a file and analyze that |
| 565 | apple-ios-other | failed_explicit | unsupported | None | this is a file system volume (HFS Plus or APFS): list it with CLI hfs-catalog or apple ... list (MCP read_hfs_catalog, read_apfs_directory, apple_platform), materialize a file and analyze that |
| 566 | apple-ios-other | failed_explicit | unsupported | None | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware se |
| 567 | hostile-synthetic | failed_explicit | unsupported | None | the input is empty (0 bytes): there is nothing to analyze |
| 568 | hostile-synthetic | failed_explicit | unsupported | None | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware se |
| 571 | hostile-synthetic | failed_explicit | unsupported | None | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware se |
| 572 | hostile-synthetic | failed_explicit | unsupported | None | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware se |
| 573 | hostile-synthetic | failed_explicit | unsupported | None | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware se |
| 603 | hostile-synthetic | failed_explicit | unsupported | None | this is a WebAssembly module: the native sweep reads ELF, PE and Mach-O machine code. Use the WebAssembly tools: CLI wasm-sweep-prepare, wasm-sweep-run and wasm-decompile; MCP prepare_wasm_sweep, run_wasm_sweep_slice, re |
| 604 | hostile-synthetic | failed_explicit | unsupported | None | this is a Java class file: use the JVM tools: CLI jvm-sweep-prepare and jvm-decompile; MCP prepare_jvm_sweep, read_jvm_sweep and read_jvm_method_instructions |
| 605 | hostile-synthetic | failed_explicit | unsupported | None | this is Android DEX bytecode: use the DEX tools: CLI dex-sweep-prepare and dex-decompile; MCP run_dex_sweep_slice, read_dex_sweep and decompile_dex_method |
| 631 | apple-dyld-main | failed_explicit | unsupported | None | this is a dyld shared cache: the main file holds hundreds of images. List them with CLI dyld-cache <cache> images (MCP dyld_cache), pin one with CLI dyld-select or dyld-cache <cache> select --image <index> (MCP select_dy |

### Relocatable objects

Function counts: zword's swept candidates (complete/partial) against the STT_FUNC symbols the object's symbol table defines (distinct section and offset; independent_counts.py). Distribution kernel modules keep only a few symbols, so most of their functions are found from code.

| id | file | outcome | candidates | complete | partial | failed | STT_FUNC floor | wall s | CPU s |
| ---: | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 432 | nls_ucs2_utils.ko | unsupported | None | None | None | None | None | 0.08 | 0.02 |
| 433 | xt_tcpmss.ko | partial | 13 | 11 | 2 | 0 | 4 | 0.25 | 0.08 |
| 434 | xt_HL.ko | partial | 16 | 11 | 5 | 0 | 4 | 0.23 | 0.08 |
| 435 | amd_freq_sensitivity.ko | partial | 16 | 12 | 4 | 0 | 4 | 0.21 | 0.09 |
| 436 | pwm-lpss-pci.ko | partial | 20 | 17 | 3 | 0 | 4 | 0.21 | 0.08 |
| 437 | xt_limit.ko | partial | 23 | 17 | 6 | 0 | 4 | 0.21 | 0.08 |
| 438 | nf_nat_irc.ko | partial | 23 | 22 | 1 | 0 | 4 | 0.26 | 0.08 |
| 439 | nft_numgen.ko | partial | 28 | 20 | 8 | 0 | 4 | 0.32 | 0.08 |
| 440 | intel-lpss-acpi.ko | partial | 22 | 19 | 3 | 0 | 4 | 0.23 | 0.07 |
| 441 | dm-round-robin.ko | partial | 34 | 25 | 9 | 0 | 4 | 0.26 | 0.09 |
| 442 | tunnel4.ko | partial | 37 | 28 | 9 | 0 | 8 | 0.3 | 0.09 |
| 443 | ip_vs_wlc.ko | partial | 17 | 15 | 2 | 0 | 4 | 0.28 | 0.11 |
| 444 | nft_limit.ko | partial | 50 | 33 | 17 | 0 | 4 | 0.4 | 0.09 |
| 445 | nft_tunnel.ko | partial | 33 | 25 | 8 | 0 | 4 | 0.38 | 0.11 |
| 446 | libchacha.ko | partial | 37 | 16 | 21 | 0 | 26 | 0.42 | 0.12 |
| 447 | st_accel_i2c.ko | partial | 17 | 15 | 2 | 0 | 4 | 0.27 | 0.08 |
| 448 | sch_red.ko | partial | 73 | 57 | 16 | 0 | 4 | 0.44 | 0.12 |
| 449 | dell-wmi-ddv.ko | partial | 71 | 56 | 15 | 0 | 4 | 0.41 | 0.12 |
| 450 | xt_IDLETIMER.ko | partial | 61 | 49 | 12 | 0 | 4 | 0.33 | 0.13 |
| 451 | hyperv_fb.ko | partial | 108 | 87 | 21 | 0 | 4 | 0.45 | 0.13 |
| 452 | ip6_tables.ko | partial | 116 | 93 | 23 | 0 | 12 | 0.57 | 0.19 |
| 453 | rtw88_8812au.ko | partial | 8 | 8 | 0 | 0 | 4 | 0.23 | 0.07 |
| 454 | libcurve25519.ko | partial | 29 | 13 | 16 | 0 | 10 | 0.49 | 0.33 |
| 455 | ip_set_hash_ipportip.ko | partial | 107 | 62 | 45 | 0 | 4 | 0.53 | 0.28 |
| 456 | mt76-usb.ko | partial | 155 | 111 | 44 | 0 | 48 | 0.51 | 0.17 |
| 457 | rtw88_8723d.ko | partial | 65 | 52 | 13 | 0 | None | 0.35 | 0.12 |
| 458 | snd.ko | partial | 325 | 155 | 170 | 0 | 140 | 0.77 | 0.37 |
| 459 | mt7921-common.ko | partial | 386 | 230 | 156 | 0 | 104 | 0.79 | 0.36 |
| 460 | rtw89_8852b.ko | partial | 130 | 67 | 63 | 0 | 26 | 0.5 | 0.29 |
| 461 | kheaders.ko | partial | 8 | 8 | 0 | 0 | 4 | 0.34 | 0.09 |
| 494 | join-hfa-arm64 | partial | 2 | 1 | 1 | 0 | 2 | 0.39 | 0.07 |
| 495 | function-pointer-field-arm64.o | partial | 2 | 2 | 0 | 0 | 2 | 0.35 | 0.07 |
| 502 | harness-native-aarch64.o | partial | 1 | 1 | 0 | 0 | 1 | 0.31 | 0.07 |
| 503 | function-pointer-field-arm64 | partial | 2 | 2 | 0 | 0 | 2 | 0.49 | 0.06 |
| 505 | arm64-noreturn-etrel.o | partial | 5 | 5 | 0 | 0 | 2 | 0.4 | 0.07 |

### Every input that was failed_explicit before

| id | stratum | after | explicit state after |
| ---: | --- | --- | --- |
| 507 | jvm | unsupported | this is a ZIP archive (JAR, APK, IPA, IPSW or plain ZIP): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize, MCP materialize_member) and analyze that member. Java classes of a JAR or JMOD are analyzed in place by the JVM tools: CLI jvm-sweep-prepare, MCP prepare_jvm_sweep |
| 508 | jvm | unsupported | this is a ZIP archive (JAR, APK, IPA, IPSW or plain ZIP): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize, MCP materialize_member) and analyze that member. Java classes of a JAR or JMOD are analyzed in place by the JVM tools: CLI jvm-sweep-prepare, MCP prepare_jvm_sweep |
| 509 | jvm | unsupported | this is a ZIP archive (JAR, APK, IPA, IPSW or plain ZIP): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize, MCP materialize_member) and analyze that member. Java classes of a JAR or JMOD are analyzed in place by the JVM tools: CLI jvm-sweep-prepare, MCP prepare_jvm_sweep |
| 510 | jvm | unsupported | this is a ZIP archive (JAR, APK, IPA, IPSW or plain ZIP): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize, MCP materialize_member) and analyze that member. Java classes of a JAR or JMOD are analyzed in place by the JVM tools: CLI jvm-sweep-prepare, MCP prepare_jvm_sweep |
| 511 | jvm | unsupported | this is a ZIP archive (JAR, APK, IPA, IPSW or plain ZIP): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize, MCP materialize_member) and analyze that member. Java classes of a JAR or JMOD are analyzed in place by the JVM tools: CLI jvm-sweep-prepare, MCP prepare_jvm_sweep |
| 512 | jvm | unsupported | this is a ZIP archive (JAR, APK, IPA, IPSW or plain ZIP): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize, MCP materialize_member) and analyze that member. Java classes of a JAR or JMOD are analyzed in place by the JVM tools: CLI jvm-sweep-prepare, MCP prepare_jvm_sweep |
| 513 | jvm | unsupported | this is a JDK runtime image (jimage, lib/modules): zword does not read the jimage container. Analyze Java classes from .class files, JAR or JMOD archives with the JVM tools: CLI jvm-sweep-prepare and jvm-decompile; MCP prepare_jvm_sweep and read_jvm_sweep |
| 514 | wasm | unsupported | this is a WebAssembly module: the native sweep reads ELF, PE and Mach-O machine code. Use the WebAssembly tools: CLI wasm-sweep-prepare, wasm-sweep-run and wasm-decompile; MCP prepare_wasm_sweep, run_wasm_sweep_slice, read_wasm_sweep and decompile_wasm_function |
| 515 | wasm | unsupported | this is a WebAssembly module: the native sweep reads ELF, PE and Mach-O machine code. Use the WebAssembly tools: CLI wasm-sweep-prepare, wasm-sweep-run and wasm-decompile; MCP prepare_wasm_sweep, run_wasm_sweep_slice, read_wasm_sweep and decompile_wasm_function |
| 516 | wasm | unsupported | this is a WebAssembly module: the native sweep reads ELF, PE and Mach-O machine code. Use the WebAssembly tools: CLI wasm-sweep-prepare, wasm-sweep-run and wasm-decompile; MCP prepare_wasm_sweep, run_wasm_sweep_slice, read_wasm_sweep and decompile_wasm_function |
| 517 | wasm | unsupported | this is a WebAssembly module: the native sweep reads ELF, PE and Mach-O machine code. Use the WebAssembly tools: CLI wasm-sweep-prepare, wasm-sweep-run and wasm-decompile; MCP prepare_wasm_sweep, run_wasm_sweep_slice, read_wasm_sweep and decompile_wasm_function |
| 518 | wasm | unsupported | this is a WebAssembly module: the native sweep reads ELF, PE and Mach-O machine code. Use the WebAssembly tools: CLI wasm-sweep-prepare, wasm-sweep-run and wasm-decompile; MCP prepare_wasm_sweep, run_wasm_sweep_slice, read_wasm_sweep and decompile_wasm_function |
| 519 | wasm | unsupported | this is a WebAssembly module: the native sweep reads ELF, PE and Mach-O machine code. Use the WebAssembly tools: CLI wasm-sweep-prepare, wasm-sweep-run and wasm-decompile; MCP prepare_wasm_sweep, run_wasm_sweep_slice, read_wasm_sweep and decompile_wasm_function |
| 544 | apple-ios-macho | unsupported | this is a Mach-O MH_PRELOAD firmware image whose segments do not map as an ordinary Mach-O file. Map it as raw firmware: CLI firmware select <file> --arch aarch64 [--base <load address>] (MCP apple_firmware with operation select), then sweep the returned view; CLI firmware inspect reports its header |
| 546 | apple-ios-macho | unsupported | this is a Mach-O fileset (MH_FILESET, such as a kernelcache): it holds many images. List them with CLI inspect (MCP inspect_artifact), pin one with CLI fileset-select <binary_id> <ordinal> or the kernelcache tools (MCP select_fileset_image, kernelcache_select_kext), then sweep the returned view |
| 547 | apple-ios-other | unsupported | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware select (MCP apple_firmware with operation select); CLI firmware inspect (MCP apple_firmware inspect) identifies Apple firmware payloads |
| 548 | apple-ios-other | unsupported | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware select (MCP apple_firmware with operation select); CLI firmware inspect (MCP apple_firmware inspect) identifies Apple firmware payloads |
| 549 | apple-ios-other | unsupported | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware select (MCP apple_firmware with operation select); CLI firmware inspect (MCP apple_firmware inspect) identifies Apple firmware payloads |
| 550 | apple-ios-other | unsupported | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware select (MCP apple_firmware with operation select); CLI firmware inspect (MCP apple_firmware inspect) identifies Apple firmware payloads |
| 551 | apple-ios-other | unsupported | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware select (MCP apple_firmware with operation select); CLI firmware inspect (MCP apple_firmware inspect) identifies Apple firmware payloads |
| 552 | apple-ios-other | unsupported | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware select (MCP apple_firmware with operation select); CLI firmware inspect (MCP apple_firmware inspect) identifies Apple firmware payloads |
| 553 | apple-ios-other | unsupported | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware select (MCP apple_firmware with operation select); CLI firmware inspect (MCP apple_firmware inspect) identifies Apple firmware payloads |
| 554 | apple-ios-other | unsupported | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware select (MCP apple_firmware with operation select); CLI firmware inspect (MCP apple_firmware inspect) identifies Apple firmware payloads |
| 555 | apple-ios-other | unsupported | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware select (MCP apple_firmware with operation select); CLI firmware inspect (MCP apple_firmware inspect) identifies Apple firmware payloads |
| 556 | apple-ios-other | unsupported | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware select (MCP apple_firmware with operation select); CLI firmware inspect (MCP apple_firmware inspect) identifies Apple firmware payloads |
| 557 | apple-ios-other | unsupported | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware select (MCP apple_firmware with operation select); CLI firmware inspect (MCP apple_firmware inspect) identifies Apple firmware payloads |
| 558 | apple-ios-other | unsupported | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware select (MCP apple_firmware with operation select); CLI firmware inspect (MCP apple_firmware inspect) identifies Apple firmware payloads |
| 559 | apple-ios-other | unsupported | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware select (MCP apple_firmware with operation select); CLI firmware inspect (MCP apple_firmware inspect) identifies Apple firmware payloads |
| 560 | apple-ios-other | unsupported | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware select (MCP apple_firmware with operation select); CLI firmware inspect (MCP apple_firmware inspect) identifies Apple firmware payloads |
| 561 | apple-ios-other | unsupported | this is a file system volume (HFS Plus or APFS): list it with CLI hfs-catalog or apple ... list (MCP read_hfs_catalog, read_apfs_directory, apple_platform), materialize a file and analyze that |
| 562 | apple-ios-other | unsupported | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware select (MCP apple_firmware with operation select); CLI firmware inspect (MCP apple_firmware inspect) identifies Apple firmware payloads |
| 563 | apple-ios-other | unsupported | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware select (MCP apple_firmware with operation select); CLI firmware inspect (MCP apple_firmware inspect) identifies Apple firmware payloads |
| 564 | apple-ios-other | unsupported | this is a file system volume (HFS Plus or APFS): list it with CLI hfs-catalog or apple ... list (MCP read_hfs_catalog, read_apfs_directory, apple_platform), materialize a file and analyze that |
| 565 | apple-ios-other | unsupported | this is a file system volume (HFS Plus or APFS): list it with CLI hfs-catalog or apple ... list (MCP read_hfs_catalog, read_apfs_directory, apple_platform), materialize a file and analyze that |
| 566 | apple-ios-other | unsupported | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware select (MCP apple_firmware with operation select); CLI firmware inspect (MCP apple_firmware inspect) identifies Apple firmware payloads |
| 567 | hostile-synthetic | unsupported | the input is empty (0 bytes): there is nothing to analyze |
| 568 | hostile-synthetic | unsupported | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware select (MCP apple_firmware with operation select); CLI firmware inspect (MCP apple_firmware inspect) identifies Apple firmware payloads |
| 569 | hostile-synthetic | failed_explicit | failed to fill whole buffer |
| 570 | hostile-synthetic | failed_explicit | ELF header is truncated |
| 571 | hostile-synthetic | unsupported | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware select (MCP apple_firmware with operation select); CLI firmware inspect (MCP apple_firmware inspect) identifies Apple firmware payloads |
| 572 | hostile-synthetic | unsupported | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware select (MCP apple_firmware with operation select); CLI firmware inspect (MCP apple_firmware inspect) identifies Apple firmware payloads |
| 573 | hostile-synthetic | unsupported | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware select (MCP apple_firmware with operation select); CLI firmware inspect (MCP apple_firmware inspect) identifies Apple firmware payloads |
| 575 | hostile-synthetic | failed_explicit | parsing executable image within metadata read budget: Unknown MS-DOS file |
| 576 | hostile-synthetic | failed_explicit | ELF program headers extend beyond the file |
| 577 | hostile-synthetic | failed_explicit | image segment extends beyond the file |
| 578 | hostile-synthetic | failed_explicit | ELF LOAD segment 2 extends beyond the file |
| 579 | hostile-synthetic | failed_explicit | image segment extends beyond the file |
| 580 | hostile-synthetic | failed_explicit | ELF LOAD segment 3 extends beyond the file |
| 583 | hostile-synthetic | failed_explicit | Invalid Mach-O load command table size |
| 584 | hostile-synthetic | failed_explicit | parsing executable image within metadata read budget: Invalid Mach-O symbol table offset or size |
| 585 | hostile-synthetic | failed_explicit | Invalid Mach-O load command table size |
| 586 | hostile-synthetic | failed_explicit | parsing executable image within metadata read budget: Unknown MS-DOS file |
| 587 | hostile-synthetic | failed_explicit | parsing executable image within metadata read budget: Invalid COFF/PE section headers |
| 591 | hostile-synthetic | failed_explicit | image segment extends beyond the file |
| 595 | hostile-synthetic | failed_explicit | ELF program headers extend beyond the file |
| 596 | hostile-synthetic | failed_explicit | ELF extended program-header count is not supported yet |
| 599 | hostile-synthetic | failed_explicit | ambiguous ELF executable LOAD mapping at 0x0 |
| 600 | hostile-synthetic | failed_explicit | ELF LOAD segment 3 extends beyond the file |
| 601 | hostile-synthetic | failed_explicit | ambiguous ELF executable LOAD mapping at 0x30000 |
| 602 | hostile-synthetic | failed_explicit | parsing executable image within metadata read budget: Unsupported file format |
| 603 | hostile-synthetic | unsupported | this is a WebAssembly module: the native sweep reads ELF, PE and Mach-O machine code. Use the WebAssembly tools: CLI wasm-sweep-prepare, wasm-sweep-run and wasm-decompile; MCP prepare_wasm_sweep, run_wasm_sweep_slice, read_wasm_sweep and decompile_wasm_function |
| 604 | hostile-synthetic | unsupported | this is a Java class file: use the JVM tools: CLI jvm-sweep-prepare and jvm-decompile; MCP prepare_jvm_sweep, read_jvm_sweep and read_jvm_method_instructions |
| 605 | hostile-synthetic | unsupported | this is Android DEX bytecode: use the DEX tools: CLI dex-sweep-prepare and dex-decompile; MCP run_dex_sweep_slice, read_dex_sweep and decompile_dex_method |
| 606 | hostile-synthetic | failed_explicit | this is a ZIP archive (JAR, APK, IPA, IPSW or plain ZIP): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize, MCP materialize_member) and analyze that member. Java classes of a JAR or JMOD are analyzed in place by the JVM tools: CLI jvm-sweep-prepare, MCP prepare_jvm_sweep |
| 631 | apple-dyld-main | unsupported | this is a dyld shared cache: the main file holds hundreds of images. List them with CLI dyld-cache <cache> images (MCP dyld_cache), pin one with CLI dyld-select or dyld-cache <cache> select --image <index> (MCP select_dyld_image), then sweep the returned view binary_id |
