| outcome | before | after |
| --- | ---: | ---: |
| complete | 1 | 1 |
| failed_explicit | 65 | 30 |
| partial | 490 | 595 |
| partial_budget | 4 | 5 |
| silent_problem | 0 | 1 |
| unsupported | 72 | 154 |
| total | 632 | 786 |

Files with a defect class outcome (crash, panic, oom, timeout, unbounded or bad output, silent failure, runner error) or a silent-problem check after: 1

- id 743 (extra-cross-object): silent_problem architecture_mismatch: zword machine_21, header ppc64

### Outcome transitions

| before | after | files |
| --- | --- | ---: |
| None | failed_explicit | 9 |
| None | partial | 72 |
| None | silent_problem | 1 |
| None | unsupported | 72 |
| complete | complete | 1 |
| failed_explicit | failed_explicit | 21 |
| failed_explicit | unsupported | 44 |
| partial | partial | 489 |
| partial | partial_budget | 1 |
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
| 632 | extra-fixture | None | partial | 9 | control flow has unresolved successors |
| 633 | extra-fixture | None | unsupported | None | this is a static archive (ar: .a or .lib): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize <archive> <index>, MCP materialize_member) and analyze that object; an impor |
| 634 | extra-fixture | None | partial | 10 | control flow has unresolved successors |
| 635 | extra-fixture | None | partial | 10 | control flow has unresolved successors |
| 636 | extra-fixture | None | partial | 10 | control flow has unresolved successors |
| 637 | extra-fixture | None | partial | 9 | control flow has unresolved successors |
| 638 | extra-fixture | None | unsupported | None | this is a static archive (ar: .a or .lib): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize <archive> <index>, MCP materialize_member) and analyze that object; an impor |
| 639 | extra-fixture | None | unsupported | None | this is a static archive (ar: .a or .lib): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize <archive> <index>, MCP materialize_member) and analyze that object; an impor |
| 640 | extra-fixture | None | partial | 4 | control flow has unresolved successors |
| 641 | extra-elf-object | None | partial | 2 | indirect calls have unresolved targets |
| 642 | extra-elf-object | None | partial | 1 | indirect calls have unresolved targets |
| 643 | extra-elf-object | None | partial | 2 | indirect calls have unresolved targets |
| 644 | extra-elf-object | None | partial | 1 | relocatable object has no symbol table: no function starts or names |
| 645 | extra-elf-object | None | partial | 5 | control flow has unresolved successors |
| 646 | extra-elf-object | None | partial | 1 | indirect calls have unresolved targets |
| 647 | extra-elf-object | None | unsupported | None | relocatable object has no symbol table: no function starts or names |
| 648 | extra-elf-object | None | partial | 4 | control flow has unresolved successors |
| 649 | extra-elf-object | None | partial | 5 | control flow has unresolved successors |
| 650 | extra-elf-object | None | partial | 6 | control flow has unresolved successors |
| 651 | extra-elf-object | None | unsupported | None | image has no file-backed executable ranges |
| 652 | extra-elf-object | None | unsupported | None | image has no file-backed executable ranges |
| 653 | extra-elf-object | None | partial | 1 | relocatable x86_64 ELF object laid out by zword (layout v1): 4 allocated sections were given synthetic addresses from 0x10000 (code, read-only data, writable data, zero-fill) and copied into one region per kind; the layo |
| 654 | extra-elf-object | None | unsupported | None | image has no file-backed executable ranges |
| 655 | extra-ar-archive | None | unsupported | None | this is a static archive (ar: .a or .lib): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize <archive> <index>, MCP materialize_member) and analyze that object; an impor |
| 656 | extra-ar-archive | None | unsupported | None | this is a static archive (ar: .a or .lib): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize <archive> <index>, MCP materialize_member) and analyze that object; an impor |
| 657 | extra-ar-archive | None | unsupported | None | this is a static archive (ar: .a or .lib): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize <archive> <index>, MCP materialize_member) and analyze that object; an impor |
| 658 | extra-ar-archive | None | unsupported | None | this is a static archive (ar: .a or .lib): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize <archive> <index>, MCP materialize_member) and analyze that object; an impor |
| 659 | extra-ar-archive | None | unsupported | None | this is a static archive (ar: .a or .lib): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize <archive> <index>, MCP materialize_member) and analyze that object; an impor |
| 660 | extra-ar-archive | None | unsupported | None | this is a static archive (ar: .a or .lib): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize <archive> <index>, MCP materialize_member) and analyze that object; an impor |
| 661 | extra-ar-archive | None | unsupported | None | this is a static archive (ar: .a or .lib): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize <archive> <index>, MCP materialize_member) and analyze that object; an impor |
| 662 | extra-ar-archive | None | unsupported | None | this is a static archive (ar: .a or .lib): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize <archive> <index>, MCP materialize_member) and analyze that object; an impor |
| 663 | extra-ar-archive | None | unsupported | None | this is a static archive (ar: .a or .lib): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize <archive> <index>, MCP materialize_member) and analyze that object; an impor |
| 664 | extra-coff-object | None | partial | 57 | control flow has unresolved successors |
| 665 | extra-coff-object | None | partial | 22 | control flow has unresolved successors |
| 666 | extra-coff-object | None | unsupported | None | image has no file-backed executable ranges |
| 667 | extra-coff-object | None | unsupported | None | image has no file-backed executable ranges |
| 668 | extra-coff-object | None | unsupported | None | image has no file-backed executable ranges |
| 669 | extra-coff-object | None | unsupported | None | image has no file-backed executable ranges |
| 670 | extra-coff-object | None | partial | 6 | control flow has unresolved successors |
| 671 | extra-ar-archive | None | unsupported | None | this is a static archive (ar: .a or .lib): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize <archive> <index>, MCP materialize_member) and analyze that object; an impor |
| 672 | extra-ar-archive | None | unsupported | None | this is a static archive (ar: .a or .lib): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize <archive> <index>, MCP materialize_member) and analyze that object; an impor |
| 673 | extra-ar-archive | None | unsupported | None | this is a static archive (ar: .a or .lib): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize <archive> <index>, MCP materialize_member) and analyze that object; an impor |
| 674 | extra-ar-archive | None | unsupported | None | this is a static archive (ar: .a or .lib): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize <archive> <index>, MCP materialize_member) and analyze that object; an impor |
| 675 | extra-ar-archive | None | unsupported | None | this is a static archive (ar: .a or .lib): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize <archive> <index>, MCP materialize_member) and analyze that object; an impor |
| 676 | extra-ar-archive | None | unsupported | None | this is a static archive (ar: .a or .lib): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize <archive> <index>, MCP materialize_member) and analyze that object; an impor |
| 677 | extra-ar-archive | None | unsupported | None | this is a static archive (ar: .a or .lib): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize <archive> <index>, MCP materialize_member) and analyze that object; an impor |
| 678 | extra-ar-archive | None | unsupported | None | this is a static archive (ar: .a or .lib): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize <archive> <index>, MCP materialize_member) and analyze that object; an impor |
| 679 | extra-ar-archive | None | unsupported | None | this is a static archive (ar: .a or .lib): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize <archive> <index>, MCP materialize_member) and analyze that object; an impor |
| 680 | extra-ar-archive | None | unsupported | None | this is a static archive (ar: .a or .lib): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize <archive> <index>, MCP materialize_member) and analyze that object; an impor |
| 681 | extra-ar-archive | None | unsupported | None | this is a static archive (ar: .a or .lib): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize <archive> <index>, MCP materialize_member) and analyze that object; an impor |
| 682 | extra-coff-object | None | partial | 49 | control flow has unresolved successors |
| 683 | extra-ar-member | None | partial | 2 | control flow has unresolved successors |
| 684 | extra-ar-member | None | partial | 2 | control flow has unresolved successors |
| 685 | extra-ar-member | None | partial | 2 | control flow has unresolved successors |
| 686 | extra-ar-member | None | partial | 5 | control flow has unresolved successors |
| 687 | extra-ar-member | None | partial | 1 | relocatable x86_64 ELF object laid out by zword (layout v1): 3 allocated sections were given synthetic addresses from 0x10000 (code, read-only data, writable data, zero-fill) and copied into one region per kind; the layo |
| 688 | extra-ar-member | None | partial | 1 | relocatable x86_64 ELF object laid out by zword (layout v1): 4 allocated sections were given synthetic addresses from 0x10000 (code, read-only data, writable data, zero-fill) and copied into one region per kind; the layo |
| 689 | extra-ar-member | None | partial | 5 | control flow has unresolved successors |
| 690 | extra-ar-member | None | unsupported | None | image has no file-backed executable ranges |
| 691 | extra-ar-member | None | partial | 50 | control flow has unresolved successors |
| 692 | extra-ar-member | None | partial | 8 | control flow has unresolved successors |
| 693 | extra-ar-member | None | unsupported | None | relocatable object has no symbol table: no function starts or names |
| 694 | extra-ar-member | None | partial | 262 | control flow has unresolved successors |
| 695 | extra-ar-member | None | partial | 1 | relocatable x86_64 ELF object laid out by zword (layout v1): 3 allocated sections were given synthetic addresses from 0x10000 (code, read-only data, writable data, zero-fill) and copied into one region per kind; the layo |
| 696 | extra-ar-member | None | partial | 3 | control flow has unresolved successors |
| 697 | extra-ar-member | None | partial | 14 | control flow has unresolved successors |
| 698 | extra-ar-member | None | partial | 2 | control flow has unresolved successors |
| 699 | extra-ar-member | None | partial | 1 | relocatable x86_64 ELF object laid out by zword (layout v1): 3 allocated sections were given synthetic addresses from 0x10000 (code, read-only data, writable data, zero-fill) and copied into one region per kind; the layo |
| 700 | extra-ar-member | None | partial | 6 | control flow has unresolved successors |
| 701 | extra-ar-member | None | partial | 37 | control flow has unresolved successors |
| 702 | extra-ar-member | None | unsupported | None | relocatable object has no symbol table: no function starts or names |
| 703 | extra-ar-member | None | partial | 4 | control flow has unresolved successors |
| 704 | extra-ar-member | None | unsupported | None | image has no file-backed executable ranges |
| 705 | extra-ar-member | None | partial | 2 | control flow has unresolved successors |
| 706 | extra-ar-member | None | partial | 1 | x86_64 COFF object laid out by zword as a PE32+ image (layout v1): 3 object sections were merged into .text, .rdata, .pdata, .data and .bss at synthetic addresses from image base 0x10000000; 3 relocations were applied, s |
| 707 | extra-ar-member | None | unsupported | None | image has no file-backed executable ranges |
| 708 | extra-ar-member | None | partial | 2 | control flow has unresolved successors |
| 709 | extra-ar-member | None | partial | 2 | control flow has unresolved successors |
| 710 | extra-ar-member | None | partial | 3 | control flow has unresolved successors |
| 711 | extra-ar-member | None | partial | 2 | control flow has unresolved successors |
| 712 | extra-ar-member | None | unsupported | None | image has no file-backed executable ranges |
| 713 | extra-ar-member | None | unsupported | None | image has no file-backed executable ranges |
| 714 | extra-ar-member | None | unsupported | None | image has no file-backed executable ranges |
| 715 | extra-ar-member | None | partial | 1 | control flow has unresolved successors |
| 716 | extra-ar-member | None | partial | 6 | control flow has unresolved successors |
| 717 | extra-ar-member | None | partial | 11 | control flow has unresolved successors |
| 718 | extra-ar-member | None | partial | 1 | x86_64 COFF object laid out by zword as a PE32+ image (layout v1): 3 object sections were merged into .text, .rdata, .pdata, .data and .bss at synthetic addresses from image base 0x10000000; 3 relocations were applied, s |
| 719 | extra-ar-member | None | partial | 3 | control flow has unresolved successors |
| 720 | extra-ar-member | None | partial | 2 | control flow has unresolved successors |
| 721 | extra-ar-member | None | unsupported | None | image has no file-backed executable ranges |
| 722 | extra-ar-member | None | partial | 2 | x86_64 COFF object laid out by zword as a PE32+ image (layout v1): 1 object sections were merged into .text, .rdata, .pdata, .data and .bss at synthetic addresses from image base 0x10000000; 0 relocations were applied, s |
| 723 | extra-ar-member | None | partial | 2 | control flow has unresolved successors |
| 724 | extra-ar-member | None | partial | 2 | control flow has unresolved successors |
| 725 | extra-ar-member | None | partial | 18 | control flow has unresolved successors |
| 726 | extra-ar-member | None | partial | 5 | x86_64 COFF object laid out by zword as a PE32+ image (layout v1): 24 object sections were merged into .text, .rdata, .pdata, .data and .bss at synthetic addresses from image base 0x10000000; 54 relocations were applied, |
| 727 | extra-ar-member | None | partial | 1 | x86_64 COFF object laid out by zword as a PE32+ image (layout v1): 4 object sections were merged into .text, .rdata, .pdata, .data and .bss at synthetic addresses from image base 0x10000000; 3 relocations were applied, s |
| 728 | extra-ar-member | None | unsupported | None | image has no file-backed executable ranges |
| 729 | extra-ar-member | None | partial | 163 | control flow has unresolved successors |
| 730 | extra-ar-member | None | unsupported | None | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware se |
| 731 | extra-ar-member | None | unsupported | None | image has no file-backed executable ranges |
| 732 | extra-ar-member | None | failed_explicit | None | laying out the relocatable object: layout report exceeds its size limit |
| 733 | extra-ar-member | None | unsupported | None | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware se |
| 734 | extra-ar-member | None | unsupported | None | short import object (x86_64) of an import library: it holds no code, only the name of one function a DLL exports. Inspect the import library with inspect_artifact to list its imports |
| 735 | extra-ar-member | None | unsupported | None | short import object (x86_64) of an import library: it holds no code, only the name of one function a DLL exports. Inspect the import library with inspect_artifact to list its imports |
| 736 | extra-cross-object | None | partial | 9 | control flow has unresolved successors |
| 737 | extra-cross-object | None | partial | 7 | indirect calls have unresolved targets |
| 738 | extra-cross-object | None | partial | 9 | control flow has unresolved successors |
| 739 | extra-cross-object | None | unsupported | None | relocatable ELF object (ET_REL) for e_machine 183 (ELF64, big-endian): zword lays out and relocates little-endian ELF64 x86-64 and AArch64 objects only, so this object's sections have no addresses and its code is not ana |
| 740 | extra-cross-object | None | unsupported | None | relocatable ELF object (ET_REL) for i386 (ELF32, little-endian): zword lays out and relocates little-endian ELF64 x86-64 and AArch64 objects only, so this object's sections have no addresses and its code is not analyzed |
| 741 | extra-cross-object | None | unsupported | None | relocatable ELF object (ET_REL) for ARM (32-bit) (ELF32, little-endian): zword lays out and relocates little-endian ELF64 x86-64 and AArch64 objects only, so this object's sections have no addresses and its code is not a |
| 742 | extra-cross-object | None | unsupported | None | relocatable ELF object (ET_REL) for RISC-V (ELF64, little-endian): zword lays out and relocates little-endian ELF64 x86-64 and AArch64 objects only, so this object's sections have no addresses and its code is not analyze |
| 743 | extra-cross-object | None | silent_problem | None | relocatable ELF object (ET_REL) for PowerPC (ELF64, little-endian): zword lays out and relocates little-endian ELF64 x86-64 and AArch64 objects only, so this object's sections have no addresses and its code is not analyz |
| 744 | extra-cross-object | None | partial | 10 | control flow has unresolved successors |
| 745 | extra-cross-object | None | partial | 10 | control flow has unresolved successors |
| 746 | extra-cross-object | None | partial | 10 | control flow has unresolved successors |
| 747 | extra-cross-object | None | unsupported | None | COFF object for arm64ec: zword lays out and relocates AMD64 and ARM64 COFF objects only, so this object's sections have no addresses and its code is not analyzed |
| 748 | extra-cross-object | None | unsupported | None | COFF object for i386: zword lays out and relocates AMD64 and ARM64 COFF objects only, so this object's sections have no addresses and its code is not analyzed |
| 749 | extra-cross-object | None | unsupported | None | COFF object for arm: zword lays out and relocates AMD64 and ARM64 COFF objects only, so this object's sections have no addresses and its code is not analyzed |
| 750 | extra-cross-object | None | partial | 10 | control flow has unresolved successors |
| 751 | extra-cross-object | None | partial | 6 | control flow has unresolved successors |
| 752 | extra-cross-object | None | unsupported | None | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware se |
| 753 | extra-ar-archive | None | unsupported | None | this is a static archive (ar: .a or .lib): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize <archive> <index>, MCP materialize_member) and analyze that object; an impor |
| 754 | extra-ar-archive | None | unsupported | None | this is a static archive (ar: .a or .lib): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize <archive> <index>, MCP materialize_member) and analyze that object; an impor |
| 755 | extra-hostile | None | failed_explicit | None | laying out the relocatable object: section header 0 lies past the end of the object |
| 756 | extra-hostile | None | failed_explicit | None | laying out the relocatable object: section header 0 lies past the end of the object |
| 757 | extra-hostile | None | failed_explicit | None | laying out the relocatable object: relocatable object declares 65535 sections |
| 758 | extra-hostile | None | failed_explicit | None | laying out the relocatable object: section 27 extends past the object |
| 759 | extra-hostile | None | partial | 4 | 1 relocations were not applied (unsupported type, no symbol address, value out of range or site outside its section); their sites keep the object's bytes, so a target read there is not the linked target. First: type 2 at |
| 760 | extra-hostile | None | partial | 4 | 1 relocations were not applied (unsupported type, no symbol address, value out of range or site outside its section); their sites keep the object's bytes, so a target read there is not the linked target. First: type 2 at |
| 761 | extra-hostile | None | partial | 4 | control flow has unresolved successors |
| 762 | extra-hostile | None | partial | 4 | control flow has unresolved successors |
| 763 | extra-hostile | None | partial | 4 | control flow has unresolved successors |
| 764 | extra-hostile | None | failed_explicit | None | laying out the relocatable object: section 32 extends past the object |
| 765 | extra-hostile | None | partial | 4 | 7 relocations were not applied (unsupported type, no symbol address, value out of range or site outside its section); their sites keep the object's bytes, so a target read there is not the linked target. First: type 2 at |
| 766 | extra-hostile | None | partial | 4 | control flow has unresolved successors |
| 767 | extra-hostile | None | failed_explicit | None | laying out the relocatable object: section 1 extends past the object |
| 768 | extra-hostile | None | unsupported | None | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware se |
| 769 | extra-hostile | None | unsupported | None | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware se |
| 770 | extra-hostile | None | unsupported | None | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware se |
| 771 | extra-hostile | None | unsupported | None | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware se |
| 772 | extra-hostile | None | failed_explicit | None | laying out the relocatable object: relocations of section .text lie past the end |
| 773 | extra-hostile | None | failed_explicit | None | laying out the relocatable object: relocations of section .text lie past the end |
| 774 | extra-hostile | None | unsupported | None | unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssembly, JVM, DEX or container header zword reads, so there is no code layout to sweep. If it is raw firmware, map it at a load address with CLI firmware se |
| 775 | extra-hostile | None | unsupported | None | image has no file-backed executable ranges |
| 776 | extra-hostile | None | unsupported | None | this is a static archive (ar: .a or .lib): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize <archive> <index>, MCP materialize_member) and analyze that object; an impor |
| 777 | extra-hostile | None | unsupported | None | this is a static archive (ar: .a or .lib): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize <archive> <index>, MCP materialize_member) and analyze that object; an impor |
| 778 | extra-hostile | None | unsupported | None | this is a static archive (ar: .a or .lib): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize <archive> <index>, MCP materialize_member) and analyze that object; an impor |
| 779 | extra-hostile | None | unsupported | None | this is a static archive (ar: .a or .lib): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize <archive> <index>, MCP materialize_member) and analyze that object; an impor |
| 780 | extra-hostile | None | unsupported | None | this is a static archive (ar: .a or .lib): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize <archive> <index>, MCP materialize_member) and analyze that object; an impor |
| 781 | extra-hostile | None | unsupported | None | this is a static archive (ar: .a or .lib): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize <archive> <index>, MCP materialize_member) and analyze that object; an impor |
| 782 | extra-hostile | None | unsupported | None | this is a static archive (ar: .a or .lib): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize <archive> <index>, MCP materialize_member) and analyze that object; an impor |
| 783 | extra-hostile | None | unsupported | None | this is a static archive (ar: .a or .lib): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize <archive> <index>, MCP materialize_member) and analyze that object; an impor |
| 784 | extra-hostile | None | unsupported | None | this is a static archive (ar: .a or .lib): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize <archive> <index>, MCP materialize_member) and analyze that object; an impor |
| 785 | extra-hostile | None | unsupported | None | this is a static archive (ar: .a or .lib): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize <archive> <index>, MCP materialize_member) and analyze that object; an impor |

### Relocatable objects

Function counts: zword's swept candidates (complete/partial) against the STT_FUNC symbols the object's symbol table defines (distinct section and offset; independent_counts.py). Distribution kernel modules keep only a few symbols, so most of their functions are found from code.

| id | file | outcome | candidates | complete | partial | failed | STT_FUNC floor | wall s | CPU s |
| ---: | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 432 | nls_ucs2_utils.ko | unsupported | None | None | None | None | None | 0.13 | 0.02 |
| 433 | xt_tcpmss.ko | partial | 13 | 11 | 2 | 0 | 4 | 0.27 | 0.08 |
| 434 | xt_HL.ko | partial | 16 | 11 | 5 | 0 | 4 | 0.31 | 0.07 |
| 435 | amd_freq_sensitivity.ko | partial | 16 | 12 | 4 | 0 | 4 | 0.38 | 0.08 |
| 436 | pwm-lpss-pci.ko | partial | 20 | 17 | 3 | 0 | 4 | 0.29 | 0.07 |
| 437 | xt_limit.ko | partial | 23 | 17 | 6 | 0 | 4 | 0.28 | 0.07 |
| 438 | nf_nat_irc.ko | partial | 23 | 22 | 1 | 0 | 4 | 0.23 | 0.1 |
| 439 | nft_numgen.ko | partial | 28 | 20 | 8 | 0 | 4 | 0.4 | 0.08 |
| 440 | intel-lpss-acpi.ko | partial | 22 | 19 | 3 | 0 | 4 | 0.42 | 0.07 |
| 441 | dm-round-robin.ko | partial | 34 | 25 | 9 | 0 | 4 | 0.41 | 0.13 |
| 442 | tunnel4.ko | partial | 37 | 28 | 9 | 0 | 8 | 0.45 | 0.1 |
| 443 | ip_vs_wlc.ko | partial | 17 | 15 | 2 | 0 | 4 | 0.49 | 0.07 |
| 444 | nft_limit.ko | partial | 50 | 33 | 17 | 0 | 4 | 0.54 | 0.09 |
| 445 | nft_tunnel.ko | partial | 33 | 25 | 8 | 0 | 4 | 0.45 | 0.1 |
| 446 | libchacha.ko | partial | 37 | 16 | 21 | 0 | 26 | 0.55 | 0.11 |
| 447 | st_accel_i2c.ko | partial | 17 | 15 | 2 | 0 | 4 | 0.36 | 0.07 |
| 448 | sch_red.ko | partial | 73 | 58 | 15 | 0 | 4 | 0.59 | 0.12 |
| 449 | dell-wmi-ddv.ko | partial | 71 | 56 | 15 | 0 | 4 | 0.6 | 0.11 |
| 450 | xt_IDLETIMER.ko | partial | 61 | 49 | 12 | 0 | 4 | 0.48 | 0.1 |
| 451 | hyperv_fb.ko | partial | 108 | 87 | 21 | 0 | 4 | 0.66 | 0.12 |
| 452 | ip6_tables.ko | partial | 116 | 93 | 23 | 0 | 12 | 0.72 | 0.17 |
| 453 | rtw88_8812au.ko | partial | 8 | 8 | 0 | 0 | 4 | 0.33 | 0.07 |
| 454 | libcurve25519.ko | partial | 29 | 14 | 15 | 0 | 10 | 0.53 | 0.27 |
| 455 | ip_set_hash_ipportip.ko | partial | 107 | 62 | 45 | 0 | 4 | 0.67 | 0.23 |
| 456 | mt76-usb.ko | partial | 155 | 111 | 44 | 0 | 48 | 0.76 | 0.19 |
| 457 | rtw88_8723d.ko | partial | 65 | 52 | 13 | 0 | None | 0.57 | 0.13 |
| 458 | snd.ko | partial | 325 | 156 | 169 | 0 | 140 | 1.16 | 0.32 |
| 459 | mt7921-common.ko | partial | 386 | 230 | 156 | 0 | 104 | 1.23 | 0.34 |
| 460 | rtw89_8852b.ko | partial | 130 | 67 | 63 | 0 | 26 | 0.96 | 0.27 |
| 461 | kheaders.ko | partial | 8 | 8 | 0 | 0 | 4 | 0.4 | 0.1 |
| 494 | join-hfa-arm64 | partial | 2 | 1 | 1 | 0 | 2 | 0.34 | 0.09 |
| 495 | function-pointer-field-arm64.o | partial | 2 | 2 | 0 | 0 | 2 | 0.28 | 0.06 |
| 502 | harness-native-aarch64.o | partial | 1 | 1 | 0 | 0 | 1 | 0.27 | 0.06 |
| 503 | function-pointer-field-arm64 | partial | 2 | 2 | 0 | 0 | 2 | 0.29 | 0.06 |
| 505 | arm64-noreturn-etrel.o | partial | 5 | 5 | 0 | 0 | 2 | 0.38 | 0.07 |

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
