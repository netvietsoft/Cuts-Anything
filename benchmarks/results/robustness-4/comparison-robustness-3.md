| outcome | before | after |
| --- | ---: | ---: |
| complete | 1 | 1 |
| failed_explicit | 29 | 37 |
| partial | 594 | 616 |
| partial_budget | 5 | 5 |
| silent_problem | 1 | 0 |
| unsupported | 156 | 166 |
| total | 786 | 825 |

Files with a defect class outcome (crash, panic, oom, timeout, unbounded or bad output, silent failure, runner error) or a silent-problem check after: 0

### Outcome transitions

| before | after | files |
| --- | --- | ---: |
| None | failed_explicit | 8 |
| None | partial | 22 |
| None | unsupported | 9 |
| complete | complete | 1 |
| failed_explicit | failed_explicit | 29 |
| partial | partial | 593 |
| partial | partial_budget | 1 |
| partial_budget | partial | 1 |
| partial_budget | partial_budget | 4 |
| silent_problem | unsupported | 1 |
| unsupported | unsupported | 156 |

### Files whose outcome changed

| id | stratum | before | after | candidates | explicit state after |
| ---: | --- | --- | --- | ---: | --- |
| 413 | linux-shared-object | partial_budget | partial | 127038 | ELF lifecycle arrays skipped: invalid, unsupported or excessive ELF lifecycle relocation table |
| 478 | linux-rust | partial | partial_budget | 106726 | ELF symbol table skipped: ELF section, symbol or string table exceeds the metadata read budget (8 MiB per table, 64 MiB and 65,536 reads per image), so no symbol names or symbol addresses were read: Invalid ELF string se |
| 743 | extra-cross-object | silent_problem | unsupported | None | relocatable ELF object (ET_REL) for PowerPC (ELF64, little-endian): zword lays out and relocates little-endian ELF64 x86-64 and AArch64 objects only, so this object's sections have no addresses and its code is not analyz |
| 786 | apple-dyld-image | None | partial | 869 | control flow has unresolved successors |
| 787 | apple-dyld-image | None | partial | 8642 | control flow has unresolved successors |
| 788 | apple-dyld-image | None | partial | 308 | control flow has unresolved successors |
| 789 | apple-dyld-image | None | partial | 121 | direct branch target is outside Mach-O discovery code ranges |
| 790 | apple-dyld-image | None | partial | 12 | direct branch target is outside Mach-O discovery code ranges |
| 791 | apple-dyld-image | None | partial | 165 | control flow has unresolved successors |
| 792 | apple-dyld-image | None | partial | 1489 | direct branch target is outside Mach-O discovery code ranges |
| 793 | apple-dyld-image | None | partial | 222 | control flow has unresolved successors |
| 794 | apple-dyld-image | None | partial | 140 | control flow has unresolved successors |
| 795 | apple-dyld-image | None | partial | 286 | control flow has unresolved successors |
| 796 | apple-dyld-image | None | partial | 99 | direct branch target is outside Mach-O discovery code ranges |
| 797 | apple-dyld-image | None | partial | 88 | control flow has unresolved successors |
| 798 | apple-dyld-image | None | partial | 17 | control flow has unresolved successors |
| 799 | apple-firmware-view | None | partial | 11200 | raw firmware view: load base 0xfffffc01fc08c000 is inferred (confidence low), not declared by the image |
| 800 | apple-firmware-view | None | failed_explicit | None | select: the image architecture is unknown; pass --arch aarch64 or --arch arm |
| 801 | apple-firmware-view | None | partial | 11200 | raw firmware view: load base 0xfffffc01fc08c000 is inferred (confidence low), not declared by the image |
| 802 | apple-firmware-view | None | partial | 11200 | raw firmware view: load base 0xfffffc01fc08c000 is inferred (confidence low), not declared by the image |
| 803 | apple-firmware-view | None | partial | 11200 | raw firmware view: load base 0xfffffc01fc08c000 is inferred (confidence low), not declared by the image |
| 804 | apple-firmware-view | None | failed_explicit | None | select: the image architecture is unknown; pass --arch aarch64 or --arch arm |
| 805 | apple-firmware-view | None | failed_explicit | None | select: the image architecture is unknown; pass --arch aarch64 or --arch arm |
| 806 | apple-firmware-view | None | partial | 204 | raw firmware view: load base 0x3ffb6f000 is inferred (confidence low), not declared by the image |
| 807 | apple-firmware-view | None | partial | 204 | raw firmware view: load base 0x66c000 is inferred (confidence high), not declared by the image |
| 808 | apple-firmware-view | None | partial | 204 | raw firmware view: load base 0xfdc000 is inferred (confidence high), not declared by the image |
| 809 | apple-firmware-view | None | failed_explicit | None | select: the image architecture is unknown; pass --arch aarch64 or --arch arm |
| 810 | apple-firmware-view | None | failed_explicit | None | select: the image architecture is unknown; pass --arch aarch64 or --arch arm |
| 811 | apple-firmware-view | None | partial | 946 | raw firmware view: load base 0xcd65ba000 is inferred (confidence low), not declared by the image |
| 812 | apple-firmware-view | None | failed_explicit | None | select: the image architecture is unknown; pass --arch aarch64 or --arch arm |
| 813 | apple-firmware-view | None | failed_explicit | None | select: the image architecture is unknown; pass --arch aarch64 or --arch arm |
| 814 | apple-firmware-view | None | partial | 121 | raw firmware view: load base 0x7ff9d0000 is inferred (confidence low), not declared by the image |
| 815 | apple-im4p-wrapped | None | unsupported | None | this is an IMG4/IM4P container: extract its payload with CLI materialize-img4-payload or decode-img4-payload (MCP materialize_img4_payload, decode_img4_payload) and analyze the payload |
| 816 | apple-im4p-wrapped | None | unsupported | None | this is an IMG4/IM4P container: extract its payload with CLI materialize-img4-payload or decode-img4-payload (MCP materialize_img4_payload, decode_img4_payload) and analyze the payload |
| 817 | apple-im4p-wrapped | None | unsupported | None | this is an IMG4/IM4P container: extract its payload with CLI materialize-img4-payload or decode-img4-payload (MCP materialize_img4_payload, decode_img4_payload) and analyze the payload |
| 818 | apple-im4p-wrapped | None | unsupported | None | this is an IMG4/IM4P container: extract its payload with CLI materialize-img4-payload or decode-img4-payload (MCP materialize_img4_payload, decode_img4_payload) and analyze the payload |
| 819 | apple-im4p-wrapped | None | unsupported | None | this is an IMG4/IM4P container: extract its payload with CLI materialize-img4-payload or decode-img4-payload (MCP materialize_img4_payload, decode_img4_payload) and analyze the payload |
| 820 | apple-im4p-wrapped | None | unsupported | None | this is an IMG4/IM4P container: extract its payload with CLI materialize-img4-payload or decode-img4-payload (MCP materialize_img4_payload, decode_img4_payload) and analyze the payload |
| 821 | apple-im4p-wrapped | None | unsupported | None | this is an IMG4/IM4P container: extract its payload with CLI materialize-img4-payload or decode-img4-payload (MCP materialize_img4_payload, decode_img4_payload) and analyze the payload |
| 822 | apple-im4p-wrapped | None | unsupported | None | this is an IMG4/IM4P container: extract its payload with CLI materialize-img4-payload or decode-img4-payload (MCP materialize_img4_payload, decode_img4_payload) and analyze the payload |
| 823 | apple-im4p-wrapped | None | unsupported | None | this is an IMG4/IM4P container: extract its payload with CLI materialize-img4-payload or decode-img4-payload (MCP materialize_img4_payload, decode_img4_payload) and analyze the payload |
| 824 | apple-ipsw | None | failed_explicit | None | import: Cannot allocate memory (os error 12) |

### Relocatable objects

Function counts: zword's swept candidates (complete/partial) against the STT_FUNC symbols the object's symbol table defines (distinct section and offset; independent_counts.py). Distribution kernel modules keep only a few symbols, so most of their functions are found from code.

| id | file | outcome | candidates | complete | partial | failed | STT_FUNC floor | wall s | CPU s |
| ---: | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 432 | nls_ucs2_utils.ko | unsupported | None | None | None | None | None | 0.16 | 0.03 |
| 433 | xt_tcpmss.ko | partial | 13 | 11 | 2 | 0 | 4 | 0.42 | 0.11 |
| 434 | xt_HL.ko | partial | 16 | 11 | 5 | 0 | 4 | 0.43 | 0.1 |
| 435 | amd_freq_sensitivity.ko | partial | 16 | 12 | 4 | 0 | 4 | 0.39 | 0.12 |
| 436 | pwm-lpss-pci.ko | partial | 20 | 17 | 3 | 0 | 4 | 0.41 | 0.11 |
| 437 | xt_limit.ko | partial | 23 | 17 | 6 | 0 | 4 | 0.42 | 0.11 |
| 438 | nf_nat_irc.ko | partial | 23 | 22 | 1 | 0 | 4 | 0.34 | 0.11 |
| 439 | nft_numgen.ko | partial | 28 | 20 | 8 | 0 | 4 | 0.43 | 0.11 |
| 440 | intel-lpss-acpi.ko | partial | 22 | 19 | 3 | 0 | 4 | 0.42 | 0.1 |
| 441 | dm-round-robin.ko | partial | 34 | 25 | 9 | 0 | 4 | 0.49 | 0.11 |
| 442 | tunnel4.ko | partial | 37 | 28 | 9 | 0 | 8 | 0.53 | 0.11 |
| 443 | ip_vs_wlc.ko | partial | 17 | 15 | 2 | 0 | 4 | 0.43 | 0.11 |
| 444 | nft_limit.ko | partial | 50 | 33 | 17 | 0 | 4 | 0.58 | 0.13 |
| 445 | nft_tunnel.ko | partial | 33 | 25 | 8 | 0 | 4 | 0.51 | 0.16 |
| 446 | libchacha.ko | partial | 37 | 16 | 21 | 0 | 26 | 0.55 | 0.16 |
| 447 | st_accel_i2c.ko | partial | 17 | 15 | 2 | 0 | 4 | 0.34 | 0.1 |
| 448 | sch_red.ko | partial | 73 | 58 | 15 | 0 | 4 | 0.67 | 0.15 |
| 449 | dell-wmi-ddv.ko | partial | 71 | 56 | 15 | 0 | 4 | 0.68 | 0.18 |
| 450 | xt_IDLETIMER.ko | partial | 61 | 49 | 12 | 0 | 4 | 0.51 | 0.14 |
| 451 | hyperv_fb.ko | partial | 108 | 87 | 21 | 0 | 4 | 0.76 | 0.17 |
| 452 | ip6_tables.ko | partial | 116 | 93 | 23 | 0 | 12 | 0.85 | 0.26 |
| 453 | rtw88_8812au.ko | partial | 8 | 8 | 0 | 0 | 4 | 0.44 | 0.12 |
| 454 | libcurve25519.ko | partial | 29 | 14 | 15 | 0 | 10 | 0.73 | 0.43 |
| 455 | ip_set_hash_ipportip.ko | partial | 107 | 62 | 45 | 0 | 4 | 0.8 | 0.34 |
| 456 | mt76-usb.ko | partial | 155 | 111 | 44 | 0 | 48 | 0.73 | 0.25 |
| 457 | rtw88_8723d.ko | partial | 65 | 52 | 13 | 0 | None | 0.59 | 0.18 |
| 458 | snd.ko | partial | 325 | 156 | 169 | 0 | 140 | 1.41 | 0.49 |
| 459 | mt7921-common.ko | partial | 386 | 230 | 156 | 0 | 104 | 1.58 | 0.47 |
| 460 | rtw89_8852b.ko | partial | 130 | 67 | 63 | 0 | 26 | 0.99 | 0.51 |
| 461 | kheaders.ko | partial | 8 | 8 | 0 | 0 | 4 | 0.47 | 0.14 |

### Every input that was failed_explicit before

| id | stratum | after | explicit state after |
| ---: | --- | --- | --- |
| 569 | hostile-synthetic | failed_explicit | failed to fill whole buffer |
| 570 | hostile-synthetic | failed_explicit | ELF header is truncated |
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
| 606 | hostile-synthetic | failed_explicit | this is a ZIP archive (JAR, APK, IPA, IPSW or plain ZIP): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize, MCP materialize_member) and analyze that member. Java classes of a JAR or JMOD are analyzed in place by the JVM tools: CLI jvm-sweep-prepare, MCP prepare_jvm_sweep |
| 755 | extra-hostile | failed_explicit | laying out the relocatable object: section header 0 lies past the end of the object |
| 756 | extra-hostile | failed_explicit | laying out the relocatable object: section header 0 lies past the end of the object |
| 757 | extra-hostile | failed_explicit | laying out the relocatable object: relocatable object declares 65535 sections |
| 758 | extra-hostile | failed_explicit | laying out the relocatable object: section 27 extends past the object |
| 764 | extra-hostile | failed_explicit | laying out the relocatable object: section 32 extends past the object |
| 767 | extra-hostile | failed_explicit | laying out the relocatable object: section 1 extends past the object |
| 772 | extra-hostile | failed_explicit | laying out the relocatable object: relocations of section .text lie past the end |
| 773 | extra-hostile | failed_explicit | laying out the relocatable object: relocations of section .text lie past the end |
