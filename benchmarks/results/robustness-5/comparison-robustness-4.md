| outcome | before | after |
| --- | ---: | ---: |
| complete | 1 | 1 |
| failed_explicit | 37 | 36 |
| partial | 616 | 619 |
| partial_budget | 5 | 2 |
| unsupported | 166 | 167 |
| total | 825 | 825 |

Files with a defect class outcome (crash, panic, oom, timeout, unbounded or bad output, silent failure, runner error) or a silent-problem check after: 0

### Outcome transitions

| before | after | files |
| --- | --- | ---: |
| complete | complete | 1 |
| failed_explicit | failed_explicit | 36 |
| failed_explicit | unsupported | 1 |
| partial | partial | 616 |
| partial_budget | partial | 3 |
| partial_budget | partial_budget | 2 |
| unsupported | unsupported | 166 |

### Files whose outcome changed

| id | stratum | before | after | candidates | explicit state after |
| ---: | --- | --- | --- | ---: | --- |
| 235 | win-pf-mozilla-firefox | partial_budget | partial | 257521 | runtime function table skipped: reading PE unwind record within metadata budget |
| 258 | win-pf-mullvad-vpn | partial_budget | partial | 497232 | runtime function table skipped: reading PE unwind record within metadata budget |
| 478 | linux-rust | partial_budget | partial | 106726 | ELF symbol table skipped: ELF section, symbol or string table exceeds the metadata read budget (8 MiB per table, 64 MiB and 65,536 reads per image), so no symbol names or symbol addresses were read: Invalid ELF string se |
| 824 | apple-ipsw | failed_explicit | unsupported | None | this is a ZIP archive (JAR, APK, IPA, IPSW or plain ZIP): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize, MCP materialize_member) and analyze that member. Java classe |

### Relocatable objects

Function counts: zword's swept candidates (complete/partial) against the STT_FUNC symbols the object's symbol table defines (distinct section and offset; independent_counts.py). Distribution kernel modules keep only a few symbols, so most of their functions are found from code.

| id | file | outcome | candidates | complete | partial | failed | STT_FUNC floor | wall s | CPU s |
| ---: | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 432 | nls_ucs2_utils.ko | unsupported | None | None | None | None | None | 0.08 | 0.02 |
| 433 | xt_tcpmss.ko | partial | 13 | 11 | 2 | 0 | None | 0.28 | 0.07 |
| 434 | xt_HL.ko | partial | 16 | 11 | 5 | 0 | None | 0.29 | 0.07 |
| 435 | amd_freq_sensitivity.ko | partial | 16 | 12 | 4 | 0 | None | 0.25 | 0.07 |
| 436 | pwm-lpss-pci.ko | partial | 20 | 17 | 3 | 0 | None | 0.23 | 0.06 |
| 437 | xt_limit.ko | partial | 23 | 17 | 6 | 0 | None | 0.22 | 0.07 |
| 438 | nf_nat_irc.ko | partial | 23 | 22 | 1 | 0 | None | 0.14 | 0.07 |
| 439 | nft_numgen.ko | partial | 28 | 20 | 8 | 0 | None | 0.33 | 0.08 |
| 440 | intel-lpss-acpi.ko | partial | 22 | 19 | 3 | 0 | None | 0.29 | 0.06 |
| 441 | dm-round-robin.ko | partial | 34 | 25 | 9 | 0 | None | 0.24 | 0.07 |
| 442 | tunnel4.ko | partial | 37 | 28 | 9 | 0 | None | 0.33 | 0.07 |
| 443 | ip_vs_wlc.ko | partial | 17 | 15 | 2 | 0 | None | 0.44 | 0.09 |
| 444 | nft_limit.ko | partial | 50 | 33 | 17 | 0 | None | 0.47 | 0.08 |
| 445 | nft_tunnel.ko | partial | 33 | 25 | 8 | 0 | None | 0.36 | 0.09 |
| 446 | libchacha.ko | partial | 37 | 16 | 21 | 0 | None | 0.51 | 0.1 |
| 447 | st_accel_i2c.ko | partial | 17 | 15 | 2 | 0 | None | 0.27 | 0.07 |
| 448 | sch_red.ko | partial | 73 | 58 | 15 | 0 | None | 0.32 | 0.1 |
| 449 | dell-wmi-ddv.ko | partial | 71 | 56 | 15 | 0 | None | 0.44 | 0.1 |
| 450 | xt_IDLETIMER.ko | partial | 61 | 49 | 12 | 0 | None | 0.35 | 0.09 |
| 451 | hyperv_fb.ko | partial | 108 | 87 | 21 | 0 | None | 0.47 | 0.11 |
| 452 | ip6_tables.ko | partial | 116 | 93 | 23 | 0 | None | 0.39 | 0.17 |
| 453 | rtw88_8812au.ko | partial | 8 | 8 | 0 | 0 | None | 0.4 | 0.07 |
| 454 | libcurve25519.ko | partial | 29 | 14 | 15 | 0 | None | 0.47 | 0.25 |
| 455 | ip_set_hash_ipportip.ko | partial | 107 | 62 | 45 | 0 | None | 0.6 | 0.21 |
| 456 | mt76-usb.ko | partial | 155 | 111 | 44 | 0 | None | 0.46 | 0.15 |
| 457 | rtw88_8723d.ko | partial | 65 | 52 | 13 | 0 | None | 0.38 | 0.12 |
| 458 | snd.ko | partial | 325 | 156 | 169 | 0 | None | 0.65 | 0.31 |
| 459 | mt7921-common.ko | partial | 386 | 230 | 156 | 0 | None | 0.67 | 0.31 |
| 460 | rtw89_8852b.ko | partial | 130 | 67 | 63 | 0 | None | 0.58 | 0.29 |
| 461 | kheaders.ko | partial | 8 | 8 | 0 | 0 | None | 0.37 | 0.1 |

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
| 800 | apple-firmware-view | failed_explicit | select: the image architecture is unknown; pass --arch aarch64 or --arch arm |
| 804 | apple-firmware-view | failed_explicit | select: the image architecture is unknown; pass --arch aarch64 or --arch arm |
| 805 | apple-firmware-view | failed_explicit | select: the image architecture is unknown; pass --arch aarch64 or --arch arm |
| 809 | apple-firmware-view | failed_explicit | select: the image architecture is unknown; pass --arch aarch64 or --arch arm |
| 810 | apple-firmware-view | failed_explicit | select: the image architecture is unknown; pass --arch aarch64 or --arch arm |
| 812 | apple-firmware-view | failed_explicit | select: the image architecture is unknown; pass --arch aarch64 or --arch arm |
| 813 | apple-firmware-view | failed_explicit | select: the image architecture is unknown; pass --arch aarch64 or --arch arm |
| 824 | apple-ipsw | unsupported | this is a ZIP archive (JAR, APK, IPA, IPSW or plain ZIP): inspect it to list its members (CLI inspect, MCP inspect_artifact), materialize one (CLI materialize, MCP materialize_member) and analyze that member. Java classes of a JAR or JMOD are analyzed in place by the JVM tools: CLI jvm-sweep-prepare, MCP prepare_jvm_sweep |
