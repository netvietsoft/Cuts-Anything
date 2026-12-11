| outcome | before | after |
| --- | ---: | ---: |
| complete | 1 | 1 |
| failed_explicit | 21 | 30 |
| partial | 522 | 595 |
| partial_budget | 6 | 5 |
| silent_problem | 0 | 1 |
| unsupported | 82 | 154 |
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
| partial | partial | 522 |
| partial_budget | partial | 1 |
| partial_budget | partial_budget | 5 |
| unsupported | unsupported | 82 |

### Files whose outcome changed

| id | stratum | before | after | candidates | explicit state after |
| ---: | --- | --- | --- | ---: | --- |
| 478 | linux-rust | partial_budget | partial | 106726 | ELF symbol table skipped: ELF section, symbol or string table exceeds the metadata read budget (8 MiB per table, 64 MiB and 65,536 reads per image), so no symbol names or symbol addresses were read: Invalid ELF string se |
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
