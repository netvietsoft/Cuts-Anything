Files: 120; outcome {'no_defect': 117, 'panic': 3}; strata 60
Largest server peak RSS: 537 MiB; largest file wall: 7.7 s

| tool | calls | ok | unsupported | failed_explicit | preparing | skipped_file_limit | file_limit | timeout | crash | panic | oom | unbounded_output | bad_output | failed_silent | median s | max s | max bytes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| import_artifact | 120 | 120 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.026 | 0.32 | 216 |
| find_function | 120 | 104 | 13 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.002 | 0.63 | 3353 |
| list_functions | 120 | 104 | 13 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 | 0.02 | 10497 |
| search_bytes | 120 | 105 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.001 | 0.08 | 1926 |
| search_instructions | 120 | 72 | 48 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.003 | 0.53 | 2901 |
| search_constants | 120 | 105 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.001 | 0.02 | 3133 |
| list_classes | 120 | 68 | 46 | 3 | 0 | 0 | 0 | 0 | 0 | 3 | 0 | 0 | 0 | 0 | 0.024 | 0.12 | 9926 |
| annotations | 120 | 120 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 | 0.01 | 806 |
| define_types | 120 | 82 | 35 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.020 | 0.12 | 800 |
| load_debug_info | 120 | 31 | 85 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 | 0.03 | 3371 |
| apply_signatures | 120 | 70 | 47 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.902 | 2.27 | 28591 |
| signature_matches | 120 | 120 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 | 0.00 | 18849 |
| diff_binaries | 118 | 69 | 46 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.033 | 2.81 | 5303 |
| value_origin | 83 | 83 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.033 | 0.25 | 2336 |
| value_uses | 83 | 83 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 | 0.01 | 2535 |
| caller_args | 83 | 80 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 3 | 0 | 0 | 0 | 0 | 0.020 | 0.34 | 6592 |
| emulate_function | 83 | 64 | 19 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.001 | 0.07 | 3644 |
| annotate | 83 | 83 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.022 | 0.08 | 633 |
| apply_type | 83 | 73 | 10 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.021 | 0.08 | 804 |
| patch | 166 | 124 | 42 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.021 | 0.11 | 1021 |
| patch_preview | 83 | 83 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.003 | 0.26 | 14086 |
| read_class | 26 | 26 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 | 0.00 | 11748 |
| <server> | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 3 | 0 | 0 | 0 | 0 | 0.000 | 0.00 | 0 |

Defects:
- id 2552 (b10-avr, avr): list_classes panic: {"message":"task 36 panicked with message \"called `Result::unwrap()` on an `Err` value: TryFromSliceError(())\"","status":"failed"}
- id 2739 (b10-hostile, avr): list_classes panic: {"message":"task 36 panicked with message \"called `Result::unwrap()` on an `Err` value: TryFromSliceError(())\"","status":"failed"}
- id 2532 (b10-avr, avr): list_classes panic: {"message":"task 36 panicked with message \"called `Result::unwrap()` on an `Err` value: TryFromSliceError(())\"","status":"failed"}
- id 2552 (b10-avr, avr): caller_args panic: {"message":"task 30 panicked with message \"called `Result::unwrap()` on an `Err` value: TryFromSliceError(())\"","status":"failed"}
- id 2739 (b10-hostile, avr): caller_args panic: {"message":"task 30 panicked with message \"called `Result::unwrap()` on an `Err` value: TryFromSliceError(())\"","status":"failed"}
- id 2532 (b10-avr, avr): caller_args panic: {"message":"task 30 panicked with message \"called `Result::unwrap()` on an `Err` value: TryFromSliceError(())\"","status":"failed"}
- id 2552 (b10-avr, avr): <server> panic: panicked at src/quick_refs.rs:2281:79: called `Result::unwrap()` on an `Err` value: TryFromSliceError(()) note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace  thread 'tokio-rt-worker' (2340285) panicked at src/quick_refs.rs:2281:79: called `Result::unwrap()` on an `Err` val
- id 2739 (b10-hostile, avr): <server> panic: panicked at src/quick_refs.rs:2281:79: called `Result::unwrap()` on an `Err` value: TryFromSliceError(()) note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace  thread 'tokio-rt-worker' (2340350) panicked at src/quick_refs.rs:2281:79: called `Result::unwrap()` on an `Err` val
- id 2532 (b10-avr, avr): <server> panic: panicked at src/quick_refs.rs:2281:79: called `Result::unwrap()` on an `Err` value: TryFromSliceError(()) note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace  thread 'tokio-rt-worker' (2340632) panicked at src/quick_refs.rs:2281:79: called `Result::unwrap()` on an `Err` val

Explicit refusals (unsupported / failed_explicit), distinct messages per tool:
- find_function unsupported x3: {"message": "Native analysis needs an ELF, PE, or Mach-O image or a view of one: this is a static archive (ar: .a or .lib): inspect it to list its mem
- find_function unsupported x2: {"message": "Native analysis needs an ELF, PE, or Mach-O image or a view of one. This artifact is img4. It is an IMG4/IM4P container. For a kernelcach
- find_function unsupported x2: {"message": "Native analysis needs an ELF, PE, or Mach-O image or a view of one: unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssemb
- find_function unsupported x2: {"message": "Native analysis needs an ELF, PE, or Mach-O image or a view of one: this is a ZIP archive (JAR, APK, IPA, IPSW or plain ZIP): inspect it 
- list_functions unsupported x3: {"message": "Native analysis needs an ELF, PE, or Mach-O image or a view of one: this is a static archive (ar: .a or .lib): inspect it to list its mem
- list_functions unsupported x2: {"message": "Native analysis needs an ELF, PE, or Mach-O image or a view of one. This artifact is img4. It is an IMG4/IM4P container. For a kernelcach
- list_functions unsupported x2: {"message": "Native analysis needs an ELF, PE, or Mach-O image or a view of one: unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssemb
- list_functions unsupported x2: {"message": "Native analysis needs an ELF, PE, or Mach-O image or a view of one: this is a ZIP archive (JAR, APK, IPA, IPSW or plain ZIP): inspect it 
- search_bytes unsupported x15: {"message": "The input is not an ELF, PE or thin Mach-O image, so it has no sections or addresses. search_bytes with scope file searches its bytes."}
- search_instructions unsupported x15: {"message": "The input is not an ELF, PE or thin Mach-O image, so it has no sections or addresses. search_bytes with scope file searches its bytes."}
- search_instructions unsupported x9: {"message": "The executable sections have no addresses (a relocatable object), so a linear decode cannot place instructions. Sweep the binary and use 
- search_instructions unsupported x4: {"message": "Instruction patterns are supported for x86-64, i386 and AArch64; this image is avr. search_bytes finds instruction encodings as bytes."}
- search_instructions unsupported x2: {"message": "Instruction patterns are supported for x86-64, i386 and AArch64; this image is cpu_0x18. search_bytes finds instruction encodings as byte
- search_constants unsupported x15: {"message": "The input is not an ELF, PE or thin Mach-O image, so it has no sections or addresses. search_bytes with scope file searches its bytes."}
- list_classes unsupported x10: {"message": "C++ RTTI is read from 64-bit PE x86-64, ELF and Mach-O (x86-64, AArch64) images; this is pe i386"}
- list_classes unsupported x3: {"message": "Native analysis needs an ELF, PE, or Mach-O image or a view of one: this is a static archive (ar: .a or .lib): inspect it to list its mem
- list_classes unsupported x2: {"message": "Native analysis needs an ELF, PE, or Mach-O image or a view of one. This artifact is img4. It is an IMG4/IM4P container. For a kernelcach
- list_classes unsupported x2: {"message": "Native analysis needs an ELF, PE, or Mach-O image or a view of one: unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssemb
- define_types unsupported x22: {"message": "Types are laid out for ELF, PE and Mach-O images of x86-64, AArch64, x86 and 32-bit ARM; this image is not one of them."}
- define_types unsupported x3: {"message": "Native analysis needs an ELF, PE, or Mach-O image or a view of one: this is a static archive (ar: .a or .lib): inspect it to list its mem
- define_types unsupported x2: {"message": "Native analysis needs an ELF, PE, or Mach-O image or a view of one. This artifact is img4. It is an IMG4/IM4P container. For a kernelcach
- define_types unsupported x2: {"message": "Native analysis needs an ELF, PE, or Mach-O image or a view of one: unrecognized input format: it has no ELF, PE, Mach-O, COFF, WebAssemb
- load_debug_info unsupported x50: {"message": "the file is neither a PDB (MSF 7.0) nor an ELF with DWARF; Mach-O dSYM bundles and other formats are not read"}
- load_debug_info unsupported x22: {"message": "Types are laid out for ELF, PE and Mach-O images of x86-64, AArch64, x86 and 32-bit ARM; this image is not one of them."}
- load_debug_info unsupported x3: {"message": "Native analysis needs an ELF, PE, or Mach-O image or a view of one: this is a static archive (ar: .a or .lib): inspect it to list its mem
- load_debug_info unsupported x2: {"message": "Native analysis needs an ELF, PE, or Mach-O image or a view of one. This artifact is img4. It is an IMG4/IM4P container. For a kernelcach
- apply_signatures unsupported x11: {"message": "signatures cover x86_64 and aarch64 code; this image is i386", "reason": "architecture"}
- apply_signatures unsupported x3: {"message": "Native analysis needs an ELF, PE, or Mach-O image or a view of one: this is a static archive (ar: .a or .lib): inspect it to list its mem
- apply_signatures unsupported x3: {"message": "signatures cover x86_64 and aarch64 code; this image is avr", "reason": "architecture"}
- apply_signatures unsupported x2: {"message": "Native analysis needs an ELF, PE, or Mach-O image or a view of one. This artifact is img4. It is an IMG4/IM4P container. For a kernelcach
- diff_binaries unsupported x5: {"message": "the two builds differ in format or architecture: old is pe i386, new is pe x86_64"}
- diff_binaries unsupported x4: {"message": "Native analysis needs an ELF, PE, or Mach-O image or a view of one: this is a static archive (ar: .a or .lib): inspect it to list its mem
- diff_binaries unsupported x3: {"message": "the diff decodes x86-64, i386 and AArch64 code; these builds are elf avr"}
- diff_binaries unsupported x2: {"message": "Native analysis needs an ELF, PE, or Mach-O image or a view of one. This artifact is img4. It is an IMG4/IM4P container. For a kernelcach
- emulate_function unsupported x9: {"message": "The emulator runs x86-64 (ELF, PE, Mach-O) and AArch64 (ELF, Mach-O, PE) code; this image is pe i386. Its other lifted architectures have
- emulate_function unsupported x3: {"message": "The emulator runs x86-64 (ELF, PE, Mach-O) and AArch64 (ELF, Mach-O, PE) code; this image is elf avr. Its other lifted architectures have
- emulate_function unsupported x1: {"message": "The emulator runs x86-64 (ELF, PE, Mach-O) and AArch64 (ELF, Mach-O, PE) code; this image is elf xtensa_call0. Its other lifted architect
- emulate_function unsupported x1: {"message": "The emulator runs x86-64 (ELF, PE, Mach-O) and AArch64 (ELF, Mach-O, PE) code; this image is elf riscv32. Its other lifted architectures 
- apply_type unsupported x10: {"message": "Types are laid out for ELF, PE and Mach-O images of x86-64, AArch64, x86 and 32-bit ARM; this image is not one of them."}
- patch unsupported x18: {"message": "patching assembles x86-64 and AArch64 only; this pe file's machine 0x014c is neither (bytes and fill operations need an architecture too)
- patch unsupported x6: {"message": "patching assembles x86-64 and AArch64 only; this elf file's e_machine 83 is neither (bytes and fill operations need an architecture too)"
- patch unsupported x6: {"message": "patching assembles x86-64 and AArch64 only; this elf file's e_machine 8 is neither (bytes and fill operations need an architecture too)"}
- patch unsupported x4: {"message": "not a thin ELF, PE or Mach-O file: patching works on executables and libraries imported as files, not on containers, archives, caches or 
