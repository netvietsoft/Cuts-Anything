# rtti_check: independent RTTI class and vtable counter

`rtti_check.py` is a stand-alone Python 3 script that uses only the standard
library. It counts C++ classes and vtables from RTTI so that zword's Rust
class recovery can be compared against a second implementation. It was
written from the MSVC RTTI layout, the Itanium C++ ABI (RTTI layout and
vtable layout), and the ELF64, PE32+ and Mach-O formats. It shares no code
with zword.

    python3 rtti_check.py FILE [--list] [--json OUT.json]

The script exits with 0 for `ok` and `partial` results (with `partial`, any
malformed structures are listed as warnings and skipped). It exits with 1
for `unsupported` and `failed`. A fuzz run fed it 230 truncated or
byte-corrupted copies of the test binaries without a single traceback.

## What it reads

| Input | How typeinfo / type descriptors are found | Pointer values |
|---|---|---|
| PE32+ MSVC | It scans initialized, non-executable sections other than .rsrc, .reloc, .pdata and .debug* at 4-byte steps for COLs: signature 1, pSelf equal to the COL's own RVA, and the TD and CHD RVAs inside SizeOfImage. The TD name must start with `.?A`, and the CHD signature must be 0. | Raw absolute VAs. A vftable is an 8-byte word equal to the COL's VA. Its slots are the words that follow, as long as they are VAs inside executable sections and are not another COL pointer. |
| PE32+ MinGW | It looks for the version-2 runtime pseudo-relocation list: header `0,0,1`, then `{sym, target, flags}` entries. `sym` must be an IAT slot in the import directory named `_ZTVN10__cxxabiv1{17__class,20__si_class,21__vmi_class}_type_infoE`, and the flags size must be 64. Each entry's `target` is a typeinfo. When the COFF symbol table defines those vtables, it also matches values against symbol+16. COFF `_ZTI*` symbols give a third count. | Raw absolute VAs. DIR64 base relocations mark which words are pointers. |
| ELF64 x86-64/AArch64 | Dynamic RELA relocations of type ABS64 (1 / 257) against the three cxxabiv1 vtable symbols with addend 16. Where those symbols are defined in .symtab or .dynsym (static links, or libstdc++ itself), any data word equal to symbol+16 also counts. `_ZTI*` OBJECT symbols come from .symtab, or from .dynsym when there is no .symtab. The script reports each count and their union. | Section bytes, overridden by RELATIVE (8 / 1027) addends, by SHT_RELR entries, and by ABS64 against defined symbols (S+A). ABS64 against undefined symbols is kept as a named bind. GLOB_DAT and JUMP_SLOT relocations are ignored. |
| Mach-O 64 thin | Binds whose symbol is one of the three vtables (leading `_` stripped) with a total addend of 16, where the total is the import addend plus the bind addend. Binds come from LC_DYLD_CHAINED_FIXUPS (pointer formats 1, 2, 6, 9, 12; imports 1, 2, 3; zlib symbols) and from LC_DYLD_INFO(_ONLY) bind, weak-bind and lazy-bind opcodes. Typeinfo symbols are N_SECT `__ZTI*` entries in LC_SYMTAB. | Chained rebases are decoded. Opcode rebases mark raw pointers. A bind to a symbol the image exports itself, through the self ordinal, flat namespace, weak lookup or a weak bind, resolves to that local definition. This case is coalesced weak vtables and typeinfo, and on x86-64 chained fixups those vtables would otherwise be missed. On arm64, bit 63 of the type-name pointer (Apple's non-unique-RTTI flag) is masked off. |

**Itanium details:**
- Bases: a `__si_class_type_info` has one base pointer at +16. A `__vmi_class_type_info` has `u32 flags`, `u32 count` at +16, followed by `{base, offset_flags}` pairs. The offset is `offset_flags >> 8`, signed; bit 0 means virtual and bit 1 means public. A base can be an import (`import:NAME+addend`).
- Vtables: a candidate is a fixed-up word equal to a found typeinfo address that does not lie inside a typeinfo object. The word before it must not be a pointer location, and it must hold a signed offset-to-top that is ≤ 0, a multiple of 8, and greater than -1 MiB. The address point is the next word.
- `slots` (the specified rule): consecutive words that are fixed-up code addresses in an executable section (after fixups, and the word must be a fixup location when the image has fixup info), or binds to `__cxa_pure_virtual` / `__cxa_deleted_virtual`. Counting stops at the first other word.
- `slots_extended` also counts binds to imported functions (ELF STT_FUNC, or Mach-O non-`_ZT` names). It also counts interior null words: GCC writes 0 for the D1/D0 destructor slots of an abstract class, so the strict rule gives gcc-O0 `Shape` 0 slots, where the extended rule gives 4. Trailing nulls are not counted.
- Classes are typeinfos of kind class, si or vmi. Other cxxabiv1 kinds, such as fundamental or pointer typeinfo found through `_ZTI` symbols, are left out of the class count.

**MSVC details:**
- Classes are the distinct type descriptors reached from valid COLs.
- `num_bases` is the CHD's numBaseClasses minus 1, so it counts all transitive bases and a repeated virtual base appears more than once.
- `direct_bases` is computed by walking the base class array with numContainedBases. In the summary, `base links: direct=… all(CHD)=…` gives the totals of each.
- Kind is `virtual` when CHD attribute bit 1 is set, otherwise `multiple` when bit 0 is set, otherwise `single`.
- `type_descriptors_incl_base_arrays` also counts TDs that only appear as bases, for example when /O2 dropped the class's own vftable.

## Results (2026-11-25)

The checker ran under WSL Ubuntu 24.04 with Python 3.12 (`taskset -c 6,7`). The shell32, msvcp140 and mfc140u rows were also run under Windows Python 3.14.

### Test inputs (`C:\zb10-cpp\bin`)

| Input | Classes | Kinds | Base links | Vtables | Slots (strict / ext.) | Cross-check |
|---|---|---|---|---|---|---|
| hier-gcc-O0 | 14 | class 5, si 5, vmi 4 | 11 | 23 | 46 / 50 | readelf: 14 typeinfo ABS64+0x10 relocations; nm: 14 `_ZTI` symbols, all at the same addresses with matching names; all 23 address points fall inside the 16 `_ZTV`/`_ZTC` symbol ranges (`nm -S`), and each range holds at least one |
| hier-gcc-O2 | 14 | 5/5/4 | 11 | 19 | 43 / 43 | readelf 14; nm 14/14; 19 of 19 vtables inside 12 of 12 groups |
| hier-clang-O0 | 14 | 5/5/4 | 11 | 23 | 50 / 50 | readelf 14; nm 14/14; 23 of 23 inside 16 of 16 groups |
| hier-clang-O2 | 14 | 5/5/4 | 11 | 15 | 40 / 40 | readelf 14; nm 14/14; 15 of 15 inside 10 of 10 groups |
| hier-gcc-O2-stripped | 14 | 5/5/4 | 11 | 19 | 43 / 43 | readelf 14 relocations; no symbols; counts identical to the unstripped hier-gcc-O2 |
| hier-msvc-O0.exe | 14 | single 12, multiple 1, virtual 1 | direct 11 (CHD 13) | 15 | 37 | `strings`: 14 `.?A` names; every COL class name is among them; 15 COLs (Widget has 2 vftables) |
| hier-msvc-O2.exe | 10 | 8/1/1 | direct 11 (CHD 13) | 11 | 31 | `strings` 14 `.?A` names, all 14 TDs reachable through base arrays; /O2 dropped the vftables of Shape, Named, Printable and Base |
| hier-mingw-O0.exe | 14 | 5/5/4 | 11 | 23 | 46 / 50 | 14 pseudo-relocation entries agree with 14 `__fuN__ZTVN10__cxxabiv1…` symbols from `objdump -t`; 14/14 `_ZTI` symbols; 23 of 23 vtables inside 16 of 16 groups |
| hier-mingw-O2.exe | 14 | 5/5/4 | 11 | 19 | 43 / 43 | same checks: 14, 14/14, 19 of 19 inside 12 of 12 groups |
| hier-macho-O0.dylib (arm64, opcodes) | 14 | 5/5/4 | 11 | 23 | 50 / 50 | `llvm-objdump --macho --bind`: 14 binds of the three vtables with addend 16; llvm-nm: 14 `__ZTI` symbols with matching names; 23 of 23 vtables inside 16 of 16 groups |
| hier-macho-O2.dylib (arm64, opcodes) | 14 | 5/5/4 | 11 | 15 | 40 / 40 | 14 binds; 14/14; 15 of 15 inside 10 of 10 groups |

Every build matches the expected hierarchy in the header of `hier.cpp`:
- 5 roots: Shape, Named, Printable, Base, Animal.
- 5 single-base classes: Circle, Square, Box<int>, Box<double>, Dog.
- 4 vmi classes: Widget, Left, Right, Diamond.
- 11 direct base links. Left and Right each have a virtual Base at offset -24 (vbase offset slot). Widget has Printable at 16, and Diamond has Right at 16.

The Itanium vtable counts include secondary vtables and construction vtables (`_ZTC7Diamond0_4Left` and similar), each counted once per address point.

### Extra builds (made by this task under `C:\zb10-cpp\rtti\`, outside the repo)

These were built with clang 18 and lld from the same `hier.cpp` using `-DZW_FREESTANDING -nostdlib`.

| Input | Classes | Vtables | Slots | Cross-check |
|---|---|---|---|---|
| hier-a64-O0.so (ELF AArch64) | 14 (5/5/4) | 23 | 50 | readelf: 14 R_AARCH64_ABS64+0x10; nm 14/14; 23 of 23 inside 16 of 16 groups |
| hier-a64-O2.so | 14 | 15 | 40 | readelf 14; nm 14/14; 15 of 15 inside 10 of 10 groups |
| hier-mac-arm64-chained.dylib (DYLD_CHAINED_PTR_64, imports 1) | 14 | 22 | 46 | nm 14/14; 22 of 22 inside 15 of 15 groups |
| hier-mac-arm64-opcodes.dylib | 14 | 22 | 46 | objdump binds 14; same as the chained build |
| hier-mac-x86_64-chained.dylib (weak coalesced binds) | 14 | 22 | 46 | nm 14/14; 22 of 22 inside 15 of 15 groups |
| hier-mac-x86_64-opcodes.dylib | 14 | 22 | 46 | objdump binds 14 |

### Real binaries

| Input | Classes | Kinds | Base links | Vtables | Slots (strict / ext.) | Time | Cross-check |
|---|---|---|---|---|---|---|---|
| `C:\Windows\System32\shell32.dll` (MSVC) | 1 (`type_info`) | single 1 | 0 | 1 | 1 | 0.18 s | `strings`: 24 `.?A` names. A separate scan that finds every TD by name and every 4-aligned reference to it found 23 referenced TDs, exactly 1 of them from a COL-shaped structure. shell32 is built mostly without /GR; the other TDs belong to exception throw info. |
| `C:\Windows\System32\msvcp140.dll` (MSVC) | 93 | single 41, multiple 49, virtual 3 | direct 92 (CHD 266) | 93 | 595 | 0.16 s | The separate scan found 100 TDs by name, 100 referenced, 93 COL-shaped; the checker found 93 COLs and 100 TDs including base arrays. |
| `C:\Windows\System32\mfc140u.dll` (MSVC) | 755 | single 746, multiple 9 | direct 721 (CHD 2042) | 762 | 40779 | 0.27 s | The separate scan found 892 TDs and 762 COL-shaped references; the checker found 762 COLs and 892 TDs. |
| `/usr/bin/cmake` (ELF x86-64, stripped) | 1668 | class 1010, si 651, vmi 7 | 663 | 700 | 5995 / 6321 | 0.23 s | readelf: 1668 typeinfo relocations. 985 of these typeinfos have no vtable; 950 of those 985 are lambda closure types (std::function `target_type`). Names are raw, including GCC's leading `*`. |
| `/usr/lib/llvm-18/bin/clang` (ELF, a small driver) | 4 | class 2, si 2 | 2 | 2 | 8 / 8 | 0.11 s | readelf 4; nm 4/4; 2 of 2 vtables inside groups |
| `/usr/lib/x86_64-linux-gnu/libstdc++.so.6` | 262 | class 22, si 176, vmi 64 | 299 | 376 | 1568 / 1673 | 0.16 s | readelf: 262 relocations. The value match against the locally defined cxxabiv1 vtables also gives 262. .dynsym has 292 `_ZTI` symbols, 190 of them for classes, all with matching names; the other 102 are fundamental and pointer typeinfo. 212 of the 376 vtables fall inside .dynsym `_ZTV`/`_ZTC` ranges, and all 176 groups hold at least one; the rest are internal. |
| `macho-arm64-BootabilityBrain` (arm64e, DYLD_CHAINED_PTR_ARM64E_USERLAND24, imports ADDEND) | 52 | class 10, si 42 | 42 | 48 | 235 / 274 | 0.16 s | llvm-nm: 52 `__ZTI` symbols, 52/52 names match. 48 of 48 vtables fall inside 47 of 48 groups. The group with no vtable is a `_ZTC` construction vtable whose typeinfo is libc++'s imported `basic_ostream`. Its typeinfo is a bind, so the checker never treats that slot as a typeinfo reference. |

Time is the wall time of one run on 2 CPUs, including Python start-up. Peak RSS stayed under 32 MB for every input.

Cross-check scripts: `C:\zb10-cpp\rtti\xcheck.py` drives readelf, nm, llvm-nm, objdump and llvm-objdump over the checker's JSON, and `C:\zb10-cpp\rtti\shell32_td.py` is the MSVC name/reference scan. Both are outside the repo and are not part of the checker.

## Known limits

- Only PE32+ x86-64, ELF64 little endian (x86-64, AArch64) and thin 64-bit Mach-O (arm64/arm64e, x86-64) are supported. Fat Mach-O, 32-bit and big-endian files report `unsupported`.
- ELF needs section headers; the PT_DYNAMIC-only path is not implemented. SHT_REL sections are ignored and produce a warning.
- Mach-O: the threaded bind opcodes (`BIND_OPCODE_THREADED`) and chained pointer formats other than 1, 2, 6, 9 and 12 produce a warning and are skipped. The kernel-cache and firmware formats are not decoded.
- MinGW: only version-2 pseudo-relocation lists are supported. Statically linked libstdc++ is recognised only when the COFF symbol table names the cxxabiv1 vtables.
- A class whose typeinfo is imported from another module (for example `std::basic_ostream` in a program) is not counted, and neither are vtables that reference such a typeinfo.
- MSVC vtable slots follow the specified raw-VA rule and do not consult base relocations. Itanium slots in relocatable images do require the word to be a fixup location.
- Names are not demangled. MSVC names are the raw `.?AV…` strings; Itanium names are the raw `_ZTS` strings, including GCC's `*` prefix for local types.
- The specified `slots` rule stops at the first null word. Abstract-class vtables built by GCC therefore report too few slots; use `slots_extended` for those.
