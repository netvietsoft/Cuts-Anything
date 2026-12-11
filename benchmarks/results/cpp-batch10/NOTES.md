# Batch 10b, track `cpp`: C++ class recovery

Branch `b10-cpp`, started from `int8` at `9cfbe486`; int8 `9e22c516` and `b10613a3` merged (the last at `5a7faa89`). CPUs 6-7 (Windows mask `C0`, WSL `taskset -c 6,7`, `-j 2`); scratch `C:\zb10-cpp`, WSL `~/zword-bench/b10-cpp*`.

## State and next steps

- Built and handed back at the head of `b10-cpp`: the class model and RTTI readers (`src/classes.rs`, `src/classes/msvc.rs`, `src/classes/itanium.rs`), the name decoder (`src/classes/demangle.rs`, a port of libiberty's Itanium grammar plus MSVC type descriptors), the tools (`src/classes/tools.rs`), virtual-call resolution (`src/classes/virtual_calls.rs`) and read-time presentation in `decompile`, `callees` and `callers` (`src/classes/present.rs`); CLI `zword classes`, `zword class`; MCP `list_classes`, `read_class`; `--no-classes` / `classes: false`. No sweep profile, analyzer id or store format was added or changed (reserved v100-v101/v36 unused).
- Proof: 11 builds of a known hierarchy (GCC, clang, MSVC ABI, MinGW, Mach-O arm64) and six real binaries agree with an independent checker (`rtti_check/`) class for class, base for base, vtable for vtable and slot for slot, but one slot (Results). Name decoder: identical to c++filt on 5,963 libstdc++ symbols and to llvm-undname on every type descriptor tried.
- Suites at `5a7faa89` (after merging int8 `b10613a3`): Windows GNU 2,078 passed, 0 failed, 25 ignored; Linux 2,090 passed, 0 failed, 28 ignored. Before that merge, at `6a1f2426`: Linux 2,025 passed, 0 failed, 26 ignored; Windows GNU 2,012 passed, 1 failed (`zword-mcp` `a_background_sweep_job_recovers_from_a_failed_and_a_stalled_run`, a timing test: passed 3 of 3 alone, and in the full runs at `d26dac00` and `5a7faa89`), 24 ignored.
- Fast gate against plain int8 `9e22c516` in the same session, on `9bff7d61` and on the final code `6a1f2426`: no non-timing row, fact or tally changed (Results). Not rerun after the `b10613a3` merge (registration-only conflicts; this track's code unchanged).
- Next steps (most valuable first): (1) persist the class model in the store (versioned, beside the reference index) so one-shot CLI calls do not rebuild it, and give `decompile` with classes its own speed row; (2) follow objects through fields and globals (a typed `this->member` from the types track) so more calls resolve, and tell construction vtables apart; (3) show `Class::slot_N` names in `callers`/`callees`/`find_function` rows and feed resolved virtual calls into the call graph indexes.

### Shared-file edits

- `src/lib.rs`: `pub mod classes;` after `emulate`.
- `src/onecall.rs`: `Stage` and `Session::references` made `pub(crate)` (two words), so the class tools build the reference index as the other tools do.
- `src/main.rs`: `OneCallTarget.no_classes` (`--no-classes`); `run_with` wraps the shaping step in `classes::present::finish`; `Classes` and `Class` commands and handlers at the end of their lists.
- `src/bin/zword-mcp.rs`: `BinaryRef.classes`; `one_call` passes it and wraps the shaping step; `ListClassesRequest`, `ReadClassRequest` and the two tools at the end of the tool impl (not in `core`).
- `docs/agent-workflow.md`: a "C++ classes and virtual calls" section; `README.md`: one agent-table row.

### Tools and commands

| MCP tool | CLI | Example |
|---|---|---|
| `list_classes` | `zword classes <target> [--query Q] [--offset N] [--limit N] [--detail full]` | `list_classes {"path":"hier-gcc-O2","limit":3}` → 805 B, 15 ms (MCP, warm): `{"abi":"itanium","classes":[{"name":"Animal","kind":"class","bases":[],"vtables":1,"slots":8,"derived":1,"source":"itanium_rtti"}, ...],"total":14,"next_offset":3,"status":"complete"}` |
| `read_class` | `zword class <target> <name-or-0xaddr> [--slot-offset N] [--slot-limit N]` | `read_class {"path":"hier-gcc-O2","class":"Dog"}` → bases `[{"name":"Animal","offset":0,"virtual":false,"direct":true,"evidence":"0x4d70"}]`, one vtable of 8 slots (`Dog::speak() const`, `Animal::eat(int) const`, ..., `Dog::~Dog()`), destructors from symbols, constructor sites from vtable stores (inferred) |
| `decompile`, `callees`, `callers` (+ `classes: false`) | `zword decompile/callees/callers ... [--no-classes]` | see "Virtual calls" |

## Results

## Results

### Classes and vtables against an independent checker

`rtti_check/rtti_check.py` (standard-library Python, written by a separate agent from the ABI documents and file formats, sharing no code with zword; see its README for its own cross-checks against readelf, nm, llvm-objdump and llvm-undname) against `zword classes --detail full` (all pages), compared by `compare_rtti.py` (raw names, direct bases, vtable address points, slot counts; Itanium slot counts against the checker's `slots_extended`, which keeps interior zero words and imported functions as zword does). Windows release build of `9bff7d61`; per-binary reports in `compare/`.

| Input | Classes zword / checker | Only one side | Direct base links differ | Vtables (address points) | Slots | Tables without RTTI (zword only, inferred) |
|---|---|---|---|---|---|---|
| hier-gcc-O0 / O2 / O2 stripped | 14 / 14 each | 0 | 0 | 23, 19, 19: identical sets | 50, 43, 43: identical | 0 |
| hier-clang-O0 / O2 | 14 / 14 | 0 | 0 | 23, 15: identical | 50, 40: identical | 0 |
| hier-msvc-O0 / O2 (clang, MSVC ABI, lld-link) | 14 / 14, 10 / 10 | 0 | 0 | 15, 11: identical | 37, 31: identical | 0 |
| hier-mingw-O0 / O2 (MinGW GCC, PE) | 14 / 14 | 0 | 0 | 23, 19: identical | 50, 43: identical | 0 |
| hier-macho-O0 / O2 (clang arm64, ld64.lld) | 14 / 14 | 0 | 0 | 23, 15: identical | 50, 40: identical | 0 |
| shell32.dll (MSVC, built without /GR) | 1 / 1 (`type_info`) | 0 | 0 | 1: identical | 1 | 2,700 |
| msvcp140.dll | 93 / 93 | 0 | 0 | 93: identical | 595: identical | 0 |
| mfc140u.dll | 755 / 755 | 0 | 0 | 762: identical | 40,779: identical | 0 |
| libstdc++.so.6.0.33 | 246 / 246 (by distinct raw name) | 0 | 0 | 360 of the common classes: identical (376 in all on both sides) | 1,563: identical | 0 |
| cmake (ELF, stripped, 11.8 MB) | 1,668 / 1,668 | 0 | 0 | 700: identical | 6,321: identical | 0 |
| BootabilityBrain (Mach-O arm64e) | 52 / 52 | 0 | 0 | 48: identical | 273 / 274: one table, `SERestoreInfo::SEInvalidArg`, where zword stops at a bound word whose name is not a mangled function (the checker counts any non-`_ZT` bind) | 9 |

The hierarchy of `hier.cpp` is recovered on every build as written: Shape, Named, Printable, Base, Animal as roots; Circle, Square, Box<int>, Box<double> from Shape and Dog from Animal (single); Widget from Named at 0 and Printable at 16 (multiple); Left and Right with Base as a virtual base, Diamond from Left at 0 and Right at 16. Template names are demangled (`Box<double>`, MSVC `.?AU?$Box@N@@` likewise). `tests/classes.rs` checks this on four of the builds (committed as `tests/fixtures/classes/`, with the source and build script).

Tables without RTTI: shell32 is built without RTTI except `type_info`; its 2,700 `vtable_store` tables have 3 to 79 slots (COM interfaces: 120 of 4 slots, 89 of 6, ...). They are found only where the address is stored by the next instruction(s) and end at the next address code computes. No independent check exists for them; they are marked inferred everywhere.

### Virtual calls

On the test builds (`zword decompile`, the CLI, brief):

```
uint64_t use_animal(uint64_t rdi) {                       // gcc -O2: _Z10use_animalPK6Animal
    uint64_t v1 = Animal::describe(rdi, 4);
    return (uint64_t)((uint32_t)Animal::speak(rdi) + (uint32_t)v1);
}
"classes": {"virtual_calls": [{"site": "0x2235", "class": "Animal", "slot": 5, "vtable_offset": "0x28",
  "name": "Animal::describe", "target": "0x25f0", "basis": "parameter_type", "parameter": 1,
  "type": "Animal const*", "dynamic": false, "inferred": true,
  "overriders": [{"class": "Dog", "name": "Dog::describe", "target": "0x2620"}]}, ...]}

uint64_t make_and_use_dog(uint64_t rdi) {                 // gcc -O0
    uint64_t v1 = _Znwm(8);
    *(uint64_t*)v1 = 0;
    Dog::Dog(v1);
    ...
    *(uint32_t*)(rsp - 0x24) = (uint32_t)(*v2)(*(uint64_t*)(rsp - 0x20), v3, v3, v2);  // virtual: Dog::describe
    uint64_t v4 = Animal::size(*(uint64_t*)(rsp - 0x20));
```

The second shows the `constructor` basis through a frame slot (`dynamic: true`): `Dog::describe` is Dog's override and `Animal::size` the inherited slot. On real binaries: BootabilityBrain (arm64e, authenticated vtable loads) `ACFUFTABFile` methods resolve calls on `this` (`ACFUFTABFile::hasFile`, `copyFWDataByName`, `isValidFile`, basis `this_of_method`); MFC calls through Control Flow Guard (`_guard_dispatch_icall` with the target in rax) are recognised as vtable calls and stay `unresolved` when the object is a field of another object, as they should. `callers` of `Animal::describe` lists `use_animal`'s call site under `virtual_callers`.

### Fast gate against plain int8, same session

WSL, CPUs 6-7, `FAST_GHIDRA=0`: plain int8 `9e22c516` at 09:46 (688.5 s), this branch at `9bff7d61` at 10:39 (764.0 s), plain int8 again at 10:52 (792.2 s). All `FAIL` with int8's own reasons (8 on the branch and on int8's second run; int8's first run also failed the speed guard on notepad). `fast-gate/compare.py`:

- rows: 283 and 283; non-timing rows that differ: **0** (both int8 runs);
- facts: zword regressed 4/4, changed 532/532, competitor changed 0/0, other changed 71/71, missing 4/4, new 96/96, each set identical;
- tallies identical (zword 88, borer 15, tie 66, n/a 2); native replay zword 606/597 passing, 413/392 structured and passing, unchanged;
- sweep instructions -0.011% to -0.179% on all eight binaries (the sweep does not use this track's code); speed-job peak RSS within -1.1 to +0.06 MiB of int8's second run, inside int8's run-to-run spread (tar 31,396 and 29,972 KiB on the two int8 runs, 30,028 on the branch).

Summaries and comparisons: `fast-gate/`.

Final code `6a1f2426` (differs from `9bff7d61` only in when `decompile` builds the model), gate at 11:38 (474.7 s): against both int8 runs, 0 of 283 non-timing rows differ, every fact set and the tally identical, the same 8 reasons; native replay unchanged; sweep instructions -0.052% to -0.121%; speed-job peak RSS from -0.9 to +0.5 MiB of int8's second run (python3.12 39,036 KiB against 38,564 and 39,204 on the two int8 runs; ntdll 40,688 against 40,304 and 41,664), inside int8's run-to-run spread (`fast-gate/gate-compare-6a1f2426-run*.txt`).

### Time and peak RSS (Linux release build of `9bff7d61`, WSL, one CPU, fresh store)

`scripts/measure.sh`, `measure-9bff7d61.txt`:

| Command | Time | Peak RSS | Reply |
|---|---|---|---|
| shell32 (8.1 MB): `find-function` (import, function index) | 0.26 s | 50,324 KiB | 322 B |
| shell32: `classes` cold (reference index built, model built) | 0.10 s | 37,220 KiB | 6,918 B |
| shell32: `classes` warm | 0.03 s | 27,020 KiB | 6,918 B |
| shell32: `classes --detail full --limit 500` | 0.04 s | 27,152 KiB | 68,598 B |
| shell32: `class type_info` | 0.03 s | 27,324 KiB | 1,279 B |
| shell32: `decompile DllGetClassObject` with classes (4 vtable-shaped calls, unresolved) / `--no-classes` / `callers` (reference) | 0.10 s / 0.00 s / 0.01 s | 35,200 / 15,400 / 19,650 KiB | 6,019 / 5,276 / 393 B |
| BootabilityBrain: `classes` cold / warm | 0.07 s / 0.03 s | 28,196 / 26,856 KiB | 10,904 B |
| BootabilityBrain: `decompile 0x18d538` with classes (2 resolved) / `--no-classes` / `callers` | 0.05 s / 0.02 s / 0.00 s | 38,800 / 27,900 / 17,300 KiB | 4,526 / 3,543 / 482 B |
| cmake (11.8 MB, 1,668 classes): `classes` cold (import, indexes, model) / warm | 0.66 s / 0.04 s | 58,016 / 29,620 KiB | 19,354 B |

Each decompile line is the median of 5 alternating runs (all within 0.03 s). The cost of classes in `decompile` is one more run of the decompiler pipeline on the function for its SSA values plus building the class model (once per process: the MCP server keeps both, up to 8 models and 64 functions): about 0.05 to 0.1 s and 10 to 20 MiB in a one-shot CLI process. In `9bff7d61` a page whose only reason was an unnamed call also built the model (notepad: +7 MiB, 0.00 s); the final commit builds it only for pages with indirect calls and names unnamed slot functions from a model the process already has. There is no row for this feature in `SPEED-GOAL.md`; against the nearest one (decompile with annotations: at most 5% slower) this misses on pages with virtual calls, and costs nothing (no model, no pipeline run) on pages without indirect calls or with `--no-classes`.

### Found on the way (not this track's code)

A corrupted copy of `hier-gcc-O2` (64 random words written over it; `C:\zb10-cpp\hostile\2-hier-gcc-O2`) makes `zword xrefs` spin for over 120 s of CPU on plain int8 `9e22c516` (the reference index build ignores the call's budget). `list_classes` and `read_class` build that index, so they wait the same. The track's hostile test therefore damages the RTTI data only.

## Design

### What is observed and what is inferred

| Fact | Where it is read | Marked |
|---|---|---|
| A class exists, its decorated/mangled name | MSVC type descriptor (reached from a complete object locator whose signature and self RVA check), Itanium `typeinfo` object (its first word bound by an ELF symbol relocation, a Mach-O bind or a MinGW pseudo-relocation to `__cxxabiv1::__{class,si_class,vmi_class}_type_info`'s vtable, or equal to that vtable + 16 when the image defines it, or named by a `_ZTI` symbol) and its `_ZTS` name string | observed (`source: msvc_rtti`, `itanium_rtti`) |
| Bases: name, offset, virtual, public | MSVC class hierarchy descriptor and base class array; Itanium `__si_class_type_info` base pointer and `__vmi_class_type_info` base array (offset/flags word) | observed |
| A vtable, its class and subobject offset | MSVC: the pointer before the table is a locator of the class (locator offset = subobject offset). Itanium: offset-to-top and typeinfo words before the address point | observed |
| The functions in a vtable's slots | pointers in the table (relocated values: PE preferred base, ELF bytes, RELATIVE addends or symbol relocations, Mach-O chained fixups); a slot bound to `__cxa_pure_virtual` / `_purecall` is `pure`; zero words between slots are `null` (GCC's destructors of an abstract class) | observed bytes; where the table ends is inferred (first word that is not a code pointer, or the next table's header) |
| A vtable without RTTI | a constant address computed by code (`lea`, `adrp`+`add`, from the reference index) and stored by the next instructions (decoded), into read-only data that holds at least two code pointers; it ends at the next referenced address | inferred (`source: vtable_store`), named `vtable_<address>` |
| Constructors and destructors | Itanium symbol names (`C1`/`C2`, `D0`/`D1`/`D2`), MSVC `??0`/`??1` | observed; else a function that writes a vtable's address point: a destructor when it also sits in a slot of that class, otherwise a constructor (or code a constructor was inlined into) | inferred |
| Methods `Class::name` | symbol names of the image (`Dog::speak`) | observed; a slot function without a table name is `Class::slot_N` | inferred |
| Class of a virtual call's object | the call's target is `load(load(obj + o) + 8k)` in the decompiler's SSA (frame slots followed from load to store); obj's class is known from (a) a vtable address point stored into obj in the same function (inlined constructor), (b) obj passed as first argument to a known constructor before the call, (c) obj is `this` of a method of a known class (or of a table without RTTI), (d) obj is a parameter whose type the function's mangled name states, (e) a type applied to that parameter through the types track (`type.function_signature`, read by its C spelling) | inferred, with the basis named |
| Target of a virtual call | the class's vtable at subobject offset `o`, slot `k` | inferred. (a) and (b) give the dynamic class (`dynamic: true`). (c)-(e) give a static type: the reply names that class's slot function and lists overriders in derived classes (bounded) |

### Data model

`ClassModel` (one per binary, built from the image, the function index and the reference index when stored; cached per process by binary ID and index ID; never written to the store, so no format or sweep profile changes):

- `abi`: `msvc`, `itanium` or `none`; `partial_reasons` (bounds reached, relocation tables cut); `unsupported` for formats whose RTTI is not read.
- `classes`: name (demangled when the decoder reads it, else the raw text with `demangled: false`), raw name, source, type descriptor / typeinfo address, kind (`single`/`multiple`/`virtual` from MSVC attributes, `class`/`si_class`/`vmi_class` for Itanium), bases (name, class index, offset, `virtual`, `public`, `direct`, evidence address), vtables, derived classes, constructors, destructors, methods (each with its source).
- `vtables`: address point, class, subobject offset, header (locator or typeinfo slot), slots (code address, bound import, null), why the slots end, the functions that write the address point.
- Function address to (vtable, slot) for slot functions.

Bounds: 64 MiB of data read, 4,000,000 relocations, 200,000 classes, 200,000 vtables, 1,024 slots per vtable, 64 bases per class, names of 1,024 bytes; decoder input and output 4 KiB, depth 64; 4,096 virtual call sites per function; 16 overriders listed; 64 candidate functions per `callers` answer; 64 functions' resolutions cached per process.

### Tools

| MCP tool | CLI | Reply |
|---|---|---|
| `list_classes` | `zword classes <target> [--query TEXT] [--offset N] [--limit N] [--detail full]` | `status`, `abi`, `total`, a page of rows (`name`, `source`, `kind`, direct `bases` with offset and virtual, `vtables`, `slots`, `derived`), then tables without RTTI; `next_offset`; full adds raw names, typeinfo addresses, each vtable's address, offset and slot count, constructor/destructor/method counts, derived class names |
| `read_class` | `zword class <target> <name-or-0xaddress> [--slot-offset N] [--slot-limit N] [--detail full]` | one class: bases (offset, virtual, public, direct, evidence), derived classes, every vtable with its slots paged (`index`, `offset`, `target`, `name`, `name_source` symbol/inferred, `pure`, `import`, `null`), constructors, destructors, methods, evidence addresses; `not_found` with similar names |
| `decompile` | `zword decompile` | `classes.virtual_calls`: `site`, `class`, `slot`, `vtable_offset`, `name`, `target`, `basis`, `dynamic`, `inferred: true`, `overriders`; the callee expression of a resolved call printed as the slot function's name when the line spells it `(**(T*)(*(T*)X + 0xK))(...)`, otherwise `// virtual: Name` appended; a call to a slot function the tables do not name (`sub_...`) printed `Class::slot_N`; `unresolved` lists vtable-shaped calls whose class is unknown. Lines are never added or removed |
| `callees` | `zword callees` | `virtual_callees`: the resolved virtual calls of the function |
| `callers` | `zword callers` | for a function a vtable holds, `virtual_callers`: call sites in candidate functions (methods, constructors, destructors and table writers of the classes whose tables hold it, and functions whose mangled parameters name those classes) that resolve to it; `partial` with the reason when more than 64 candidates |

All three existing tools take `classes: false` (CLI `--no-classes`) for the answer exactly as before. A binary with no classes, and a decompiled page without indirect calls or unnamed slot functions, get their answer unchanged byte for byte: the page's stored lines are checked first, and the class model is built only when they have such a call.

### Left out

- 32-bit images (PE x86 MSVC RTTI uses absolute pointers; Itanium 32-bit layouts), ARM64 PE.
- Distinguishing Itanium construction vtables (`_ZTC`, used while a base with virtual bases is constructed) from the class's own secondary tables: both are listed under the base class whose typeinfo they name (the independent checker counts them the same way).
- Typeinfo objects found only by shape in stripped statically linked binaries (no relocation, bind or symbol says what their first word is).
- Data member layout of classes (the types track's domain), vcall offsets and thunks other than by their symbol names.
- Devirtualizing a call whose object comes from a field of another object, a phi of several classes, or a global; `type.variable` applied types (only applied signatures are read).
- `Class::slot_N` names in rows of `callers`/`callees`/`find_function` (shown in `decompile` text and `read_class` only).
