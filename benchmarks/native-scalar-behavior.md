# Native scalar behavior

Seven optimized functions cover unsigned addition and XOR, multiplication, variable-count left shift, conditional selection, negation, bitwise complement, and an unsigned less-than predicate. Each takes two 32-bit arguments and returns a 32-bit value. Clang 18.1.3 compiled the inputs at `-O2`, with a separate process entry. The test uses all 576 ordered pairs from a corpus of 24 values, including zero, shift-count boundaries, signed and unsigned limits, and alternating bit patterns.

| Output and architecture | Exact function bytes or instruction starts | Results matching executed input |
| --- | ---: | ---: |
| cuts x86-64 | 51 bytes, 26 instruction starts | 4,032 / 4,032 |
| cuts AArch64 | 80 bytes, 20 instruction starts | 4,032 / 4,032 |
| REA/Ghidra x86-64 | 26 instruction starts and all seven symbol extents | 4,032 / 4,032 |

LLVM symbol and disassembly output establish the addresses and body extents. Independent drivers execute the original compiled function bodies on x86-64 and through QEMU 8.2.2 on AArch64. The checks compare all function bytes between each analysis ELF and its executable driver. The three decompiler runs produced the same ordered result digest `130f50d90823979f8bfde6b26af13e98ec7523c22b3cb66656cb6fc845a68106`.

The cuts checker retrieves pinned pseudocode in two-line pages and exact SSA JSON in 512-byte pages. It verifies each SSA document digest, each rendered instruction address and source byte, and the register definition referenced by the return line. The harness translates the register-return expression and its dependencies to C with fixed-width intrinsics, using the fixture's known argument and return types. It ignores calculations that do not influence the scalar return. The translated output runs with Clang's undefined-behavior sanitizer.

For Ghidra, the checker preserves the emitted function bodies and normalizes their declarations and wrappers to the known ABI. It aliases `uint` and `byte` to fixed-width types, substitutes unsigned declarations for selected operands and results, widens the less-than Boolean result, and narrows the shift-count argument to the emitted byte parameter. With the original inferred signed declarations, sanitizer probes reported overflow in multiplication, left shift of a negative value, and negation of the minimum signed value. The normalized execution passed with the sanitizer enabled. This test measures scalar returns for single-block functions. Memory effects, multiple-block execution, and signature inference require separate checks.

## x86-64 resource comparison

Both engines received the same seven entry addresses. Three alternating trials used fresh processes on WSL2 ext4, warm OS caches, and affinity to logical CPUs 18 and 20 on an AMD Ryzen 9 9950X3D. cuts used one stdio MCP worker, persisted graph and semantic artifacts, and retrieved the pseudocode for each function by ID. REA 6.5.0 used Ghidra 12.1.4 default auto-analysis in one session, requested each function dossier, and retained its JSON output. All timed outputs matched the pseudocode and instruction starts used in the behavior gate.

| Tool | Wall | CPU | Peak RSS | Warm repeat | Retained bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| cuts MCP | 0.30 s | 0.08 s | 19.54 MiB | 0.903 ms | 62,158 |
| REA/Ghidra | 6.63 s | 11.61 s | 586.21 MiB | 5.021 ms | 99,038 |

Wall, CPU, and peak RSS use medians across runs, including launch, export, warm repeats, and shutdown. GNU time accounts for the process and waited descendants. Warm repeat latency pools seven requests per run. Pinned cuts reads alone took a median 0.327 ms. Retained bytes include each tool's export and any cuts analysis files. REA used 12,297,337 logical bytes of scratch before cleanup. Execution and ABI adaptation occurred outside timing.

The timed cuts MCP build had SHA-256 `6ce390a4e41b021caf20bb93619c6badfc550ea7a0fcc519fb64ff6248eed12b`. Raw timing and retained output are in the private WSL record `/tmp/cuts-scalar-perf-qj6v7ehm`. Its timing driver is also private and is required to repeat the comparison.

## Replay

The analysis ELF digests are `863aa43da132c95e2accfb58b9cc0b477f916f1ccddd86510ddf717bacb8b375` for x86-64 and `f335a1c04cb90b51f3001e299396c70778b6f3e1ef3fa7b2c1c49680d49eb0b6` for AArch64. The cuts CLI release used for the behavior gate has SHA-256 `1aa24ab1a5517d9c57ce2620786ef8f2853abd93a6e885dd5e5dfe65bfb0896a`. WSL scratch paths contain the independent checkers and observed outputs.

| Historical evidence | Private WSL record |
| --- | --- |
| C fixture, x86-64 native driver and output | `/tmp/cuts-behavior-reareview` |
| Pseudocode and SSA gate | `/tmp/cuts-behavior-verify/gate.py` |
| Saved output, typed C translations and report | `/tmp/cuts-scalar-behavior-0h4y0nq1` |
| AArch64 driver, byte gate, QEMU and output | `/tmp/cuts-arm-oracle.I6mVxI` |
| REA session, LLVM boundary check and C adapter | `/tmp/cuts-behavior-reareview/session` |

The seven function bodies follow. Use a separate entry that loops forever when linking the analysis images. The native driver calls each ordinary function symbol directly.

```c
#include <stdint.h>

uint32_t add_xor(uint32_t a, uint32_t b) { return (a + b) ^ a; }
uint32_t mul32(uint32_t a, uint32_t b) { return a * b; }
uint32_t shift32(uint32_t a, uint32_t b) { return a << (b & 31); }
uint32_t choose32(uint32_t a, uint32_t b) { return a < b ? a + 7 : b ^ 9; }
uint32_t negate32(uint32_t a, uint32_t b) { return -a; }
uint32_t invert32(uint32_t a, uint32_t b) { return ~a; }
uint32_t less32(uint32_t a, uint32_t b) { return a < b; }
```

The corpus is `0 1 2 3 7 9 15 16 30 31 32 33 63 64 255 65535 0x00010001 0x12345678 0x55555555 0x7fffffff 0x80000000 0x80000001 0xaaaaaaaa 0xffffffff`.

## x86-64 division and ENDBR64

Forty-five compiled wrappers cover unsigned and signed 8-, 16-, 32-, and 64-bit division. Operands include registers, memory, and aliases with implicit inputs. The native oracle exercised `CWD`, `CDQ`, and `CQO`, partial register preservation, overflow, zero divisors, and signed rounding. Saved Cuts Anything pseudocode matched all 5,992 successful native results and all 5,933 native divide faults. At each fault the oracle verified the output registers retained their pre-instruction values. Successful divide effects give the arithmetic flags an undefined value. The static graph retains normal continuation edges. [Intel instruction reference](https://cdrdv2-public.intel.com/868137/325462-089-sdm-vol-1-2abcd-3abcd-4.pdf)

The Ghidra 12.1.4 instruction p-code produced the same 5,992 successful register results. The p-code replay encountered zero division on 1,109 fault inputs and computed a truncated quotient on the 4,824 overflow inputs. Those observations concern the checked instruction p-code and its replay.

A nested APFS fixture was used for local scalar-behavior and restart diagnostics. Its acquisition, original-byte receipt, and saved outputs are withheld from this source proposal. Those historical counts do not qualify a public behavior or peer claim; see [evidence status](evidence-status.md).

The verified release SHA-256 digests were `807bffe538c9398fb074caf786160809e2409360139130698a71fe504ccef4af` for the CLI and `a90ac31de0197a679844590c6a4571158e1bd0c3ddfd54148b02802fb4800a72` for MCP. The WSL source, native observations, Ghidra output, and private replay scripts `check.py`, `check_saved.py`, `verify-apfs-copy.py`, and `legacy-sweep.py` remain in `/tmp/cuts-x86-divide-oracle-20261119`.

### Cold answer for the extracted function

Three alternating pairs started fresh processes on logical CPU 20 of the same Ryzen 9 9950X3D WSL2 Linux 6.18.58.1 host. Both tools received the same already extracted ELF with a warm OS page cache and fresh ext4 stores or projects. Cuts Anything ran import, targeted graph analysis, semantic persistence, and pinned pseudocode export. Ghidra 12.1.4 used its default ELF auto-analysis with one CPU configured, then decompiled `fixture_sum`, exported its C and division p-code, and saved the project. Verification ran outside the timed intervals. Each tool's output matched all 1,012 native return values on every trial. Cuts Anything's answer digest excludes the trial-local graph manifest path.

| Tool | Median wall | Median CPU | Median peak RSS | Median retained store or project bytes |
| --- | ---: | ---: | ---: | ---: |
| Cuts Anything | 0.08 s | 0.05 s | 17.78 MiB | 12,299,628 |
| Ghidra headless | 9.89 s | 8.97 s | 594.64 MiB | 13,599,802 |

GNU time covers each command, including its driver and waited-on descendants. Peak RSS uses GNU time's maximum rather than simultaneous aggregate RAM. Retained bytes count regular files in the Cuts Anything store or Ghidra project and exclude the exported answer. This is a cold answer for one known function and includes Ghidra's default program analysis. The report and private timing driver remain under `/tmp/cuts-x86-divide-oracle-20261119`; the recorded report is `timings-zeqi5mm7/report.json`.

## Native bitfields and byte order

Eight x86-64 functions exercise 16-, 32-, and 64-bit `MOVBE` loads and stores, plus both defined widths of `BSWAP`. Twenty-four AArch64 functions exercise signed, unsigned, and preserving field moves, register-pair extraction, rotation, and lane byte reversal. The real-binary check targets `htonl` at `0x1397b0` in the installed glibc. IR v9 completed all 33 functions. IR v8 reported all 33 as partial.

| Input | Functions | Checked instructions | Matching results from saved Cuts Anything pseudocode |
| --- | ---: | ---: | ---: |
| x86-64 ELF | 8 | 19 | 1,280 / 1,280 |
| AArch64 ELF | 24 | 48 | 6,144 / 6,144 |
| Installed libc `htonl` | 1 | 4 | 256 / 256 |

The evaluator reads pinned MCP pseudocode, interprets the recorded fixed-width expressions, and checks return values and the memory state named by each return. The x86-64 harness links the exact analysis ELF and checks unaligned loads and the entire buffer around each store. The AArch64 driver runs under QEMU 8.2.2. LLVM confirms that all 24 analyzed bodies match the executed bodies byte for byte. The source spans in every saved IR and pseudocode document match the independent disassembly. Eight MCP clients built the functions on each release. A fresh server reopened all 33 pseudocode results and all 66 IR and SSA documents with source and snapshots moved aside.

A separate replay completed a reference v18 sweep, then started a second v18 sweep with the previous release and stopped after two of eight candidates. The new release finished the six pending candidates with identical v18 rows, semantic IDs and pages. A v19 sweep in the same store retained all graph IDs and completed all eight functions. All 16 pins reopened after restart with the snapshot moved.

Eight HTTP clients across two independent MCP servers extracted the AArch64 ELF from nested ZIPs and shared a v19 sweep. Each server completed 12 functions, with zero busy responses. A fresh server reopened all 24 complete results after the archive and all three snapshots were moved. The native Windows CLI reopened the AArch64 `extract_u32` result with its source and snapshot moved.

### REA/Ghidra comparison on the x86-64 ELF

Both tools exported all eight functions and matched all 1,280 native harness rows. REA 6.5.0 with Ghidra 12.1.4 returned all 19 instruction starts and all eight body lengths after normalizing its ELF load bias by `0x100000`. The execution adapter retained Ghidra's emitted expressions and supplied ABI wrappers, fixed-width concat operations, and declarations that permit unaligned access. A second oracle verified the adapted output on 8,280 observations with varying alignments, checking independent byte-reversal expectations and the untouched parts of every buffer.

Three alternating pairs used fresh processes and stores or projects, warm OS page caches, WSL2 ext4, and logical CPUs 18 and 20 on a Ryzen 9 9950X3D. Cuts Anything ran one stdio MCP worker, saved all results, read the pinned pseudocode and repeated each request once. REA used its default Ghidra import and auto-analysis, then exported the eight function dossiers and repeated each request once. Wall time comes from an external monotonic clock through shutdown. CPU and peak RSS use GNU time and include the driver and waited-on descendants. Warm repeat latency is pooled across trials.

| Tool | Median wall | Median CPU | Median peak RSS | Warm repeat | Median retained bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| Cuts Anything MCP | 0.160 s | 0.08 s | 20,808 KiB | 0.930 ms | 46,581 |
| REA/Ghidra | 7.224 s | 12.07 s | 639,628 KiB | 5.400 ms | 195,025 |

The median pinned Cuts Anything read alone took 0.333 ms. The REA project contained 11,912,541 logical bytes at export and was removed on normal shutdown. Retained bytes count each tool's export and any store files left by its driver. These timings describe the matched eight-function workflow.

Input SHA-256 digests were `92c142393fb54c590788b7d1e98204a390fbb706d5e0871dc45930580f67f59e` for x86-64, `64b73eb1fe26521e223e75101db00dc3782af45eb0cadb48e5200498d95de89a` for AArch64, and `755a371e86cc9f564ab54f66140747700fb0a103f698f659f2060f707897e09a` for the installed libc. The timed Cuts Anything MCP SHA-256 was `461473462dfd6e43f3cdbf51b10410cb27d73787e63b43a8517faa0134217162`. Fixture sources, native outputs, `gate.py`, `compat.py`, and `two_server_v19.py` are in `/tmp/cuts-bit-codec-20261119`. The comparator driver is `/tmp/cuts-bit-codec-compare.py` and the report is `/tmp/cuts-bit-codec-comparison-so2yc02s/times.json`.


## Legacy x86-64 XMM moves and logic

LLVM identified 72 instruction starts and all 18 body extents in a generated native ELF. With native IR v11, Cuts Anything returned complete pseudocode with matching source bytes for all 18 routines, up from zero with IR v10 and with the same graph IDs. A fixed-width evaluator of the saved pseudocode matched 1,728 observations from the exact ELF, including register returns, the entire destination buffer, aliasing, and overlapping pointers. All pin pages reopened after moving the input and snapshot. REA 6.5.0 with Ghidra 12.1.4 also returned all 72 instruction starts and produced C that matched the memory and scalar return observations after adaptation for operand widths and ABI.

On the full stripped Linux x86-64 `gofmt` fixture, 6,300 instruction occurrences moved from opaque to exact, with no changes to the 3,228 graph IDs. Exact instruction occurrences rose from 259,069 to 265,369. Opaque occurrences fell from 10,011 to 3,711 and partial occurrences remained at 22,100. Complete functions increased from 271 to 277. Eight HTTP MCP clients across two servers ran the v22 sweep and read all 3,228 first pages again from their pins after restart with the input and snapshot moved aside. A separate 12-candidate replay resumed a v21 plan on the v22 release with the same v21 results and pins as a v21-only reference run. Both v21 and v22 pins reopened without the input snapshot.

### REA/Ghidra comparison on the generated ELF

Three fresh runs per tool used warm OS page caches, WSL2 ext4, and logical CPUs 18 and 20 on a Ryzen 9 9950X3D. Cuts Anything used one stdio MCP worker for targeted analysis, persistence, and pinned export. REA ran Ghidra's default ELF auto-analysis and exported function dossiers for the same targets. The warm pass repeated all requests. The exported formats and global analysis scope differ. CPU and peak RSS use GNU time and include the drivers and their descendants. Warm latencies are pooled across trials.

| Tool | Median through first export | Median through shutdown | Median CPU | Median peak RSS | Warm repeat median |
| --- | ---: | ---: | ---: | ---: | ---: |
| Cuts Anything MCP | 0.208 s | 0.260 s | 0.11 s | 19,268 KiB | 0.878 ms |
| REA/Ghidra | 7.651 s | 8.077 s | 13.47 s | 595,088 KiB | 4.711 ms |

The median pinned Cuts Anything page read alone was 0.327 ms. The median Cuts Anything store occupied 116,442 logical bytes. The REA project occupied 11,930,578 logical bytes at export and was removed on shutdown. Both figures omit the separate normalized export. The fixture SHA-256 was `fd1eb5b316ba65b5cc720c27440e4d4b7de7e6fb22604ad079a9ea20a6812cd9`. The measured Cuts Anything MCP SHA-256 was `01fb4428003415ed46fdf31bc4e04e4cd63993e43af0c244d9114b207b00d2e9`. The WSL fixture, `verify.py`, `compat.py`, `coverage-go.json`, `cuts-ship-three-trials.json`, and `rea-three-trials.json` are under `/tmp/cuts-x86-vectors-20261119`.


## x86-64 bit operations and wide multiplication

IR v12 covers 16-, 32-, and 64-bit `BT`, `BTS`, `BTR`, `BTC`, `BSF`, `BSR`, `POPCNT`, `LZCNT`, and `TZCNT`. It covers 8-, 16-, 32-, and 64-bit single-operand `MUL` and `IMUL`. The saved effects record the CF source bit, preserved ZF for bit tests and updates, defined count flags, and the accumulator and high-word products. A zero source leaves the `BSF` or `BSR` destination undefined. LOCK and memory bit tests using register indexes remain opaque. [Intel instruction reference](https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html)

A linked inert ELF contains 85 leaf routines with 425 instruction starts and exact byte ranges checked by LLVM. The baseline classified all 85 as partial. The v23 release classified all 85 as complete with the same graph IDs. Evaluating the saved pseudocode matched all 8,160 native cases for defined RAX, RDX, arithmetic flags, and entire memory buffers. The native cases include high-byte and accumulator aliases, operand-width overflow, zero operands, and out-of-width bit indices. Six HTTP MCP clients reopened every saved pseudocode, IR, and SSA page after removing the input and snapshot. The native Windows CLI separately reopened a wide multiply result without its input.

Across all 3,228 candidates in stripped Linux x86-64 `gofmt`, 822 instruction occurrences moved from opaque to exact. Complete functions increased from 277 to 293, and partial functions fell from 2,951 to 2,935. All graph IDs, instruction locations, and source bytes matched. Twelve clients across two HTTP MCP servers completed the v23 sweep in 6.568 s, with 10.35 CPU seconds and zero busy replies during the sweep. All 3,228 first pages reopened without the source or snapshot. One read returned backpressure and succeeded on retry. A separate run resumed a v22 sweep and reproduced all 12 old rows and pins byte for byte. The v22 and v23 pins reopened together.

### REA/Ghidra comparison on the linked fixture

Three fresh trials per tool used CPUs 18 and 20 and warm OS page caches on the same Ryzen 9 9950X3D WSL2 host. Cuts Anything ran one stdio MCP worker, persisted the targeted functions, exported pinned pseudocode, and repeated all 85 requests. REA ran Ghidra 12.1.4 with default ELF analysis and exported dossiers for the same targets and repeat pass. Both tools matched all 85 LLVM function extents and all 425 instruction starts. Only the Cuts Anything pseudocode was evaluated against the native register, memory, and flag oracle.

| Tool | Median through first export | Median CPU through shutdown | Median peak RSS | Median warm repeat |
| --- | ---: | ---: | ---: | ---: |
| Cuts Anything MCP | 1.085 s | 0.46 s | 19,976 KiB | 0.950 ms |
| REA/Ghidra | 8.025 s | 13.95 s | 641,728 KiB | 2.140 ms |

The median Cuts Anything pinned read alone took 0.353 ms. The release Cuts Anything MCP SHA-256 was `4864bffaecd6e0b26bd7d90196f203a6a2bb342db5b851abb5e987eb21af72a5`. The ELF SHA-256 was `3a2335429fbb5a1392c4806a327217c8667af98813a07d1c9f93f00a3db02358`. The WSL fixture and oracle, `verify.py`, `compat.py`, `coverage-go.json`, `cuts-bitmul-three-trials.json`, and `three-trials.json` are in `/tmp/cuts-x86-bitmul-20261119`. The Go replay report is `/tmp/cuts-go-runtime-20261119/go-sweep-uzytteuk/report.json`.

## ARM64 Advanced SIMD logic and single-register memory

Clang 18 and LLD linked the same 113 functions into ELF and Mach-O with 479 LLVM-recorded instructions. The fixtures cover 64-bit and 128-bit packed logic, the register move alias, bit selects with overlapping operands, and single vector transfers at 8, 16, 32, 64, and 128 bits. Tests exercise scaled and unscaled offsets, pre-index and post-index, `UXTW`, `SXTW`, `SXTX`, `LSL`, and S/D/Q literal loads. The evaluator compares the full output buffer, including untouched bytes, and explicit base-update results. The native oracle runs the exact original code and literal bytes under QEMU and confirms that the instructions preserve NZCV. [Arm A64 ISA reference](https://documentation-service.arm.com/static/6245c734b059dc5ff9a8bdab)

Cuts Anything completed all 113 named functions in both images. Saved graph, IR, and pseudocode source rows matched all 479 instruction positions and 1,916 instruction bytes per format. The independent evaluator of the saved pseudocode matched all 7,232 original-code cases per format. Both tools exported all 113 named addresses and matched the LLVM instruction starts. REA/Ghidra's emitted C matched 7,043 of 7,232 memory and base-update cases per format. The remaining 189 cases come from the upper destination bits after 64-bit `BSL`, `BIT`, or `BIF`. The emitted C preserved those bits, and the original instructions cleared them. The Ghidra C evaluation uses wrappers for pointer and alignment handling and the decompiler's concatenation helpers. It does not evaluate NZCV.

A linked call fixture also confirmed AAPCS64 vector preservation. The callee changed the high half of `v8` and all of `v0` while retaining the low half of `v8`. The saved SSA captured the low-half dependency, left the rest unknown, and marked the `v0` state at the return. The original code output agreed with that dependency under QEMU. The native Windows CLI reopened the same 48 pseudocode lines after the input and snapshot were moved. An interrupted v26 plan resumed with all 12 original result rows and pins, and both the v26 and v27 pins reopened without their input. [AAPCS64 SIMD registers](https://github.com/ARM-software/abi-aa/blob/main/aapcs64/aapcs64.rst#612simd-and-floating-point-registers)

### Concurrent sweep and restart checks

Six clients across two server processes swept the ARM64 image through a ZIP nested in an IPSW and a universal Mach-O slice view. The Mach-O marked its three literal-data ranges with `LC_DATA_IN_CODE`. The slice byte page reported the exact universal file offset, and all 113 results and their paged IR, SSA, and pseudocode reopened byte-identically after the four input snapshots were removed.

The same stripped ARM64 Linux `gofmt` was swept once per profile on fresh WSL2 ext4 stores. Twelve HTTP clients used two servers with `--jobs 7 --sweep-jobs 6`, on CPUs 2/4/6/8 and 10/18/20/22. Each sweep found 3,181 candidates, with 256 complete and 2,925 partial, and zero failures or busy replies. All 3,181 saved graph packs matched byte for byte. The audit checked all 289,752 instruction occurrences against original ELF bytes. IR v15 added exact effects for 478 occurrences at 462 distinct addresses across 101 functions. Pinned first pages for all candidates reopened after moving the inputs.

| Profile | Wall | Server CPU | Higher server peak RSS | Exact instruction occurrences |
| --- | ---: | ---: | ---: | ---: |
| v26 / IR v14 | 6.541 s | 10.52 s | 39,932 KiB | 259,591 |
| v27 / IR v15 | 6.709 s | 10.90 s | 37,828 KiB | 260,069 |

### REA/Ghidra export timings

Three fresh alternating trials per tool and format used CPUs 12/14/16 on the same WSL2 host. Cuts Anything used one stdio worker, persisted the graphs and semantics, and read back each requested result. REA 6.5.0 used Ghidra 12.1.4 with default program analysis and exported dossiers for the same addresses. The first-export measurement includes setup and serialization of all 113 results. CPU and RSS include a warm pass and shutdown.

| Format and tool | Setup median | First export median | CPU median | Peak RSS median | Warm request median |
| --- | ---: | ---: | ---: | ---: | ---: |
| ELF, Cuts Anything | 0.011 s | 1.447 s | 0.65 s | 19,768 KiB | 0.962 ms |
| ELF, REA/Ghidra | 6.473 s | 6.887 s | 14.76 s | 711,424 KiB | 2.032 ms |
| Mach-O, Cuts Anything | 0.010 s | 1.394 s | 0.62 s | 19,812 KiB | 0.973 ms |
| Mach-O, REA/Ghidra | 6.019 s | 6.563 s | 14.10 s | 664,684 KiB | 2.066 ms |

After setup, Ghidra's median export-call phase was 0.459 s for ELF and 0.437 s for Mach-O. The equivalent Cuts Anything phases were 1.436 s and 1.385 s, including graph and semantic publication. All repeated outputs matched within each tool and format.

The ELF and Mach-O fixture SHA-256 values were `eccd079dcda3ba29c7cd8604b1097424eff997b528b34c02a393a2bec6f01c70` and `a8b00361d82f5468965815a1f08a18a20ceccd20ead898e31f6a410daeebe6b5`. The measured MCP SHA-256 was `b0369ffe41ae77d44111b8b1f8ba9aae5ba7683cd8d5e588d5de019f1a1822d5`. The fixture sources, QEMU oracle and timed comparison are under `/tmp/cuts-arm64-vectors-20261119`. The ABI, nested sweep, Go coverage, and v26 compatibility checks are under `/tmp/cuts-a64-semantic-next`. The separate LLVM single-transfer check is `/tmp/cuts-aa64-simd-memory-check-_ofl7xbh/report.json`.

## ARM64 pair and whole-register transfers

The paired ELF and Mach-O fixtures contain 252 functions with 1,862 LLVM-recorded instructions per image. They cover S/D/Q offset, pre-index, and post-index pairs, non-temporal pairs, and one to four whole registers for `LD1` and `ST1` across all eight lane arrangements. The tests include modulo-32 register wrap, register and immediate writeback, and distinct sentinels in the upper halves of narrow destinations. The QEMU oracle runs the original machine bytes and checks complete memory buffers, writeback results, and NZCV.

Cuts Anything's saved IR, graph, and pseudocode matched all 1,862 instruction positions and bytes in each format. The independent evaluator ran the actual saved pseudocode and matched **16,128 QEMU cases per format**. REA/Ghidra matched all instruction positions. In the same memory and return checks, Ghidra C matched 12,537 cases per format. All 3,591 differences were confined to the upper halves of registers after 64-bit `LD1` instructions. The emitted C retained old bits where the original machine code cleared them. Ghidra's C test covers memory and explicit return values.

A separate linked big-endian and little-endian ELF fixture mixes `LDR`, `STR`, pair transfers, and `LD1` and `ST1` with different lane widths. Evaluation of the saved IR with the ELF data byte order reproduced all 144 QEMU output bytes per image, including the distinct big-endian lane order. The byte-order fixture also reopened every saved IR, SSA, and pseudocode page with the original inputs offline. [Arm structure instruction reference](https://documentation-service.arm.com/static/67e40f3398aa3c3b6eea6a85) · [LLVM big-endian NEON reference](https://llvm.org/docs/BigEndianNEON.html)

### Parallel sweeps and persistence

Six MCP clients across two servers swept all 252 functions through a universal Mach-O selected from an IPSW containing a nested ZIP. Each saved instruction matched its bytes at the original universal offset. All graph IDs and result rows were durable, and the IR, SSA, and pseudocode pages reopened exactly with the source, archive children, and slice descriptor offline. A v27 sweep interrupted after publishing three results resumed with the original 12 result rows and pins. Its pins and fresh v28 pins reopened together. On the native Windows release, five MCP clients completed all 252 ELF functions and reopened their saved first pages after restart without the source or snapshot.

Two servers with `--jobs 7 --sweep-jobs 6` used CPUs 2/4/6/8 and 10/18/20/22. Twelve clients swept stripped ARM64 `gofmt` from fresh stores. The audit compared all 6,442 graph packs and 592,257 instruction occurrences across both inputs against the original files. The Linux ELF gained 815 exact instruction occurrences across 116 functions, and the Windows PE gained 828 across 119 functions. Complete functions increased from 256 to 258 on ELF and from 260 to 262 on PE. All candidates in the audited pairs reopened their first pseudocode pages with no input. No sweep reported busy or failed results.

| Input and store | Trials per profile | Wall v27 → v28 | CPU v27 → v28 | Higher server peak RSS |
| --- | ---: | ---: | ---: | ---: |
| Linux ELF, WSL2 ext4 | 3 | 6.811 → 7.813 s | 10.92 → 11.44 s | 42,280 → 41,768 KiB |
| Linux ELF, WSL2 tmpfs | 3 | 0.548 → 0.565 s | 3.07 → 3.19 s | 45,068 → 42,420 KiB |
| Windows PE, WSL2 ext4 | 1 | 6.702 → 6.805 s | 11.35 → 11.10 s | 41,388 → 39,912 KiB |

The ELF ext4 wall ranges were 6.324–7.034 s and 6.748–10.006 s. The tmpfs ranges also overlapped. The coverage and stored semantic output differ between profiles.

### REA/Ghidra export timings

Three fresh trials per tool and format ran in separate groups on the same WSL2 CPUs 12/14/16. Cuts Anything imported, persisted, and serialized output for the 252 selected functions. REA 6.5.0 ran Ghidra 12.1.4 with default whole-image analysis and exported dossiers for the same coordinates. CPU and peak RSS include the warm pass and shutdown. Both tools matched the instruction start coverage in every trial.

| Format and tool | Median first export including setup | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: |
| ELF, Cuts Anything | 3.652 s | 1.52 s | 21,028 KiB |
| ELF, REA/Ghidra | 7.936 s | 17.78 s | 794,132 KiB |
| Mach-O, Cuts Anything | 5.805 s | 1.57 s | 21,320 KiB |
| Mach-O, REA/Ghidra | 7.903 s | 18.09 s | 780,240 KiB |

After setup, REA/Ghidra's median export-call phase was about 1.1 s on ELF and 1.2 s on Mach-O. Cuts Anything's export phase includes publishing its graph and semantic packs. The outputs differ in their detail and validated behavior.

The MCP SHA-256 was `1c72a86a0bde46924ad6d252fb803701538639da5c0758830575f84b45043730`. The fixture, oracle, and export reports are under `/tmp/cuts-arm64-vector-pairs-20261119`. The nested, byte-order, compatibility, and Go audits are under `/tmp/cuts-arm64-multireg-next`. The native Windows release check is under `%TEMP%\cuts-native-release-check`.

## Native packed integer arithmetic

The linked ELF fixtures contain 30 x86-64 and 80 AArch64 leaf functions. Each exercises wrapping addition, subtraction, or low multiplication with distinct lane widths and different register aliases or memory operands. The oracle covers values that would propagate a carry or borrow if the whole register were treated as one integer, products wider than a lane, and AArch64 narrow writes observed through a full-register store. The original instructions ran on x86-64 hardware under WSL2 and through QEMU user-mode emulation on AArch64. The execution harness separately checked x86 arithmetic flags and AArch64 NZCV preservation. [Intel instruction reference](https://cdrdv2-public.intel.com/843847/253666-sdm-vol-2a-dec-24.pdf) · [Arm A64 instruction reference](https://documentation-service.arm.com/static/67e40f3398aa3c3b6eea6a85)

| Fixture | Complete functions v28 → v29 | Instructions checked against LLVM | Whole-memory observations matched |
| --- | ---: | ---: | ---: |
| x86-64 | 0 → 30 | 130 | 2,880 |
| AArch64 | 0 → 80 | 400 | 7,680 |

All 110 saved graph IDs matched the v28 baseline. The graph, pseudocode, IR, and SSA reopened exactly in fresh MCP sessions with both copies of each input offline. The evaluator ran the saved pseudocode. In a separate check REA 6.5.0 with Ghidra 12.1.4 matched the same instruction starts and function body sizes. Its emitted C matched all 10,560 whole-memory observations after adapting operand types, partial-register writes, and emitted intrinsics for compilation. The C comparison covers memory outputs. A separate linked x86 fixture confirmed that `paddb` with `[rsp]` records a 128-bit stack read at entry displacement zero and preserves the original five source bytes.

### Stripped executables and sweep compatibility

For each stripped Linux `gofmt`, six MCP sweep clients per server processed up to 32 functions per slice, with two servers sharing a fresh WSL2 ext4 store. Three alternating pairs used CPUs 2/4/6/8 and 10/18/20/22 on the same Ryzen 9 9950X3D host. Median wall and total server CPU cover the sweep phase. The peak RSS column uses the median of the higher server peak in each trial.

| Input | Function candidates | Opaque → exact instructions | Wall v28 → v29 | CPU v28 → v29 | Peak RSS v28 → v29 |
| --- | ---: | ---: | ---: | ---: | ---: |
| AArch64 ELF | 3,181 | 41 | 6.687 → 6.805 s | 10.65 → 10.92 s | 41,900 → 39,504 KiB |
| x86-64 ELF | 3,228 | 40 | 8.074 → 6.618 s | 10.94 → 10.76 s | 40,240 → 37,900 KiB |

Wall ranges overlapped on both inputs. All 6,409 compared graph packs matched byte for byte. The audit checked all 580,932 instruction occurrences against the input bytes. The complete-function counts stayed at 258 on AArch64 and 293 on x86-64. Every sweep returned zero failed results and busy replies. The first pair on each architecture reopened all first pseudocode pages with the source and captured input offline. A separate v28 sweep paused after publishing three of 12 rows, then resumed under v29 and reproduced all original rows and pins. All 24 pseudocode pins from the two profiles reopened together after both input paths were moved offline.

### REA/Ghidra export timings

Three alternating pairs per fixture ran serially on the same WSL2 ext4 host, pinned to logical CPUs 12/14/16. Both tools matched every expected instruction start in both fixtures, 530 in total. Each fixture and tool produced the same export digest across repetitions. Export wall time covers setup through writing the selected function results. Cuts Anything imported the fixture, built durable function artifacts, and read back pseudocode. REA ran Ghidra's default image analysis and exported the requested dossiers. GNU time covers the whole command including a warm pass and shutdown. Its RSS is the maximum it accounts for across the process and waited descendants.

| Input | Tool | Median export wall | Median CPU | Median peak RSS | Warm median per function |
| --- | --- | ---: | ---: | ---: | ---: |
| x86-64 | Cuts Anything | 0.402 s | 0.20 s | 18,992 KiB | 0.957 ms |
| x86-64 | REA/Ghidra | 6.535 s | 13.42 s | 736,256 KiB | 4.804 ms |
| AArch64 | Cuts Anything | 0.964 s | 0.47 s | 19,828 KiB | 0.949 ms |
| AArch64 | REA/Ghidra | 6.816 s | 14.80 s | 734,824 KiB | 3.706 ms |

Export wall on x86-64 ranged from 0.389 to 0.409 s in Cuts Anything and 6.328 to 6.698 s in REA/Ghidra. On AArch64 the ranges were 0.957–0.965 s and 6.799–7.247 s. The warm calls repeat graph lookup, decompilation, and pinned read for Cuts Anything and dossier retrieval for REA. Cuts Anything retained 206,672 and 639,032 bytes in its stores and wrote 28,557 and 93,059-byte exports. REA retained 1,527,372 and 4,233,712-byte dossier exports and used 11,932,809 and 11,958,341 logical scratch bytes before teardown. These two workflows retain different artifacts. The per-trial timings, resource measurements, and hash checks are in `/tmp/cuts-packed-timing-pgwa9_bk/report.json` in WSL.

Fixture SHA-256 values were `037e6e024c340feec22e82c57dafc013e031890c18b877b26637afdc10069722` for x86-64 and `36a6171680799b3c8bc7f8cc39e0785da97da8333f6609fe836151de40ddb2c1` for AArch64. The MCP SHA-256 values were `d71121d34a5ecefc578f60ec02717199132b455a598763933ad9e8a9f8ea987e` for v28 and `28efd4ec81ba3f5b02efd04a7d99088fefeece8a7b4c4bca134091a004c56d72` for v29. The oracle fixtures and retained responses are under `/tmp/cuts-packed-oracle-20261119`. The sweep reports and compatibility run are under `/tmp/cuts-packed-sweeps-2wwdmuej` and `/tmp/cuts-packed-compat-3fit9evu` in WSL.

## 32-bit x86 ELF and PE

IR v18 models flat-memory i386 scalar instructions in linked ELF32 and PE32. The profile covers aliased integer registers, supported address computation and memory operands, arithmetic and logical flags, common stack-frame operations, and near transfers. Direct branch and call targets come from the original instruction encoding. ABI-dependent effects at calls, division, x87, and unsupported control transfers retain explicit partial results. A near return models the control transfer and reports the encoded cleanup and tracked EAX state. Static i386 data cross-references remain open. Historical Go discovery measurements are withheld; see [evidence status](evidence-status.md).

Clang and LLD built the same scalar corpus for ELF32 and PE32. The ELF executed on x86 hardware under WSL2 and the PE executed on Windows. Both checked the same 12 result cases. Cuts Anything's 18 targeted graphs matched all 80 expected instruction addresses and byte sequences and all six reviewed direct transfers against LLVM and Ghidra 12.1.4. An independent saved-IR evaluator matched the native results for five complete functions per format, including wrapping addition, indexed LEA and XOR, preferred-address global loads and stores, and a near return with an eight-byte cleanup. Four functions per format reported explicit partial effects. Two concurrent MCP clients per image, a restarted process, and the CLI returned the same pinned pages. Both whole-image fixture sweeps published all ten candidates, with five complete and five partial and zero failed results. The comparison covers graph evidence and the supported scalar results. Timing from the Ghidra check excludes parts of the cuts workflow.

A second ELF32 executable independently verified an EBP frame and high- and low-byte EAX writes. Saved stack accesses resolved to `esp+4`, `esp+8`, `esp-4`, and `esp-8` at entry, including the saved frame-pointer read on `LEAVE`. Both functions reported complete, and pseudocode preserved the separate AH and AL slices. The loader rejected an ELF labeled i386 with a 64-bit class and a PE32+ labeled i386.

The older v29 build recorded the ELF32 fixture as unsupported with zero candidates. A fresh v30 plan in that same store completed all ten candidate rows. An incoming-reference query on the callee preserved the expected i386 direct-call source. A separate v29 AArch64 plan resumed under v30 from three of 12 rows and reproduced all 12 rows and 24 pack digests from an uninterrupted v29 run. Fresh v30 plans retained the 12 graph IDs and published distinct semantic IDs. All 34 sampled pinned pseudocode pages reopened after restart with both inputs offline.

### Stripped i386 gofmt under v30

The stripped executable and a named build had byte-identical `.text`. Three concurrent HTTP clients swept the 972 discovered candidates in a fresh store on WSL2, with four server jobs and CPUs 20/22/24/26. The workers published 332, 320, and 320 rows, respectively. Twenty-one candidates completed within the profile and 951 reported partial, with zero pending, failed, or unsupported. Discovery hit its 64 KiB gap scan limit and reported 976,999 unexplored executable bytes. The inventory recovered 945 of 3,259 distinct nonempty symbol starts from the named build. Twenty-seven other starts lacked a corresponding symbol entry.

The first run took 0.036 s to prepare and 6.296 s to sweep, with 2.55 CPU seconds and 24,428 KiB peak RSS for the server. The logical store used 137,289,346 bytes. The CLI integrity audit verified all 972 rows. After restart with the original and captured input offline, four concurrent MCP clients reopened the 972 pinned graph and pseudocode pairs. All 13,652 source spans on the first pseudocode pages matched the original address, bytes, and instruction size in the pinned graphs.

A second run raised the gap scan limit to 2 MiB and scanned all 976,999 gap bytes. It found the same 972 starts, including the same 945 symbol matches (29.0%), and produced identical status counts. The sweep took 6.34 s and the server peaked at 22,664 KiB RSS. The scanned bytes remained unexplored by reachable code discovery.

Timing covers the discovered inventory at the stated limits. The linked and Go fixtures, independent LLVM and Ghidra evidence, and reports are under `/tmp/cuts-i386-oracle` in WSL. The frame and compatibility reports are `/tmp/cuts-i386-frame-oracle-zmlg0gvn/report.json` and `/tmp/cuts-i386-compatibility-yoewmjv5/report.json`. The measured MCP SHA-256 was `83ed197cd7d3eb757659fad3d791a7c8b598b4b8b2e68725b1f3b87e41494561`.

### i386 integer effects under v32

IR v19 lifts `INC`, `DEC`, `NEG`, `NOT`, `ADC`, `SBB`, `SHL`/`SAL`, `SHR`, `SAR`, `SETcc`, `CMOVcc`, register `XCHG`, explicit two- and three-operand `IMUL`, `BSF`, `BSR`, and the accumulator sign-extension instructions `CBW`, `CWDE`, `CWD`, and `CDQ`. Carry arithmetic uses incoming CF to compute both result and flags. Shifts use a five-bit count with zero preserving flags. A memory shift with a potentially zero masked count is opaque because the IR cannot express the conditional memory write. Memory `XCHG` is implicitly locked and remains opaque. [Intel instruction set reference](https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html)

Clang and LLD built 298 instruction probes each for ELF32 under WSL2 and PE32 under Windows WoW64. The original binaries produced identical traces for all 17,988 inputs. For 289 exact probes per format, an independent saved-IR evaluator reproduced all 16,548 defined-input observations. The nine runtime-count memory shift probes remained explicitly opaque. The checks covered byte, word, and dword state, all 16 conditional encodings, flags across carry and borrow boundaries, register aliasing, and memory forms. LLVM matched 596 instruction addresses and byte spans per image. A new process reopened all 298 saved IR documents per image with both input copies offline.

SSA and pseudocode checks on ADC and both distinct-register and same-root XCHG verified the pre-instruction values and resulting EAX definitions. The native Windows CLI reproduced the graph and semantic IDs for the three PE probes. From an interrupted v31 Go sweep with five rows published, v32 reproduced all 24 results and 48 pack digests from an uninterrupted run. A fresh v32 plan reused the 24 graph IDs and wrote 24 new semantic IDs.

Historical v31-to-v32 stripped-Go whole-image measurements are withheld because the original acquisition and matched receipt are not in the public source proposal. The instruction probes above describe a narrower, separately checked behavior change; they do not establish whole-image coverage or a speed lead. A public Go comparison must follow the [corpus policy](corpus-policy.md) and [evidence gate](evidence-status.md).

### i386 FS and GS memory

IR v21 accepts explicit FS and GS overrides for supported i386 scalar memory operations. It preserves the decoded 16- or 32-bit offset width and wraps the sum of the offset and segment base to 32 bits. SSA binds each segment base as a separate runtime input. LEA uses the decoded offset alone. Segmented addresses stay separate from ordinary entry-relative stack slots. Segment-register writes, segment setup, and fault behavior remain outside the model. [Intel protected-mode memory management](https://cdrdv2-public.intel.com/843856/253668-sdm-vol-3a-dec-24.pdf)

An ELF32 probe executed on WSL2 with separate FS and GS bases in its own process. The saved IR reproduced the native indexed reads and writes, byte and high-byte results, 16-bit offset wrap, 32-bit linear wrap, and flat LEA. A PE32 probe executed under Windows WoW64 and checked read-only FS loads against the thread ID returned by Windows. Cuts Anything went from 17 exact and ten opaque instructions to all 27 exact in the ELF probe, and from 12 exact and four opaque to all 16 exact in the PE probe. WSL and native Windows builds produced identical graph and semantic IDs. With both source and captured copies offline, the native Windows CLI reopened the IR, SSA, and pseudocode. SHA-256 verified both semantic documents per image and all 43 source-bearing pseudocode rows matched the original instructions. The fixtures and reports are under `C:\tmp\cuts-i386-segment-oracle`.

The matched whole-image test used the two Go 1.27.4 `gofmt` artifacts from the [v33 call benchmark](native-call-abi.md#i386-go-stack-calls). The PE is Go-linker-stripped with objcopy-normalized headers and digest `5b9f3f638f0143fadc561f5c51ec2895a8a3dcdbe9f1a714b316102fb22d0c5a`. Both profiles ran on WSL2 ext4 on a Ryzen 9 9950X3D with affinity to CPUs 20/22/24/26. Three concurrent HTTP clients used four server jobs, three sweep jobs, and slices of up to 32 rows. Discovery allowed 8,192 candidates and 250,000 decodes, with gap scanning disabled. Per-function limits were 2,048 blocks and 8,192 instructions.

| Metric | Linux ELF32 v33 → v34 | Windows PE32 v33 → v34 |
| --- | ---: | ---: |
| Candidate count | 3,305 | 3,405 |
| Exact instruction instances | 312,215 → 315,611 | 327,953 → 331,526 |
| Opaque instruction instances | 7,267 → 3,871 | 7,465 → 3,892 |
| Entry-relative stack accesses | 1,487 → 2,009 | 1,348 → 1,874 |
| Functions with added stack accesses | 64 | 67 |
| Complete functions | 45 → 50 | 52 → 61 |
| Partial functions | 3,260 → 3,255 | 3,353 → 3,344 |
| Server CPU, full verification run | 9.44 → 9.35 s | 9.90 → 9.76 s |
| Peak server RSS, full verification run | 31,228 → 32,980 KiB | 33,548 → 34,032 KiB |
| Logical store bytes | 448,156,395 → 455,523,423 | 462,199,652 → 470,465,985 |

All 6,969 instructions that changed lift status went from opaque to exact. GNU objdump verified the original bytes at all 3,379 changed Linux PCs and 3,554 changed Windows PCs, including the four Windows FS stores. The verifier found zero lost stack annotations and zero ordinary stack labels on those segmented memory accesses. For example, on the fallthrough from the segment load in `runtime.gcAssistAlloc1`, a subtraction of 0x4c from ESP precedes a load from ESP+0x50. The newer build proves that the load at Linux `0x0807a829` and Windows `0x0042f4c7` reads entry ESP+4. A separate stack-splitting `main.direct` test still recorded zero entry-relative accesses on either version. Its slow path contains an unresolved stack-growth call.

Candidate metadata and all 6,710 graph IDs stayed identical. Four MCP clients reopened each pinned graph and first pseudocode page after restart with both inputs offline and matched all 75,283 checked source spans to graph bytes. The two v34 sweeps finished with zero failed, unsupported, or pending results. From an interrupted v33 plan with five published rows, v34 matched 24 result rows and 48 pack digests. A fresh v34 plan reused the same graph pins and wrote new semantic pins.

The full verification runs measured Linux sweep wall time at 21.67 s for v33 and 41.71 s for v34. The Windows PE runs measured 23.99 s and 21.54 s. Two fresh alternating Linux pairs repeated with the same limits and no parallel verification work. V33 took 21.04 and 21.48 s and v34 took 21.07 and 20.78 s. Server CPU was 9.10–9.43 s on v33 and 9.40–9.52 s on v34. Peak server RSS ranged from 32,944–33,364 KiB on v33 and 33,092–33,684 KiB on v34. The initial 41.71 s result did not recur. These samples give the observed cost at matched coverage and are too few to establish a speed difference.

The detailed comparison and stack-access coordinate changes are under `/tmp/cuts-i386-segment-sweeps` in WSL. The upgrade report is `/tmp/cuts-i386-segment-compat-j7emjb22/report.json`. The measured v34 MCP SHA-256 was `b1167a408978454baeb8c03ba9d981c7f792665d1c79efa97502423be2fc388f`.

## ARM32 and Thumb ELF

V35 supports linked little-endian ARM ELF32. It uses the ELF entry tag, function symbols, and validated `$a`, `$t`, and `$d` mapping ranges. A sectionless sweep starts in the entry's mode and can pass the target mode of a direct branch-and-link instruction to a discovered callee. The sweep records that mode independently of the canonical byte address. IR v22 lifts an initial subset of scalar register and immediate arithmetic, word loads and stores, and direct transfers. Conditional execution, unresolved transfers, and call and return state can leave partial results. ARM32 static data references and non-ELF loaders remain open. [Arm ELF ABI](https://github.com/ARM-software/abi-aa/blob/main/aaelf32/aaelf32.rst)

Clang and LLD linked the same mixed A32 and Thumb-2 text with each entry mode. Each linked image was tested with symbols, stripped of symbols, and without section headers. QEMU ARM ran all six images and observed exit status 113 for each A32 entry and 117 for each Thumb entry. On the symbol-bearing variants, LLVM and Ghidra 12.1.4 independently confirmed the original instruction bytes, both directions of direct interworking calls, loop edges, and literal pools.

V35 and Ghidra discovered four starts per symbol-bearing variant and three per stripped or sectionless variant. The MCP check matched all 20 candidate and graph modes, instruction addresses and bytes, branch successors, and direct call targets across those variants. Concurrent clients reopened each saved graph and pseudocode pair after restarting with an empty import root. A separate sectionless Thumb reference index recovered calls from `0x10040` to A32 `0x10010` and from `0x10022` to Thumb `0x1002a`. Native Windows reproduced the WSL graph and semantic pins for the symbol-bearing Thumb entry.

Go 1.27.4 built an ordinary Linux ARMv7 `gofmt` binary that formatted a sample under QEMU. Go's `debug/gosym` and `go tool nm` agreed on 3,257 starts and names in the unstripped fixture. Cuts Anything returned all 3,257 starts and 3,256 exact names among 3,302 candidates. At one shared address it returned the ELF alias `runtime.text`. Of the 45 additional candidates, 44 were inferred direct-call targets inside the Go oracle ranges and one was an ELF symbol start.

The A32 `main.main` graph was complete, with all 111 reachable instructions matching Go objdump across its 120 linear instructions. In particular, the positive post-indexed A32 word load from SP into PC at `0x16ade0` is recognized as a return. Its partial IR reads the target at the original stack pointer and records SP writeback. [Arm A32 LDR immediate](https://support.arm.com/documentation/ddi0406/cb/Application-Level-Architecture/Instruction-Details/Alphabetical-list-of-instructions/LDR--immediate--ARM-)

The `gofmt` sweep used a Ryzen 9 9950X3D WSL2 host, ext4 scratch, affinity to CPUs 20/22/24/26, four server jobs, and three concurrent HTTP clients with three sweep jobs. Discovery allowed 8,192 candidates and 250,000 instruction decodes, with gap scanning disabled. It decoded 248,531 instructions and reported 448,972 unexplored executable bytes. The sweep processed all 3,302 candidates in 22.34 seconds with 9.57 server CPU seconds and 39,708 KiB peak RSS. Semantic results were all partial, with zero failed, unsupported, or pending rows. After restart with the original and captured input moved aside, four clients reopened all 3,302 pinned graph and first pseudocode pages and verified 38,384 source spans against graph bytes. The resource figures are for this Cuts Anything workload.

V34 recorded zero candidates for the sectionless Thumb fixture. V35 created a new plan with three while retaining the older manifest. On an interrupted v34 i386 plan, v35 reproduced 24 old rows and 48 graph and semantic pack digests. A new plan reused the same graph IDs and wrote new semantic IDs.

The fixtures, Ghidra and LLVM exports, and replay scripts are in `/tmp/cuts-arm32-oracle` in WSL. The `gofmt` SHA-256 was `e583fe2def79650e4392e06afaeb1ed44d9ca3f7b54cf4f58372722873583b44`. The final MCP SHA-256 was `0a320a173f654eaca6efd297363895146b12e6dcec61e832dfde17e99baa1ff4`. The upgrade and cross-reference reports are `/tmp/cuts-arm32-compat-p8_0cdr5/report.json` and `/tmp/cuts-arm32-xrefs-8h80nkbx/report.json`.

### ARMv7 flags, branches, and stack frames

IR v23 models NZCV for supported A32 and Thumb arithmetic and compare operations, and preserves or updates carry according to the operand shifter for supported logical flag writes. It adds direct conditional transfers, CBZ and CBNZ, and predicated register-only operations that leave flags unchanged. Supported PUSH and POP forms use the original SP and write words in register order. BX LR and supported stack-loaded returns retain the raw interworking target. Thumb IT, predicated memory and flag writes, indirect calls, and encodings outside this subset retain partial or opaque effects. [Arm conditional execution](https://support.arm.com/documentation/den0013/0400/ARM-Thumb-Unified-Assembly-Language-Instructions/Instruction-set-basics/Conditional-execution) · [Arm branches](https://support.arm.com/documentation/den0013/0400/ARM-Thumb-Unified-Assembly-Language-Instructions/Branches)

Clang and LLD built two mixed A32 and Thumb fixtures for a Cortex-A9 QEMU profile. Each covered 11 exact functions across 14 input pairs. An independent evaluator of saved IR matched all 154 QEMU return values and NZCV tuples per fixture, including signed overflow, carry, zero tests, stack restoration, and raw return targets. One fixture covered narrow Thumb control and stack transfers. The other exercised wide conditional branches and PUSH.W and POP.W. Each check matched 65 saved instruction spans against LLVM objdump, verified the paged IR and SSA hashes, and checked pseudocode source coordinates. The Windows release reproduced the WSL graph and semantic pins for the wide Thumb stack function and reopened all eight exact instructions and six stack annotations with both inputs offline. A wider instruction fixture retained seven partial functions for unsupported EOR and Thumb MOV forms, and its four exact functions matched all 56 QEMU cases. The fixtures use canonical byte addresses for Thumb.

The v36 sweep repeated the `gofmt` workload above on the same binary and host with the same CPU affinity, discovery caps, and three concurrent MCP sweep clients. It preserved all 3,302 candidate records, graph IDs, and original instruction records. Complete graphs remained 1,858. Every saved decompilation remained partial at the whole-function level. Across 254,926 recorded instruction occurrences, 48,096 opaque and 4,415 partial occurrences became exact.

| Metric | v35 → v36 |
| --- | ---: |
| Exact instruction occurrences | 149,910 → 202,421 |
| Partial instruction occurrences | 23,199 → 18,784 |
| Opaque instruction occurrences | 81,817 → 33,721 |
| Structured diamonds | 0 → 222 |
| Structured loops | 0 → 7 |
| Entry-relative stack accesses | 0 → 756 |
| Client sweep wall | 22.34 → 21.61 s |
| Server CPU | 9.57 → 8.69 s |
| Peak server RSS | 39,708 → 38,048 KiB |

One measured sweep per build provides the resource observations. After restart with both input copies offline, the v36 server reopened the 3,302 v35 graph and first pseudocode pages and the corresponding 3,302 v36 pairs, checking 38,384 and 30,111 source spans respectively. A separate interrupted v35 ARM32 plan with five published rows resumed with all eight result rows and 16 original pack digests matching an uninterrupted run. A fresh v36 plan reused those eight graph pins and wrote eight new semantic pins.

The QEMU and saved IR checks are in `/tmp/cuts-arm32-semantics-oracle`. The matched sweeps and offline replay reports are in `/tmp/cuts-arm32-control-sweep`. The compatibility report is `/tmp/cuts-arm32-v36-compat-ooia38yu/report.json`. The measured v36 MCP SHA-256 was `feaacfdbd19351507a01ace335f6edf24ce8fdd7e1cf66368ba0a70d75faae56`.

### Thumb IT blocks

IR v24 uses the condition recorded for each Thumb IT slot to model supported register writes and final direct branches. Supported narrow arithmetic forms keep NZCV unchanged inside the block where specified by the encoding. Predicated stores, returns, and unresolved call and flag effects retain partial coverage. An ambiguous or malformed IT slot retains an explicit diagnostic, and rows reached solely through a conflicting Thumb IT entry are dropped. [Arm Thumb-2 conditional execution](https://developer.arm.com/community/arm-community-blogs/b/architectures-and-processors-blog/posts/condition-codes-3-conditional-execution-in-thumb-2)

Clang and LLD 18.1.3 built a Thumb-2 fixture with single-slot, then/else, repeat, four-slot, and final-branch cases. An independent evaluator of the saved IR matched all 10 QEMU 8.2.2 Cortex-A9 return and NZCV pairs for the five exact functions. The predicated store and return kept partial status, and the nested IT and early PC transfer were opaque. The check verified the paged IR and SSA digests and the recorded source bytes.

Targeted runs on Debian Bookworm ARMHF `busybox-static` `1:1.35.0-4+deb12u1+b1` used the matching debug symbols. QEMU's Thumb translation trace agreed with LLVM on the bytes at all 164 observed IT addresses. All Cuts Anything instruction rows in the sampled functions matched original ELF load bytes. Seven guarded writes and one partial predicated store were checked at observed IT sites. The two `seq_main` interior probes each recovered 27 instruction rows and all three observed IT markers. From the function entry, traversal ends at the unsupported `vpush` at `0x8fbc0`.

| BusyBox function | v36 graph rows | v37 graph rows | Ghidra 12.1.4 boundaries |
| --- | ---: | ---: | ---: |
| `vgetopt32` | 27 | 400 | 400 |
| `main` | 20 | 36 | 35 |
| `strcmp` | 4 | 87 | 221 |
| `seq_main` | 6 | 6 | 151 |

Every `vgetopt32` boundary matched Ghidra. The v37 IR for that function contains 273 exact, 18 partial, and 109 opaque rows. For `main`, v37 recovered all 35 Ghidra boundaries and an additional Thumb `NOP`. The comparison scores instruction boundaries for selected functions.

A bounded BusyBox sweep used three concurrent MCP clients, four server jobs, and three sweep jobs on an AMD Ryzen 9 9950X3D under WSL2. Both builds used the same symbol-restored ELF, fresh ext4 stores, affinity to logical CPUs 20, 22, 24, and 26, and slices of up to 32 functions. The discovery limits were 8,192 candidates and 250,000 decode attempts, with gap scanning disabled. Both builds published the same 4,221 candidate addresses exactly once. Five partial v36 results became complete in v37. The other 4,216 retained their status. Neither run had failed, unsupported, or pending results.

| Metric | v36 → v37 |
| --- | ---: |
| Discovery instructions | 219,604 → 249,376 |
| Unexplored executable bytes | 707,382 → 631,270 |
| Complete decompilations | 41 → 46 |
| Client wall from discovery through final result paging | 47.36 → 35.51 s |
| Server CPU | 12.48 → 14.45 s |
| Peak server RSS | 35,536 → 44,728 KiB |

CPU and RSS cover the server lifetime, including input import and sampled reads. This was one run per build with different decoded coverage, and v37 reached the discovery decode limit. Four clients on fresh servers reopened 35 sampled graph and pseudocode pairs per build after both input copies were moved offline. The verification matched 430 v36 and 458 v37 instruction spans against the stripped ELF. The matching symbol-restored ELF SHA-256 was `70deb3ff619ad5acbe2feb5d1bc12cc7c25f9ee1a4d6f7bc71aeebc5191eedf4`. The replay script and reports are `/tmp/cuts-busybox-thumb-sweep.py` and `/tmp/cuts-busybox-thumb-sweep-mlkn0io0` in WSL.

V37 resumed an interrupted v36 sweep and reproduced all 10 result rows and artifact IDs from an uninterrupted v36 run. The CLI reopened legacy and current graph, pseudocode, IR, SSA, and branch reference results with the snapshot moved offline. Two HTTP MCP clients completed separate legacy slices concurrently, then retrieved a pinned legacy graph and the new conditional branch reference while the snapshot was offline. The new index records the encoded `01e0` branch at `0x20104` targeting `0x2010a`. On Windows, the CLI produced the same graph and decompilation IDs as Linux for a targeted analysis of the branch fixture and reopened its saved pseudocode and IR with both the original and captured input offline.

The Linux CLI SHA-256 was `ccfcba0c4b838d966afa46c523e3e391f8f83c6f5b2ed57deb53bc0ea422957f`, and the Linux MCP server SHA-256 was `6dc0056f6277dff7572f8427023dd9d225ec8b551a03b541312b64387b2f8b40`. The compiled fixture SHA-256 was `94dcccf2767bcf998d367907c4c7e0de93ecde201b59d5f3d3fde8fd4a261331`. The original stripped BusyBox SHA-256 was `9b89dbebc390b4b9174a449df18b422892387bf35717a63cf1e0aef5b4e8dcfe`. Validation reports are in `/tmp/cuts-thumb-it-oracle/final-release-8YBwtCWJ`, `/tmp/cuts-thumb-it-crossover-smmq0m1x`, and `/tmp/cuts-thumb-it-mcp-op91znbp` in WSL. The Windows report is under `%TEMP%\cuts-thumb-it-windows-daab7ec4f71241eaa576ed7933d78c1b`.

### ARM32 preload hints and memory transfers

IR v25 models validated preload instructions as hints with no change to register, flag, or ordinary memory state. The A32 and Thumb decoders also follow verified VFP stack and scalar operations. `VPUSH` writes consecutive 32-bit words below the incoming SP in little-endian order. `VPOP` restores those words, grouping S-register pairs into the appropriate 64-bit D register and retaining any untouched half. Both operations apply stack writeback on the successful path. Scalar VFP computations remain opaque. [Armv7 instruction set assembly guide](https://documentation-service.arm.com/static/5e7b6a6216d2907d594035c4)

Clang and LLD 18.1.3 assembled the fixtures. An independent evaluator of the saved IR matched QEMU 8.2.2 Cortex-A9 for the A32 and Thumb stack deltas, D1/D2 and D31 bit patterns, odd S-register lists, and the unchanged sibling half. Two separate five-instruction functions produced complete saved IR and SSA. In each, the odd S-register write retained its dependency on the prior D-register definition. The scalar fixture checked Thumb register-offset and immediate accesses, sign and zero extension, and word literal loads with positive and negative A32 and Thumb offsets. The false-predicated null load and VFP stack transfers retained partial effects. The verifier checked the original instruction bytes and the complete paged IR and SSA digests. [Arm LDR literal reference](https://developer.arm.com/documentation/100069/0609/A32-and-T32-Instructions/LDR--PC-relative-)

The targeted BusyBox comparison used the same Debian ARMHF ELF and Ghidra 12.1.4 report as the preceding IT validation. Every sampled v38 instruction was backed by the stripped ELF's load bytes.

| Function | v37 recovered Ghidra boundaries | v38 recovered Ghidra boundaries | Ghidra boundaries |
| --- | ---: | ---: | ---: |
| `strlen` | 1 | 26 | 62 |
| `strcpy` | 2 | 159 | 159 |
| `seq_main` | 6 | 151 | 151 |
| `main` | 35 | 35 | 35 |
| `vgetopt32` | 400 | 400 | 400 |

IR coverage for `seq_main` was 103 exact, 37 opaque, and 11 partial instructions. `strcpy` had 74 exact, 84 opaque, and one partial. The three-instruction `seq_main` epilogue, including its `VPOP`, was exact. `vgetopt32` retained all 400 instruction boundaries and gained 37 exact IR rows, from 273 to 310. Both builds retained one extra `NOP` in `main` outside the compared Ghidra boundaries.

Two independent HTTP MCP clients resumed the remaining two rows of a three-function v37 plan. V38 reproduced the uninterrupted v37 result rows and all graph, pseudocode, IR, and SSA pages. In the same store, a new v38 plan produced its own pins. All three old and all three new pins reopened with both the original and captured inputs offline.

A fresh v37 and v38 BusyBox pair used the same concurrency, discovery caps, and host affinity as the preceding sweep. Each run published all 4,221 candidate addresses exactly once, with zero failed, unsupported, or pending rows. Nine v37 partial results became complete in v38.

| Metric | v37 → v38 |
| --- | ---: |
| Discovery instructions | 249,376 → 249,469 |
| Unexplored executable bytes | 631,270 → 628,842 |
| Complete decompilations | 46 → 55 |
| Client wall from discovery through final result paging | 29.23 → 28.16 s |
| Server CPU | 14.29 → 13.65 s |
| Peak server RSS | 45,372 → 48,456 KiB |

Both runs reached the decode cap. This pair measures each build doing different decoded and semantic work. CPU and RSS cover the server lifetime through the sample reads. Four clients reconnected to fresh servers with both inputs offline and verified 37 sampled graph and pseudocode pairs in each build, covering 461 v37 and 500 v38 original instruction spans. The replay script and reports are `/tmp/cuts-busybox-transfer-sweep.py` and `/tmp/cuts-busybox-transfer-sweep-qkh8fr0z` in WSL.

On Windows, the CLI reproduced the Linux graph and semantic IDs for the five-instruction Thumb VFP fixture. All 20 pseudocode lines and the full SSA digest matched Linux when read after moving both the original and captured input offline. The Windows report is under `%TEMP%\cuts-v38-windows-06426220570641d08e4362b76ae17380`.

The Linux CLI SHA-256 was `18557d4ac9f06f3734a589fbb4f164b52baeaa12afd58dfd18d9df8685b3a284`, and the Linux MCP SHA-256 was `575b82e81e25d83eb09befee458b8554a647ae7bd85a15c2883a6f882b49ba97`. The transfer fixture SHA-256 was `3644f5c0a520662304873b960038548ae5ec5d270d22f1440171daa232408381`. Fixture sources, oracle scripts, and the `final-v38` replays are under `/tmp/cuts-arm32-transfer-oracle` in WSL, and the upgrade report is `/tmp/cuts-v38-legacy-xenk8kbc/report.json`.

### Thumb wide effects and whole-function replay

IR v26 lifts verified Thumb modified immediates, shifted register operations, `MOVT`, scalar indexed loads and stores, and `LDRD` and `STRD`. Indexed transfers preserve access width, sign extension, and pre- or post-index timing relative to the original base. Paired stores write two ordered words in one memory effect. Supported A32 and Thumb unsigned saturating lane operations preserve flags. For modeled Thumb IT comparisons and other pure flag effects, the incoming NZCV guards the update and supplies the flags on the skipped path. Predicated memory effects and unsupported floating-point operations remain explicit gaps. [Arm LDRD reference](https://support.arm.com/documentation/ddi0597/2026-03/Base-Instructions/LDRD--immediate---Load-Register-Dual--immediate--) · [Arm parallel arithmetic errata](https://developer.arm.com/community/arm-community-blogs/b/architectures-and-processors-blog/posts/errors-in-the-definitive-guide-for-arm-cortex-m-book-series)

The compiled Thumb fixture matched all 46 Cortex-A9 QEMU snapshot words in a replay of the saved IR. The cases exercise immediate expansion, operand order, shift bounds, the Thumb PC read, pre- and post-index addresses, dual transfers, and saturated byte lanes. Three conditional compares matched all six incoming and outgoing APSR snapshots, including skipped effects. Twelve representative instructions had the expected SSA read and write dependencies.

| BusyBox function | v38 exact IR | v39 exact IR | Recovered boundaries / Ghidra boundaries |
| --- | ---: | ---: | ---: |
| `strlen` | 10 | 25 | 26 / 62 |
| `strcpy` | 74 | 159 | 159 / 159 |
| `seq_main` | 103 | 125 | 151 / 151 |
| `vgetopt32` | 310 | 384 | 400 / 400 |

The Debian ARMHF BusyBox `strcpy` result has 159 exact instructions in 36 blocks, complete IR and SSA, and zero diagnostics. All instruction boundaries match Ghidra 12.1.4, and every saved byte matches the original ELF. An independent interpreter replayed the persisted IR with 8,768 ordinary input cases spanning 64 source and destination alignment combinations and 137 lengths. Every case matched the return pointer and destination writes of the original routine under QEMU Cortex-A9. The replay checked source and destination guard bytes, visited all 159 instruction starts and all 52 graph edges, and exercised 96,800 taken and 8,032 skipped conditional compares. `strlen` still has gaps in both traversal and effects.

#### Whole-function comparison with Ghidra

Three alternating trials timed `strcpy` at `0x11910` in the same symbol-restored BusyBox ELF. Each trial launched fresh processes on logical CPU 12 of an AMD Ryzen 9 9950X3D under WSL2, with a warmed OS cache and fresh ext4 analysis stores or projects. Cuts Anything imported the ELF and persisted the graph, IR, SSA, and pseudocode. Ghidra 12.1.4 used `-noanalysis` with a script that set Thumb mode, requested recursive disassembly for the target, fixed the function body, emitted decompiled C, and closed the disposable project. All three pairs agreed on the 159 instruction address and size tuples.

| Resource metric, median of three trials | Cuts Anything v39 | Ghidra 12.1.4 |
| --- | ---: | ---: |
| End-to-end wall time | 0.03 s | 9.73 s |
| Process-tree CPU time | 0.01 s | 9.57 s |
| Peak RSS of one measured process | 8,612 KiB | 545,024 KiB |
| Peak sampled aggregate process-tree RSS | 13,768 KiB | 560,724 KiB |

GNU time has 0.01-second resolution. The 5 ms aggregate memory sampler can count shared pages in multiple processes. These are CLI and headless timings for one function, including startup and persistence. Cuts Anything saved 430 paged pseudocode lines. Ghidra emitted 249 C lines. After timing, the three identical Ghidra C outputs were qualified by compiling an ARM32 version with a renamed entry and implementations of the preload hint, concatenation, and saturation intrinsics. This version passed the same 8,768 QEMU harness cases, including return pointer, full destination contents, and source and destination guard bytes. The harness and outputs are in `/tmp/cuts-v39-targeted-timing`, and the compiled Ghidra replay SHA-256 was `bb358a0a7a618dba624786843346700b4bac01c2064a416abf5a63c36a03d3e5`.

#### Durable BusyBox sweep on three MCP clients

Three alternating pairs of fresh ext4 stores repeated the v38 discovery limits and affinity of the preceding sweep. Every run published all 4,221 candidates exactly once. Candidate records and graph pins matched across builds, and discovery recorded 249,469 instructions in each run. All 55 complete v38 candidates stayed complete and 166 partial candidates became complete. There were zero failed, unsupported, or pending results. Four clients on restarted servers reopened 37 sampled graph and pseudocode pairs per trial with both input copies offline, verifying 500 original instruction spans per run.

| Metric | v38 | v39 |
| --- | ---: | ---: |
| Complete decompilations | 55 | 221 |
| Client wall from discovery through result paging, median | 27.84 s | 28.12 s |
| Server CPU, median | 14.07 s | 13.30 s |
| Peak server RSS, median | 45,692 KiB | 38,676 KiB |
| Retained store, apparent bytes | 922,001,545 | 727,815,380 |

Wall times ranged from 27.71 to 28.80 seconds in v38 and 27.73 to 28.61 in v39. Server CPU and RSS include import and sampled reads. Store size includes the captured ELF. The harness and three reports are `/tmp/cuts-busybox-v39-pair.py`, `/tmp/cuts-busybox-v39-pair-_45pd82v`, `/tmp/cuts-busybox-v39-pair-cozufm7y`, and `/tmp/cuts-busybox-v39-pair-ul4qv5bb` in WSL.

In two attempts to upgrade interrupted v38 sweeps, v39 reproduced all 12 legacy result rows from uninterrupted controls. Fresh v39 sweeps reused all 12 graph IDs and issued new semantic pins. A new MCP process reopened and verified all 48 old and new IR and SSA documents after both input copies moved offline.

The Windows CLI reproduced the Linux `strcpy` graph and decompilation IDs. It verified all 430 pseudocode lines and the complete SSA document with both input copies offline. The Windows report is under `%TEMP%\cuts-v39-windows-2fde0cf3ff1c4ad6aabd38755dbc608b`.

The Linux CLI SHA-256 was `1f8c3c2c4bfd7262d63dcffff590bed9a447cfc2162ac874d451b7c6aa2e1ac8`, and the Linux MCP SHA-256 was `97a268d7944be120775e75e432ef9bdada75b3861763ab2fe7597ee520c5cb73`. The fixture sources and pinned replays are under `/tmp/cuts-thumb-wide-oracle` in WSL. The full `strcpy` replay and QEMU harness are in `/tmp/cuts-strcpy-replay`. The upgrade reports are `/tmp/cuts-v39-legacy-xv1vpza1/report.json` and `/tmp/cuts-v39-wide-1jhc2l1h/report.json`.

### ARM32 byte carries and whole-function strlen replay

V40 follows ARM and Thumb `UADD8` and `SEL` and gives their byte and APSR.GE effects independent SSA definitions. It also models `CLZ`, `REV`, `REV16`, and `REVSH`. A Cortex-A9 fixture checked result lanes, GE writes, and preservation of NZCVQ. `CLZ` returned 32 for zero, zero for a word with its top bit set, and seven for a word with its highest set bit at bit 24. [Armv7 instruction set assembly guide](https://documentation-service.arm.com/static/5e7b6a6216d2907d594035c4)

The symbol-restored Debian ARMHF BusyBox `strlen` at `0x10340` improved from 26 recovered instructions and 25 exact effects to 62 recovered and 62 exact. All 62 address and size pairs matched LLVM and Ghidra. All instruction bytes matched the original ELF. The result has nine blocks, complete saved graph, IR and SSA, and 146 pseudocode lines. All eight `SEL` consumers used the preceding `UADD8` GE definition, and each instruction appears in pseudocode provenance.

The original routine under QEMU and independent execution of the saved IR passed 3,288 inputs spanning eight alignments, 137 lengths, and three payload patterns. The verifier checked the result, source memory, preserved registers, and SP, and reached all 62 instruction starts across 13 edges. Ghidra's C, compiled with intrinsic helpers and a renamed entry, passed the same harness. The v40 `strcpy` replay also reproduced all 8,768 v39 cases. Reference and replay files are in `/tmp/cuts-strlen-replay` and `/tmp/cuts-strcpy-replay` in WSL.

#### Targeted measurement with shared outcome qualification

Three alternating trials used fresh processes and stores, warmed OS file caches, and the same CPU 12 on the Ryzen 9 9950X3D WSL2 host. Ghidra 12.1.4 used targeted Thumb disassembly and decompilation with whole-image auto-analysis disabled. Cuts Anything imported and stored the complete function. Both runs include process startup and import. After timing, every output matched the one used in the correctness replay. Raw timing report

| Resource, median of three trials | Cuts Anything v40 | Ghidra 12.1.4 |
| --- | ---: | ---: |
| Wall time | 0.04 s | 10.84 s |
| Process-tree CPU time | 0.01 s | 10.41 s |
| Peak RSS of one process | 8,372 KiB | 544,148 KiB |
| Sampled aggregate process-tree RSS | 13,656 KiB | 559,288 KiB |

GNU time has 0.01-second resolution. The 5 ms process-tree sampler can count shared memory in multiple processes. This timing scope covers one targeted function and includes CLI and JVM startup.

The shared oracle uses the linked `STT_FUNC` span, independently decoded instruction boundaries, file-backed byte spans, and the 3,288-case behavior gate. It requires exactly the 62 discovered instruction starts and zero unexplored or extra ranges for this function. The JSON report keeps observations from all tools. Its outer timings measure qualification replay, and the separate raw timing report covers the two repeated end-to-end runs above. Pinned oracle · All qualification outcomes

| Tool and operation | Qualification outcome | Evidence |
| --- | --- | --- |
| Cuts Anything v40 targeted CLI | Qualifies | Exact boundaries and bytes, 3,288/3,288 behavior cases. |
| Ghidra 12.1.4 targeted headless | Qualifies | Exact boundaries and bytes, 3,288/3,288 behavior cases. |
| REA 6.9.0 with Ghidra, function | Initial 75 s watchdog expired. A retry qualified. | The retry recovered the exact body and passed 3,288/3,288 cases after Ghidra auto-analysis. Its 165 s watchdog is a limit, and comparable timings remain pending. |
| Kuna v1.1000 named lookup | Discovery and coverage gate failed | Its C passed 3,288/3,288 cases. Named disassembly included 18 padding starts beyond the function. Supplying the exact extent separately gave all 62 correct spans. |
| Borer v0.3.0 targeted CLI | Behavior and coverage gate failed | Its function, disassembly, and hexdump agreed on all 62 spans. Decompilation retained 16 raw instructions and did not provide the tested function behavior. |
| REA 6.9.0 with Kuna | Function request reached a 35 s watchdog. Pseudocode-only operation passed the behavior gate. | The latter output matched standalone Kuna apart from a trailing newline and passed 3,288/3,288 cases. The provider reported byte reads unsupported. |

The Borer release archive's CLI reports `0.3.0-dev`. REA used Node.js 24.22.1. The REA Ghidra provider was 12.1.4. Upstream Ghidra 12.2 remains a separate comparison. [Kuna v1.1000](https://github.com/Noelo-Lab/kuna/releases/tag/v1.1000) · [Borer v0.3.0](https://github.com/imjustprism/borer/releases/tag/v0.3.0) · [REA 6.9.0](https://github.com/morluto/rea/releases/tag/rea-agents-6.9.0) · [Ghidra 12.2](https://github.com/NationalSecurityAgency/ghidra/releases/tag/Ghidra_12.2_build)

#### Whole BusyBox sweep and offline reads

One fresh pair used the same AMD WSL2 host, ext4 stores, discovery budgets, and three independent HTTP MCP sweep clients used for the v39 replay. Both builds published the same 4,221 candidates once. Complete results increased from 221 to 227, partial results fell from 4,000 to 3,994, and both runs reported zero failed, unsupported, or pending rows. Discovery added eight observed instruction starts within the same decode cap. The measured wall time was 28.45 → 28.10 seconds, CPU 12.79 → 13.40 seconds, peak RSS 40,572 → 40,448 KiB, and retained bytes 727,815,380 → 727,493,626. Four MCP clients on a fresh server reopened 37 sampled graph and pseudocode pairs with both input copies offline. The resource observations represent one pair with different analyzed coverage.

Two MCP clients resumed a legacy v39 plan and verified all ten old and ten new graph and pseudocode sets and 40 exact IR and SSA documents offline. The Windows CLI reproduced the Linux `strlen` pins, its 146 lines, and the complete SSA digest with both input copies offline. The sweep and upgrade reports are `/tmp/cuts-busybox-v40-pair-5gl5pyff` and `/tmp/cuts-v40-legacy-pn_db_iz` in WSL. The Windows report is under `%TEMP%\cuts-v40-windows-fa7e220e71c1479ba448131aedeb1bb2`.
