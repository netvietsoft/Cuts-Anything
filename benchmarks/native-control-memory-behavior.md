# Native control-flow and memory behavior

Three Clang `-O2` functions exercise a conditional store followed by a merged load, a loop bounded to 15 iterations, and loads around a store through a potentially aliased pointer. The oracle covers 256 branch cases, 256 loop cases, and 8,192 alias cases on each architecture. Every case compares the return value and each observable input word.

| Output | Checked instructions | Body bytes | Matching results |
| --- | ---: | ---: | ---: |
| cuts x86-64 | 30 | 68 | 8,704 / 8,704 |
| cuts AArch64 | 29 | 116 | 8,704 / 8,704 |
| REA/Ghidra x86-64 | 30 | 68 | 8,704 / 8,704 |

The x86-64 execution driver links the same ELF that the analyzers inspect. The AArch64 driver runs in QEMU 8.2.2, and LLVM verifies that its three function bodies match the analysis ELF byte for byte. The two native oracles and the three decompiler runs produce the same output SHA-256 `7208fe8d3f90ad4769ce080888eab18e871975e59f3c11d5bdf52e0b5042e135`. The inputs include unsigned wraparound, both branch directions, zero and repeated loop iterations, and same-address and distinct-address aliases.

The cuts checker reads bounded pages of the saved pseudocode and exact SSA JSON. It verifies each document digest and compares the rendered source bytes with LLVM inside the symbol extent. It translates fixed-width register arithmetic, the used flag conditions, 32-bit loads and stores, and lowered and remaining phi values into C. Structured branch and loop order and remaining explicit jump targets are retained. The adapter uses a two-word memory model and commits the word values from the saved memory definition identified at each return. The C translation runs with undefined-behavior sanitization and a step limit.

REA 6.5.0 with Ghidra 12.1.4 found the same instruction starts after normalization of its ELF base address. The execution adapter uses the original emitted statements and expressions with unsigned 32-bit declarations and volatile pointer types from the fixture ABI. Its normalized C produces the same rows under the sanitizer. The gate covers the fixture's signatures, control flow, and two-word state.

The x86-64 analysis ELF has SHA-256 `b2cf3aa3b8d4445d2db7021f0adbd60d51bcccd342031a9ddf626ba40dbadf1e`. The AArch64 analysis ELF has SHA-256 `225afae228e10e71317200ef2e6cdc229bb50a4921a72ad9daf8c28f57429967`. The CLI build used for the behavior gate has SHA-256 `018ff0f882bb43d9331520a6f362175d330a832b2e2be1a195bb34f70f9a3979`.

## x86-64 resource comparison

Three alternating trials used fresh processes, warm OS caches, and affinity to logical CPUs 18 and 20 on the same AMD Ryzen 9 9950X3D WSL2 host with ext4 stores. cuts ran one stdio MCP worker, persisted graph and semantic artifacts, and exported the pinned pseudocode for each address. REA/Ghidra auto-analyzed the input in one session, requested all three dossiers, and retained the JSON responses. Every timed output matched the corresponding instruction starts and pseudocode used in the behavior gate.

| Tool | Wall | CPU | Peak RSS | Warm repeat | Retained bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| cuts MCP | 0.16 s | 0.06 s | 19.57 MiB | 1.111 ms | 64,789 |
| REA/Ghidra | 6.75 s | 11.72 s | 648.02 MiB | 6.224 ms | 83,869 |

Wall, CPU and peak RSS are medians across runs. GNU time includes launch, the initial export, warm repeats and shutdown. Warm repeat latency pools the three calls from each run. The median cuts pinned read alone took 0.385 ms. Retained bytes include cuts's analysis files and each tool's export. REA temporary project data reached 12,285,132 logical bytes at export. Execution of adapted output was outside timing.

The MCP release had SHA-256 `e59bf304f5cd42717536ed8a3d61ff02a6e79a7aaae524b4103d87284247cb09`. Timings and retained output are in the private record `/tmp/cuts-cfg-perf-eq1tg35m`. The historical timing driver is private and must be supplied to repeat this comparison.

## Replay

The inputs, build source, driver, LLVM output and normalized Ghidra C are retained in the private WSL record `/tmp/cuts-cfg-oracle`. The private `check.py` and `arm-oracle.py` drivers were used for decompilation and AArch64 execution checks. Their verified pages, translations and outputs remain in `/tmp/cuts-cfg-behavior-9lph_4m_`.
