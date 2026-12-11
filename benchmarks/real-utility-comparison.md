# Function-entry discovery on installed GNU utilities

## Stripped GNU ls

Three fresh alternating trials compared the installed GNU `ls` ELF on the same logical CPU. Each tool returned exactly the same 189 function entry addresses in `.text` at `[0x4d70, 0x18f32)`. The gate independently checked 185 LLVM unwind entries and four startup entries. Inventory totals were 402 for cuts, with 19,952 unexplored bytes, and 412 numeric plus 112 external entries for REA/Ghidra. Coverage outside `.text`, function bodies, and decompilation quality were outside the score.

| Tool | Reviewed entries | Median wall | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| cuts 0.1.0 | 189/189 | 0.05 s | 0.04 s | 16.62 MiB |
| REA 6.5.0 / Ghidra 12.1.4 | 189/189 | 23.78 s | 23.50 s | 697.13 MiB |

Input SHA-256 was `2726eb35864608ff34969fbf45ef4afcbba95eefed5ce5653c9c0124c4cd26cf`. Each command tree ran on CPU 10 of the Ryzen 9 9950X3D WSL2 host, with a warm OS page cache and fresh ext4 stores or projects. Timed work included startup, import, inventory export, and shutdown. Ghidra used its default ELF auto-analysis and addresses normalized by the base `0x100000`. The direct call at `0x6df7`, tail jump at `0x6e14`, and initializer and finalizer relocations at `0x21f30` and `0x21f38` account for the four additional reviewed entries.

The timed cuts release SHA-256 was `9de398b99e9e3ed95202fc8c2ea37ebdbab8178de508fe8320bd016ffc417acc`. The subsequent release with decoder and persistence improvements reproduced the same 189-address set. A separate serial CLI sweep of all 402 candidates with the newer binary preserved all graph and decompilation IDs, including 2 complete and 400 partial results. That paired ext4 replay showed no wall-time improvement, with medians of 20.28 s before and 21.13 s after across two trials per build. Inventory measurement and replay scripts are in `/tmp/cuts-sol-perf-20261119`. Raw inventory measurements are in `inventory-replay-oqK7B6Ah/summary.json` and serial sweep measurements in `paired-ls.jsonl`.

## sha256sum rerun

On the stripped x86-64 ELF `/usr/bin/sha256sum` from GNU coreutils 9.4, the current cuts and REA/Ghidra both found all 28 independently reviewed entries in `.text`. The score includes 24 unwind-listed entries and four startup entries. Function body correctness, pseudocode, and entry precision outside `.text` remain unscored.

| Tool | Reviewed `.text` entries | Median wall | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| cuts with ELF lifecycle evidence | 28/28 | 0.04 s | 0.03 s | 16.38 MiB |
| REA/Ghidra | 28/28 | 16.70 s | 16.07 s | 644.35 MiB |

Both engines ran three fresh, alternated inventory trials with the method below. The cuts CLI release SHA-256 was `9eda39639d77ef07e6481f5470a0b6e748d7babc2be24518335cff54a3529942`. It reported 142 total candidates and 7,700 unexplored bytes. A separate sectionless copy retained the program headers and dynamic relocation metadata. With gap scanning disabled, cuts still found the initializer at `0x3b20` and inferred the direct tail target `0x3aa0`. The initializer row cites the relative relocation at array slot `0x9a10`. The target row cites the decoded jump at `0x3b24`. The same inference found `0x6d90` from the initializer thunk at `0x6e10` in the installed `/usr/bin/ls`.

The rerun harness and trial files are in `/tmp/cuts-sha256sum-recheck-1ltu1kmn` in WSL. The headless MCP benchmark used separate pinned cores during part of the rerun.

## Initial benchmark before lifecycle discovery

The initial cuts found all 24 unwind-listed entries and three of the four reviewed startup entries. REA/Ghidra found all 28. This earlier run identified the missing initializer tail target.

| Tool | Unwind-listed entries | Reviewed startup entries | Reviewed `.text` entries | Median wall | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| cuts | 24/24 | 3/4 | 27/28 | 0.04 s | 0.03 s | 16.38 MiB |
| REA/Ghidra | 24/24 | 4/4 | 28/28 | 15.93 s | 15.60 s | 644.09 MiB |

These times cover fresh import and inventory workflows with the observed coverage difference. cuts reported partial discovery, with 7,700 of 19,793 executable load-segment bytes unexplored and unresolved control flow and indirect calls. Its 141 candidates included 27 in `.text`. REA/Ghidra returned 210 entries, including 61 in its external address space and 149 numeric addresses, of which 28 were in `.text`. Every reported entry within the scored address range had reference evidence.

## Reference evidence

LLVM 18.1.3 reported 27 FDE starts from `llvm-dwarfdump-18 --eh-frame`, with 24 inside the half-open `.text` range `[0x2740, 0x6d42)` and three in PLT sections. The gate checks exact entry addresses, including the FDE for the cold fragment at `0x2740`. It counts unwind entries even when multiple entries may belong to one source function.

LLVM disassembly showed an instruction starting at each scored address. To obtain the instruction bytes, `llvm-objcopy-18` removed `.gnu_debuglink`, `.gnu_debugaltlink` and `.note.gnu.build-id` from a separate disassembly copy to disable separate debug-file lookup, then compared the extracted `.text` bytes of both images before `llvm-objdump-18 -d -j .text`. The analyzers received the original bytes.

| Additional entry | Independent evidence | cuts | REA/Ghidra |
| --- | --- | --- | --- |
| `0x3a70` | Direct call at `0x3b07` verified against the original file | Speculative candidate | Found |
| `0x3aa0` | Tail jump at `0x3b24` from the initializer at `0x3b20`. The target has its own return at `0x3ad8`. | Missing | Found |
| `0x3ae0` | `.fini_array` entry at `0x9a18` with an `R_X86_64_RELATIVE` relocation and addend `0x3ae0` | Speculative candidate | Found |
| `0x3b20` | `.init_array` entry at `0x9a10` with an `R_X86_64_RELATIVE` relocation and addend `0x3b20` | Speculative candidate | Found |

## Measurement and replay

The three rounds alternated tool order, starting with cuts in rounds one and three. Each timed command tree used CPU 20 on an AMD Ryzen 9 9950X3D under WSL2 Linux 6.18.58.1, with 32 logical CPUs and about 61 GiB visible RAM. Input, stores and scratch lived on ext4 with a warm OS page cache. Each trial started a new process tree and a fresh store or temporary project. GNU time measured end-to-end wall time, user and system CPU, and peak RSS as accounted for the process and waited descendants. Peak RSS is a maximum, and concurrent memory is outside its scope.

cuts 0.1.0 release ran `import`, `sweep-prepare`, and `sweep-page` with a page limit of 128 until the cursor was exhausted. The workload ended at inventory export. REA 6.5.0 on Node 24.15.0 started one Ghidra 12.1.4 headless session with the default ELF analysis profile and OpenJDK 21.0.13, called `list_procedures`, emitted the addresses and closed the session. Ghidra numeric addresses were normalized by subtracting the ELF load base `0x100000`. The timed commands include their respective drivers, export and shutdown.

| Round | Tool | Wall (s) | User CPU (s) | System CPU (s) | Peak RSS (KiB) |
| ---: | --- | ---: | ---: | ---: | ---: |
| 1 | cuts | 0.04 | 0.02 | 0.01 | 16,788 |
| 1 | REA/Ghidra | 16.39 | 15.00 | 0.95 | 657,152 |
| 2 | REA/Ghidra | 15.93 | 14.70 | 0.90 | 668,948 |
| 2 | cuts | 0.04 | 0.02 | 0.01 | 16,716 |
| 3 | cuts | 0.04 | 0.02 | 0.01 | 16,772 |
| 3 | REA/Ghidra | 15.77 | 14.38 | 0.88 | 659,548 |

The 39,336-byte input SHA-256 was `4d2db56c867e5324e0084c9e897f6360d37517de77ac96f2bd31494223d69a60` before and after measurement. The cuts executable SHA-256 was `5ea071cfe1abe6f0fe0e88b7b99edd67a481835a5efca0ff01b7bacb44a209fc`. The original and disassembly copy both yielded `.text` SHA-256 `ceae6aacf547cda2a30825a4e5c42092c0847a67d6970afd1c52c6ef9b62b70e`. Each engine produced byte-identical inventory output across its three trials. The measured drivers, raw inventories, GNU time output, and LLVM gate are in the WSL scratch directory `/tmp/cuts-sha256sum-bench-sol`. For a rerun, copy the artifact and both drivers (`bench.py` and `inventory.mjs`) into a fresh scratch directory, update their scratch paths and the paths in `final.sh`, and run the driver. Prepare the disassembly copy with the `llvm-objcopy-18` options below, then run `python3 summarize.py` against the new trial outputs.

```sh
llvm-objcopy-18 --remove-section=.gnu_debuglink --remove-section=.gnu_debugaltlink \
  --remove-section=.note.gnu.build-id sha256sum llvm-only
```
