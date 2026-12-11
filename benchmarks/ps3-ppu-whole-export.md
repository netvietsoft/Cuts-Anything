# PS3 PPU whole-binary pseudocode

The pinned public RPCS3 `basic.ppu.elf` contains 138 distinct file-backed executable function symbols, including 133 with nonzero size. An independent ELF reader reconciled all 140 original symbol records and all 126 Cell OS `.opd` descriptors with GNU readelf and LLVM. The 89,100-byte ELF has SHA-256 `0151db76af99c9c90973f34c92ec38fb079307c0fb2c2a205b3ec3bf78396b4d`. The stock tools received the binary without reference addresses. [Pinned publisher fixture](https://github.com/RPCS3/ps3autotests/commit/b5cff063354cbfaa8027621f39561e4a2a1543dc)

Each qualifying run published nonempty address-attributed pseudocode for every reference start. Five zero-size starts are part of the reference set without a witnessed body extent. The timing spans process startup, full input analysis, retained native output, full export publication, and exit. Three random-order runs per tool used the same offline WSL2 host, warmed input pages, fresh ext4 output, and logical CPU 22 of an AMD Ryzen 9 9950X3D.

| Tool and exact route | Complete delivery trials | Verified starts with text | Median through exit | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: |
| **Cuts Anything `4b9bee623bc4`**, durable single-worker sweep export | **3/3** | **138/138** | **168.285 ms** | 98.290 ms | 28,452 KiB |
| Stock Ghidra 12.2 PUBLIC, default analysis and stock decompiler, HotSpot `-XX:TieredStopAtLevel=1` | 3/3 | 138/138 | 12.100 s | 10.247 s | 632,180 KiB |
| Borer 0.3.0-dev, stock whole export | 0/3 | 0/138 | Unsupported | — | — |
| RE Argo 0.1.0 `b020f2a`, stock whole export | 0/3 | 0/138 | Unsupported | — | — |

Cuts Anything delivered the full export at 71.9 times the wall-time throughput and used about one twenty-second of Ghidra's peak resident memory. The short-tier JVM cohort retained the same Ghidra export digest as the preceding default-JVM cohort. The separate timed command interval recorded 134.124 ms for Cuts Anything and 12.028 seconds for stock Ghidra with the short JVM settings. The row above uses the outer interval through exit for all qualifying tools. Ghidra retained 2,409,478 logical project bytes and a 241,100-byte text export with mapping. Cuts Anything retained 258,076 store bytes and a 519,170-byte export.

All 138 Cuts Anything functions are marked partial. Their saved IR contains 3,126 exact, 274 partial, and 3,746 opaque instruction rows. The discovery audit reports 46 unexplored ranges covering 5,888 bytes. A fresh offline process reopened all 138 pinned results after detaching the original and the captured input. All graph IDs matched the preceding version, and the timed export had the same digest as the verified offline result. The original-byte receipt is withheld; [corpus policy](corpus-policy.md) describes the public evidence still needed.

Ghidra auto-selected `PowerPC:BE:64:A2ALT` at rebase zero. The first instruction bytes and original offset matched for all 138 starts, and every sized function's body stayed inside its original extent. The decompiler emitted text for all entries. Twenty-nine texts contain warnings, and 57 use an `unaff_` register variable. In 12 import stubs Ghidra reports an unrecovered jump table and renders an indirect jump as a call. The original stub loads the count register and branches through it without setting the link bit. Cuts Anything retains those transfers as unresolved jumps. The common gate measures reference coverage, export latency, and original source mapping. Whole-function behavior remains unqualified on this ELF.

The replay archive `ps3-ppu-whole-export-evidence.zip` has SHA-256 `c947f33e60e42c37ba33fe5892e80ec563bf2771c17ac78709ea9a6194991740`. It contains both timing cohorts, the reference extractor, exact per-start status and diagnostics, offline pin checks, original body bounds, and replay scripts.
