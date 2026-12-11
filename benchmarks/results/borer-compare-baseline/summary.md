# zword versus Borer gate summary

zword `9d9e2cb5b5ea31a5` (e2c7ac38a68d), zword-mcp `857ac11bafc0ae44`, Borer `borer 0.3.0-dev` `7c160f4d5dc06785`.
Host: AMD Ryzen 9 9950X3D 16-Core Processor, Linux 6.18.58.1-microsoft-standard-WSL2 #1 SMP PREEMPT_DYNAMIC Tue Oct 27 00:24:11 UTC 2026 x86_64 x86_64, work dir on ext2/ext3, pinned CPU 12.
Tally of comparable rows: zword wins 94, Borer wins 137, tie or not comparable 18.


## pe-x64-notepad.exe

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 4.63 s | 3.22 s | borer | 1.4x |  |
| 1 sweep | CPU, process tree | 1.58 s | 3.06 s | zword | 1.9x |  |
| 1 sweep | peak RSS | 29.5 MiB | 110.3 MiB | zword | 3.7x |  |
| 1 sweep | retained disk (logical) | 56.0 MB | 1.6 MB | borer | 35.1x | zword store includes its 0.4 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 452 | 523 | borer | 1.2x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 97.7/s | 162.2/s | borer | 1.7x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 5.1% | 100.0% | borer | 19.7x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | wall, whole sweep | 1.07 s | 1.74 s | zword | 1.6x |  |
| 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | CPU, process tree | 1.99 s | 2.90 s | zword | 1.5x |  |
| 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | peak RSS | 29.3 MiB | 126.4 MiB | n/a |  | zword: largest of its concurrent processes, not their sum; not comparable |
| 2 first answer | CLI, fresh process: wall | 36.1 ms | 60.1 ms | zword | 1.7x | zword needs 6 processes; Borer 1 |
| 2 first answer | CLI: CPU | 19.6 ms | 56.1 ms | zword | 2.9x |  |
| 2 first answer | CLI: peak RSS | 19.1 MiB | 55.1 MiB | zword | 2.9x |  |
| 2 first answer | MCP stdio, fresh server: wall | 32.6 ms | 78.4 ms | zword | 2.4x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 32.6 ms | 60.1 ms | zword | 1.8x |  |
| 3 warm read | CLI, fresh process: wall | 9.3 ms | 63.6 ms | zword | 6.8x | zword pages by pin (4 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 19.0 MiB | 55.1 MiB | zword | 2.9x |  |
| 3 warm read | live MCP server: wall per read | 3.44 ms | 1.21 ms | borer | 2.8x |  |
| 3 warm read | live MCP server: peak RSS | 19.0 MiB | 69.3 MiB | zword | 3.6x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 0.0% | 77.5% | borer | inf | n=200; zword ignoring its entry-label jump: 0.0% |
| 4 quality | share goto-free and fallback-free | 0.0% | 95.5% | borer | inf | n=200; zword ignoring its entry-label jump: 12.5% |
| 4 quality | lines per instruction (median) | 3.48 | 0.50 | borer | 6.9x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 66.3% | 77.7% | borer | 1.2x |  |
| 4 quality | share with call arguments (functions with calls) | 0.0% | 93.9% | borer | inf |  |
| 6 agent task | find_function_by_name in one call | no | yes | borer | cannot vs can | no CLI command or MCP tool takes a function or symbol name (source-symbols covers Rust source snapshots only); sweep rows carry no symbol names |
| 6 agent task | find_by_string in one call | no | yes | borer | cannot vs can | no string listing, string search or string-reference tool exists for binaries |
| 6 agent task | find_by_address in one call | no | yes | borer | cannot vs can | no tool maps an interior address to its containing function; analyze at an interior address starts a new graph there |
| 6 agent task | decompile in one call | no | yes | borer | cannot vs can | one MCP call exists (preview_native_function, 1.94 ms) but it returned 128 of 411 lines (128-line cap); the full text needs 3+ calls |
| 6 agent task | xrefs_to in one call | no | yes | borer | cannot vs can | needs import + sweep + xref-build first (xref-build 247.0 ms); with that index one xref-to call answers in 2.3 ms (correct=True, zword rows=5, Borer xrefs=4) |
| 6 agent task | callers in one call | no | yes | borer | cannot vs can | needs import + sweep + xref-build first (xref-build 247.0 ms); with that index one xref-to call answers in 2.3 ms (correct=True, zword rows=5, Borer xrefs=4) |

## pe-x64-ntdll.dll

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 59.15 s | 28.04 s | borer | 2.1x |  |
| 1 sweep | CPU, process tree | 19.51 s | 26.47 s | zword | 1.4x |  |
| 1 sweep | peak RSS | 29.9 MiB | 140.5 MiB | zword | 4.7x |  |
| 1 sweep | retained disk (logical) | 989.0 MB | 15.0 MB | borer | 66.1x | zword store includes its 2.6 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 6240 | 4690 | zword | 1.3x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 105.5/s | 167.2/s | borer | 1.6x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 12.8% | 100.0% | borer | 7.8x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | wall, whole sweep | 14.27 s | 5.46 s | borer | 2.6x |  |
| 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | CPU, process tree | 29.89 s | 26.89 s | borer | 1.1x |  |
| 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | peak RSS | 30.1 MiB | 219.7 MiB | n/a |  | zword: largest of its concurrent processes, not their sum; not comparable |
| 2 first answer | CLI, fresh process: wall | 38.9 ms | 465.7 ms | zword | 12.0x | zword needs 5 processes; Borer 1 |
| 2 first answer | CLI: CPU | 20.2 ms | 437.7 ms | zword | 21.7x |  |
| 2 first answer | CLI: peak RSS | 21.3 MiB | 75.4 MiB | zword | 3.5x |  |
| 2 first answer | MCP stdio, fresh server: wall | 37.2 ms | 520.9 ms | zword | 14.0x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 37.2 ms | 465.7 ms | zword | 12.5x |  |
| 3 warm read | CLI, fresh process: wall | 7.6 ms | 501.8 ms | zword | 65.8x | zword pages by pin (3 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 21.2 MiB | 76.8 MiB | zword | 3.6x |  |
| 3 warm read | live MCP server: wall per read | 2.51 ms | 1.08 ms | borer | 2.3x |  |
| 3 warm read | live MCP server: peak RSS | 21.2 MiB | 84.5 MiB | zword | 4.0x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 0.0% | 74.5% | borer | inf | n=200; zword ignoring its entry-label jump: 0.0% |
| 4 quality | share goto-free and fallback-free | 0.0% | 85.5% | borer | inf | n=200; zword ignoring its entry-label jump: 8.0% |
| 4 quality | lines per instruction (median) | 3.55 | 0.57 | borer | 6.2x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 0.0% | 88.2% | borer | inf |  |
| 4 quality | share with call arguments (functions with calls) | 0.0% | 94.4% | borer | inf |  |
| 6 agent task | find_function_by_name in one call | no | yes | borer | cannot vs can | no CLI command or MCP tool takes a function or symbol name (source-symbols covers Rust source snapshots only); sweep rows carry no symbol names |
| 6 agent task | find_by_string in one call | no | yes | borer | cannot vs can | no string listing, string search or string-reference tool exists for binaries |
| 6 agent task | find_by_address in one call | no | yes | borer | cannot vs can | no tool maps an interior address to its containing function; analyze at an interior address starts a new graph there |
| 6 agent task | decompile in one call | no | yes | borer | cannot vs can | one MCP call exists (preview_native_function, 3.82 ms) but it returned 128 of 290 lines (128-line cap); the full text needs 3+ calls |
| 6 agent task | xrefs_to in one call | no | yes | borer | cannot vs can | needs import + sweep + xref-build first (xref-build 1.23 s); with that index one xref-to call answers in 3.8 ms (correct=True, zword rows=1, Borer xrefs=1) |
| 6 agent task | callers in one call | no | yes | borer | cannot vs can | needs import + sweep + xref-build first (xref-build 1.23 s); with that index one xref-to call answers in 3.8 ms (correct=True, zword rows=1, Borer xrefs=1) |

## pe-x64-shell32.dll

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 209.78 s | 156.34 s | borer | 1.3x |  |
| 1 sweep | CPU, process tree | 73.45 s | 148.36 s | zword | 2.0x |  |
| 1 sweep | peak RSS | 30.1 MiB | 383.4 MiB | zword | 12.7x |  |
| 1 sweep | retained disk (logical) | 1955.4 MB | 71.3 MB | borer | 27.4x | zword store includes its 8.1 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 20000 | 34261 | borer | 1.7x | zword candidates vs Borer indexed functions; zword capped at 20,000 |
| 1 sweep | throughput (functions/s) | 95.3/s | 219.1/s | borer | 2.3x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 0.2% | 100.0% | borer | 487.8x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | wall, whole sweep | 59.68 s | 103.16 s | zword | 1.7x |  |
| 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | CPU, process tree | 103.39 s | 219.24 s | zword | 2.1x |  |
| 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | peak RSS | 29.7 MiB | 537.6 MiB | n/a |  | zword: largest of its concurrent processes, not their sum; not comparable |
| 2 first answer | CLI, fresh process: wall | 74.5 ms | 2.45 s | zword | 33.0x | zword needs 4 processes; Borer 1 |
| 2 first answer | CLI: CPU | 42.4 ms | 2.32 s | zword | 54.8x |  |
| 2 first answer | CLI: peak RSS | 22.8 MiB | 208.7 MiB | zword | 9.2x |  |
| 2 first answer | MCP stdio, fresh server: wall | 64.4 ms | 2.91 s | zword | 45.2x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 64.4 ms | 2.45 s | zword | 38.1x |  |
| 3 warm read | CLI, fresh process: wall | 5.3 ms | 2.13 s | zword | 402.6x | zword pages by pin (2 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 22.8 MiB | 209.1 MiB | zword | 9.2x |  |
| 3 warm read | live MCP server: wall per read | 1.77 ms | 0.96 ms | borer | 1.8x |  |
| 3 warm read | live MCP server: peak RSS | 22.8 MiB | 217.9 MiB | zword | 9.6x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 0.0% | 85.0% | borer | inf | n=200; zword ignoring its entry-label jump: 0.0% |
| 4 quality | share goto-free and fallback-free | 0.0% | 95.5% | borer | inf | n=200; zword ignoring its entry-label jump: 8.5% |
| 4 quality | lines per instruction (median) | 3.32 | 0.47 | borer | 7.0x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 52.0% | 68.6% | borer | 1.3x |  |
| 4 quality | share with call arguments (functions with calls) | 0.0% | 96.4% | borer | inf |  |
| 6 agent task | find_function_by_name in one call | no | yes | borer | cannot vs can | no CLI command or MCP tool takes a function or symbol name (source-symbols covers Rust source snapshots only); sweep rows carry no symbol names |
| 6 agent task | find_by_string in one call | no | yes | borer | cannot vs can | no string listing, string search or string-reference tool exists for binaries |
| 6 agent task | find_by_address in one call | no | yes | borer | cannot vs can | no tool maps an interior address to its containing function; analyze at an interior address starts a new graph there |
| 6 agent task | decompile in one call | no | yes | borer | cannot vs can | one MCP call exists (preview_native_function, 20.35 ms) but it returned 128 of 235 lines (128-line cap); the full text needs 3+ calls |
| 6 agent task | xrefs_to in one call | no | yes | borer | cannot vs can | needs import + sweep + xref-build first (xref-build 1.01 s); with that index one xref-to call answers in 5.5 ms (correct=True, zword rows=1, Borer xrefs=1) |
| 6 agent task | callers in one call | no | yes | borer | cannot vs can | needs import + sweep + xref-build first (xref-build 1.01 s); with that index one xref-to call answers in 5.5 ms (correct=True, zword rows=1, Borer xrefs=1) |

## elf-x64-tar

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 11.23 s | 5.03 s | borer | 2.2x |  |
| 1 sweep | CPU, process tree | 4.68 s | 4.78 s | zword | 1.0x |  |
| 1 sweep | peak RSS | 29.2 MiB | 76.7 MiB | zword | 2.6x |  |
| 1 sweep | retained disk (logical) | 455.5 MB | 2.5 MB | borer | 183.8x | zword store includes its 0.4 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 1033 | 820 | zword | 1.3x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 92.0/s | 162.9/s | borer | 1.8x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 4.0% | 100.0% | borer | 25.2x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | wall, whole sweep | 7.68 s | 2.95 s | borer | 2.6x |  |
| 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | CPU, process tree | 9.58 s | 17.78 s | zword | 1.9x |  |
| 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | peak RSS | 29.8 MiB | 149.1 MiB | n/a |  | zword: largest of its concurrent processes, not their sum; not comparable |
| 2 first answer | CLI, fresh process: wall | 35.7 ms | 115.5 ms | zword | 3.2x | zword needs 5 processes; Borer 1 |
| 2 first answer | CLI: CPU | 18.9 ms | 108.8 ms | zword | 5.8x |  |
| 2 first answer | CLI: peak RSS | 22.8 MiB | 51.8 MiB | zword | 2.3x |  |
| 2 first answer | MCP stdio, fresh server: wall | 33.4 ms | 146.1 ms | zword | 4.4x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 33.4 ms | 115.5 ms | zword | 3.5x |  |
| 3 warm read | CLI, fresh process: wall | 6.9 ms | 115.3 ms | zword | 16.7x | zword pages by pin (3 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 22.8 MiB | 51.9 MiB | zword | 2.3x |  |
| 3 warm read | live MCP server: wall per read | 2.60 ms | 1.12 ms | borer | 2.3x |  |
| 3 warm read | live MCP server: peak RSS | 22.8 MiB | 58.9 MiB | zword | 2.6x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 0.0% | 51.0% | borer | inf | n=200; zword ignoring its entry-label jump: 0.0% |
| 4 quality | share goto-free and fallback-free | 0.0% | 72.0% | borer | inf | n=200; zword ignoring its entry-label jump: 4.0% |
| 4 quality | lines per instruction (median) | 4.24 | 0.58 | borer | 7.3x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 0.0% | 85.2% | borer | inf |  |
| 4 quality | share with call arguments (functions with calls) | 0.0% | 88.0% | borer | inf |  |
| 6 agent task | find_function_by_name in one call | no | yes | borer | cannot vs can | no CLI command or MCP tool takes a function or symbol name (source-symbols covers Rust source snapshots only); sweep rows carry no symbol names |
| 6 agent task | find_by_string in one call | no | yes | borer | cannot vs can | no string listing, string search or string-reference tool exists for binaries |
| 6 agent task | find_by_address in one call | no | yes | borer | cannot vs can | no tool maps an interior address to its containing function; analyze at an interior address starts a new graph there |
| 6 agent task | decompile in one call | no | yes | borer | cannot vs can | one MCP call exists (preview_native_function, 2.34 ms) but it returned 128 of 348 lines (128-line cap); the full text needs 3+ calls |
| 6 agent task | xrefs_to in one call | no | yes | borer | cannot vs can | needs import + sweep + xref-build first (xref-build 258.6 ms); with that index one xref-to call answers in 2.6 ms (correct=True, zword rows=136, Borer xrefs=42) |
| 6 agent task | callers in one call | no | yes | borer | cannot vs can | needs import + sweep + xref-build first (xref-build 258.6 ms); with that index one xref-to call answers in 2.6 ms (correct=True, zword rows=136, Borer xrefs=42) |

## elf-x64-python3.12

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 114.84 s | 81.71 s | borer | 1.4x |  |
| 1 sweep | CPU, process tree | 43.27 s | 77.54 s | zword | 1.8x |  |
| 1 sweep | peak RSS | 29.0 MiB | 276.7 MiB | zword | 9.5x |  |
| 1 sweep | retained disk (logical) | 2508.9 MB | 37.5 MB | borer | 66.9x | zword store includes its 8.0 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 12035 | 11882 | zword | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 104.8/s | 145.4/s | borer | 1.4x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 10.7% | 100.0% | borer | 9.3x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | wall, whole sweep | 57.28 s | 38.58 s | borer | 1.5x |  |
| 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | CPU, process tree | 100.93 s | 128.41 s | zword | 1.3x |  |
| 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | peak RSS | 29.8 MiB | 314.9 MiB | n/a |  | zword: largest of its concurrent processes, not their sum; not comparable |
| 2 first answer | CLI, fresh process: wall | 47.2 ms | 1.40 s | zword | 29.6x | zword needs 6 processes; Borer 1 |
| 2 first answer | CLI: CPU | 26.7 ms | 1.32 s | zword | 49.6x |  |
| 2 first answer | CLI: peak RSS | 22.8 MiB | 129.5 MiB | zword | 5.7x |  |
| 2 first answer | MCP stdio, fresh server: wall | 43.1 ms | 1.52 s | zword | 35.3x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 43.1 ms | 1.40 s | zword | 32.4x |  |
| 3 warm read | CLI, fresh process: wall | 10.0 ms | 1.34 s | zword | 133.7x | zword pages by pin (4 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 22.8 MiB | 129.6 MiB | zword | 5.7x |  |
| 3 warm read | live MCP server: wall per read | 4.22 ms | 1.47 ms | borer | 2.9x |  |
| 3 warm read | live MCP server: peak RSS | 22.8 MiB | 135.0 MiB | zword | 5.9x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 0.0% | 36.0% | borer | inf | n=200; zword ignoring its entry-label jump: 0.0% |
| 4 quality | share goto-free and fallback-free | 0.0% | 60.5% | borer | inf | n=200; zword ignoring its entry-label jump: 6.5% |
| 4 quality | lines per instruction (median) | 4.01 | 0.57 | borer | 7.1x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 0.0% | 85.6% | borer | inf |  |
| 4 quality | share with call arguments (functions with calls) | 0.0% | 97.1% | borer | inf |  |
| 6 agent task | find_function_by_name in one call | no | yes | borer | cannot vs can | no CLI command or MCP tool takes a function or symbol name (source-symbols covers Rust source snapshots only); sweep rows carry no symbol names |
| 6 agent task | find_by_string in one call | no | yes | borer | cannot vs can | no string listing, string search or string-reference tool exists for binaries |
| 6 agent task | find_by_address in one call | no | yes | borer | cannot vs can | no tool maps an interior address to its containing function; analyze at an interior address starts a new graph there |
| 6 agent task | decompile in one call | no | yes | borer | cannot vs can | one MCP call exists (preview_native_function, 7.93 ms) but it returned 128 of 454 lines (128-line cap); the full text needs 3+ calls |
| 6 agent task | xrefs_to in one call | no | yes | borer | cannot vs can | needs import + sweep + xref-build first (xref-build 811.0 ms); with that index one xref-to call answers in 4.0 ms (correct=False, zword rows=0, Borer xrefs=1) |
| 6 agent task | callers in one call | no | yes | borer | cannot vs can | needs import + sweep + xref-build first (xref-build 811.0 ms); with that index one xref-to call answers in 4.0 ms (correct=False, zword rows=0, Borer xrefs=1) |

## elf-a64-gofmt

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 29.15 s | 17.14 s | borer | 1.7x |  |
| 1 sweep | CPU, process tree | 9.85 s | 16.27 s | zword | 1.7x |  |
| 1 sweep | peak RSS | 22.5 MiB | 93.5 MiB | zword | 4.2x |  |
| 1 sweep | retained disk (logical) | 480.7 MB | 12.9 MB | borer | 37.3x | zword store includes its 2.8 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 3181 | 3179 | zword | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 109.1/s | 185.5/s | borer | 1.7x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 9.2% | 100.0% | borer | 10.9x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | wall, whole sweep | 6.20 s | 3.36 s | borer | 1.8x |  |
| 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | CPU, process tree | 13.03 s | 16.78 s | zword | 1.3x |  |
| 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | peak RSS | 29.8 MiB | 189.9 MiB | n/a |  | zword: largest of its concurrent processes, not their sum; not comparable |
| 2 first answer | CLI, fresh process: wall | 31.8 ms | 266.9 ms | zword | 8.4x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 16.0 ms | 252.2 ms | zword | 15.8x |  |
| 2 first answer | CLI: peak RSS | 22.8 MiB | 58.0 MiB | zword | 2.5x |  |
| 2 first answer | MCP stdio, fresh server: wall | 32.2 ms | 318.0 ms | zword | 9.9x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 11.7 ms | 266.9 ms | zword | 22.8x |  |
| 3 warm read | CLI, fresh process: wall | 2.7 ms | 306.5 ms | zword | 113.7x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 22.8 MiB | 58.6 MiB | zword | 2.6x |  |
| 3 warm read | live MCP server: wall per read | 0.94 ms | 1.05 ms | zword | 1.1x |  |
| 3 warm read | live MCP server: peak RSS | 22.8 MiB | 71.1 MiB | zword | 3.1x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 0.0% | 74.5% | borer | inf | n=200; zword ignoring its entry-label jump: 0.0% |
| 4 quality | share goto-free and fallback-free | 0.0% | 83.5% | borer | inf | n=200; zword ignoring its entry-label jump: 7.0% |
| 4 quality | lines per instruction (median) | 4.22 | 0.70 | borer | 6.0x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 0.0% | 100.0% | borer | inf |  |
| 4 quality | share with call arguments (functions with calls) | 0.0% | 98.9% | borer | inf |  |
| 6 agent task | find_function_by_name in one call | no | yes | borer | cannot vs can | no CLI command or MCP tool takes a function or symbol name (source-symbols covers Rust source snapshots only); sweep rows carry no symbol names |
| 6 agent task | find_by_string in one call | no | n/a | n/a |  | no string listing, string search or string-reference tool exists for binaries [Borer not exercised: no plain string found in the sample] |
| 6 agent task | find_by_address in one call | no | yes | borer | cannot vs can | no tool maps an interior address to its containing function; analyze at an interior address starts a new graph there |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 4.28 ms per call; Borer CLI 265.3 ms |
| 6 agent task | xrefs_to in one call | no | yes | borer | cannot vs can | needs import + sweep + xref-build first (xref-build 269.3 ms); with that index one xref-to call answers in 2.9 ms (correct=True, zword rows=2, Borer xrefs=2) |
| 6 agent task | callers in one call | no | yes | borer | cannot vs can | needs import + sweep + xref-build first (xref-build 269.3 ms); with that index one xref-to call answers in 2.9 ms (correct=True, zword rows=2, Borer xrefs=2) |

## macho-arm64-BootabilityBrain

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 222.21 s | 48.19 s | borer | 4.6x |  |
| 1 sweep | CPU, process tree | 50.59 s | 45.74 s | borer | 1.1x |  |
| 1 sweep | peak RSS | 30.9 MiB | 219.6 MiB | zword | 7.1x |  |
| 1 sweep | retained disk (logical) | 2613.1 MB | 34.7 MB | borer | 75.3x | zword store includes its 6.0 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 13881 | 13952 | borer | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 62.5/s | 289.5/s | borer | 4.6x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 15.8% | 100.0% | borer | 6.3x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | wall, whole sweep | 27.41 s | 13.11 s | borer | 2.1x |  |
| 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | CPU, process tree | 61.18 s | 63.19 s | zword | 1.0x |  |
| 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | peak RSS | 31.0 MiB | 300.3 MiB | n/a |  | zword: largest of its concurrent processes, not their sum; not comparable |
| 2 first answer | CLI, fresh process: wall | 39.0 ms | 769.8 ms | zword | 19.7x | zword needs 5 processes; Borer 1 |
| 2 first answer | CLI: CPU | 21.9 ms | 731.8 ms | zword | 33.5x |  |
| 2 first answer | CLI: peak RSS | 22.8 MiB | 102.9 MiB | zword | 4.5x |  |
| 2 first answer | MCP stdio, fresh server: wall | 36.9 ms | 873.9 ms | zword | 23.7x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 36.9 ms | 769.8 ms | zword | 20.8x |  |
| 3 warm read | CLI, fresh process: wall | 7.3 ms | 786.4 ms | zword | 107.9x | zword pages by pin (3 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 22.8 MiB | 103.8 MiB | zword | 4.6x |  |
| 3 warm read | live MCP server: wall per read | 2.19 ms | 0.88 ms | borer | 2.5x |  |
| 3 warm read | live MCP server: peak RSS | 22.8 MiB | 114.2 MiB | zword | 5.0x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 0.0% | 35.5% | borer | inf | n=200; zword ignoring its entry-label jump: 0.0% |
| 4 quality | share goto-free and fallback-free | 0.0% | 78.5% | borer | inf | n=200; zword ignoring its entry-label jump: 12.0% |
| 4 quality | lines per instruction (median) | 5.11 | 0.48 | borer | 10.6x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 0.0% | 100.0% | borer | inf |  |
| 4 quality | share with call arguments (functions with calls) | 0.0% | 93.4% | borer | inf |  |
| 6 agent task | find_function_by_name in one call | no | yes | borer | cannot vs can | no CLI command or MCP tool takes a function or symbol name (source-symbols covers Rust source snapshots only); sweep rows carry no symbol names |
| 6 agent task | find_by_string in one call | no | yes | borer | cannot vs can | no string listing, string search or string-reference tool exists for binaries |
| 6 agent task | find_by_address in one call | no | yes | borer | cannot vs can | no tool maps an interior address to its containing function; analyze at an interior address starts a new graph there |
| 6 agent task | decompile in one call | no | yes | borer | cannot vs can | one MCP call exists (preview_native_function, 7.95 ms) but it returned 128 of 270 lines (128-line cap); the full text needs 3+ calls |
| 6 agent task | xrefs_to in one call | no | yes | borer | cannot vs can | needs import + sweep + xref-build first (xref-build 1.44 s); with that index one xref-to call answers in 6.9 ms (correct=True, zword rows=1, Borer xrefs=1) |
| 6 agent task | callers in one call | no | yes | borer | cannot vs can | needs import + sweep + xref-build first (xref-build 1.44 s); with that index one xref-to call answers in 6.9 ms (correct=True, zword rows=1, Borer xrefs=1) |

## macho-arm64-gofmt

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 48.09 s | 15.87 s | borer | 3.0x |  |
| 1 sweep | CPU, process tree | 10.23 s | 15.05 s | zword | 1.5x |  |
| 1 sweep | peak RSS | 29.2 MiB | 107.6 MiB | zword | 3.7x |  |
| 1 sweep | retained disk (logical) | 496.2 MB | 13.1 MB | borer | 37.9x | zword store includes its 4.2 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 3232 | 3252 | borer | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 67.2/s | 204.9/s | borer | 3.0x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 8.8% | 100.0% | borer | 11.3x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | wall, whole sweep | 8.45 s | 3.80 s | borer | 2.2x |  |
| 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | CPU, process tree | 16.32 s | 18.65 s | zword | 1.1x |  |
| 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | peak RSS | 29.8 MiB | 175.8 MiB | n/a |  | zword: largest of its concurrent processes, not their sum; not comparable |
| 2 first answer | CLI, fresh process: wall | 41.4 ms | 310.2 ms | zword | 7.5x | zword needs 5 processes; Borer 1 |
| 2 first answer | CLI: CPU | 23.2 ms | 282.8 ms | zword | 12.2x |  |
| 2 first answer | CLI: peak RSS | 22.8 MiB | 65.4 MiB | zword | 2.9x |  |
| 2 first answer | MCP stdio, fresh server: wall | 39.2 ms | 388.9 ms | zword | 9.9x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 39.2 ms | 310.2 ms | zword | 7.9x |  |
| 3 warm read | CLI, fresh process: wall | 7.4 ms | 298.3 ms | zword | 40.1x | zword pages by pin (3 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 22.8 MiB | 65.5 MiB | zword | 2.9x |  |
| 3 warm read | live MCP server: wall per read | 2.05 ms | 0.98 ms | borer | 2.1x |  |
| 3 warm read | live MCP server: peak RSS | 22.8 MiB | 71.4 MiB | zword | 3.1x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 0.0% | 74.0% | borer | inf | n=200; zword ignoring its entry-label jump: 0.0% |
| 4 quality | share goto-free and fallback-free | 0.0% | 84.5% | borer | inf | n=200; zword ignoring its entry-label jump: 9.0% |
| 4 quality | lines per instruction (median) | 4.10 | 0.68 | borer | 6.0x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 0.0% | 100.0% | borer | inf |  |
| 4 quality | share with call arguments (functions with calls) | 0.0% | 98.9% | borer | inf |  |
| 6 agent task | find_function_by_name in one call | no | yes | borer | cannot vs can | no CLI command or MCP tool takes a function or symbol name (source-symbols covers Rust source snapshots only); sweep rows carry no symbol names |
| 6 agent task | find_by_string in one call | no | yes | borer | cannot vs can | no string listing, string search or string-reference tool exists for binaries |
| 6 agent task | find_by_address in one call | no | yes | borer | cannot vs can | no tool maps an interior address to its containing function; analyze at an interior address starts a new graph there |
| 6 agent task | decompile in one call | no | yes | borer | cannot vs can | one MCP call exists (preview_native_function, 5.46 ms) but it returned 128 of 332 lines (128-line cap); the full text needs 3+ calls |
| 6 agent task | xrefs_to in one call | no | yes | borer | cannot vs can | needs import + sweep + xref-build first (xref-build 269.7 ms); with that index one xref-to call answers in 2.8 ms (correct=True, zword rows=2, Borer xrefs=2) |
| 6 agent task | callers in one call | no | yes | borer | cannot vs can | needs import + sweep + xref-build first (xref-build 269.7 ms); with that index one xref-to call answers in 2.8 ms (correct=True, zword rows=2, Borer xrefs=2) |

## aarch64-whole fixture

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 5 behaviour replay | oracle vectors passed (share) | 100.0% | 87.5% | zword | 1.1x | zword 3936/3936, Borer 3444/3936; 97-function compiler fixture only |

## zword losses, largest gap first

| # | binary | metric | measure | zword | Borer | gap |
| ---: | --- | --- | --- | ---: | ---: | ---: |
| 1 | pe-x64-notepad.exe | 4 quality | share structured (control keyword, no goto, no raw fallback) | 0.0% | 77.5% | inf |
| 2 | pe-x64-notepad.exe | 4 quality | share goto-free and fallback-free | 0.0% | 95.5% | inf |
| 3 | pe-x64-notepad.exe | 4 quality | share with call arguments (functions with calls) | 0.0% | 93.9% | inf |
| 4 | pe-x64-notepad.exe | 6 agent task | find_function_by_name in one call | no | yes | cannot vs can |
| 5 | pe-x64-notepad.exe | 6 agent task | find_by_string in one call | no | yes | cannot vs can |
| 6 | pe-x64-notepad.exe | 6 agent task | find_by_address in one call | no | yes | cannot vs can |
| 7 | pe-x64-notepad.exe | 6 agent task | decompile in one call | no | yes | cannot vs can |
| 8 | pe-x64-notepad.exe | 6 agent task | xrefs_to in one call | no | yes | cannot vs can |
| 9 | pe-x64-notepad.exe | 6 agent task | callers in one call | no | yes | cannot vs can |
| 10 | pe-x64-ntdll.dll | 4 quality | share structured (control keyword, no goto, no raw fallback) | 0.0% | 74.5% | inf |
| 11 | pe-x64-ntdll.dll | 4 quality | share goto-free and fallback-free | 0.0% | 85.5% | inf |
| 12 | pe-x64-ntdll.dll | 4 quality | share with named call targets (functions with calls) | 0.0% | 88.2% | inf |
| 13 | pe-x64-ntdll.dll | 4 quality | share with call arguments (functions with calls) | 0.0% | 94.4% | inf |
| 14 | pe-x64-ntdll.dll | 6 agent task | find_function_by_name in one call | no | yes | cannot vs can |
| 15 | pe-x64-ntdll.dll | 6 agent task | find_by_string in one call | no | yes | cannot vs can |
| 16 | pe-x64-ntdll.dll | 6 agent task | find_by_address in one call | no | yes | cannot vs can |
| 17 | pe-x64-ntdll.dll | 6 agent task | decompile in one call | no | yes | cannot vs can |
| 18 | pe-x64-ntdll.dll | 6 agent task | xrefs_to in one call | no | yes | cannot vs can |
| 19 | pe-x64-ntdll.dll | 6 agent task | callers in one call | no | yes | cannot vs can |
| 20 | pe-x64-shell32.dll | 4 quality | share structured (control keyword, no goto, no raw fallback) | 0.0% | 85.0% | inf |
| 21 | pe-x64-shell32.dll | 4 quality | share goto-free and fallback-free | 0.0% | 95.5% | inf |
| 22 | pe-x64-shell32.dll | 4 quality | share with call arguments (functions with calls) | 0.0% | 96.4% | inf |
| 23 | pe-x64-shell32.dll | 6 agent task | find_function_by_name in one call | no | yes | cannot vs can |
| 24 | pe-x64-shell32.dll | 6 agent task | find_by_string in one call | no | yes | cannot vs can |
| 25 | pe-x64-shell32.dll | 6 agent task | find_by_address in one call | no | yes | cannot vs can |
| 26 | pe-x64-shell32.dll | 6 agent task | decompile in one call | no | yes | cannot vs can |
| 27 | pe-x64-shell32.dll | 6 agent task | xrefs_to in one call | no | yes | cannot vs can |
| 28 | pe-x64-shell32.dll | 6 agent task | callers in one call | no | yes | cannot vs can |
| 29 | elf-x64-tar | 4 quality | share structured (control keyword, no goto, no raw fallback) | 0.0% | 51.0% | inf |
| 30 | elf-x64-tar | 4 quality | share goto-free and fallback-free | 0.0% | 72.0% | inf |
| 31 | elf-x64-tar | 4 quality | share with named call targets (functions with calls) | 0.0% | 85.2% | inf |
| 32 | elf-x64-tar | 4 quality | share with call arguments (functions with calls) | 0.0% | 88.0% | inf |
| 33 | elf-x64-tar | 6 agent task | find_function_by_name in one call | no | yes | cannot vs can |
| 34 | elf-x64-tar | 6 agent task | find_by_string in one call | no | yes | cannot vs can |
| 35 | elf-x64-tar | 6 agent task | find_by_address in one call | no | yes | cannot vs can |
| 36 | elf-x64-tar | 6 agent task | decompile in one call | no | yes | cannot vs can |
| 37 | elf-x64-tar | 6 agent task | xrefs_to in one call | no | yes | cannot vs can |
| 38 | elf-x64-tar | 6 agent task | callers in one call | no | yes | cannot vs can |
| 39 | elf-x64-python3.12 | 4 quality | share structured (control keyword, no goto, no raw fallback) | 0.0% | 36.0% | inf |
| 40 | elf-x64-python3.12 | 4 quality | share goto-free and fallback-free | 0.0% | 60.5% | inf |
| 41 | elf-x64-python3.12 | 4 quality | share with named call targets (functions with calls) | 0.0% | 85.6% | inf |
| 42 | elf-x64-python3.12 | 4 quality | share with call arguments (functions with calls) | 0.0% | 97.1% | inf |
| 43 | elf-x64-python3.12 | 6 agent task | find_function_by_name in one call | no | yes | cannot vs can |
| 44 | elf-x64-python3.12 | 6 agent task | find_by_string in one call | no | yes | cannot vs can |
| 45 | elf-x64-python3.12 | 6 agent task | find_by_address in one call | no | yes | cannot vs can |
| 46 | elf-x64-python3.12 | 6 agent task | decompile in one call | no | yes | cannot vs can |
| 47 | elf-x64-python3.12 | 6 agent task | xrefs_to in one call | no | yes | cannot vs can |
| 48 | elf-x64-python3.12 | 6 agent task | callers in one call | no | yes | cannot vs can |
| 49 | elf-a64-gofmt | 4 quality | share structured (control keyword, no goto, no raw fallback) | 0.0% | 74.5% | inf |
| 50 | elf-a64-gofmt | 4 quality | share goto-free and fallback-free | 0.0% | 83.5% | inf |
| 51 | elf-a64-gofmt | 4 quality | share with named call targets (functions with calls) | 0.0% | 100.0% | inf |
| 52 | elf-a64-gofmt | 4 quality | share with call arguments (functions with calls) | 0.0% | 98.9% | inf |
| 53 | elf-a64-gofmt | 6 agent task | find_function_by_name in one call | no | yes | cannot vs can |
| 54 | elf-a64-gofmt | 6 agent task | find_by_address in one call | no | yes | cannot vs can |
| 55 | elf-a64-gofmt | 6 agent task | xrefs_to in one call | no | yes | cannot vs can |
| 56 | elf-a64-gofmt | 6 agent task | callers in one call | no | yes | cannot vs can |
| 57 | macho-arm64-BootabilityBrain | 4 quality | share structured (control keyword, no goto, no raw fallback) | 0.0% | 35.5% | inf |
| 58 | macho-arm64-BootabilityBrain | 4 quality | share goto-free and fallback-free | 0.0% | 78.5% | inf |
| 59 | macho-arm64-BootabilityBrain | 4 quality | share with named call targets (functions with calls) | 0.0% | 100.0% | inf |
| 60 | macho-arm64-BootabilityBrain | 4 quality | share with call arguments (functions with calls) | 0.0% | 93.4% | inf |
| 61 | macho-arm64-BootabilityBrain | 6 agent task | find_function_by_name in one call | no | yes | cannot vs can |
| 62 | macho-arm64-BootabilityBrain | 6 agent task | find_by_string in one call | no | yes | cannot vs can |
| 63 | macho-arm64-BootabilityBrain | 6 agent task | find_by_address in one call | no | yes | cannot vs can |
| 64 | macho-arm64-BootabilityBrain | 6 agent task | decompile in one call | no | yes | cannot vs can |
| 65 | macho-arm64-BootabilityBrain | 6 agent task | xrefs_to in one call | no | yes | cannot vs can |
| 66 | macho-arm64-BootabilityBrain | 6 agent task | callers in one call | no | yes | cannot vs can |
| 67 | macho-arm64-gofmt | 4 quality | share structured (control keyword, no goto, no raw fallback) | 0.0% | 74.0% | inf |
| 68 | macho-arm64-gofmt | 4 quality | share goto-free and fallback-free | 0.0% | 84.5% | inf |
| 69 | macho-arm64-gofmt | 4 quality | share with named call targets (functions with calls) | 0.0% | 100.0% | inf |
| 70 | macho-arm64-gofmt | 4 quality | share with call arguments (functions with calls) | 0.0% | 98.9% | inf |
| 71 | macho-arm64-gofmt | 6 agent task | find_function_by_name in one call | no | yes | cannot vs can |
| 72 | macho-arm64-gofmt | 6 agent task | find_by_string in one call | no | yes | cannot vs can |
| 73 | macho-arm64-gofmt | 6 agent task | find_by_address in one call | no | yes | cannot vs can |
| 74 | macho-arm64-gofmt | 6 agent task | decompile in one call | no | yes | cannot vs can |
| 75 | macho-arm64-gofmt | 6 agent task | xrefs_to in one call | no | yes | cannot vs can |
| 76 | macho-arm64-gofmt | 6 agent task | callers in one call | no | yes | cannot vs can |
| 77 | pe-x64-shell32.dll | 1 sweep | share of functions finished without a partial/failed/panic flag | 0.2% | 100.0% | 487.8x |
| 78 | elf-x64-tar | 1 sweep | retained disk (logical) | 455.5 MB | 2.5 MB | 183.8x |
| 79 | macho-arm64-BootabilityBrain | 1 sweep | retained disk (logical) | 2613.1 MB | 34.7 MB | 75.3x |
| 80 | elf-x64-python3.12 | 1 sweep | retained disk (logical) | 2508.9 MB | 37.5 MB | 66.9x |
| 81 | pe-x64-ntdll.dll | 1 sweep | retained disk (logical) | 989.0 MB | 15.0 MB | 66.1x |
| 82 | macho-arm64-gofmt | 1 sweep | retained disk (logical) | 496.2 MB | 13.1 MB | 37.9x |
| 83 | elf-a64-gofmt | 1 sweep | retained disk (logical) | 480.7 MB | 12.9 MB | 37.3x |
| 84 | pe-x64-notepad.exe | 1 sweep | retained disk (logical) | 56.0 MB | 1.6 MB | 35.1x |
| 85 | pe-x64-shell32.dll | 1 sweep | retained disk (logical) | 1955.4 MB | 71.3 MB | 27.4x |
| 86 | elf-x64-tar | 1 sweep | share of functions finished without a partial/failed/panic flag | 4.0% | 100.0% | 25.2x |
| 87 | pe-x64-notepad.exe | 1 sweep | share of functions finished without a partial/failed/panic flag | 5.1% | 100.0% | 19.7x |
| 88 | macho-arm64-gofmt | 1 sweep | share of functions finished without a partial/failed/panic flag | 8.8% | 100.0% | 11.3x |
| 89 | elf-a64-gofmt | 1 sweep | share of functions finished without a partial/failed/panic flag | 9.2% | 100.0% | 10.9x |
| 90 | macho-arm64-BootabilityBrain | 4 quality | lines per instruction (median) | 5.11 | 0.48 | 10.6x |
| 91 | elf-x64-python3.12 | 1 sweep | share of functions finished without a partial/failed/panic flag | 10.7% | 100.0% | 9.3x |
| 92 | pe-x64-ntdll.dll | 1 sweep | share of functions finished without a partial/failed/panic flag | 12.8% | 100.0% | 7.8x |
| 93 | elf-x64-tar | 4 quality | lines per instruction (median) | 4.24 | 0.58 | 7.3x |
| 94 | elf-x64-python3.12 | 4 quality | lines per instruction (median) | 4.01 | 0.57 | 7.1x |
| 95 | pe-x64-shell32.dll | 4 quality | lines per instruction (median) | 3.32 | 0.47 | 7.0x |
| 96 | pe-x64-notepad.exe | 4 quality | lines per instruction (median) | 3.48 | 0.50 | 6.9x |
| 97 | macho-arm64-BootabilityBrain | 1 sweep | share of functions finished without a partial/failed/panic flag | 15.8% | 100.0% | 6.3x |
| 98 | pe-x64-ntdll.dll | 4 quality | lines per instruction (median) | 3.55 | 0.57 | 6.2x |
| 99 | macho-arm64-gofmt | 4 quality | lines per instruction (median) | 4.10 | 0.68 | 6.0x |
| 100 | elf-a64-gofmt | 4 quality | lines per instruction (median) | 4.22 | 0.70 | 6.0x |
| 101 | macho-arm64-BootabilityBrain | 1 sweep | throughput (functions/s) | 62.5/s | 289.5/s | 4.6x |
| 102 | macho-arm64-BootabilityBrain | 1 sweep | wall, whole sweep | 222.21 s | 48.19 s | 4.6x |
| 103 | macho-arm64-gofmt | 1 sweep | throughput (functions/s) | 67.2/s | 204.9/s | 3.0x |
| 104 | macho-arm64-gofmt | 1 sweep | wall, whole sweep | 48.09 s | 15.87 s | 3.0x |
| 105 | elf-x64-python3.12 | 3 warm read | live MCP server: wall per read | 4.22 ms | 1.47 ms | 2.9x |
| 106 | pe-x64-notepad.exe | 3 warm read | live MCP server: wall per read | 3.44 ms | 1.21 ms | 2.8x |
| 107 | pe-x64-ntdll.dll | 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | wall, whole sweep | 14.27 s | 5.46 s | 2.6x |
| 108 | elf-x64-tar | 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | wall, whole sweep | 7.68 s | 2.95 s | 2.6x |
| 109 | macho-arm64-BootabilityBrain | 3 warm read | live MCP server: wall per read | 2.19 ms | 0.88 ms | 2.5x |
| 110 | pe-x64-ntdll.dll | 3 warm read | live MCP server: wall per read | 2.51 ms | 1.08 ms | 2.3x |
| 111 | elf-x64-tar | 3 warm read | live MCP server: wall per read | 2.60 ms | 1.12 ms | 2.3x |
| 112 | pe-x64-shell32.dll | 1 sweep | throughput (functions/s) | 95.3/s | 219.1/s | 2.3x |
| 113 | elf-x64-tar | 1 sweep | wall, whole sweep | 11.23 s | 5.03 s | 2.2x |
| 114 | macho-arm64-gofmt | 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | wall, whole sweep | 8.45 s | 3.80 s | 2.2x |
| 115 | pe-x64-ntdll.dll | 1 sweep | wall, whole sweep | 59.15 s | 28.04 s | 2.1x |
| 116 | macho-arm64-BootabilityBrain | 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | wall, whole sweep | 27.41 s | 13.11 s | 2.1x |
| 117 | macho-arm64-gofmt | 3 warm read | live MCP server: wall per read | 2.05 ms | 0.98 ms | 2.1x |
| 118 | elf-a64-gofmt | 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | wall, whole sweep | 6.20 s | 3.36 s | 1.8x |
| 119 | pe-x64-shell32.dll | 3 warm read | live MCP server: wall per read | 1.77 ms | 0.96 ms | 1.8x |
| 120 | elf-x64-tar | 1 sweep | throughput (functions/s) | 92.0/s | 162.9/s | 1.8x |
| 121 | pe-x64-shell32.dll | 1 sweep | functions discovered | 20000 | 34261 | 1.7x |
| 122 | elf-a64-gofmt | 1 sweep | wall, whole sweep | 29.15 s | 17.14 s | 1.7x |
| 123 | elf-a64-gofmt | 1 sweep | throughput (functions/s) | 109.1/s | 185.5/s | 1.7x |
| 124 | pe-x64-notepad.exe | 1 sweep | throughput (functions/s) | 97.7/s | 162.2/s | 1.7x |
| 125 | pe-x64-ntdll.dll | 1 sweep | throughput (functions/s) | 105.5/s | 167.2/s | 1.6x |
| 126 | elf-x64-python3.12 | 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | wall, whole sweep | 57.28 s | 38.58 s | 1.5x |
| 127 | pe-x64-notepad.exe | 1 sweep | wall, whole sweep | 4.63 s | 3.22 s | 1.4x |
| 128 | elf-x64-python3.12 | 1 sweep | wall, whole sweep | 114.84 s | 81.71 s | 1.4x |
| 129 | elf-x64-python3.12 | 1 sweep | throughput (functions/s) | 104.8/s | 145.4/s | 1.4x |
| 130 | pe-x64-shell32.dll | 1 sweep | wall, whole sweep | 209.78 s | 156.34 s | 1.3x |
| 131 | pe-x64-shell32.dll | 4 quality | share with named call targets (functions with calls) | 52.0% | 68.6% | 1.3x |
| 132 | pe-x64-notepad.exe | 4 quality | share with named call targets (functions with calls) | 66.3% | 77.7% | 1.2x |
| 133 | pe-x64-notepad.exe | 1 sweep | functions discovered | 452 | 523 | 1.2x |
| 134 | pe-x64-ntdll.dll | 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | CPU, process tree | 29.89 s | 26.89 s | 1.1x |
| 135 | macho-arm64-BootabilityBrain | 1 sweep | CPU, process tree | 50.59 s | 45.74 s | 1.1x |
| 136 | macho-arm64-gofmt | 1 sweep | functions discovered | 3232 | 3252 | 1.0x |
| 137 | macho-arm64-BootabilityBrain | 1 sweep | functions discovered | 13881 | 13952 | 1.0x |

## zword wins, largest gap first

| # | binary | metric | measure | zword | Borer | gap |
| ---: | --- | --- | --- | ---: | ---: | ---: |
| 1 | pe-x64-shell32.dll | 3 warm read | CLI, fresh process: wall | 5.3 ms | 2.13 s | 402.6x |
| 2 | elf-x64-python3.12 | 3 warm read | CLI, fresh process: wall | 10.0 ms | 1.34 s | 133.7x |
| 3 | elf-a64-gofmt | 3 warm read | CLI, fresh process: wall | 2.7 ms | 306.5 ms | 113.7x |
| 4 | macho-arm64-BootabilityBrain | 3 warm read | CLI, fresh process: wall | 7.3 ms | 786.4 ms | 107.9x |
| 5 | pe-x64-ntdll.dll | 3 warm read | CLI, fresh process: wall | 7.6 ms | 501.8 ms | 65.8x |
| 6 | pe-x64-shell32.dll | 2 first answer | CLI: CPU | 42.4 ms | 2.32 s | 54.8x |
| 7 | elf-x64-python3.12 | 2 first answer | CLI: CPU | 26.7 ms | 1.32 s | 49.6x |
| 8 | pe-x64-shell32.dll | 2 first answer | MCP stdio, fresh server: wall | 64.4 ms | 2.91 s | 45.2x |
| 9 | macho-arm64-gofmt | 3 warm read | CLI, fresh process: wall | 7.4 ms | 298.3 ms | 40.1x |
| 10 | pe-x64-shell32.dll | 2 first answer | best complete route: wall | 64.4 ms | 2.45 s | 38.1x |
| 11 | elf-x64-python3.12 | 2 first answer | MCP stdio, fresh server: wall | 43.1 ms | 1.52 s | 35.3x |
| 12 | macho-arm64-BootabilityBrain | 2 first answer | CLI: CPU | 21.9 ms | 731.8 ms | 33.5x |
| 13 | pe-x64-shell32.dll | 2 first answer | CLI, fresh process: wall | 74.5 ms | 2.45 s | 33.0x |
| 14 | elf-x64-python3.12 | 2 first answer | best complete route: wall | 43.1 ms | 1.40 s | 32.4x |
| 15 | elf-x64-python3.12 | 2 first answer | CLI, fresh process: wall | 47.2 ms | 1.40 s | 29.6x |
| 16 | macho-arm64-BootabilityBrain | 2 first answer | MCP stdio, fresh server: wall | 36.9 ms | 873.9 ms | 23.7x |
| 17 | elf-a64-gofmt | 2 first answer | best complete route: wall | 11.7 ms | 266.9 ms | 22.8x |
| 18 | pe-x64-ntdll.dll | 2 first answer | CLI: CPU | 20.2 ms | 437.7 ms | 21.7x |
| 19 | macho-arm64-BootabilityBrain | 2 first answer | best complete route: wall | 36.9 ms | 769.8 ms | 20.8x |
| 20 | macho-arm64-BootabilityBrain | 2 first answer | CLI, fresh process: wall | 39.0 ms | 769.8 ms | 19.7x |
| 21 | elf-x64-tar | 3 warm read | CLI, fresh process: wall | 6.9 ms | 115.3 ms | 16.7x |
| 22 | elf-a64-gofmt | 2 first answer | CLI: CPU | 16.0 ms | 252.2 ms | 15.8x |
| 23 | pe-x64-ntdll.dll | 2 first answer | MCP stdio, fresh server: wall | 37.2 ms | 520.9 ms | 14.0x |
| 24 | pe-x64-shell32.dll | 1 sweep | peak RSS | 30.1 MiB | 383.4 MiB | 12.7x |
| 25 | pe-x64-ntdll.dll | 2 first answer | best complete route: wall | 37.2 ms | 465.7 ms | 12.5x |
| 26 | macho-arm64-gofmt | 2 first answer | CLI: CPU | 23.2 ms | 282.8 ms | 12.2x |
| 27 | pe-x64-ntdll.dll | 2 first answer | CLI, fresh process: wall | 38.9 ms | 465.7 ms | 12.0x |
| 28 | macho-arm64-gofmt | 2 first answer | MCP stdio, fresh server: wall | 39.2 ms | 388.9 ms | 9.9x |
| 29 | elf-a64-gofmt | 2 first answer | MCP stdio, fresh server: wall | 32.2 ms | 318.0 ms | 9.9x |
| 30 | pe-x64-shell32.dll | 3 warm read | live MCP server: peak RSS | 22.8 MiB | 217.9 MiB | 9.6x |
| 31 | elf-x64-python3.12 | 1 sweep | peak RSS | 29.0 MiB | 276.7 MiB | 9.5x |
| 32 | pe-x64-shell32.dll | 3 warm read | CLI: peak RSS | 22.8 MiB | 209.1 MiB | 9.2x |
| 33 | pe-x64-shell32.dll | 2 first answer | CLI: peak RSS | 22.8 MiB | 208.7 MiB | 9.2x |
| 34 | elf-a64-gofmt | 2 first answer | CLI, fresh process: wall | 31.8 ms | 266.9 ms | 8.4x |
| 35 | macho-arm64-gofmt | 2 first answer | best complete route: wall | 39.2 ms | 310.2 ms | 7.9x |
| 36 | macho-arm64-gofmt | 2 first answer | CLI, fresh process: wall | 41.4 ms | 310.2 ms | 7.5x |
| 37 | macho-arm64-BootabilityBrain | 1 sweep | peak RSS | 30.9 MiB | 219.6 MiB | 7.1x |
| 38 | pe-x64-notepad.exe | 3 warm read | CLI, fresh process: wall | 9.3 ms | 63.6 ms | 6.8x |
| 39 | elf-x64-python3.12 | 3 warm read | live MCP server: peak RSS | 22.8 MiB | 135.0 MiB | 5.9x |
| 40 | elf-x64-tar | 2 first answer | CLI: CPU | 18.9 ms | 108.8 ms | 5.8x |
| 41 | elf-x64-python3.12 | 3 warm read | CLI: peak RSS | 22.8 MiB | 129.6 MiB | 5.7x |
| 42 | elf-x64-python3.12 | 2 first answer | CLI: peak RSS | 22.8 MiB | 129.5 MiB | 5.7x |
| 43 | macho-arm64-BootabilityBrain | 3 warm read | live MCP server: peak RSS | 22.8 MiB | 114.2 MiB | 5.0x |
| 44 | pe-x64-ntdll.dll | 1 sweep | peak RSS | 29.9 MiB | 140.5 MiB | 4.7x |
| 45 | macho-arm64-BootabilityBrain | 3 warm read | CLI: peak RSS | 22.8 MiB | 103.8 MiB | 4.6x |
| 46 | macho-arm64-BootabilityBrain | 2 first answer | CLI: peak RSS | 22.8 MiB | 102.9 MiB | 4.5x |
| 47 | elf-x64-tar | 2 first answer | MCP stdio, fresh server: wall | 33.4 ms | 146.1 ms | 4.4x |
| 48 | elf-a64-gofmt | 1 sweep | peak RSS | 22.5 MiB | 93.5 MiB | 4.2x |
| 49 | pe-x64-ntdll.dll | 3 warm read | live MCP server: peak RSS | 21.2 MiB | 84.5 MiB | 4.0x |
| 50 | pe-x64-notepad.exe | 1 sweep | peak RSS | 29.5 MiB | 110.3 MiB | 3.7x |
| 51 | macho-arm64-gofmt | 1 sweep | peak RSS | 29.2 MiB | 107.6 MiB | 3.7x |
| 52 | pe-x64-notepad.exe | 3 warm read | live MCP server: peak RSS | 19.0 MiB | 69.3 MiB | 3.6x |
| 53 | pe-x64-ntdll.dll | 3 warm read | CLI: peak RSS | 21.2 MiB | 76.8 MiB | 3.6x |
| 54 | pe-x64-ntdll.dll | 2 first answer | CLI: peak RSS | 21.3 MiB | 75.4 MiB | 3.5x |
| 55 | elf-x64-tar | 2 first answer | best complete route: wall | 33.4 ms | 115.5 ms | 3.5x |
| 56 | elf-x64-tar | 2 first answer | CLI, fresh process: wall | 35.7 ms | 115.5 ms | 3.2x |
| 57 | macho-arm64-gofmt | 3 warm read | live MCP server: peak RSS | 22.8 MiB | 71.4 MiB | 3.1x |
| 58 | elf-a64-gofmt | 3 warm read | live MCP server: peak RSS | 22.8 MiB | 71.1 MiB | 3.1x |
| 59 | pe-x64-notepad.exe | 3 warm read | CLI: peak RSS | 19.0 MiB | 55.1 MiB | 2.9x |
| 60 | pe-x64-notepad.exe | 2 first answer | CLI: peak RSS | 19.1 MiB | 55.1 MiB | 2.9x |
| 61 | macho-arm64-gofmt | 3 warm read | CLI: peak RSS | 22.8 MiB | 65.5 MiB | 2.9x |
| 62 | macho-arm64-gofmt | 2 first answer | CLI: peak RSS | 22.8 MiB | 65.4 MiB | 2.9x |
| 63 | pe-x64-notepad.exe | 2 first answer | CLI: CPU | 19.6 ms | 56.1 ms | 2.9x |
| 64 | elf-x64-tar | 1 sweep | peak RSS | 29.2 MiB | 76.7 MiB | 2.6x |
| 65 | elf-x64-tar | 3 warm read | live MCP server: peak RSS | 22.8 MiB | 58.9 MiB | 2.6x |
| 66 | elf-a64-gofmt | 3 warm read | CLI: peak RSS | 22.8 MiB | 58.6 MiB | 2.6x |
| 67 | elf-a64-gofmt | 2 first answer | CLI: peak RSS | 22.8 MiB | 58.0 MiB | 2.5x |
| 68 | pe-x64-notepad.exe | 2 first answer | MCP stdio, fresh server: wall | 32.6 ms | 78.4 ms | 2.4x |
| 69 | elf-x64-tar | 3 warm read | CLI: peak RSS | 22.8 MiB | 51.9 MiB | 2.3x |
| 70 | elf-x64-tar | 2 first answer | CLI: peak RSS | 22.8 MiB | 51.8 MiB | 2.3x |
| 71 | pe-x64-shell32.dll | 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | CPU, process tree | 103.39 s | 219.24 s | 2.1x |
| 72 | pe-x64-shell32.dll | 1 sweep | CPU, process tree | 73.45 s | 148.36 s | 2.0x |
| 73 | pe-x64-notepad.exe | 1 sweep | CPU, process tree | 1.58 s | 3.06 s | 1.9x |
| 74 | elf-x64-tar | 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | CPU, process tree | 9.58 s | 17.78 s | 1.9x |
| 75 | pe-x64-notepad.exe | 2 first answer | best complete route: wall | 32.6 ms | 60.1 ms | 1.8x |
| 76 | elf-x64-python3.12 | 1 sweep | CPU, process tree | 43.27 s | 77.54 s | 1.8x |
| 77 | pe-x64-shell32.dll | 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | wall, whole sweep | 59.68 s | 103.16 s | 1.7x |
| 78 | pe-x64-notepad.exe | 2 first answer | CLI, fresh process: wall | 36.1 ms | 60.1 ms | 1.7x |
| 79 | elf-a64-gofmt | 1 sweep | CPU, process tree | 9.85 s | 16.27 s | 1.7x |
| 80 | pe-x64-notepad.exe | 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | wall, whole sweep | 1.07 s | 1.74 s | 1.6x |
| 81 | macho-arm64-gofmt | 1 sweep | CPU, process tree | 10.23 s | 15.05 s | 1.5x |
| 82 | pe-x64-notepad.exe | 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | CPU, process tree | 1.99 s | 2.90 s | 1.5x |
| 83 | pe-x64-ntdll.dll | 1 sweep | CPU, process tree | 19.51 s | 26.47 s | 1.4x |
| 84 | pe-x64-ntdll.dll | 1 sweep | functions discovered | 6240 | 4690 | 1.3x |
| 85 | elf-a64-gofmt | 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | CPU, process tree | 13.03 s | 16.78 s | 1.3x |
| 86 | elf-x64-python3.12 | 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | CPU, process tree | 100.93 s | 128.41 s | 1.3x |
| 87 | elf-x64-tar | 1 sweep | functions discovered | 1033 | 820 | 1.3x |
| 88 | macho-arm64-gofmt | 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | CPU, process tree | 16.32 s | 18.65 s | 1.1x |
| 89 | aarch64-whole fixture | 5 behaviour replay | oracle vectors passed (share) | 100.0% | 87.5% | 1.1x |
| 90 | elf-a64-gofmt | 3 warm read | live MCP server: wall per read | 0.94 ms | 1.05 ms | 1.1x |
| 91 | macho-arm64-BootabilityBrain | 1b sweep, 8 zword workers on CPUs 12,14,16,18,20,22,24,26 | CPU, process tree | 61.18 s | 63.19 s | 1.0x |
| 92 | elf-x64-tar | 1 sweep | CPU, process tree | 4.68 s | 4.78 s | 1.0x |
| 93 | elf-x64-python3.12 | 1 sweep | functions discovered | 12035 | 11882 | 1.0x |
| 94 | elf-a64-gofmt | 1 sweep | functions discovered | 3181 | 3179 | 1.0x |

## Not measured or not comparable

- behaviour of the real corpus binaries: no independent oracle exists for them; metric 5 covers only the 97-function AArch64 fixture

## Notes

- pe-x64-notepad.exe: metric 1 single-CPU runs, wall seconds: zword [20.33, 4.63], Borer [7.29, 3.22] (CPU seconds: zword [1.98, 1.58], Borer [6.94, 3.06]); the table uses each tool's fastest complete run
- pe-x64-notepad.exe: zword's one-call preview answered in 9.2 ms but returned 128 of 411 pseudocode lines (128-line cap), so it does not count as the full answer
- pe-x64-ntdll.dll: metric 1 single-CPU runs, wall seconds: zword [292.42, 59.15], Borer [61.98, 28.04] (CPU seconds: zword [30.49, 19.51], Borer [58.74, 26.47]); the table uses each tool's fastest complete run
- pe-x64-ntdll.dll: zword discovery limits reached: instruction decode limit reached
- pe-x64-ntdll.dll: zword's one-call preview answered in 11.8 ms but returned 128 of 290 pseudocode lines (128-line cap), so it does not count as the full answer
- pe-x64-shell32.dll: metric 1 single-CPU runs, wall seconds: zword [395.67, 209.78], Borer [195.77, 156.34] (CPU seconds: zword [79.09, 73.45], Borer [185.57, 148.36]); the table uses each tool's fastest complete run
- pe-x64-shell32.dll: zword discovery stopped at its 20,000-candidate cap (candidate limit reached; candidate limit reached during executable gap scan; instruction decode limit reached; runtime function discovery limit reached)
- pe-x64-shell32.dll: zword's one-call preview answered in 38.3 ms but returned 128 of 235 pseudocode lines (128-line cap), so it does not count as the full answer
- elf-x64-tar: metric 1 single-CPU runs, wall seconds: zword [11.23, 11.38], Borer [5.38, 5.03] (CPU seconds: zword [4.68, 4.7], Borer [5.07, 4.78]); the table uses each tool's fastest complete run
- elf-x64-tar: zword's one-call preview answered in 9.3 ms but returned 128 of 348 pseudocode lines (128-line cap), so it does not count as the full answer
- elf-x64-python3.12: metric 1 single-CPU runs, wall seconds: zword [254.94, 114.84], Borer [150.66, 81.71] (CPU seconds: zword [57.67, 43.27], Borer [142.95, 77.54]); the table uses each tool's fastest complete run
- elf-x64-python3.12: zword discovery limits reached: instruction decode limit reached
- elf-x64-python3.12: Borer index logged 2 decompiler panic(s): crates/borer-engine/src/analysis/decompile/masks.rs:1005:50:
- elf-x64-python3.12: zword's one-call preview answered in 18.1 ms but returned 128 of 454 pseudocode lines (128-line cap), so it does not count as the full answer
- elf-x64-python3.12: zword's reference index returned no reference to 0x6b5870 although Borer lists 1; the xref answer is wrong or incomplete there
- elf-a64-gofmt: metric 1 single-CPU runs, wall seconds: zword [72.0, 29.15], Borer [30.42, 17.14] (CPU seconds: zword [11.75, 9.85], Borer [28.8, 16.27]); the table uses each tool's fastest complete run
- elf-a64-gofmt: zword discovery limits reached: instruction decode limit reached
- macho-arm64-BootabilityBrain: metric 1 single-CPU runs, wall seconds: zword [300.78, 222.21], Borer [58.69, 48.19] (CPU seconds: zword [52.9, 50.59], Borer [55.65, 45.74]); the table uses each tool's fastest complete run
- macho-arm64-BootabilityBrain: zword discovery limits reached: instruction decode limit reached
- macho-arm64-BootabilityBrain: zword's one-call preview answered in 13.3 ms but returned 128 of 270 pseudocode lines (128-line cap), so it does not count as the full answer
- macho-arm64-gofmt: metric 1 single-CPU runs, wall seconds: zword [48.09, 63.64], Borer [17.79, 15.87] (CPU seconds: zword [10.23, 11.56], Borer [16.88, 15.05]); the table uses each tool's fastest complete run
- macho-arm64-gofmt: zword discovery limits reached: instruction decode limit reached
- macho-arm64-gofmt: zword's one-call preview answered in 14.2 ms but returned 128 of 332 pseudocode lines (128-line cap), so it does not count as the full answer
