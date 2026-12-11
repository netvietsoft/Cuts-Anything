# zword versus Borer gate summary

zword `841f4b4945312688` (bbf46c8), zword-mcp `05f863f1a9a05340`, Borer `borer 0.3.0-dev` `7c160f4d5dc06785`.
Host: AMD Ryzen 9 9950X3D 16-Core Processor, Linux 6.18.58.1-microsoft-standard-WSL2 #1 SMP PREEMPT_DYNAMIC Tue Oct 27 00:24:11 UTC 2026 x86_64, work dir on ext2/ext3, pinned CPU 28.
Tally of comparable rows: zword wins 192, Borer wins 14, tie or not comparable 69.
Gate self-check: 0 FAILED (newest committed batch in the repository: borer-compare-batch5).


## Gate self-check

A FAILED row is a step where a tool produced no evidence, a fixture it passed in the previous committed batch that it passes none of now, or an agent-task answer judged correct before and wrong or missing now. The rules are the same for both tools.

No check failed.

## pe-x64-notepad.exe

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 776.7 ms | 2.98 s | zword | 3.8x |  |
| 1 sweep | CPU, process tree | 639.8 ms | 2.85 s | zword | 4.5x |  |
| 1 sweep | peak RSS | 38.4 MiB | 110.6 MiB | zword | 2.9x |  |
| 1 sweep | retained disk (logical) | 1.1 MB | 1.6 MB | zword | 1.5x | zword store includes its 0.4 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 523 | 523 | tie | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 673.4/s | 175.7/s | zword | 3.8x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 96.7% | 100.0% | borer | 1.0x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 93.3 ms | 55.5 ms | borer | 1.7x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 23.1 ms | 53.1 ms | zword | 2.3x |  |
| 2 first answer | CLI: peak RSS | 15.8 MiB | 55.4 MiB | zword | 3.5x |  |
| 2 first answer | MCP stdio, fresh server: wall | 87.0 ms | 68.8 ms | borer | 1.3x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 12.2 ms | 55.5 ms | zword | 4.5x |  |
| 3 warm read | CLI, fresh process: wall | 4.4 ms | 55.3 ms | zword | 12.5x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 9.8 MiB | 55.6 MiB | zword | 5.7x |  |
| 3 warm read | live MCP server: wall per read | 0.52 ms | 1.01 ms | zword | 1.9x |  |
| 3 warm read | live MCP server: peak RSS | 21.0 MiB | 62.0 MiB | zword | 2.9x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 68.0% | 67.0% | zword | 1.0x | n=200; zword ignoring its entry-label jump: 68.0% |
| 4 quality | share goto-free and fallback-free | 97.0% | 95.5% | zword | 1.0x | n=200; zword ignoring its entry-label jump: 97.0% |
| 4 quality | lines per instruction (median) | 0.49 | 0.52 | zword | 1.1x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 64.8% | 64.3% | zword | 1.0x |  |
| 4 quality | share with call arguments (functions with calls) | 96.2% | 90.7% | zword | 1.1x |  |
| 5 native replay | functions with output | 100 | 100 | tie | 1.0x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 64 | 61 | zword | 1.0x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 100 | 90 | zword | 1.1x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 86 | 81 | zword | 1.1x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 85 | 64 | zword | 1.3x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 54 | 45 | zword | 1.2x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 48.93 ms per call; Borer CLI 47.2 ms |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 69.92 ms per call; Borer CLI 46.5 ms [gate reference: zword 12/12 ok, Borer 12/12 ok] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 44.12 ms per call; Borer CLI 47.2 ms |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 87.91 ms per call; Borer CLI 59.3 ms |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 44.77 ms per call; Borer CLI 49.1 ms [gate reference: zword 2/2 ok, Borer 2/2 ok] |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 47.92 ms per call; Borer CLI 46.8 ms [gate reference: zword 2/2 ok, Borer 2/2 ok] |

## pe-x64-ntdll.dll

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 8.92 s | 25.69 s | zword | 2.9x |  |
| 1 sweep | CPU, process tree | 8.31 s | 24.57 s | zword | 3.0x |  |
| 1 sweep | peak RSS | 43.0 MiB | 142.5 MiB | zword | 3.3x |  |
| 1 sweep | retained disk (logical) | 12.5 MB | 15.0 MB | zword | 1.2x | zword store includes its 2.6 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 6352 | 4690 | zword | 1.4x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 712.0/s | 182.5/s | zword | 3.9x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 93.8% | 100.0% | borer | 1.1x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 115.4 ms | 463.5 ms | zword | 4.0x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 31.1 ms | 443.6 ms | zword | 14.3x |  |
| 2 first answer | CLI: peak RSS | 16.0 MiB | 71.7 MiB | zword | 4.5x |  |
| 2 first answer | MCP stdio, fresh server: wall | 100.7 ms | 521.3 ms | zword | 5.2x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 19.7 ms | 463.5 ms | zword | 23.5x |  |
| 3 warm read | CLI, fresh process: wall | 4.5 ms | 457.6 ms | zword | 100.7x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 10.0 MiB | 74.7 MiB | zword | 7.5x |  |
| 3 warm read | live MCP server: wall per read | 0.53 ms | 1.07 ms | zword | 2.0x |  |
| 3 warm read | live MCP server: peak RSS | 21.8 MiB | 85.7 MiB | zword | 3.9x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 78.5% | 72.0% | zword | 1.1x | n=200; zword ignoring its entry-label jump: 78.5% |
| 4 quality | share goto-free and fallback-free | 94.0% | 88.0% | zword | 1.1x | n=200; zword ignoring its entry-label jump: 94.0% |
| 4 quality | lines per instruction (median) | 0.62 | 0.57 | borer | 1.1x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 74.4% | 74.6% | borer | 1.0x |  |
| 4 quality | share with call arguments (functions with calls) | 96.8% | 95.2% | zword | 1.0x |  |
| 5 native replay | functions with output | 100 | 100 | tie | 1.0x | of 100 sampled; 73 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 78 | 72 | zword | 1.1x | of 100 sampled; 73 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 100 | 81 | zword | 1.2x | of 100 sampled; 73 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 73 | 53 | zword | 1.4x | of 100 sampled; 73 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 68 | 40 | zword | 1.7x | of 100 sampled; 73 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 53 | 28 | zword | 1.9x | of 100 sampled; 73 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 189.15 ms per call; Borer CLI 427.6 ms |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 181.24 ms per call; Borer CLI 418.6 ms [gate reference: zword 1/1 ok, Borer 1/1 ok] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 107.88 ms per call; Borer CLI 416.5 ms |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 227.63 ms per call; Borer CLI 465.3 ms |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 176.88 ms per call; Borer CLI 430.8 ms [gate reference: zword 5/5 ok, Borer 5/5 ok] |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 133.63 ms per call; Borer CLI 413.1 ms [gate reference: zword 5/5 ok, Borer 5/5 ok] |

## pe-x64-shell32.dll

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 32.05 s | 154.49 s | zword | 4.8x |  |
| 1 sweep | CPU, process tree | 27.96 s | 147.39 s | zword | 5.3x |  |
| 1 sweep | peak RSS | 59.5 MiB | 378.4 MiB | zword | 6.4x |  |
| 1 sweep | retained disk (logical) | 42.4 MB | 71.3 MB | zword | 1.7x | zword store includes its 8.1 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 34280 | 34261 | zword | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 1069.4/s | 221.8/s | zword | 4.8x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 97.9% | 100.0% | borer | 1.0x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 167.6 ms | 2.14 s | zword | 12.8x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 81.8 ms | 2.05 s | zword | 25.1x |  |
| 2 first answer | CLI: peak RSS | 20.6 MiB | 209.9 MiB | zword | 10.2x |  |
| 2 first answer | MCP stdio, fresh server: wall | 154.6 ms | 2.28 s | zword | 14.8x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 58.0 ms | 2.14 s | zword | 37.0x |  |
| 3 warm read | CLI, fresh process: wall | 5.4 ms | 2.11 s | zword | 393.6x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 10.3 MiB | 209.6 MiB | zword | 20.4x |  |
| 3 warm read | live MCP server: wall per read | 0.49 ms | 1.00 ms | zword | 2.1x |  |
| 3 warm read | live MCP server: peak RSS | 23.3 MiB | 217.5 MiB | zword | 9.4x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 65.0% | 62.5% | zword | 1.0x | n=200; zword ignoring its entry-label jump: 65.0% |
| 4 quality | share goto-free and fallback-free | 99.5% | 97.5% | zword | 1.0x | n=200; zword ignoring its entry-label jump: 99.5% |
| 4 quality | lines per instruction (median) | 0.47 | 0.50 | zword | 1.1x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 46.6% | 53.4% | borer | 1.1x |  |
| 4 quality | share with call arguments (functions with calls) | 99.0% | 95.8% | zword | 1.0x |  |
| 5 native replay | functions with output | 100 | 100 | tie | 1.0x | of 100 sampled; 86 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 63 | 60 | zword | 1.1x | of 100 sampled; 86 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 100 | 97 | zword | 1.0x | of 100 sampled; 86 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 86 | 84 | zword | 1.0x | of 100 sampled; 86 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 82 | 68 | zword | 1.2x | of 100 sampled; 86 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 49 | 41 | zword | 1.2x | of 100 sampled; 86 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 344.02 ms per call; Borer CLI 1.95 s |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 542.20 ms per call; Borer CLI 2.01 s [gate reference: zword 3/3 ok, Borer 3/3 ok] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 331.76 ms per call; Borer CLI 2.00 s |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 451.25 ms per call; Borer CLI 2.24 s |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 411.46 ms per call; Borer CLI 2.07 s [gate reference: zword 1/1 ok, Borer 1/1 ok] |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 407.76 ms per call; Borer CLI 2.09 s [gate reference: zword 1/1 ok, Borer 1/1 ok] |

## elf-x64-tar

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 3.40 s | 5.37 s | zword | 1.6x |  |
| 1 sweep | CPU, process tree | 2.05 s | 5.14 s | zword | 2.5x |  |
| 1 sweep | peak RSS | 28.9 MiB | 77.0 MiB | zword | 2.7x |  |
| 1 sweep | retained disk (logical) | 2.2 MB | 2.5 MB | zword | 1.1x | zword store includes its 0.4 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 1034 | 820 | zword | 1.3x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 304.0/s | 152.7/s | zword | 2.0x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 89.9% | 100.0% | borer | 1.1x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 95.5 ms | 113.7 ms | zword | 1.2x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 21.9 ms | 108.5 ms | zword | 5.0x |  |
| 2 first answer | CLI: peak RSS | 15.0 MiB | 52.2 MiB | zword | 3.5x |  |
| 2 first answer | MCP stdio, fresh server: wall | 121.4 ms | 131.3 ms | zword | 1.1x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 95.5 ms | 113.7 ms | zword | 1.2x |  |
| 3 warm read | CLI, fresh process: wall | 4.5 ms | 114.7 ms | zword | 25.7x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 10.0 MiB | 52.2 MiB | zword | 5.2x |  |
| 3 warm read | live MCP server: wall per read | 0.52 ms | 1.13 ms | zword | 2.2x |  |
| 3 warm read | live MCP server: peak RSS | 23.3 MiB | 64.0 MiB | zword | 2.7x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 62.0% | 51.0% | zword | 1.2x | n=200; zword ignoring its entry-label jump: 62.0% |
| 4 quality | share goto-free and fallback-free | 82.0% | 72.0% | zword | 1.1x | n=200; zword ignoring its entry-label jump: 82.0% |
| 4 quality | lines per instruction (median) | 0.58 | 0.58 | zword | 1.0x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 85.9% | 85.9% | borer | 1.0x |  |
| 4 quality | share with call arguments (functions with calls) | 89.1% | 88.6% | zword | 1.0x |  |
| 5 native replay | functions with output | 100 | 100 | tie | 1.0x | of 100 sampled; 80 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 66 | 50 | zword | 1.3x | of 100 sampled; 80 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 100 | 94 | zword | 1.1x | of 100 sampled; 80 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 77 | 70 | zword | 1.1x | of 100 sampled; 80 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 77 | 58 | zword | 1.3x | of 100 sampled; 80 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 52 | 32 | zword | 1.6x | of 100 sampled; 80 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 52.91 ms per call; Borer CLI 102.8 ms |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 99.58 ms per call; Borer CLI 100.2 ms [gate reference: zword 7/7 ok, Borer 7/7 ok] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 80.70 ms per call; Borer CLI 99.6 ms |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 105.80 ms per call; Borer CLI 113.6 ms |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 65.92 ms per call; Borer CLI 96.1 ms [gate reference: zword 42/42 ok, Borer 42/42 ok] |
| 6 agent task | callers in one call | yes | no | zword |  | zword 62.33 ms per call; Borer CLI 106.0 ms [gate reference: zword 42/42 ok, Borer 16/42 FAIL] |

## elf-x64-python3.12

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 34.41 s | 86.14 s | zword | 2.5x |  |
| 1 sweep | CPU, process tree | 19.12 s | 82.36 s | zword | 4.3x |  |
| 1 sweep | peak RSS | 42.3 MiB | 277.8 MiB | zword | 6.6x |  |
| 1 sweep | retained disk (logical) | 29.4 MB | 37.5 MB | zword | 1.3x | zword store includes its 8.0 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 12221 | 11882 | zword | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 355.1/s | 137.9/s | zword | 2.6x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 90.4% | 100.0% | borer | 1.1x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 104.6 ms | 1.41 s | zword | 13.5x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 33.4 ms | 1.34 s | zword | 40.1x |  |
| 2 first answer | CLI: peak RSS | 17.8 MiB | 131.8 MiB | zword | 7.4x |  |
| 2 first answer | MCP stdio, fresh server: wall | 102.0 ms | 1.50 s | zword | 14.7x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 21.1 ms | 1.41 s | zword | 66.6x |  |
| 3 warm read | CLI, fresh process: wall | 4.7 ms | 1.37 s | zword | 292.3x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 10.0 MiB | 129.2 MiB | zword | 12.9x |  |
| 3 warm read | live MCP server: wall per read | 0.51 ms | 1.03 ms | zword | 2.0x |  |
| 3 warm read | live MCP server: peak RSS | 23.3 MiB | 135.7 MiB | zword | 5.8x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 68.0% | 36.5% | zword | 1.9x | n=200; zword ignoring its entry-label jump: 68.0% |
| 4 quality | share goto-free and fallback-free | 93.0% | 61.0% | zword | 1.5x | n=200; zword ignoring its entry-label jump: 93.0% |
| 4 quality | lines per instruction (median) | 0.55 | 0.56 | zword | 1.0x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 83.6% | 80.3% | zword | 1.0x |  |
| 4 quality | share with call arguments (functions with calls) | 99.4% | 95.5% | zword | 1.0x |  |
| 5 native replay | functions with output | 100 | 100 | tie | 1.0x | of 100 sampled; 64 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 57 | 33 | zword | 1.7x | of 100 sampled; 64 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 100 | 93 | zword | 1.1x | of 100 sampled; 64 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 63 | 61 | zword | 1.0x | of 100 sampled; 64 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 62 | 53 | zword | 1.2x | of 100 sampled; 64 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 38 | 16 | zword | 2.4x | of 100 sampled; 64 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 184.32 ms per call; Borer CLI 1.30 s |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 337.65 ms per call; Borer CLI 1.30 s [gate reference: zword 2/2 ok, Borer 2/2 ok] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 172.42 ms per call; Borer CLI 1.31 s |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 227.69 ms per call; Borer CLI 1.35 s |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 236.19 ms per call; Borer CLI 1.36 s [gate reference: zword 1/1 ok, Borer 1/1 ok] |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 221.86 ms per call; Borer CLI 1.35 s [gate reference: zword 1/1 ok, Borer 1/1 ok] |

## elf-a64-gofmt

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 8.87 s | 17.79 s | zword | 2.0x |  |
| 1 sweep | CPU, process tree | 4.69 s | 16.97 s | zword | 3.6x |  |
| 1 sweep | peak RSS | 29.0 MiB | 91.1 MiB | zword | 3.1x |  |
| 1 sweep | retained disk (logical) | 8.5 MB | 12.9 MB | zword | 1.5x | zword store includes its 2.8 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 3181 | 3179 | zword | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 358.5/s | 178.7/s | zword | 2.0x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 95.4% | 100.0% | borer | 1.0x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 103.2 ms | 281.7 ms | zword | 2.7x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 27.7 ms | 269.7 ms | zword | 9.7x |  |
| 2 first answer | CLI: peak RSS | 15.3 MiB | 58.2 MiB | zword | 3.8x |  |
| 2 first answer | MCP stdio, fresh server: wall | 106.4 ms | 325.7 ms | zword | 3.1x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 16.0 ms | 281.7 ms | zword | 17.6x |  |
| 3 warm read | CLI, fresh process: wall | 4.2 ms | 286.2 ms | zword | 67.7x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 10.0 MiB | 58.7 MiB | zword | 5.9x |  |
| 3 warm read | live MCP server: wall per read | 0.49 ms | 0.89 ms | zword | 1.8x |  |
| 3 warm read | live MCP server: peak RSS | 23.3 MiB | 68.5 MiB | zword | 2.9x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 87.0% | 75.0% | zword | 1.2x | n=200; zword ignoring its entry-label jump: 87.0% |
| 4 quality | share goto-free and fallback-free | 97.0% | 84.0% | zword | 1.2x | n=200; zword ignoring its entry-label jump: 97.0% |
| 4 quality | lines per instruction (median) | 0.64 | 0.70 | zword | 1.1x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 100.0% | 100.0% | tie | 1.0x |  |
| 4 quality | share with call arguments (functions with calls) | 100.0% | 98.9% | zword | 1.0x |  |
| 5 native replay | functions with output | 100 | 100 | tie | 1.0x | of 100 sampled; 79 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 88 | 79 | zword | 1.1x | of 100 sampled; 79 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 100 | 96 | zword | 1.0x | of 100 sampled; 79 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 72 | 70 | zword | 1.0x | of 100 sampled; 79 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 72 | 51 | zword | 1.4x | of 100 sampled; 79 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 63 | 44 | zword | 1.4x | of 100 sampled; 79 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 113.34 ms per call; Borer CLI 208.1 ms |
| 6 agent task | find_by_string in one call | no | n/a | n/a |  | baseline route: string references need strings-build, a prepared and run sweep, and xref-build --include-data before strings-xrefs answers [Borer not exercised: no plain string found in the sample] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 85.42 ms per call; Borer CLI 191.2 ms |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 147.14 ms per call; Borer CLI 283.9 ms |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 104.61 ms per call; Borer CLI 204.7 ms [gate reference: zword 2/2 ok, Borer 2/2 ok] |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 114.32 ms per call; Borer CLI 200.8 ms [gate reference: zword 1/1 ok, Borer 1/1 ok] |

## macho-arm64-BootabilityBrain

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 37.15 s | 53.91 s | zword | 1.5x |  |
| 1 sweep | CPU, process tree | 15.10 s | 51.47 s | zword | 3.4x |  |
| 1 sweep | peak RSS | 47.9 MiB | 217.0 MiB | zword | 4.5x |  |
| 1 sweep | retained disk (logical) | 20.6 MB | 34.7 MB | zword | 1.7x | zword store includes its 6.0 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 13957 | 13952 | zword | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 375.7/s | 258.8/s | zword | 1.5x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 96.2% | 100.0% | borer | 1.0x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 129.0 ms | 820.9 ms | zword | 6.4x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 48.5 ms | 782.1 ms | zword | 16.1x |  |
| 2 first answer | CLI: peak RSS | 23.1 MiB | 103.5 MiB | zword | 4.5x |  |
| 2 first answer | MCP stdio, fresh server: wall | 123.1 ms | 892.5 ms | zword | 7.3x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 123.1 ms | 820.9 ms | zword | 6.7x |  |
| 3 warm read | CLI, fresh process: wall | 4.6 ms | 794.4 ms | zword | 172.7x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 10.0 MiB | 103.6 MiB | zword | 10.4x |  |
| 3 warm read | live MCP server: wall per read | 0.50 ms | 0.99 ms | zword | 2.0x |  |
| 3 warm read | live MCP server: peak RSS | 23.3 MiB | 106.4 MiB | zword | 4.6x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 47.0% | 35.5% | zword | 1.3x | n=200; zword ignoring its entry-label jump: 47.0% |
| 4 quality | share goto-free and fallback-free | 98.5% | 78.5% | zword | 1.3x | n=200; zword ignoring its entry-label jump: 98.5% |
| 4 quality | lines per instruction (median) | 0.33 | 0.48 | zword | 1.5x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 100.0% | 100.0% | tie | 1.0x |  |
| 4 quality | share with call arguments (functions with calls) | 100.0% | 87.6% | zword | 1.1x |  |
| 5 native replay | functions with output | 100 | 100 | tie | 1.0x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 48 | 34 | zword | 1.4x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 100 | 92 | zword | 1.1x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 88 | 77 | zword | 1.1x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 75 | 66 | zword | 1.1x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 34 | 18 | zword | 1.9x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 155.78 ms per call; Borer CLI 621.3 ms |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 264.68 ms per call; Borer CLI 604.6 ms [gate reference: zword 31/31 ok, Borer 31/31 ok] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 201.03 ms per call; Borer CLI 632.6 ms |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 212.78 ms per call; Borer CLI 767.8 ms |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 201.62 ms per call; Borer CLI 644.3 ms [gate reference: zword 1/1 ok, Borer 1/1 ok] |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 192.76 ms per call; Borer CLI 670.0 ms [gate reference: zword 1/1 ok, Borer 1/1 ok] |

## macho-arm64-gofmt

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 8.85 s | 17.73 s | zword | 2.0x |  |
| 1 sweep | CPU, process tree | 4.69 s | 16.93 s | zword | 3.6x |  |
| 1 sweep | peak RSS | 30.2 MiB | 100.7 MiB | zword | 3.3x |  |
| 1 sweep | retained disk (logical) | 9.8 MB | 13.1 MB | zword | 1.3x | zword store includes its 4.2 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 3254 | 3252 | zword | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 367.9/s | 183.5/s | zword | 2.0x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 96.2% | 100.0% | borer | 1.0x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 119.1 ms | 309.8 ms | zword | 2.6x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 37.7 ms | 295.0 ms | zword | 7.8x |  |
| 2 first answer | CLI: peak RSS | 16.7 MiB | 66.0 MiB | zword | 3.9x |  |
| 2 first answer | MCP stdio, fresh server: wall | 120.2 ms | 370.5 ms | zword | 3.1x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 26.8 ms | 309.8 ms | zword | 11.6x |  |
| 3 warm read | CLI, fresh process: wall | 4.6 ms | 299.2 ms | zword | 65.3x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 10.0 MiB | 66.3 MiB | zword | 6.6x |  |
| 3 warm read | live MCP server: wall per read | 0.55 ms | 0.89 ms | zword | 1.6x |  |
| 3 warm read | live MCP server: peak RSS | 23.3 MiB | 70.9 MiB | zword | 3.0x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 85.0% | 74.5% | zword | 1.1x | n=200; zword ignoring its entry-label jump: 85.0% |
| 4 quality | share goto-free and fallback-free | 96.0% | 85.0% | zword | 1.1x | n=200; zword ignoring its entry-label jump: 96.0% |
| 4 quality | lines per instruction (median) | 0.65 | 0.68 | zword | 1.0x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 100.0% | 100.0% | tie | 1.0x |  |
| 4 quality | share with call arguments (functions with calls) | 100.0% | 98.3% | zword | 1.0x |  |
| 5 native replay | functions with output | 100 | 100 | tie | 1.0x | of 100 sampled; 79 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 86 | 71 | zword | 1.2x | of 100 sampled; 79 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 100 | 96 | zword | 1.0x | of 100 sampled; 79 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 73 | 73 | tie | 1.0x | of 100 sampled; 79 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 71 | 50 | zword | 1.4x | of 100 sampled; 79 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 60 | 35 | zword | 1.7x | of 100 sampled; 79 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 146.66 ms per call; Borer CLI 206.7 ms |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 273.78 ms per call; Borer CLI 224.9 ms [gate reference: zword inconclusive, Borer inconclusive] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 101.76 ms per call; Borer CLI 208.6 ms |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 174.32 ms per call; Borer CLI 306.9 ms |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 141.29 ms per call; Borer CLI 217.3 ms [gate reference: zword 2/2 ok, Borer 2/2 ok] |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 116.74 ms per call; Borer CLI 219.1 ms [gate reference: zword 1/1 ok, Borer 1/1 ok] |

## aarch64-whole fixture

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 5 behaviour replay | oracle vectors passed (share) | 87.5% | 87.5% | tie | 1.0x | zword 3444/3936, Borer 3444/3936; 97-function compiler fixture only |

## all binaries

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 5 native replay | functions passing replay, all eight binaries | 592 | 450 | zword | 1.3x | 800 functions sampled in all |
| 5 native replay | functions structured AND passing replay, all eight binaries | 403 | 259 | zword | 1.6x | 800 functions sampled in all |

## zword losses, largest gap first

| # | binary | metric | measure | zword | Borer | gap |
| ---: | --- | --- | --- | ---: | ---: | ---: |
| 1 | pe-x64-notepad.exe | 2 first answer | CLI, fresh process: wall | 93.3 ms | 55.5 ms | 1.7x |
| 2 | pe-x64-notepad.exe | 2 first answer | MCP stdio, fresh server: wall | 87.0 ms | 68.8 ms | 1.3x |
| 3 | pe-x64-shell32.dll | 4 quality | share with named call targets (functions with calls) | 46.6% | 53.4% | 1.1x |
| 4 | elf-x64-tar | 1 sweep | share of functions finished without a partial/failed/panic flag | 89.9% | 100.0% | 1.1x |
| 5 | elf-x64-python3.12 | 1 sweep | share of functions finished without a partial/failed/panic flag | 90.4% | 100.0% | 1.1x |
| 6 | pe-x64-ntdll.dll | 4 quality | lines per instruction (median) | 0.62 | 0.57 | 1.1x |
| 7 | pe-x64-ntdll.dll | 1 sweep | share of functions finished without a partial/failed/panic flag | 93.8% | 100.0% | 1.1x |
| 8 | elf-a64-gofmt | 1 sweep | share of functions finished without a partial/failed/panic flag | 95.4% | 100.0% | 1.0x |
| 9 | macho-arm64-BootabilityBrain | 1 sweep | share of functions finished without a partial/failed/panic flag | 96.2% | 100.0% | 1.0x |
| 10 | macho-arm64-gofmt | 1 sweep | share of functions finished without a partial/failed/panic flag | 96.2% | 100.0% | 1.0x |
| 11 | pe-x64-notepad.exe | 1 sweep | share of functions finished without a partial/failed/panic flag | 96.7% | 100.0% | 1.0x |
| 12 | pe-x64-shell32.dll | 1 sweep | share of functions finished without a partial/failed/panic flag | 97.9% | 100.0% | 1.0x |
| 13 | pe-x64-ntdll.dll | 4 quality | share with named call targets (functions with calls) | 74.4% | 74.6% | 1.0x |
| 14 | elf-x64-tar | 4 quality | share with named call targets (functions with calls) | 85.9% | 85.9% | 1.0x |

## zword wins, largest gap first

| # | binary | metric | measure | zword | Borer | gap |
| ---: | --- | --- | --- | ---: | ---: | ---: |
| 1 | elf-x64-tar | 6 agent task | callers in one call | yes | no |  |
| 2 | pe-x64-shell32.dll | 3 warm read | CLI, fresh process: wall | 5.4 ms | 2.11 s | 393.6x |
| 3 | elf-x64-python3.12 | 3 warm read | CLI, fresh process: wall | 4.7 ms | 1.37 s | 292.3x |
| 4 | macho-arm64-BootabilityBrain | 3 warm read | CLI, fresh process: wall | 4.6 ms | 794.4 ms | 172.7x |
| 5 | pe-x64-ntdll.dll | 3 warm read | CLI, fresh process: wall | 4.5 ms | 457.6 ms | 100.7x |
| 6 | elf-a64-gofmt | 3 warm read | CLI, fresh process: wall | 4.2 ms | 286.2 ms | 67.7x |
| 7 | elf-x64-python3.12 | 2 first answer | best complete route: wall | 21.1 ms | 1.41 s | 66.6x |
| 8 | macho-arm64-gofmt | 3 warm read | CLI, fresh process: wall | 4.6 ms | 299.2 ms | 65.3x |
| 9 | elf-x64-python3.12 | 2 first answer | CLI: CPU | 33.4 ms | 1.34 s | 40.1x |
| 10 | pe-x64-shell32.dll | 2 first answer | best complete route: wall | 58.0 ms | 2.14 s | 37.0x |
| 11 | elf-x64-tar | 3 warm read | CLI, fresh process: wall | 4.5 ms | 114.7 ms | 25.7x |
| 12 | pe-x64-shell32.dll | 2 first answer | CLI: CPU | 81.8 ms | 2.05 s | 25.1x |
| 13 | pe-x64-ntdll.dll | 2 first answer | best complete route: wall | 19.7 ms | 463.5 ms | 23.5x |
| 14 | pe-x64-shell32.dll | 3 warm read | CLI: peak RSS | 10.3 MiB | 209.6 MiB | 20.4x |
| 15 | elf-a64-gofmt | 2 first answer | best complete route: wall | 16.0 ms | 281.7 ms | 17.6x |
| 16 | macho-arm64-BootabilityBrain | 2 first answer | CLI: CPU | 48.5 ms | 782.1 ms | 16.1x |
| 17 | pe-x64-shell32.dll | 2 first answer | MCP stdio, fresh server: wall | 154.6 ms | 2.28 s | 14.8x |
| 18 | elf-x64-python3.12 | 2 first answer | MCP stdio, fresh server: wall | 102.0 ms | 1.50 s | 14.7x |
| 19 | pe-x64-ntdll.dll | 2 first answer | CLI: CPU | 31.1 ms | 443.6 ms | 14.3x |
| 20 | elf-x64-python3.12 | 2 first answer | CLI, fresh process: wall | 104.6 ms | 1.41 s | 13.5x |
| 21 | elf-x64-python3.12 | 3 warm read | CLI: peak RSS | 10.0 MiB | 129.2 MiB | 12.9x |
| 22 | pe-x64-shell32.dll | 2 first answer | CLI, fresh process: wall | 167.6 ms | 2.14 s | 12.8x |
| 23 | pe-x64-notepad.exe | 3 warm read | CLI, fresh process: wall | 4.4 ms | 55.3 ms | 12.5x |
| 24 | macho-arm64-gofmt | 2 first answer | best complete route: wall | 26.8 ms | 309.8 ms | 11.6x |
| 25 | macho-arm64-BootabilityBrain | 3 warm read | CLI: peak RSS | 10.0 MiB | 103.6 MiB | 10.4x |
| 26 | pe-x64-shell32.dll | 2 first answer | CLI: peak RSS | 20.6 MiB | 209.9 MiB | 10.2x |
| 27 | elf-a64-gofmt | 2 first answer | CLI: CPU | 27.7 ms | 269.7 ms | 9.7x |
| 28 | pe-x64-shell32.dll | 3 warm read | live MCP server: peak RSS | 23.3 MiB | 217.5 MiB | 9.4x |
| 29 | macho-arm64-gofmt | 2 first answer | CLI: CPU | 37.7 ms | 295.0 ms | 7.8x |
| 30 | pe-x64-ntdll.dll | 3 warm read | CLI: peak RSS | 10.0 MiB | 74.7 MiB | 7.5x |
| 31 | elf-x64-python3.12 | 2 first answer | CLI: peak RSS | 17.8 MiB | 131.8 MiB | 7.4x |
| 32 | macho-arm64-BootabilityBrain | 2 first answer | MCP stdio, fresh server: wall | 123.1 ms | 892.5 ms | 7.3x |
| 33 | macho-arm64-BootabilityBrain | 2 first answer | best complete route: wall | 123.1 ms | 820.9 ms | 6.7x |
| 34 | macho-arm64-gofmt | 3 warm read | CLI: peak RSS | 10.0 MiB | 66.3 MiB | 6.6x |
| 35 | elf-x64-python3.12 | 1 sweep | peak RSS | 42.3 MiB | 277.8 MiB | 6.6x |
| 36 | macho-arm64-BootabilityBrain | 2 first answer | CLI, fresh process: wall | 129.0 ms | 820.9 ms | 6.4x |
| 37 | pe-x64-shell32.dll | 1 sweep | peak RSS | 59.5 MiB | 378.4 MiB | 6.4x |
| 38 | elf-a64-gofmt | 3 warm read | CLI: peak RSS | 10.0 MiB | 58.7 MiB | 5.9x |
| 39 | elf-x64-python3.12 | 3 warm read | live MCP server: peak RSS | 23.3 MiB | 135.7 MiB | 5.8x |
| 40 | pe-x64-notepad.exe | 3 warm read | CLI: peak RSS | 9.8 MiB | 55.6 MiB | 5.7x |
| 41 | pe-x64-shell32.dll | 1 sweep | CPU, process tree | 27.96 s | 147.39 s | 5.3x |
| 42 | elf-x64-tar | 3 warm read | CLI: peak RSS | 10.0 MiB | 52.2 MiB | 5.2x |
| 43 | pe-x64-ntdll.dll | 2 first answer | MCP stdio, fresh server: wall | 100.7 ms | 521.3 ms | 5.2x |
| 44 | elf-x64-tar | 2 first answer | CLI: CPU | 21.9 ms | 108.5 ms | 5.0x |
| 45 | pe-x64-shell32.dll | 1 sweep | throughput (functions/s) | 1069.4/s | 221.8/s | 4.8x |
| 46 | pe-x64-shell32.dll | 1 sweep | wall, whole sweep | 32.05 s | 154.49 s | 4.8x |
| 47 | macho-arm64-BootabilityBrain | 3 warm read | live MCP server: peak RSS | 23.3 MiB | 106.4 MiB | 4.6x |
| 48 | pe-x64-notepad.exe | 2 first answer | best complete route: wall | 12.2 ms | 55.5 ms | 4.5x |
| 49 | macho-arm64-BootabilityBrain | 1 sweep | peak RSS | 47.9 MiB | 217.0 MiB | 4.5x |
| 50 | macho-arm64-BootabilityBrain | 2 first answer | CLI: peak RSS | 23.1 MiB | 103.5 MiB | 4.5x |
| 51 | pe-x64-ntdll.dll | 2 first answer | CLI: peak RSS | 16.0 MiB | 71.7 MiB | 4.5x |
| 52 | pe-x64-notepad.exe | 1 sweep | CPU, process tree | 639.8 ms | 2.85 s | 4.5x |
| 53 | elf-x64-python3.12 | 1 sweep | CPU, process tree | 19.12 s | 82.36 s | 4.3x |
| 54 | pe-x64-ntdll.dll | 2 first answer | CLI, fresh process: wall | 115.4 ms | 463.5 ms | 4.0x |
| 55 | pe-x64-ntdll.dll | 3 warm read | live MCP server: peak RSS | 21.8 MiB | 85.7 MiB | 3.9x |
| 56 | macho-arm64-gofmt | 2 first answer | CLI: peak RSS | 16.7 MiB | 66.0 MiB | 3.9x |
| 57 | pe-x64-ntdll.dll | 1 sweep | throughput (functions/s) | 712.0/s | 182.5/s | 3.9x |
| 58 | pe-x64-notepad.exe | 1 sweep | wall, whole sweep | 776.7 ms | 2.98 s | 3.8x |
| 59 | pe-x64-notepad.exe | 1 sweep | throughput (functions/s) | 673.4/s | 175.7/s | 3.8x |
| 60 | elf-a64-gofmt | 2 first answer | CLI: peak RSS | 15.3 MiB | 58.2 MiB | 3.8x |
| 61 | elf-a64-gofmt | 1 sweep | CPU, process tree | 4.69 s | 16.97 s | 3.6x |
| 62 | macho-arm64-gofmt | 1 sweep | CPU, process tree | 4.69 s | 16.93 s | 3.6x |
| 63 | pe-x64-notepad.exe | 2 first answer | CLI: peak RSS | 15.8 MiB | 55.4 MiB | 3.5x |
| 64 | elf-x64-tar | 2 first answer | CLI: peak RSS | 15.0 MiB | 52.2 MiB | 3.5x |
| 65 | macho-arm64-BootabilityBrain | 1 sweep | CPU, process tree | 15.10 s | 51.47 s | 3.4x |
| 66 | macho-arm64-gofmt | 1 sweep | peak RSS | 30.2 MiB | 100.7 MiB | 3.3x |
| 67 | pe-x64-ntdll.dll | 1 sweep | peak RSS | 43.0 MiB | 142.5 MiB | 3.3x |
| 68 | elf-a64-gofmt | 1 sweep | peak RSS | 29.0 MiB | 91.1 MiB | 3.1x |
| 69 | macho-arm64-gofmt | 2 first answer | MCP stdio, fresh server: wall | 120.2 ms | 370.5 ms | 3.1x |
| 70 | elf-a64-gofmt | 2 first answer | MCP stdio, fresh server: wall | 106.4 ms | 325.7 ms | 3.1x |
| 71 | macho-arm64-gofmt | 3 warm read | live MCP server: peak RSS | 23.3 MiB | 70.9 MiB | 3.0x |
| 72 | pe-x64-ntdll.dll | 1 sweep | CPU, process tree | 8.31 s | 24.57 s | 3.0x |
| 73 | pe-x64-notepad.exe | 3 warm read | live MCP server: peak RSS | 21.0 MiB | 62.0 MiB | 2.9x |
| 74 | elf-a64-gofmt | 3 warm read | live MCP server: peak RSS | 23.3 MiB | 68.5 MiB | 2.9x |
| 75 | pe-x64-ntdll.dll | 1 sweep | wall, whole sweep | 8.92 s | 25.69 s | 2.9x |
| 76 | pe-x64-notepad.exe | 1 sweep | peak RSS | 38.4 MiB | 110.6 MiB | 2.9x |
| 77 | elf-x64-tar | 3 warm read | live MCP server: peak RSS | 23.3 MiB | 64.0 MiB | 2.7x |
| 78 | elf-a64-gofmt | 2 first answer | CLI, fresh process: wall | 103.2 ms | 281.7 ms | 2.7x |
| 79 | elf-x64-tar | 1 sweep | peak RSS | 28.9 MiB | 77.0 MiB | 2.7x |
| 80 | macho-arm64-gofmt | 2 first answer | CLI, fresh process: wall | 119.1 ms | 309.8 ms | 2.6x |
| 81 | elf-x64-python3.12 | 1 sweep | throughput (functions/s) | 355.1/s | 137.9/s | 2.6x |
| 82 | elf-x64-python3.12 | 1 sweep | wall, whole sweep | 34.41 s | 86.14 s | 2.5x |
| 83 | elf-x64-tar | 1 sweep | CPU, process tree | 2.05 s | 5.14 s | 2.5x |
| 84 | elf-x64-python3.12 | 5 native replay | functions structured AND passing replay | 38 | 16 | 2.4x |
| 85 | pe-x64-notepad.exe | 2 first answer | CLI: CPU | 23.1 ms | 53.1 ms | 2.3x |
| 86 | elf-x64-tar | 3 warm read | live MCP server: wall per read | 0.52 ms | 1.13 ms | 2.2x |
| 87 | pe-x64-shell32.dll | 3 warm read | live MCP server: wall per read | 0.49 ms | 1.00 ms | 2.1x |
| 88 | elf-x64-python3.12 | 3 warm read | live MCP server: wall per read | 0.51 ms | 1.03 ms | 2.0x |
| 89 | pe-x64-ntdll.dll | 3 warm read | live MCP server: wall per read | 0.53 ms | 1.07 ms | 2.0x |
| 90 | elf-a64-gofmt | 1 sweep | throughput (functions/s) | 358.5/s | 178.7/s | 2.0x |
| 91 | macho-arm64-gofmt | 1 sweep | throughput (functions/s) | 367.9/s | 183.5/s | 2.0x |
| 92 | elf-a64-gofmt | 1 sweep | wall, whole sweep | 8.87 s | 17.79 s | 2.0x |
| 93 | macho-arm64-gofmt | 1 sweep | wall, whole sweep | 8.85 s | 17.73 s | 2.0x |
| 94 | elf-x64-tar | 1 sweep | throughput (functions/s) | 304.0/s | 152.7/s | 2.0x |
| 95 | macho-arm64-BootabilityBrain | 3 warm read | live MCP server: wall per read | 0.50 ms | 0.99 ms | 2.0x |
| 96 | pe-x64-notepad.exe | 3 warm read | live MCP server: wall per read | 0.52 ms | 1.01 ms | 1.9x |
| 97 | pe-x64-ntdll.dll | 5 native replay | functions structured AND passing replay | 53 | 28 | 1.9x |
| 98 | macho-arm64-BootabilityBrain | 5 native replay | functions structured AND passing replay | 34 | 18 | 1.9x |
| 99 | elf-x64-python3.12 | 4 quality | share structured (control keyword, no goto, no raw fallback) | 68.0% | 36.5% | 1.9x |
| 100 | elf-a64-gofmt | 3 warm read | live MCP server: wall per read | 0.49 ms | 0.89 ms | 1.8x |
| 101 | elf-x64-python3.12 | 5 native replay | functions structured (m4 definition) | 57 | 33 | 1.7x |
| 102 | macho-arm64-gofmt | 5 native replay | functions structured AND passing replay | 60 | 35 | 1.7x |
| 103 | pe-x64-ntdll.dll | 5 native replay | functions passing replay (every input agrees) | 68 | 40 | 1.7x |
| 104 | macho-arm64-BootabilityBrain | 1 sweep | retained disk (logical) | 20.6 MB | 34.7 MB | 1.7x |
| 105 | pe-x64-shell32.dll | 1 sweep | retained disk (logical) | 42.4 MB | 71.3 MB | 1.7x |
| 106 | elf-x64-tar | 5 native replay | functions structured AND passing replay | 52 | 32 | 1.6x |
| 107 | macho-arm64-gofmt | 3 warm read | live MCP server: wall per read | 0.55 ms | 0.89 ms | 1.6x |
| 108 | elf-x64-tar | 1 sweep | wall, whole sweep | 3.40 s | 5.37 s | 1.6x |
| 109 | all binaries | 5 native replay | functions structured AND passing replay, all eight binaries | 403 | 259 | 1.6x |
| 110 | elf-x64-python3.12 | 4 quality | share goto-free and fallback-free | 93.0% | 61.0% | 1.5x |
| 111 | elf-a64-gofmt | 1 sweep | retained disk (logical) | 8.5 MB | 12.9 MB | 1.5x |
| 112 | pe-x64-notepad.exe | 1 sweep | retained disk (logical) | 1.1 MB | 1.6 MB | 1.5x |
| 113 | macho-arm64-BootabilityBrain | 4 quality | lines per instruction (median) | 0.33 | 0.48 | 1.5x |
| 114 | macho-arm64-BootabilityBrain | 1 sweep | throughput (functions/s) | 375.7/s | 258.8/s | 1.5x |
| 115 | macho-arm64-BootabilityBrain | 1 sweep | wall, whole sweep | 37.15 s | 53.91 s | 1.5x |
| 116 | elf-a64-gofmt | 5 native replay | functions structured AND passing replay | 63 | 44 | 1.4x |
| 117 | macho-arm64-gofmt | 5 native replay | functions passing replay (every input agrees) | 71 | 50 | 1.4x |
| 118 | elf-a64-gofmt | 5 native replay | functions passing replay (every input agrees) | 72 | 51 | 1.4x |
| 119 | macho-arm64-BootabilityBrain | 5 native replay | functions structured (m4 definition) | 48 | 34 | 1.4x |
| 120 | pe-x64-ntdll.dll | 5 native replay | functions whose text ran to the end on an input | 73 | 53 | 1.4x |
| 121 | pe-x64-ntdll.dll | 1 sweep | functions discovered | 6352 | 4690 | 1.4x |
| 122 | macho-arm64-gofmt | 1 sweep | retained disk (logical) | 9.8 MB | 13.1 MB | 1.3x |
| 123 | pe-x64-notepad.exe | 5 native replay | functions passing replay (every input agrees) | 85 | 64 | 1.3x |
| 124 | elf-x64-tar | 5 native replay | functions passing replay (every input agrees) | 77 | 58 | 1.3x |
| 125 | macho-arm64-BootabilityBrain | 4 quality | share structured (control keyword, no goto, no raw fallback) | 47.0% | 35.5% | 1.3x |
| 126 | elf-x64-tar | 5 native replay | functions structured (m4 definition) | 66 | 50 | 1.3x |
| 127 | all binaries | 5 native replay | functions passing replay, all eight binaries | 592 | 450 | 1.3x |
| 128 | elf-x64-python3.12 | 1 sweep | retained disk (logical) | 29.4 MB | 37.5 MB | 1.3x |
| 129 | elf-x64-tar | 1 sweep | functions discovered | 1034 | 820 | 1.3x |
| 130 | macho-arm64-BootabilityBrain | 4 quality | share goto-free and fallback-free | 98.5% | 78.5% | 1.3x |
| 131 | pe-x64-ntdll.dll | 5 native replay | functions whose text compiles as C | 100 | 81 | 1.2x |
| 132 | elf-x64-tar | 4 quality | share structured (control keyword, no goto, no raw fallback) | 62.0% | 51.0% | 1.2x |
| 133 | macho-arm64-gofmt | 5 native replay | functions structured (m4 definition) | 86 | 71 | 1.2x |
| 134 | pe-x64-shell32.dll | 5 native replay | functions passing replay (every input agrees) | 82 | 68 | 1.2x |
| 135 | pe-x64-notepad.exe | 5 native replay | functions structured AND passing replay | 54 | 45 | 1.2x |
| 136 | pe-x64-shell32.dll | 5 native replay | functions structured AND passing replay | 49 | 41 | 1.2x |
| 137 | pe-x64-ntdll.dll | 1 sweep | retained disk (logical) | 12.5 MB | 15.0 MB | 1.2x |
| 138 | elf-x64-tar | 2 first answer | CLI, fresh process: wall | 95.5 ms | 113.7 ms | 1.2x |
| 139 | elf-x64-tar | 2 first answer | best complete route: wall | 95.5 ms | 113.7 ms | 1.2x |
| 140 | elf-x64-python3.12 | 5 native replay | functions passing replay (every input agrees) | 62 | 53 | 1.2x |
| 141 | elf-a64-gofmt | 4 quality | share structured (control keyword, no goto, no raw fallback) | 87.0% | 75.0% | 1.2x |
| 142 | elf-a64-gofmt | 4 quality | share goto-free and fallback-free | 97.0% | 84.0% | 1.2x |
| 143 | macho-arm64-BootabilityBrain | 5 native replay | functions whose text ran to the end on an input | 88 | 77 | 1.1x |
| 144 | macho-arm64-BootabilityBrain | 4 quality | share with call arguments (functions with calls) | 100.0% | 87.6% | 1.1x |
| 145 | macho-arm64-gofmt | 4 quality | share structured (control keyword, no goto, no raw fallback) | 85.0% | 74.5% | 1.1x |
| 146 | elf-x64-tar | 4 quality | share goto-free and fallback-free | 82.0% | 72.0% | 1.1x |
| 147 | macho-arm64-BootabilityBrain | 5 native replay | functions passing replay (every input agrees) | 75 | 66 | 1.1x |
| 148 | macho-arm64-gofmt | 4 quality | share goto-free and fallback-free | 96.0% | 85.0% | 1.1x |
| 149 | elf-x64-tar | 1 sweep | retained disk (logical) | 2.2 MB | 2.5 MB | 1.1x |
| 150 | elf-a64-gofmt | 5 native replay | functions structured (m4 definition) | 88 | 79 | 1.1x |
| 151 | pe-x64-notepad.exe | 5 native replay | functions whose text compiles as C | 100 | 90 | 1.1x |
| 152 | elf-a64-gofmt | 4 quality | lines per instruction (median) | 0.64 | 0.70 | 1.1x |
| 153 | elf-x64-tar | 5 native replay | functions whose text ran to the end on an input | 77 | 70 | 1.1x |
| 154 | pe-x64-ntdll.dll | 4 quality | share structured (control keyword, no goto, no raw fallback) | 78.5% | 72.0% | 1.1x |
| 155 | macho-arm64-BootabilityBrain | 5 native replay | functions whose text compiles as C | 100 | 92 | 1.1x |
| 156 | pe-x64-ntdll.dll | 5 native replay | functions structured (m4 definition) | 78 | 72 | 1.1x |
| 157 | elf-x64-tar | 2 first answer | MCP stdio, fresh server: wall | 121.4 ms | 131.3 ms | 1.1x |
| 158 | elf-x64-python3.12 | 5 native replay | functions whose text compiles as C | 100 | 93 | 1.1x |
| 159 | pe-x64-ntdll.dll | 4 quality | share goto-free and fallback-free | 94.0% | 88.0% | 1.1x |
| 160 | pe-x64-shell32.dll | 4 quality | lines per instruction (median) | 0.47 | 0.50 | 1.1x |
| 161 | elf-x64-tar | 5 native replay | functions whose text compiles as C | 100 | 94 | 1.1x |
| 162 | pe-x64-notepad.exe | 5 native replay | functions whose text ran to the end on an input | 86 | 81 | 1.1x |
| 163 | pe-x64-notepad.exe | 4 quality | share with call arguments (functions with calls) | 96.2% | 90.7% | 1.1x |
| 164 | pe-x64-notepad.exe | 4 quality | lines per instruction (median) | 0.49 | 0.52 | 1.1x |
| 165 | pe-x64-shell32.dll | 5 native replay | functions structured (m4 definition) | 63 | 60 | 1.1x |
| 166 | pe-x64-notepad.exe | 5 native replay | functions structured (m4 definition) | 64 | 61 | 1.0x |
| 167 | elf-a64-gofmt | 5 native replay | functions whose text compiles as C | 100 | 96 | 1.0x |
| 168 | macho-arm64-gofmt | 5 native replay | functions whose text compiles as C | 100 | 96 | 1.0x |
| 169 | elf-x64-python3.12 | 4 quality | share with call arguments (functions with calls) | 99.4% | 95.5% | 1.0x |
| 170 | elf-x64-python3.12 | 4 quality | share with named call targets (functions with calls) | 83.6% | 80.3% | 1.0x |
| 171 | pe-x64-shell32.dll | 4 quality | share structured (control keyword, no goto, no raw fallback) | 65.0% | 62.5% | 1.0x |
| 172 | macho-arm64-gofmt | 4 quality | lines per instruction (median) | 0.65 | 0.68 | 1.0x |
| 173 | pe-x64-shell32.dll | 4 quality | share with call arguments (functions with calls) | 99.0% | 95.8% | 1.0x |
| 174 | elf-x64-python3.12 | 5 native replay | functions whose text ran to the end on an input | 63 | 61 | 1.0x |
| 175 | pe-x64-shell32.dll | 5 native replay | functions whose text compiles as C | 100 | 97 | 1.0x |
| 176 | elf-a64-gofmt | 5 native replay | functions whose text ran to the end on an input | 72 | 70 | 1.0x |
| 177 | elf-x64-python3.12 | 1 sweep | functions discovered | 12221 | 11882 | 1.0x |
| 178 | elf-x64-python3.12 | 4 quality | lines per instruction (median) | 0.55 | 0.56 | 1.0x |
| 179 | pe-x64-shell32.dll | 5 native replay | functions whose text ran to the end on an input | 86 | 84 | 1.0x |
| 180 | pe-x64-shell32.dll | 4 quality | share goto-free and fallback-free | 99.5% | 97.5% | 1.0x |
| 181 | macho-arm64-gofmt | 4 quality | share with call arguments (functions with calls) | 100.0% | 98.3% | 1.0x |
| 182 | pe-x64-ntdll.dll | 4 quality | share with call arguments (functions with calls) | 96.8% | 95.2% | 1.0x |
| 183 | pe-x64-notepad.exe | 4 quality | share goto-free and fallback-free | 97.0% | 95.5% | 1.0x |
| 184 | pe-x64-notepad.exe | 4 quality | share structured (control keyword, no goto, no raw fallback) | 68.0% | 67.0% | 1.0x |
| 185 | elf-a64-gofmt | 4 quality | share with call arguments (functions with calls) | 100.0% | 98.9% | 1.0x |
| 186 | pe-x64-notepad.exe | 4 quality | share with named call targets (functions with calls) | 64.8% | 64.3% | 1.0x |
| 187 | elf-x64-tar | 4 quality | share with call arguments (functions with calls) | 89.1% | 88.6% | 1.0x |
| 188 | elf-a64-gofmt | 1 sweep | functions discovered | 3181 | 3179 | 1.0x |
| 189 | macho-arm64-gofmt | 1 sweep | functions discovered | 3254 | 3252 | 1.0x |
| 190 | pe-x64-shell32.dll | 1 sweep | functions discovered | 34280 | 34261 | 1.0x |
| 191 | elf-x64-tar | 4 quality | lines per instruction (median) | 0.58 | 0.58 | 1.0x |
| 192 | macho-arm64-BootabilityBrain | 1 sweep | functions discovered | 13957 | 13952 | 1.0x |

## Not measured or not comparable

- metric 5 native replay: the original code is the oracle on generated inputs; callees are replaced by recorders in both runs, so a callee's own behaviour is not checked, and inputs on which the original faults are skipped

## Notes

- pe-x64-notepad.exe: native replay, zword failures: not_replayable 12, stopped 2, mismatch_calls 1
- pe-x64-notepad.exe: native replay, borer failures: mismatch_args 10, compile_error 10, not_replayable 9, mismatch_memory 3, mismatch_return 2, stopped 1, mismatch_calls 1
- pe-x64-ntdll.dll: native replay, zword failures: not_replayable 27, mismatch_args 3, stopped 2
- pe-x64-ntdll.dll: native replay, borer failures: not_replayable 23, compile_error 19, mismatch_args 6, crash 5, mismatch_return 3, mismatch_calls 3, stopped 1
- pe-x64-shell32.dll: native replay, zword failures: not_replayable 14, mismatch_calls 3, mismatch_args 1
- pe-x64-shell32.dll: native replay, borer failures: not_replayable 13, mismatch_args 9, compile_error 3, mismatch_calls 3, mismatch_memory 2, crash 1, mismatch_return 1
- elf-x64-tar: zword's one-call preview answered in 12.1 ms but returned 67 of 68 pseudocode lines (128-line cap), so it does not count as the full answer
- elf-x64-tar: native replay, zword failures: not_replayable 20, stopped 3
- elf-x64-tar: native replay, borer failures: not_replayable 18, mismatch_args 7, compile_error 6, stopped 4, crash 4, mismatch_memory 3
- elf-x64-python3.12: Borer index logged 2 decompiler panic(s): crates/borer-engine/src/analysis/decompile/masks.rs:1005:50:
- elf-x64-python3.12: native replay, zword failures: not_replayable 36, stopped 1, mismatch_calls 1
- elf-x64-python3.12: native replay, borer failures: not_replayable 32, compile_error 7, mismatch_calls 3, stopped 2, mismatch_args 2, mismatch_return 1
- elf-a64-gofmt: native replay, zword failures: not_replayable 21, stopped 7
- elf-a64-gofmt: native replay, borer failures: not_replayable 20, mismatch_args 11, crash 4, compile_error 4, stopped 3, mismatch_return 3, mismatch_calls 2, mismatch_memory 2
- macho-arm64-BootabilityBrain: zword's one-call preview answered in 21.6 ms but returned 24 of 25 pseudocode lines (128-line cap), so it does not count as the full answer
- macho-arm64-BootabilityBrain: native replay, zword failures: not_replayable 12, mismatch_calls 10, mismatch_memory 1, stopped 1, mismatch_args 1
- macho-arm64-BootabilityBrain: native replay, borer failures: not_replayable 12, mismatch_args 10, compile_error 8, stopped 3, call_limit 1
- macho-arm64-gofmt: native replay, zword failures: not_replayable 21, stopped 8
- macho-arm64-gofmt: native replay, borer failures: not_replayable 20, mismatch_args 14, compile_error 3, mismatch_calls 3, stopped 3, mismatch_memory 2, crash 2, mismatch_outcome 1, mismatch_return 1, link_error 1
