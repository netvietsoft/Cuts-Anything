# zword versus Borer gate summary

zword `841f4b4945312688` (bbf46c8), zword-mcp `05f863f1a9a05340`, Borer `borer 0.3.0-dev` `7c160f4d5dc06785`.
Host: AMD Ryzen 9 9950X3D 16-Core Processor, Linux 6.18.58.1-microsoft-standard-WSL2 #1 SMP PREEMPT_DYNAMIC Tue Oct 27 00:24:11 UTC 2026 x86_64, work dir on ext2/ext3, pinned CPU 12.
Tally of comparable rows: zword wins 194, Borer wins 12, tie or not comparable 69.
Gate self-check: 0 FAILED (newest committed batch in the repository: borer-compare-batch5).


## Gate self-check

A FAILED row is a step where a tool produced no evidence, a fixture it passed in the previous committed batch that it passes none of now, or an agent-task answer judged correct before and wrong or missing now. The rules are the same for both tools.

No check failed.

## pe-x64-notepad.exe

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 713.6 ms | 2.89 s | zword | 4.0x |  |
| 1 sweep | CPU, process tree | 570.8 ms | 2.76 s | zword | 4.8x |  |
| 1 sweep | peak RSS | 39.0 MiB | 115.3 MiB | zword | 3.0x |  |
| 1 sweep | retained disk (logical) | 1.1 MB | 1.6 MB | zword | 1.5x | zword store includes its 0.4 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 523 | 523 | tie | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 732.9/s | 181.1/s | zword | 4.0x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 96.7% | 100.0% | borer | 1.0x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 39.0 ms | 53.3 ms | zword | 1.4x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 20.3 ms | 51.0 ms | zword | 2.5x |  |
| 2 first answer | CLI: peak RSS | 15.8 MiB | 55.0 MiB | zword | 3.5x |  |
| 2 first answer | MCP stdio, fresh server: wall | 35.9 ms | 66.7 ms | zword | 1.9x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 12.1 ms | 53.3 ms | zword | 4.4x |  |
| 3 warm read | CLI, fresh process: wall | 4.1 ms | 119.9 ms | zword | 28.9x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 9.8 MiB | 50.8 MiB | zword | 5.2x |  |
| 3 warm read | live MCP server: wall per read | 0.51 ms | 1.01 ms | zword | 2.0x |  |
| 3 warm read | live MCP server: peak RSS | 21.2 MiB | 61.1 MiB | zword | 2.9x |  |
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
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 46.87 ms per call; Borer CLI 46.4 ms |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 82.42 ms per call; Borer CLI 51.4 ms [gate reference: zword 12/12 ok, Borer 12/12 ok] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 46.56 ms per call; Borer CLI 46.3 ms |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 99.20 ms per call; Borer CLI 56.8 ms |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 47.41 ms per call; Borer CLI 54.1 ms [gate reference: zword 2/2 ok, Borer 2/2 ok] |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 54.07 ms per call; Borer CLI 47.4 ms [gate reference: zword 2/2 ok, Borer 2/2 ok] |

## pe-x64-ntdll.dll

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 10.49 s | 30.20 s | zword | 2.9x |  |
| 1 sweep | CPU, process tree | 9.69 s | 28.88 s | zword | 3.0x |  |
| 1 sweep | peak RSS | 43.2 MiB | 136.9 MiB | zword | 3.2x |  |
| 1 sweep | retained disk (logical) | 12.5 MB | 15.0 MB | zword | 1.2x | zword store includes its 2.6 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 6352 | 4690 | zword | 1.4x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 605.6/s | 155.3/s | zword | 3.9x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 93.8% | 100.0% | borer | 1.1x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 49.6 ms | 427.1 ms | zword | 8.6x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 29.9 ms | 408.4 ms | zword | 13.7x |  |
| 2 first answer | CLI: peak RSS | 15.9 MiB | 75.2 MiB | zword | 4.7x |  |
| 2 first answer | MCP stdio, fresh server: wall | 47.8 ms | 487.9 ms | zword | 10.2x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 19.6 ms | 427.1 ms | zword | 21.8x |  |
| 3 warm read | CLI, fresh process: wall | 4.7 ms | 510.3 ms | zword | 108.2x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 10.0 MiB | 73.1 MiB | zword | 7.3x |  |
| 3 warm read | live MCP server: wall per read | 0.45 ms | 0.85 ms | zword | 1.9x |  |
| 3 warm read | live MCP server: peak RSS | 21.5 MiB | 73.1 MiB | zword | 3.4x |  |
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
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 106.38 ms per call; Borer CLI 425.4 ms |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 204.85 ms per call; Borer CLI 450.0 ms [gate reference: zword 1/1 ok, Borer 1/1 ok] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 104.05 ms per call; Borer CLI 437.3 ms |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 162.16 ms per call; Borer CLI 449.9 ms |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 149.30 ms per call; Borer CLI 410.6 ms [gate reference: zword 5/5 ok, Borer 5/5 ok] |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 122.92 ms per call; Borer CLI 418.0 ms [gate reference: zword 5/5 ok, Borer 5/5 ok] |

## pe-x64-shell32.dll

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 31.79 s | 150.87 s | zword | 4.7x |  |
| 1 sweep | CPU, process tree | 28.24 s | 144.22 s | zword | 5.1x |  |
| 1 sweep | peak RSS | 58.5 MiB | 387.3 MiB | zword | 6.6x |  |
| 1 sweep | retained disk (logical) | 42.4 MB | 71.3 MB | zword | 1.7x | zword store includes its 8.1 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 34280 | 34261 | zword | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 1078.2/s | 227.1/s | zword | 4.7x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 97.9% | 100.0% | borer | 1.0x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 94.8 ms | 2.00 s | zword | 21.1x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 73.1 ms | 1.90 s | zword | 26.0x |  |
| 2 first answer | CLI: peak RSS | 20.5 MiB | 212.1 MiB | zword | 10.3x |  |
| 2 first answer | MCP stdio, fresh server: wall | 92.6 ms | 2.10 s | zword | 22.6x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 54.8 ms | 2.00 s | zword | 36.5x |  |
| 3 warm read | CLI, fresh process: wall | 5.3 ms | 2.13 s | zword | 400.7x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 10.2 MiB | 209.2 MiB | zword | 20.4x |  |
| 3 warm read | live MCP server: wall per read | 0.46 ms | 0.96 ms | zword | 2.1x |  |
| 3 warm read | live MCP server: peak RSS | 23.3 MiB | 217.6 MiB | zword | 9.3x |  |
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
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 349.60 ms per call; Borer CLI 1.98 s |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 532.14 ms per call; Borer CLI 2.10 s [gate reference: zword 3/3 ok, Borer 3/3 ok] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 337.49 ms per call; Borer CLI 2.00 s |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 464.67 ms per call; Borer CLI 2.06 s |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 419.00 ms per call; Borer CLI 2.06 s [gate reference: zword 1/1 ok, Borer 1/1 ok] |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 419.62 ms per call; Borer CLI 2.10 s [gate reference: zword 1/1 ok, Borer 1/1 ok] |

## elf-x64-tar

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 2.43 s | 5.53 s | zword | 2.3x |  |
| 1 sweep | CPU, process tree | 2.13 s | 5.30 s | zword | 2.5x |  |
| 1 sweep | peak RSS | 28.9 MiB | 77.9 MiB | zword | 2.7x |  |
| 1 sweep | retained disk (logical) | 2.2 MB | 2.5 MB | zword | 1.1x | zword store includes its 0.4 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 1034 | 820 | zword | 1.3x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 425.3/s | 148.2/s | zword | 2.9x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 89.9% | 100.0% | borer | 1.1x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 38.5 ms | 107.7 ms | zword | 2.8x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 20.2 ms | 102.0 ms | zword | 5.0x |  |
| 2 first answer | CLI: peak RSS | 15.1 MiB | 52.7 MiB | zword | 3.5x |  |
| 2 first answer | MCP stdio, fresh server: wall | 34.4 ms | 121.2 ms | zword | 3.5x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 34.4 ms | 107.7 ms | zword | 3.1x |  |
| 3 warm read | CLI, fresh process: wall | 4.4 ms | 116.2 ms | zword | 26.3x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 10.0 MiB | 52.2 MiB | zword | 5.2x |  |
| 3 warm read | live MCP server: wall per read | 0.51 ms | 1.01 ms | zword | 2.0x |  |
| 3 warm read | live MCP server: peak RSS | 23.3 MiB | 59.0 MiB | zword | 2.5x |  |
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
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 52.91 ms per call; Borer CLI 105.6 ms |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 83.73 ms per call; Borer CLI 103.6 ms [gate reference: zword 7/7 ok, Borer 7/7 ok] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 52.66 ms per call; Borer CLI 101.3 ms |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 98.76 ms per call; Borer CLI 119.6 ms |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 59.14 ms per call; Borer CLI 108.7 ms [gate reference: zword 42/42 ok, Borer 42/42 ok] |
| 6 agent task | callers in one call | yes | no | zword |  | zword 56.20 ms per call; Borer CLI 104.6 ms [gate reference: zword 42/42 ok, Borer 16/42 FAIL] |

## elf-x64-python3.12

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 20.96 s | 79.12 s | zword | 3.8x |  |
| 1 sweep | CPU, process tree | 19.04 s | 75.04 s | zword | 3.9x |  |
| 1 sweep | peak RSS | 42.8 MiB | 275.7 MiB | zword | 6.4x |  |
| 1 sweep | retained disk (logical) | 29.4 MB | 37.5 MB | zword | 1.3x | zword store includes its 8.0 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 12221 | 11882 | zword | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 583.0/s | 150.2/s | zword | 3.9x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 90.4% | 100.0% | borer | 1.1x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 55.8 ms | 1.32 s | zword | 23.6x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 32.0 ms | 1.25 s | zword | 39.1x |  |
| 2 first answer | CLI: peak RSS | 17.8 MiB | 127.3 MiB | zword | 7.2x |  |
| 2 first answer | MCP stdio, fresh server: wall | 54.6 ms | 1.39 s | zword | 25.4x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 21.2 ms | 1.32 s | zword | 62.1x |  |
| 3 warm read | CLI, fresh process: wall | 4.5 ms | 1.40 s | zword | 307.8x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 10.0 MiB | 127.8 MiB | zword | 12.8x |  |
| 3 warm read | live MCP server: wall per read | 0.53 ms | 0.99 ms | zword | 1.9x |  |
| 3 warm read | live MCP server: peak RSS | 23.3 MiB | 132.4 MiB | zword | 5.7x |  |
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
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 159.86 ms per call; Borer CLI 1.34 s |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 327.01 ms per call; Borer CLI 1.39 s [gate reference: zword 2/2 ok, Borer 2/2 ok] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 161.63 ms per call; Borer CLI 1.32 s |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 222.74 ms per call; Borer CLI 1.41 s |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 216.80 ms per call; Borer CLI 1.39 s [gate reference: zword 1/1 ok, Borer 1/1 ok] |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 225.28 ms per call; Borer CLI 1.38 s [gate reference: zword 1/1 ok, Borer 1/1 ok] |

## elf-a64-gofmt

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 4.70 s | 16.19 s | zword | 3.4x |  |
| 1 sweep | CPU, process tree | 4.39 s | 15.46 s | zword | 3.5x |  |
| 1 sweep | peak RSS | 29.0 MiB | 96.0 MiB | zword | 3.3x |  |
| 1 sweep | retained disk (logical) | 8.5 MB | 12.9 MB | zword | 1.5x | zword store includes its 2.8 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 3181 | 3179 | zword | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 676.2/s | 196.4/s | zword | 3.4x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 95.4% | 100.0% | borer | 1.0x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 47.1 ms | 276.6 ms | zword | 5.9x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 25.1 ms | 264.8 ms | zword | 10.5x |  |
| 2 first answer | CLI: peak RSS | 15.3 MiB | 58.8 MiB | zword | 3.9x |  |
| 2 first answer | MCP stdio, fresh server: wall | 41.9 ms | 322.5 ms | zword | 7.7x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 15.2 ms | 276.6 ms | zword | 18.2x |  |
| 3 warm read | CLI, fresh process: wall | 4.3 ms | 283.8 ms | zword | 66.6x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 10.0 MiB | 58.5 MiB | zword | 5.9x |  |
| 3 warm read | live MCP server: wall per read | 0.49 ms | 0.95 ms | zword | 1.9x |  |
| 3 warm read | live MCP server: peak RSS | 23.3 MiB | 70.5 MiB | zword | 3.0x |  |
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
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 91.34 ms per call; Borer CLI 207.8 ms |
| 6 agent task | find_by_string in one call | no | n/a | n/a |  | baseline route: string references need strings-build, a prepared and run sweep, and xref-build --include-data before strings-xrefs answers [Borer not exercised: no plain string found in the sample] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 91.56 ms per call; Borer CLI 198.2 ms |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 137.24 ms per call; Borer CLI 281.6 ms |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 104.03 ms per call; Borer CLI 209.9 ms [gate reference: zword 2/2 ok, Borer 2/2 ok] |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 107.85 ms per call; Borer CLI 206.4 ms [gate reference: zword 1/1 ok, Borer 1/1 ok] |

## macho-arm64-BootabilityBrain

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 15.21 s | 48.70 s | zword | 3.2x |  |
| 1 sweep | CPU, process tree | 13.73 s | 46.35 s | zword | 3.4x |  |
| 1 sweep | peak RSS | 47.6 MiB | 220.3 MiB | zword | 4.6x |  |
| 1 sweep | retained disk (logical) | 20.6 MB | 34.7 MB | zword | 1.7x | zword store includes its 6.0 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 13957 | 13952 | zword | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 917.7/s | 286.5/s | zword | 3.2x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 96.2% | 100.0% | borer | 1.0x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 92.8 ms | 768.1 ms | zword | 8.3x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 45.8 ms | 735.7 ms | zword | 16.1x |  |
| 2 first answer | CLI: peak RSS | 23.2 MiB | 103.1 MiB | zword | 4.4x |  |
| 2 first answer | MCP stdio, fresh server: wall | 62.5 ms | 885.2 ms | zword | 14.2x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 62.5 ms | 768.1 ms | zword | 12.3x |  |
| 3 warm read | CLI, fresh process: wall | 4.5 ms | 797.6 ms | zword | 175.7x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 9.9 MiB | 104.1 MiB | zword | 10.5x |  |
| 3 warm read | live MCP server: wall per read | 0.51 ms | 0.97 ms | zword | 1.9x |  |
| 3 warm read | live MCP server: peak RSS | 23.3 MiB | 112.2 MiB | zword | 4.8x |  |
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
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 169.59 ms per call; Borer CLI 621.3 ms |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 261.73 ms per call; Borer CLI 628.1 ms [gate reference: zword 31/31 ok, Borer 31/31 ok] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 174.73 ms per call; Borer CLI 629.4 ms |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 215.52 ms per call; Borer CLI 793.2 ms |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 199.69 ms per call; Borer CLI 667.9 ms [gate reference: zword 1/1 ok, Borer 1/1 ok] |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 181.62 ms per call; Borer CLI 649.6 ms [gate reference: zword 1/1 ok, Borer 1/1 ok] |

## macho-arm64-gofmt

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 4.66 s | 16.20 s | zword | 3.5x |  |
| 1 sweep | CPU, process tree | 4.31 s | 15.45 s | zword | 3.6x |  |
| 1 sweep | peak RSS | 30.4 MiB | 107.0 MiB | zword | 3.5x |  |
| 1 sweep | retained disk (logical) | 9.8 MB | 13.1 MB | zword | 1.3x | zword store includes its 4.2 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 3254 | 3252 | zword | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 698.3/s | 200.8/s | zword | 3.5x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 96.2% | 100.0% | borer | 1.0x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 153.7 ms | 397.5 ms | zword | 2.6x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 39.8 ms | 372.9 ms | zword | 9.4x |  |
| 2 first answer | CLI: peak RSS | 16.7 MiB | 59.1 MiB | zword | 3.6x |  |
| 2 first answer | MCP stdio, fresh server: wall | 187.3 ms | 554.1 ms | zword | 3.0x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 26.9 ms | 397.5 ms | zword | 14.8x |  |
| 3 warm read | CLI, fresh process: wall | 4.5 ms | 306.2 ms | zword | 68.4x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 10.0 MiB | 64.8 MiB | zword | 6.4x |  |
| 3 warm read | live MCP server: wall per read | 0.58 ms | 1.10 ms | zword | 1.9x |  |
| 3 warm read | live MCP server: peak RSS | 23.3 MiB | 72.1 MiB | zword | 3.1x |  |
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
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 129.92 ms per call; Borer CLI 227.3 ms |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 185.54 ms per call; Borer CLI 217.7 ms [gate reference: zword inconclusive, Borer inconclusive] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 105.08 ms per call; Borer CLI 207.5 ms |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 168.95 ms per call; Borer CLI 290.0 ms |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 177.76 ms per call; Borer CLI 228.2 ms [gate reference: zword 2/2 ok, Borer 2/2 ok] |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 116.42 ms per call; Borer CLI 232.6 ms [gate reference: zword 1/1 ok, Borer 1/1 ok] |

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
| 1 | pe-x64-shell32.dll | 4 quality | share with named call targets (functions with calls) | 46.6% | 53.4% | 1.1x |
| 2 | elf-x64-tar | 1 sweep | share of functions finished without a partial/failed/panic flag | 89.9% | 100.0% | 1.1x |
| 3 | elf-x64-python3.12 | 1 sweep | share of functions finished without a partial/failed/panic flag | 90.4% | 100.0% | 1.1x |
| 4 | pe-x64-ntdll.dll | 4 quality | lines per instruction (median) | 0.62 | 0.57 | 1.1x |
| 5 | pe-x64-ntdll.dll | 1 sweep | share of functions finished without a partial/failed/panic flag | 93.8% | 100.0% | 1.1x |
| 6 | elf-a64-gofmt | 1 sweep | share of functions finished without a partial/failed/panic flag | 95.4% | 100.0% | 1.0x |
| 7 | macho-arm64-BootabilityBrain | 1 sweep | share of functions finished without a partial/failed/panic flag | 96.2% | 100.0% | 1.0x |
| 8 | macho-arm64-gofmt | 1 sweep | share of functions finished without a partial/failed/panic flag | 96.2% | 100.0% | 1.0x |
| 9 | pe-x64-notepad.exe | 1 sweep | share of functions finished without a partial/failed/panic flag | 96.7% | 100.0% | 1.0x |
| 10 | pe-x64-shell32.dll | 1 sweep | share of functions finished without a partial/failed/panic flag | 97.9% | 100.0% | 1.0x |
| 11 | pe-x64-ntdll.dll | 4 quality | share with named call targets (functions with calls) | 74.4% | 74.6% | 1.0x |
| 12 | elf-x64-tar | 4 quality | share with named call targets (functions with calls) | 85.9% | 85.9% | 1.0x |

## zword wins, largest gap first

| # | binary | metric | measure | zword | Borer | gap |
| ---: | --- | --- | --- | ---: | ---: | ---: |
| 1 | elf-x64-tar | 6 agent task | callers in one call | yes | no |  |
| 2 | pe-x64-shell32.dll | 3 warm read | CLI, fresh process: wall | 5.3 ms | 2.13 s | 400.7x |
| 3 | elf-x64-python3.12 | 3 warm read | CLI, fresh process: wall | 4.5 ms | 1.40 s | 307.8x |
| 4 | macho-arm64-BootabilityBrain | 3 warm read | CLI, fresh process: wall | 4.5 ms | 797.6 ms | 175.7x |
| 5 | pe-x64-ntdll.dll | 3 warm read | CLI, fresh process: wall | 4.7 ms | 510.3 ms | 108.2x |
| 6 | macho-arm64-gofmt | 3 warm read | CLI, fresh process: wall | 4.5 ms | 306.2 ms | 68.4x |
| 7 | elf-a64-gofmt | 3 warm read | CLI, fresh process: wall | 4.3 ms | 283.8 ms | 66.6x |
| 8 | elf-x64-python3.12 | 2 first answer | best complete route: wall | 21.2 ms | 1.32 s | 62.1x |
| 9 | elf-x64-python3.12 | 2 first answer | CLI: CPU | 32.0 ms | 1.25 s | 39.1x |
| 10 | pe-x64-shell32.dll | 2 first answer | best complete route: wall | 54.8 ms | 2.00 s | 36.5x |
| 11 | pe-x64-notepad.exe | 3 warm read | CLI, fresh process: wall | 4.1 ms | 119.9 ms | 28.9x |
| 12 | elf-x64-tar | 3 warm read | CLI, fresh process: wall | 4.4 ms | 116.2 ms | 26.3x |
| 13 | pe-x64-shell32.dll | 2 first answer | CLI: CPU | 73.1 ms | 1.90 s | 26.0x |
| 14 | elf-x64-python3.12 | 2 first answer | MCP stdio, fresh server: wall | 54.6 ms | 1.39 s | 25.4x |
| 15 | elf-x64-python3.12 | 2 first answer | CLI, fresh process: wall | 55.8 ms | 1.32 s | 23.6x |
| 16 | pe-x64-shell32.dll | 2 first answer | MCP stdio, fresh server: wall | 92.6 ms | 2.10 s | 22.6x |
| 17 | pe-x64-ntdll.dll | 2 first answer | best complete route: wall | 19.6 ms | 427.1 ms | 21.8x |
| 18 | pe-x64-shell32.dll | 2 first answer | CLI, fresh process: wall | 94.8 ms | 2.00 s | 21.1x |
| 19 | pe-x64-shell32.dll | 3 warm read | CLI: peak RSS | 10.2 MiB | 209.2 MiB | 20.4x |
| 20 | elf-a64-gofmt | 2 first answer | best complete route: wall | 15.2 ms | 276.6 ms | 18.2x |
| 21 | macho-arm64-BootabilityBrain | 2 first answer | CLI: CPU | 45.8 ms | 735.7 ms | 16.1x |
| 22 | macho-arm64-gofmt | 2 first answer | best complete route: wall | 26.9 ms | 397.5 ms | 14.8x |
| 23 | macho-arm64-BootabilityBrain | 2 first answer | MCP stdio, fresh server: wall | 62.5 ms | 885.2 ms | 14.2x |
| 24 | pe-x64-ntdll.dll | 2 first answer | CLI: CPU | 29.9 ms | 408.4 ms | 13.7x |
| 25 | elf-x64-python3.12 | 3 warm read | CLI: peak RSS | 10.0 MiB | 127.8 MiB | 12.8x |
| 26 | macho-arm64-BootabilityBrain | 2 first answer | best complete route: wall | 62.5 ms | 768.1 ms | 12.3x |
| 27 | elf-a64-gofmt | 2 first answer | CLI: CPU | 25.1 ms | 264.8 ms | 10.5x |
| 28 | macho-arm64-BootabilityBrain | 3 warm read | CLI: peak RSS | 9.9 MiB | 104.1 MiB | 10.5x |
| 29 | pe-x64-shell32.dll | 2 first answer | CLI: peak RSS | 20.5 MiB | 212.1 MiB | 10.3x |
| 30 | pe-x64-ntdll.dll | 2 first answer | MCP stdio, fresh server: wall | 47.8 ms | 487.9 ms | 10.2x |
| 31 | macho-arm64-gofmt | 2 first answer | CLI: CPU | 39.8 ms | 372.9 ms | 9.4x |
| 32 | pe-x64-shell32.dll | 3 warm read | live MCP server: peak RSS | 23.3 MiB | 217.6 MiB | 9.3x |
| 33 | pe-x64-ntdll.dll | 2 first answer | CLI, fresh process: wall | 49.6 ms | 427.1 ms | 8.6x |
| 34 | macho-arm64-BootabilityBrain | 2 first answer | CLI, fresh process: wall | 92.8 ms | 768.1 ms | 8.3x |
| 35 | elf-a64-gofmt | 2 first answer | MCP stdio, fresh server: wall | 41.9 ms | 322.5 ms | 7.7x |
| 36 | pe-x64-ntdll.dll | 3 warm read | CLI: peak RSS | 10.0 MiB | 73.1 MiB | 7.3x |
| 37 | elf-x64-python3.12 | 2 first answer | CLI: peak RSS | 17.8 MiB | 127.3 MiB | 7.2x |
| 38 | pe-x64-shell32.dll | 1 sweep | peak RSS | 58.5 MiB | 387.3 MiB | 6.6x |
| 39 | macho-arm64-gofmt | 3 warm read | CLI: peak RSS | 10.0 MiB | 64.8 MiB | 6.4x |
| 40 | elf-x64-python3.12 | 1 sweep | peak RSS | 42.8 MiB | 275.7 MiB | 6.4x |
| 41 | elf-a64-gofmt | 2 first answer | CLI, fresh process: wall | 47.1 ms | 276.6 ms | 5.9x |
| 42 | elf-a64-gofmt | 3 warm read | CLI: peak RSS | 10.0 MiB | 58.5 MiB | 5.9x |
| 43 | elf-x64-python3.12 | 3 warm read | live MCP server: peak RSS | 23.3 MiB | 132.4 MiB | 5.7x |
| 44 | elf-x64-tar | 3 warm read | CLI: peak RSS | 10.0 MiB | 52.2 MiB | 5.2x |
| 45 | pe-x64-notepad.exe | 3 warm read | CLI: peak RSS | 9.8 MiB | 50.8 MiB | 5.2x |
| 46 | pe-x64-shell32.dll | 1 sweep | CPU, process tree | 28.24 s | 144.22 s | 5.1x |
| 47 | elf-x64-tar | 2 first answer | CLI: CPU | 20.2 ms | 102.0 ms | 5.0x |
| 48 | pe-x64-notepad.exe | 1 sweep | CPU, process tree | 570.8 ms | 2.76 s | 4.8x |
| 49 | macho-arm64-BootabilityBrain | 3 warm read | live MCP server: peak RSS | 23.3 MiB | 112.2 MiB | 4.8x |
| 50 | pe-x64-shell32.dll | 1 sweep | throughput (functions/s) | 1078.2/s | 227.1/s | 4.7x |
| 51 | pe-x64-shell32.dll | 1 sweep | wall, whole sweep | 31.79 s | 150.87 s | 4.7x |
| 52 | pe-x64-ntdll.dll | 2 first answer | CLI: peak RSS | 15.9 MiB | 75.2 MiB | 4.7x |
| 53 | macho-arm64-BootabilityBrain | 1 sweep | peak RSS | 47.6 MiB | 220.3 MiB | 4.6x |
| 54 | macho-arm64-BootabilityBrain | 2 first answer | CLI: peak RSS | 23.2 MiB | 103.1 MiB | 4.4x |
| 55 | pe-x64-notepad.exe | 2 first answer | best complete route: wall | 12.1 ms | 53.3 ms | 4.4x |
| 56 | pe-x64-notepad.exe | 1 sweep | wall, whole sweep | 713.6 ms | 2.89 s | 4.0x |
| 57 | pe-x64-notepad.exe | 1 sweep | throughput (functions/s) | 732.9/s | 181.1/s | 4.0x |
| 58 | elf-x64-python3.12 | 1 sweep | CPU, process tree | 19.04 s | 75.04 s | 3.9x |
| 59 | pe-x64-ntdll.dll | 1 sweep | throughput (functions/s) | 605.6/s | 155.3/s | 3.9x |
| 60 | elf-x64-python3.12 | 1 sweep | throughput (functions/s) | 583.0/s | 150.2/s | 3.9x |
| 61 | elf-a64-gofmt | 2 first answer | CLI: peak RSS | 15.3 MiB | 58.8 MiB | 3.9x |
| 62 | elf-x64-python3.12 | 1 sweep | wall, whole sweep | 20.96 s | 79.12 s | 3.8x |
| 63 | macho-arm64-gofmt | 1 sweep | CPU, process tree | 4.31 s | 15.45 s | 3.6x |
| 64 | macho-arm64-gofmt | 2 first answer | CLI: peak RSS | 16.7 MiB | 59.1 MiB | 3.6x |
| 65 | elf-x64-tar | 2 first answer | MCP stdio, fresh server: wall | 34.4 ms | 121.2 ms | 3.5x |
| 66 | elf-a64-gofmt | 1 sweep | CPU, process tree | 4.39 s | 15.46 s | 3.5x |
| 67 | macho-arm64-gofmt | 1 sweep | peak RSS | 30.4 MiB | 107.0 MiB | 3.5x |
| 68 | elf-x64-tar | 2 first answer | CLI: peak RSS | 15.1 MiB | 52.7 MiB | 3.5x |
| 69 | macho-arm64-gofmt | 1 sweep | throughput (functions/s) | 698.3/s | 200.8/s | 3.5x |
| 70 | macho-arm64-gofmt | 1 sweep | wall, whole sweep | 4.66 s | 16.20 s | 3.5x |
| 71 | pe-x64-notepad.exe | 2 first answer | CLI: peak RSS | 15.8 MiB | 55.0 MiB | 3.5x |
| 72 | elf-a64-gofmt | 1 sweep | throughput (functions/s) | 676.2/s | 196.4/s | 3.4x |
| 73 | elf-a64-gofmt | 1 sweep | wall, whole sweep | 4.70 s | 16.19 s | 3.4x |
| 74 | pe-x64-ntdll.dll | 3 warm read | live MCP server: peak RSS | 21.5 MiB | 73.1 MiB | 3.4x |
| 75 | macho-arm64-BootabilityBrain | 1 sweep | CPU, process tree | 13.73 s | 46.35 s | 3.4x |
| 76 | elf-a64-gofmt | 1 sweep | peak RSS | 29.0 MiB | 96.0 MiB | 3.3x |
| 77 | macho-arm64-BootabilityBrain | 1 sweep | throughput (functions/s) | 917.7/s | 286.5/s | 3.2x |
| 78 | macho-arm64-BootabilityBrain | 1 sweep | wall, whole sweep | 15.21 s | 48.70 s | 3.2x |
| 79 | pe-x64-ntdll.dll | 1 sweep | peak RSS | 43.2 MiB | 136.9 MiB | 3.2x |
| 80 | elf-x64-tar | 2 first answer | best complete route: wall | 34.4 ms | 107.7 ms | 3.1x |
| 81 | macho-arm64-gofmt | 3 warm read | live MCP server: peak RSS | 23.3 MiB | 72.1 MiB | 3.1x |
| 82 | elf-a64-gofmt | 3 warm read | live MCP server: peak RSS | 23.3 MiB | 70.5 MiB | 3.0x |
| 83 | pe-x64-ntdll.dll | 1 sweep | CPU, process tree | 9.69 s | 28.88 s | 3.0x |
| 84 | macho-arm64-gofmt | 2 first answer | MCP stdio, fresh server: wall | 187.3 ms | 554.1 ms | 3.0x |
| 85 | pe-x64-notepad.exe | 1 sweep | peak RSS | 39.0 MiB | 115.3 MiB | 3.0x |
| 86 | pe-x64-notepad.exe | 3 warm read | live MCP server: peak RSS | 21.2 MiB | 61.1 MiB | 2.9x |
| 87 | pe-x64-ntdll.dll | 1 sweep | wall, whole sweep | 10.49 s | 30.20 s | 2.9x |
| 88 | elf-x64-tar | 1 sweep | throughput (functions/s) | 425.3/s | 148.2/s | 2.9x |
| 89 | elf-x64-tar | 2 first answer | CLI, fresh process: wall | 38.5 ms | 107.7 ms | 2.8x |
| 90 | elf-x64-tar | 1 sweep | peak RSS | 28.9 MiB | 77.9 MiB | 2.7x |
| 91 | macho-arm64-gofmt | 2 first answer | CLI, fresh process: wall | 153.7 ms | 397.5 ms | 2.6x |
| 92 | elf-x64-tar | 3 warm read | live MCP server: peak RSS | 23.3 MiB | 59.0 MiB | 2.5x |
| 93 | pe-x64-notepad.exe | 2 first answer | CLI: CPU | 20.3 ms | 51.0 ms | 2.5x |
| 94 | elf-x64-tar | 1 sweep | CPU, process tree | 2.13 s | 5.30 s | 2.5x |
| 95 | elf-x64-python3.12 | 5 native replay | functions structured AND passing replay | 38 | 16 | 2.4x |
| 96 | elf-x64-tar | 1 sweep | wall, whole sweep | 2.43 s | 5.53 s | 2.3x |
| 97 | pe-x64-shell32.dll | 3 warm read | live MCP server: wall per read | 0.46 ms | 0.96 ms | 2.1x |
| 98 | pe-x64-notepad.exe | 3 warm read | live MCP server: wall per read | 0.51 ms | 1.01 ms | 2.0x |
| 99 | elf-x64-tar | 3 warm read | live MCP server: wall per read | 0.51 ms | 1.01 ms | 2.0x |
| 100 | elf-a64-gofmt | 3 warm read | live MCP server: wall per read | 0.49 ms | 0.95 ms | 1.9x |
| 101 | pe-x64-ntdll.dll | 5 native replay | functions structured AND passing replay | 53 | 28 | 1.9x |
| 102 | macho-arm64-gofmt | 3 warm read | live MCP server: wall per read | 0.58 ms | 1.10 ms | 1.9x |
| 103 | pe-x64-ntdll.dll | 3 warm read | live MCP server: wall per read | 0.45 ms | 0.85 ms | 1.9x |
| 104 | macho-arm64-BootabilityBrain | 5 native replay | functions structured AND passing replay | 34 | 18 | 1.9x |
| 105 | macho-arm64-BootabilityBrain | 3 warm read | live MCP server: wall per read | 0.51 ms | 0.97 ms | 1.9x |
| 106 | elf-x64-python3.12 | 3 warm read | live MCP server: wall per read | 0.53 ms | 0.99 ms | 1.9x |
| 107 | elf-x64-python3.12 | 4 quality | share structured (control keyword, no goto, no raw fallback) | 68.0% | 36.5% | 1.9x |
| 108 | pe-x64-notepad.exe | 2 first answer | MCP stdio, fresh server: wall | 35.9 ms | 66.7 ms | 1.9x |
| 109 | elf-x64-python3.12 | 5 native replay | functions structured (m4 definition) | 57 | 33 | 1.7x |
| 110 | macho-arm64-gofmt | 5 native replay | functions structured AND passing replay | 60 | 35 | 1.7x |
| 111 | pe-x64-ntdll.dll | 5 native replay | functions passing replay (every input agrees) | 68 | 40 | 1.7x |
| 112 | macho-arm64-BootabilityBrain | 1 sweep | retained disk (logical) | 20.6 MB | 34.7 MB | 1.7x |
| 113 | pe-x64-shell32.dll | 1 sweep | retained disk (logical) | 42.4 MB | 71.3 MB | 1.7x |
| 114 | elf-x64-tar | 5 native replay | functions structured AND passing replay | 52 | 32 | 1.6x |
| 115 | all binaries | 5 native replay | functions structured AND passing replay, all eight binaries | 403 | 259 | 1.6x |
| 116 | elf-x64-python3.12 | 4 quality | share goto-free and fallback-free | 93.0% | 61.0% | 1.5x |
| 117 | elf-a64-gofmt | 1 sweep | retained disk (logical) | 8.5 MB | 12.9 MB | 1.5x |
| 118 | pe-x64-notepad.exe | 1 sweep | retained disk (logical) | 1.1 MB | 1.6 MB | 1.5x |
| 119 | macho-arm64-BootabilityBrain | 4 quality | lines per instruction (median) | 0.33 | 0.48 | 1.5x |
| 120 | elf-a64-gofmt | 5 native replay | functions structured AND passing replay | 63 | 44 | 1.4x |
| 121 | macho-arm64-gofmt | 5 native replay | functions passing replay (every input agrees) | 71 | 50 | 1.4x |
| 122 | elf-a64-gofmt | 5 native replay | functions passing replay (every input agrees) | 72 | 51 | 1.4x |
| 123 | macho-arm64-BootabilityBrain | 5 native replay | functions structured (m4 definition) | 48 | 34 | 1.4x |
| 124 | pe-x64-ntdll.dll | 5 native replay | functions whose text ran to the end on an input | 73 | 53 | 1.4x |
| 125 | pe-x64-notepad.exe | 2 first answer | CLI, fresh process: wall | 39.0 ms | 53.3 ms | 1.4x |
| 126 | pe-x64-ntdll.dll | 1 sweep | functions discovered | 6352 | 4690 | 1.4x |
| 127 | macho-arm64-gofmt | 1 sweep | retained disk (logical) | 9.8 MB | 13.1 MB | 1.3x |
| 128 | pe-x64-notepad.exe | 5 native replay | functions passing replay (every input agrees) | 85 | 64 | 1.3x |
| 129 | elf-x64-tar | 5 native replay | functions passing replay (every input agrees) | 77 | 58 | 1.3x |
| 130 | macho-arm64-BootabilityBrain | 4 quality | share structured (control keyword, no goto, no raw fallback) | 47.0% | 35.5% | 1.3x |
| 131 | elf-x64-tar | 5 native replay | functions structured (m4 definition) | 66 | 50 | 1.3x |
| 132 | all binaries | 5 native replay | functions passing replay, all eight binaries | 592 | 450 | 1.3x |
| 133 | elf-x64-python3.12 | 1 sweep | retained disk (logical) | 29.4 MB | 37.5 MB | 1.3x |
| 134 | elf-x64-tar | 1 sweep | functions discovered | 1034 | 820 | 1.3x |
| 135 | macho-arm64-BootabilityBrain | 4 quality | share goto-free and fallback-free | 98.5% | 78.5% | 1.3x |
| 136 | pe-x64-ntdll.dll | 5 native replay | functions whose text compiles as C | 100 | 81 | 1.2x |
| 137 | elf-x64-tar | 4 quality | share structured (control keyword, no goto, no raw fallback) | 62.0% | 51.0% | 1.2x |
| 138 | macho-arm64-gofmt | 5 native replay | functions structured (m4 definition) | 86 | 71 | 1.2x |
| 139 | pe-x64-shell32.dll | 5 native replay | functions passing replay (every input agrees) | 82 | 68 | 1.2x |
| 140 | pe-x64-notepad.exe | 5 native replay | functions structured AND passing replay | 54 | 45 | 1.2x |
| 141 | pe-x64-shell32.dll | 5 native replay | functions structured AND passing replay | 49 | 41 | 1.2x |
| 142 | pe-x64-ntdll.dll | 1 sweep | retained disk (logical) | 12.5 MB | 15.0 MB | 1.2x |
| 143 | elf-x64-python3.12 | 5 native replay | functions passing replay (every input agrees) | 62 | 53 | 1.2x |
| 144 | elf-a64-gofmt | 4 quality | share structured (control keyword, no goto, no raw fallback) | 87.0% | 75.0% | 1.2x |
| 145 | elf-a64-gofmt | 4 quality | share goto-free and fallback-free | 97.0% | 84.0% | 1.2x |
| 146 | macho-arm64-BootabilityBrain | 5 native replay | functions whose text ran to the end on an input | 88 | 77 | 1.1x |
| 147 | macho-arm64-BootabilityBrain | 4 quality | share with call arguments (functions with calls) | 100.0% | 87.6% | 1.1x |
| 148 | macho-arm64-gofmt | 4 quality | share structured (control keyword, no goto, no raw fallback) | 85.0% | 74.5% | 1.1x |
| 149 | elf-x64-tar | 4 quality | share goto-free and fallback-free | 82.0% | 72.0% | 1.1x |
| 150 | macho-arm64-BootabilityBrain | 5 native replay | functions passing replay (every input agrees) | 75 | 66 | 1.1x |
| 151 | macho-arm64-gofmt | 4 quality | share goto-free and fallback-free | 96.0% | 85.0% | 1.1x |
| 152 | elf-x64-tar | 1 sweep | retained disk (logical) | 2.2 MB | 2.5 MB | 1.1x |
| 153 | elf-a64-gofmt | 5 native replay | functions structured (m4 definition) | 88 | 79 | 1.1x |
| 154 | pe-x64-notepad.exe | 5 native replay | functions whose text compiles as C | 100 | 90 | 1.1x |
| 155 | elf-a64-gofmt | 4 quality | lines per instruction (median) | 0.64 | 0.70 | 1.1x |
| 156 | elf-x64-tar | 5 native replay | functions whose text ran to the end on an input | 77 | 70 | 1.1x |
| 157 | pe-x64-ntdll.dll | 4 quality | share structured (control keyword, no goto, no raw fallback) | 78.5% | 72.0% | 1.1x |
| 158 | macho-arm64-BootabilityBrain | 5 native replay | functions whose text compiles as C | 100 | 92 | 1.1x |
| 159 | pe-x64-ntdll.dll | 5 native replay | functions structured (m4 definition) | 78 | 72 | 1.1x |
| 160 | elf-x64-python3.12 | 5 native replay | functions whose text compiles as C | 100 | 93 | 1.1x |
| 161 | pe-x64-ntdll.dll | 4 quality | share goto-free and fallback-free | 94.0% | 88.0% | 1.1x |
| 162 | pe-x64-shell32.dll | 4 quality | lines per instruction (median) | 0.47 | 0.50 | 1.1x |
| 163 | elf-x64-tar | 5 native replay | functions whose text compiles as C | 100 | 94 | 1.1x |
| 164 | pe-x64-notepad.exe | 5 native replay | functions whose text ran to the end on an input | 86 | 81 | 1.1x |
| 165 | pe-x64-notepad.exe | 4 quality | share with call arguments (functions with calls) | 96.2% | 90.7% | 1.1x |
| 166 | pe-x64-notepad.exe | 4 quality | lines per instruction (median) | 0.49 | 0.52 | 1.1x |
| 167 | pe-x64-shell32.dll | 5 native replay | functions structured (m4 definition) | 63 | 60 | 1.1x |
| 168 | pe-x64-notepad.exe | 5 native replay | functions structured (m4 definition) | 64 | 61 | 1.0x |
| 169 | elf-a64-gofmt | 5 native replay | functions whose text compiles as C | 100 | 96 | 1.0x |
| 170 | macho-arm64-gofmt | 5 native replay | functions whose text compiles as C | 100 | 96 | 1.0x |
| 171 | elf-x64-python3.12 | 4 quality | share with call arguments (functions with calls) | 99.4% | 95.5% | 1.0x |
| 172 | elf-x64-python3.12 | 4 quality | share with named call targets (functions with calls) | 83.6% | 80.3% | 1.0x |
| 173 | pe-x64-shell32.dll | 4 quality | share structured (control keyword, no goto, no raw fallback) | 65.0% | 62.5% | 1.0x |
| 174 | macho-arm64-gofmt | 4 quality | lines per instruction (median) | 0.65 | 0.68 | 1.0x |
| 175 | pe-x64-shell32.dll | 4 quality | share with call arguments (functions with calls) | 99.0% | 95.8% | 1.0x |
| 176 | elf-x64-python3.12 | 5 native replay | functions whose text ran to the end on an input | 63 | 61 | 1.0x |
| 177 | pe-x64-shell32.dll | 5 native replay | functions whose text compiles as C | 100 | 97 | 1.0x |
| 178 | elf-a64-gofmt | 5 native replay | functions whose text ran to the end on an input | 72 | 70 | 1.0x |
| 179 | elf-x64-python3.12 | 1 sweep | functions discovered | 12221 | 11882 | 1.0x |
| 180 | elf-x64-python3.12 | 4 quality | lines per instruction (median) | 0.55 | 0.56 | 1.0x |
| 181 | pe-x64-shell32.dll | 5 native replay | functions whose text ran to the end on an input | 86 | 84 | 1.0x |
| 182 | pe-x64-shell32.dll | 4 quality | share goto-free and fallback-free | 99.5% | 97.5% | 1.0x |
| 183 | macho-arm64-gofmt | 4 quality | share with call arguments (functions with calls) | 100.0% | 98.3% | 1.0x |
| 184 | pe-x64-ntdll.dll | 4 quality | share with call arguments (functions with calls) | 96.8% | 95.2% | 1.0x |
| 185 | pe-x64-notepad.exe | 4 quality | share goto-free and fallback-free | 97.0% | 95.5% | 1.0x |
| 186 | pe-x64-notepad.exe | 4 quality | share structured (control keyword, no goto, no raw fallback) | 68.0% | 67.0% | 1.0x |
| 187 | elf-a64-gofmt | 4 quality | share with call arguments (functions with calls) | 100.0% | 98.9% | 1.0x |
| 188 | pe-x64-notepad.exe | 4 quality | share with named call targets (functions with calls) | 64.8% | 64.3% | 1.0x |
| 189 | elf-x64-tar | 4 quality | share with call arguments (functions with calls) | 89.1% | 88.6% | 1.0x |
| 190 | elf-a64-gofmt | 1 sweep | functions discovered | 3181 | 3179 | 1.0x |
| 191 | macho-arm64-gofmt | 1 sweep | functions discovered | 3254 | 3252 | 1.0x |
| 192 | pe-x64-shell32.dll | 1 sweep | functions discovered | 34280 | 34261 | 1.0x |
| 193 | elf-x64-tar | 4 quality | lines per instruction (median) | 0.58 | 0.58 | 1.0x |
| 194 | macho-arm64-BootabilityBrain | 1 sweep | functions discovered | 13957 | 13952 | 1.0x |

## Not measured or not comparable

- metric 5 native replay: the original code is the oracle on generated inputs; callees are replaced by recorders in both runs, so a callee's own behaviour is not checked, and inputs on which the original faults are skipped

## Notes

- pe-x64-notepad.exe: native replay, zword failures: not_replayable 12, stopped 2, mismatch_calls 1
- pe-x64-notepad.exe: native replay, borer failures: mismatch_args 10, compile_error 10, not_replayable 9, mismatch_memory 3, mismatch_return 2, stopped 1, mismatch_calls 1
- pe-x64-ntdll.dll: native replay, zword failures: not_replayable 27, mismatch_args 3, stopped 2
- pe-x64-ntdll.dll: native replay, borer failures: not_replayable 23, compile_error 19, mismatch_args 6, crash 5, mismatch_return 3, mismatch_calls 3, stopped 1
- pe-x64-shell32.dll: native replay, zword failures: not_replayable 14, mismatch_calls 3, mismatch_args 1
- pe-x64-shell32.dll: native replay, borer failures: not_replayable 13, mismatch_args 9, compile_error 3, mismatch_calls 3, mismatch_memory 2, crash 1, mismatch_return 1
- elf-x64-tar: zword's one-call preview answered in 11.6 ms but returned 67 of 68 pseudocode lines (128-line cap), so it does not count as the full answer
- elf-x64-tar: native replay, zword failures: not_replayable 20, stopped 3
- elf-x64-tar: native replay, borer failures: not_replayable 18, mismatch_args 7, compile_error 6, stopped 4, crash 4, mismatch_memory 3
- elf-x64-python3.12: Borer index logged 2 decompiler panic(s): crates/borer-engine/src/analysis/decompile/masks.rs:1005:50:
- elf-x64-python3.12: native replay, zword failures: not_replayable 36, stopped 1, mismatch_calls 1
- elf-x64-python3.12: native replay, borer failures: not_replayable 32, compile_error 7, mismatch_calls 3, stopped 2, mismatch_args 2, mismatch_return 1
- elf-a64-gofmt: native replay, zword failures: not_replayable 21, stopped 7
- elf-a64-gofmt: native replay, borer failures: not_replayable 20, mismatch_args 11, crash 4, compile_error 4, stopped 3, mismatch_return 3, mismatch_calls 2, mismatch_memory 2
- macho-arm64-BootabilityBrain: zword's one-call preview answered in 21.7 ms but returned 24 of 25 pseudocode lines (128-line cap), so it does not count as the full answer
- macho-arm64-BootabilityBrain: native replay, zword failures: not_replayable 12, mismatch_calls 10, mismatch_memory 1, stopped 1, mismatch_args 1
- macho-arm64-BootabilityBrain: native replay, borer failures: not_replayable 12, mismatch_args 10, compile_error 8, stopped 3, call_limit 1
- macho-arm64-gofmt: native replay, zword failures: not_replayable 21, stopped 8
- macho-arm64-gofmt: native replay, borer failures: not_replayable 20, mismatch_args 14, compile_error 3, mismatch_calls 3, stopped 3, mismatch_memory 2, crash 2, mismatch_outcome 1, mismatch_return 1, link_error 1
