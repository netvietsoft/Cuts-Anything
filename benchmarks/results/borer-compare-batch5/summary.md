# zword versus Borer gate summary

zword `4138c888e07204d4` (), zword-mcp `e3014c96a03c0ac9`, Borer `borer 0.3.0-dev` `7c160f4d5dc06785`.
Host: AMD Ryzen 9 9950X3D 16-Core Processor, Linux 6.18.58.1-microsoft-standard-WSL2 #1 SMP PREEMPT_DYNAMIC Tue Oct 27 00:24:11 UTC 2026 x86_64, work dir on ext2/ext3, pinned CPU 12.
Tally of comparable rows: zword wins 190, Borer wins 17, tie or not comparable 68.
Gate self-check: 0 FAILED (newest committed batch in the repository: borer-compare-batch4).


## Gate self-check

A FAILED row is a step where a tool produced no evidence, a fixture it passed in the previous committed batch that it passes none of now, or an agent-task answer judged correct before and wrong or missing now. The rules are the same for both tools.

No check failed.

## pe-x64-notepad.exe

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 661.0 ms | 2.98 s | zword | 4.5x |  |
| 1 sweep | CPU, process tree | 547.9 ms | 2.89 s | zword | 5.3x |  |
| 1 sweep | peak RSS | 38.0 MiB | 115.1 MiB | zword | 3.0x |  |
| 1 sweep | retained disk (logical) | 1.1 MB | 1.6 MB | zword | 1.5x | zword store includes its 0.4 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 523 | 523 | tie | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 791.2/s | 175.6/s | zword | 4.5x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 96.2% | 100.0% | borer | 1.0x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 36.7 ms | 53.9 ms | zword | 1.5x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 20.6 ms | 51.6 ms | zword | 2.5x |  |
| 2 first answer | CLI: peak RSS | 15.5 MiB | 55.3 MiB | zword | 3.6x |  |
| 2 first answer | MCP stdio, fresh server: wall | 33.9 ms | 66.1 ms | zword | 1.9x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 11.1 ms | 53.9 ms | zword | 4.9x |  |
| 3 warm read | CLI, fresh process: wall | 4.1 ms | 52.8 ms | zword | 12.9x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 10.0 MiB | 54.7 MiB | zword | 5.5x |  |
| 3 warm read | live MCP server: wall per read | 0.45 ms | 0.85 ms | zword | 1.9x |  |
| 3 warm read | live MCP server: peak RSS | 20.6 MiB | 61.4 MiB | zword | 3.0x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 68.0% | 67.5% | zword | 1.0x | n=200; zword ignoring its entry-label jump: 68.0% |
| 4 quality | share goto-free and fallback-free | 97.0% | 95.5% | zword | 1.0x | n=200; zword ignoring its entry-label jump: 97.0% |
| 4 quality | lines per instruction (median) | 0.51 | 0.52 | zword | 1.0x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 70.6% | 68.2% | zword | 1.0x |  |
| 4 quality | share with call arguments (functions with calls) | 96.0% | 94.3% | zword | 1.0x |  |
| 5 native replay | functions with output | 100 | 100 | tie | 1.0x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 64 | 62 | zword | 1.0x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 100 | 90 | zword | 1.1x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 85 | 81 | zword | 1.0x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 84 | 64 | zword | 1.3x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 53 | 46 | zword | 1.2x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 20.23 ms per call; Borer CLI 42.4 ms |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 31.25 ms per call; Borer CLI 45.3 ms [gate reference: zword 12/12 ok, Borer 12/12 ok] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 19.79 ms per call; Borer CLI 51.3 ms |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 33.50 ms per call; Borer CLI 55.4 ms |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 22.48 ms per call; Borer CLI 43.8 ms [gate reference: zword 2/2 ok, Borer 2/2 ok] |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 22.24 ms per call; Borer CLI 43.7 ms [gate reference: zword 2/2 ok, Borer 2/2 ok] |

## pe-x64-ntdll.dll

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 8.61 s | 25.22 s | zword | 2.9x |  |
| 1 sweep | CPU, process tree | 7.99 s | 24.49 s | zword | 3.1x |  |
| 1 sweep | peak RSS | 42.3 MiB | 136.4 MiB | zword | 3.2x |  |
| 1 sweep | retained disk (logical) | 12.5 MB | 15.0 MB | zword | 1.2x | zword store includes its 2.6 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 6352 | 4690 | zword | 1.4x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 738.1/s | 186.0/s | zword | 4.0x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 84.6% | 100.0% | borer | 1.2x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 46.7 ms | 418.0 ms | zword | 9.0x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 29.2 ms | 405.8 ms | zword | 13.9x |  |
| 2 first answer | CLI: peak RSS | 14.9 MiB | 75.3 MiB | zword | 5.1x |  |
| 2 first answer | MCP stdio, fresh server: wall | 43.7 ms | 461.9 ms | zword | 10.6x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 18.8 ms | 418.0 ms | zword | 22.2x |  |
| 3 warm read | CLI, fresh process: wall | 4.3 ms | 413.8 ms | zword | 95.4x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 10.2 MiB | 76.2 MiB | zword | 7.5x |  |
| 3 warm read | live MCP server: wall per read | 0.48 ms | 0.82 ms | zword | 1.7x |  |
| 3 warm read | live MCP server: peak RSS | 21.7 MiB | 81.9 MiB | zword | 3.8x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 78.5% | 72.5% | zword | 1.1x | n=200; zword ignoring its entry-label jump: 78.5% |
| 4 quality | share goto-free and fallback-free | 94.0% | 88.0% | zword | 1.1x | n=200; zword ignoring its entry-label jump: 94.0% |
| 4 quality | lines per instruction (median) | 0.67 | 0.57 | borer | 1.2x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 76.1% | 85.8% | borer | 1.1x |  |
| 4 quality | share with call arguments (functions with calls) | 100.0% | 95.3% | zword | 1.0x |  |
| 5 native replay | functions with output | 100 | 100 | tie | 1.0x | of 100 sampled; 73 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 78 | 72 | zword | 1.1x | of 100 sampled; 73 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 100 | 81 | zword | 1.2x | of 100 sampled; 73 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 70 | 53 | zword | 1.3x | of 100 sampled; 73 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 65 | 40 | zword | 1.6x | of 100 sampled; 73 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 52 | 28 | zword | 1.9x | of 100 sampled; 73 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 74.49 ms per call; Borer CLI 393.1 ms |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 130.44 ms per call; Borer CLI 391.6 ms [gate reference: zword 1/1 ok, Borer 1/1 ok] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 77.18 ms per call; Borer CLI 389.9 ms |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 97.58 ms per call; Borer CLI 403.9 ms |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 98.85 ms per call; Borer CLI 395.6 ms [gate reference: zword 5/5 ok, Borer 5/5 ok] |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 96.83 ms per call; Borer CLI 380.4 ms [gate reference: zword 5/5 ok, Borer 5/5 ok] |

## pe-x64-shell32.dll

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 31.32 s | 146.35 s | zword | 4.7x |  |
| 1 sweep | CPU, process tree | 27.60 s | 141.75 s | zword | 5.1x |  |
| 1 sweep | peak RSS | 57.6 MiB | 382.1 MiB | zword | 6.6x |  |
| 1 sweep | retained disk (logical) | 42.5 MB | 71.3 MB | zword | 1.7x | zword store includes its 8.1 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 34280 | 34261 | zword | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 1094.5/s | 234.1/s | zword | 4.7x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 96.8% | 100.0% | borer | 1.0x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 95.4 ms | 1.93 s | zword | 20.2x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 73.5 ms | 1.86 s | zword | 25.2x |  |
| 2 first answer | CLI: peak RSS | 18.5 MiB | 212.2 MiB | zword | 11.4x |  |
| 2 first answer | MCP stdio, fresh server: wall | 90.7 ms | 1.99 s | zword | 22.0x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 55.1 ms | 1.93 s | zword | 35.0x |  |
| 3 warm read | CLI, fresh process: wall | 4.8 ms | 1.93 s | zword | 403.3x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 10.3 MiB | 209.4 MiB | zword | 20.4x |  |
| 3 warm read | live MCP server: wall per read | 0.42 ms | 0.86 ms | zword | 2.0x |  |
| 3 warm read | live MCP server: peak RSS | 23.2 MiB | 217.3 MiB | zword | 9.4x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 65.0% | 63.5% | zword | 1.0x | n=200; zword ignoring its entry-label jump: 65.0% |
| 4 quality | share goto-free and fallback-free | 99.5% | 97.5% | zword | 1.0x | n=200; zword ignoring its entry-label jump: 99.5% |
| 4 quality | lines per instruction (median) | 0.49 | 0.50 | zword | 1.0x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 54.8% | 60.3% | borer | 1.1x |  |
| 4 quality | share with call arguments (functions with calls) | 98.9% | 97.3% | zword | 1.0x |  |
| 5 native replay | functions with output | 100 | 100 | tie | 1.0x | of 100 sampled; 86 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 63 | 64 | borer | 1.0x | of 100 sampled; 86 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 100 | 97 | zword | 1.0x | of 100 sampled; 86 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 86 | 84 | zword | 1.0x | of 100 sampled; 86 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 82 | 68 | zword | 1.2x | of 100 sampled; 86 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 49 | 44 | zword | 1.1x | of 100 sampled; 86 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 277.45 ms per call; Borer CLI 1.81 s |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 454.72 ms per call; Borer CLI 1.87 s [gate reference: zword 3/3 ok, Borer 3/3 ok] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 264.99 ms per call; Borer CLI 1.82 s |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 318.05 ms per call; Borer CLI 1.88 s |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 347.79 ms per call; Borer CLI 1.87 s [gate reference: zword 1/1 ok, Borer 1/1 ok] |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 330.12 ms per call; Borer CLI 1.90 s [gate reference: zword 1/1 ok, Borer 1/1 ok] |

## elf-x64-tar

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 2.06 s | 4.87 s | zword | 2.4x |  |
| 1 sweep | CPU, process tree | 1.80 s | 4.72 s | zword | 2.6x |  |
| 1 sweep | peak RSS | 28.6 MiB | 77.1 MiB | zword | 2.7x |  |
| 1 sweep | retained disk (logical) | 2.2 MB | 2.5 MB | zword | 1.1x | zword store includes its 0.4 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 1034 | 820 | zword | 1.3x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 502.4/s | 168.3/s | zword | 3.0x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 86.3% | 100.0% | borer | 1.2x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 37.3 ms | 103.9 ms | zword | 2.8x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 20.2 ms | 99.2 ms | zword | 4.9x |  |
| 2 first answer | CLI: peak RSS | 14.5 MiB | 53.0 MiB | zword | 3.7x |  |
| 2 first answer | MCP stdio, fresh server: wall | 33.0 ms | 116.2 ms | zword | 3.5x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 10.8 ms | 103.9 ms | zword | 9.6x |  |
| 3 warm read | CLI, fresh process: wall | 4.1 ms | 105.4 ms | zword | 25.6x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 10.1 MiB | 52.6 MiB | zword | 5.2x |  |
| 3 warm read | live MCP server: wall per read | 0.45 ms | 0.89 ms | zword | 2.0x |  |
| 3 warm read | live MCP server: peak RSS | 23.2 MiB | 65.2 MiB | zword | 2.8x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 62.5% | 51.0% | zword | 1.2x | n=200; zword ignoring its entry-label jump: 62.5% |
| 4 quality | share goto-free and fallback-free | 82.5% | 72.0% | zword | 1.1x | n=200; zword ignoring its entry-label jump: 82.5% |
| 4 quality | lines per instruction (median) | 0.63 | 0.58 | borer | 1.1x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 86.1% | 82.4% | zword | 1.0x |  |
| 4 quality | share with call arguments (functions with calls) | 87.8% | 88.5% | borer | 1.0x |  |
| 5 native replay | functions with output | 100 | 100 | tie | 1.0x | of 100 sampled; 80 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 66 | 50 | zword | 1.3x | of 100 sampled; 80 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 100 | 94 | zword | 1.1x | of 100 sampled; 80 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 76 | 70 | zword | 1.1x | of 100 sampled; 80 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 76 | 58 | zword | 1.3x | of 100 sampled; 80 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 51 | 32 | zword | 1.6x | of 100 sampled; 80 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 27.89 ms per call; Borer CLI 92.9 ms |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 39.38 ms per call; Borer CLI 95.3 ms [gate reference: zword 7/7 ok, Borer 7/7 ok] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 27.63 ms per call; Borer CLI 91.0 ms |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 41.42 ms per call; Borer CLI 103.4 ms |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 30.70 ms per call; Borer CLI 93.8 ms [gate reference: zword 42/42 ok, Borer 42/42 ok] |
| 6 agent task | callers in one call | yes | no | zword |  | zword 31.55 ms per call; Borer CLI 93.6 ms [gate reference: zword 42/42 ok, Borer 16/42 FAIL] |

## elf-x64-python3.12

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 17.83 s | 76.41 s | zword | 4.3x |  |
| 1 sweep | CPU, process tree | 17.04 s | 74.08 s | zword | 4.3x |  |
| 1 sweep | peak RSS | 40.0 MiB | 277.7 MiB | zword | 6.9x |  |
| 1 sweep | retained disk (logical) | 29.7 MB | 37.5 MB | zword | 1.3x | zword store includes its 8.0 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 12221 | 11882 | zword | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 685.5/s | 155.5/s | zword | 4.4x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 84.6% | 100.0% | borer | 1.2x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 46.7 ms | 1.22 s | zword | 26.0x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 28.8 ms | 1.18 s | zword | 40.9x |  |
| 2 first answer | CLI: peak RSS | 14.9 MiB | 127.3 MiB | zword | 8.6x |  |
| 2 first answer | MCP stdio, fresh server: wall | 44.6 ms | 1.31 s | zword | 29.3x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 19.6 ms | 1.22 s | zword | 62.1x |  |
| 3 warm read | CLI, fresh process: wall | 4.4 ms | 1.26 s | zword | 284.2x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 10.0 MiB | 127.7 MiB | zword | 12.7x |  |
| 3 warm read | live MCP server: wall per read | 0.40 ms | 0.92 ms | zword | 2.3x |  |
| 3 warm read | live MCP server: peak RSS | 23.2 MiB | 134.9 MiB | zword | 5.8x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 68.0% | 36.0% | zword | 1.9x | n=200; zword ignoring its entry-label jump: 68.0% |
| 4 quality | share goto-free and fallback-free | 93.0% | 60.5% | zword | 1.5x | n=200; zword ignoring its entry-label jump: 93.0% |
| 4 quality | lines per instruction (median) | 0.57 | 0.56 | borer | 1.0x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 86.0% | 82.3% | zword | 1.0x |  |
| 4 quality | share with call arguments (functions with calls) | 99.4% | 96.0% | zword | 1.0x |  |
| 5 native replay | functions with output | 100 | 100 | tie | 1.0x | of 100 sampled; 64 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 57 | 33 | zword | 1.7x | of 100 sampled; 64 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 100 | 93 | zword | 1.1x | of 100 sampled; 64 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 63 | 61 | zword | 1.0x | of 100 sampled; 64 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 62 | 53 | zword | 1.2x | of 100 sampled; 64 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 38 | 16 | zword | 2.4x | of 100 sampled; 64 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 132.52 ms per call; Borer CLI 1.20 s |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 248.23 ms per call; Borer CLI 1.19 s [gate reference: zword 2/2 ok, Borer 2/2 ok] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 126.23 ms per call; Borer CLI 1.21 s |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 145.50 ms per call; Borer CLI 1.26 s |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 186.20 ms per call; Borer CLI 1.25 s [gate reference: zword 1/1 ok, Borer 1/1 ok] |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 182.69 ms per call; Borer CLI 1.25 s [gate reference: zword 1/1 ok, Borer 1/1 ok] |

## elf-a64-gofmt

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 4.75 s | 15.80 s | zword | 3.3x |  |
| 1 sweep | CPU, process tree | 4.27 s | 15.02 s | zword | 3.5x |  |
| 1 sweep | peak RSS | 28.2 MiB | 95.6 MiB | zword | 3.4x |  |
| 1 sweep | retained disk (logical) | 8.5 MB | 12.9 MB | zword | 1.5x | zword store includes its 2.8 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 3181 | 3179 | zword | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 669.7/s | 201.2/s | zword | 3.3x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 95.4% | 100.0% | borer | 1.0x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 41.5 ms | 258.3 ms | zword | 6.2x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 24.6 ms | 248.6 ms | zword | 10.1x |  |
| 2 first answer | CLI: peak RSS | 15.1 MiB | 59.2 MiB | zword | 3.9x |  |
| 2 first answer | MCP stdio, fresh server: wall | 40.4 ms | 293.8 ms | zword | 7.3x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 14.7 ms | 258.3 ms | zword | 17.6x |  |
| 3 warm read | CLI, fresh process: wall | 4.2 ms | 257.8 ms | zword | 62.0x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 10.0 MiB | 58.6 MiB | zword | 5.8x |  |
| 3 warm read | live MCP server: wall per read | 0.44 ms | 0.88 ms | zword | 2.0x |  |
| 3 warm read | live MCP server: peak RSS | 23.2 MiB | 71.2 MiB | zword | 3.1x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 87.0% | 74.5% | zword | 1.2x | n=200; zword ignoring its entry-label jump: 87.0% |
| 4 quality | share goto-free and fallback-free | 97.0% | 83.5% | zword | 1.2x | n=200; zword ignoring its entry-label jump: 97.0% |
| 4 quality | lines per instruction (median) | 0.67 | 0.70 | zword | 1.0x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 100.0% | 100.0% | tie | 1.0x |  |
| 4 quality | share with call arguments (functions with calls) | 100.0% | 98.9% | zword | 1.0x |  |
| 5 native replay | functions with output | 100 | 100 | tie | 1.0x | of 100 sampled; 79 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 88 | 78 | zword | 1.1x | of 100 sampled; 79 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 100 | 96 | zword | 1.0x | of 100 sampled; 79 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 72 | 70 | zword | 1.0x | of 100 sampled; 79 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 72 | 51 | zword | 1.4x | of 100 sampled; 79 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 63 | 44 | zword | 1.4x | of 100 sampled; 79 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 63.95 ms per call; Borer CLI 184.2 ms |
| 6 agent task | find_by_string in one call | no | n/a | n/a |  | baseline route: string references need strings-build, a prepared and run sweep, and xref-build --include-data before strings-xrefs answers [Borer not exercised: no plain string found in the sample] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 67.60 ms per call; Borer CLI 197.9 ms |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 75.63 ms per call; Borer CLI 266.5 ms |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 72.71 ms per call; Borer CLI 197.7 ms [gate reference: zword 2/2 ok, Borer 2/2 ok] |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 76.09 ms per call; Borer CLI 185.8 ms [gate reference: zword 1/1 ok, Borer 1/1 ok] |

## macho-arm64-BootabilityBrain

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 14.66 s | 45.97 s | zword | 3.1x |  |
| 1 sweep | CPU, process tree | 13.24 s | 44.55 s | zword | 3.4x |  |
| 1 sweep | peak RSS | 45.5 MiB | 222.0 MiB | zword | 4.9x |  |
| 1 sweep | retained disk (logical) | 20.6 MB | 34.7 MB | zword | 1.7x | zword store includes its 6.0 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 13957 | 13952 | zword | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 951.8/s | 303.5/s | zword | 3.1x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 96.2% | 100.0% | borer | 1.0x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 61.0 ms | 734.3 ms | zword | 12.0x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 42.3 ms | 712.7 ms | zword | 16.8x |  |
| 2 first answer | CLI: peak RSS | 21.1 MiB | 103.8 MiB | zword | 4.9x |  |
| 2 first answer | MCP stdio, fresh server: wall | 56.9 ms | 826.7 ms | zword | 14.5x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 20.5 ms | 734.3 ms | zword | 35.8x |  |
| 3 warm read | CLI, fresh process: wall | 4.4 ms | 738.6 ms | zword | 167.9x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 10.1 MiB | 104.6 MiB | zword | 10.4x |  |
| 3 warm read | live MCP server: wall per read | 0.44 ms | 0.90 ms | zword | 2.0x |  |
| 3 warm read | live MCP server: peak RSS | 23.2 MiB | 109.9 MiB | zword | 4.7x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 46.5% | 35.5% | zword | 1.3x | n=200; zword ignoring its entry-label jump: 46.5% |
| 4 quality | share goto-free and fallback-free | 98.5% | 78.5% | zword | 1.3x | n=200; zword ignoring its entry-label jump: 98.5% |
| 4 quality | lines per instruction (median) | 0.38 | 0.48 | zword | 1.3x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 99.4% | 100.0% | borer | 1.0x |  |
| 4 quality | share with call arguments (functions with calls) | 100.0% | 93.4% | zword | 1.1x |  |
| 5 native replay | functions with output | 100 | 100 | tie | 1.0x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 48 | 34 | zword | 1.4x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 100 | 92 | zword | 1.1x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 88 | 77 | zword | 1.1x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 75 | 66 | zword | 1.1x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 34 | 18 | zword | 1.9x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 118.31 ms per call; Borer CLI 564.7 ms |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 213.16 ms per call; Borer CLI 580.1 ms [gate reference: zword 31/31 ok, Borer 31/31 ok] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 130.05 ms per call; Borer CLI 576.3 ms |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 152.00 ms per call; Borer CLI 753.5 ms |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 155.55 ms per call; Borer CLI 617.4 ms [gate reference: zword 1/1 ok, Borer 1/1 ok] |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 161.27 ms per call; Borer CLI 602.5 ms [gate reference: zword 1/1 ok, Borer 1/1 ok] |

## macho-arm64-gofmt

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 4.50 s | 15.55 s | zword | 3.5x |  |
| 1 sweep | CPU, process tree | 4.19 s | 15.07 s | zword | 3.6x |  |
| 1 sweep | peak RSS | 30.1 MiB | 105.9 MiB | zword | 3.5x |  |
| 1 sweep | retained disk (logical) | 9.8 MB | 13.1 MB | zword | 1.3x | zword store includes its 4.2 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 3254 | 3252 | zword | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 723.4/s | 209.1/s | zword | 3.5x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 96.2% | 100.0% | borer | 1.0x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 53.3 ms | 274.1 ms | zword | 5.1x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 35.8 ms | 268.4 ms | zword | 7.5x |  |
| 2 first answer | CLI: peak RSS | 16.2 MiB | 65.2 MiB | zword | 4.0x |  |
| 2 first answer | MCP stdio, fresh server: wall | 51.4 ms | 342.9 ms | zword | 6.7x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 25.3 ms | 274.1 ms | zword | 10.8x |  |
| 3 warm read | CLI, fresh process: wall | 4.0 ms | 281.9 ms | zword | 69.8x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 10.1 MiB | 64.6 MiB | zword | 6.4x |  |
| 3 warm read | live MCP server: wall per read | 0.45 ms | 0.90 ms | zword | 2.0x |  |
| 3 warm read | live MCP server: peak RSS | 23.2 MiB | 69.8 MiB | zword | 3.0x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 85.0% | 74.0% | zword | 1.1x | n=200; zword ignoring its entry-label jump: 85.0% |
| 4 quality | share goto-free and fallback-free | 96.0% | 84.5% | zword | 1.1x | n=200; zword ignoring its entry-label jump: 96.0% |
| 4 quality | lines per instruction (median) | 0.69 | 0.68 | borer | 1.0x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 100.0% | 100.0% | tie | 1.0x |  |
| 4 quality | share with call arguments (functions with calls) | 100.0% | 98.9% | zword | 1.0x |  |
| 5 native replay | functions with output | 100 | 100 | tie | 1.0x | of 100 sampled; 79 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 86 | 71 | zword | 1.2x | of 100 sampled; 79 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 100 | 96 | zword | 1.0x | of 100 sampled; 79 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 73 | 73 | tie | 1.0x | of 100 sampled; 79 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 71 | 50 | zword | 1.4x | of 100 sampled; 79 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 60 | 35 | zword | 1.7x | of 100 sampled; 79 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 73.34 ms per call; Borer CLI 199.4 ms |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 137.01 ms per call; Borer CLI 213.3 ms [gate reference: zword inconclusive, Borer inconclusive] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 74.13 ms per call; Borer CLI 196.8 ms |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 110.26 ms per call; Borer CLI 274.2 ms |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 87.60 ms per call; Borer CLI 216.8 ms [gate reference: zword 2/2 ok, Borer 2/2 ok] |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 85.17 ms per call; Borer CLI 203.3 ms [gate reference: zword 1/1 ok, Borer 1/1 ok] |

## aarch64-whole fixture

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 5 behaviour replay | oracle vectors passed (share) | 87.5% | 87.5% | tie | 1.0x | zword 3444/3936, Borer 3444/3936; 97-function compiler fixture only |

## all binaries

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 5 native replay | functions passing replay, all eight binaries | 587 | 450 | zword | 1.3x | 800 functions sampled in all |
| 5 native replay | functions structured AND passing replay, all eight binaries | 400 | 263 | zword | 1.5x | 800 functions sampled in all |

## zword losses, largest gap first

| # | binary | metric | measure | zword | Borer | gap |
| ---: | --- | --- | --- | ---: | ---: | ---: |
| 1 | elf-x64-python3.12 | 1 sweep | share of functions finished without a partial/failed/panic flag | 84.6% | 100.0% | 1.2x |
| 2 | pe-x64-ntdll.dll | 1 sweep | share of functions finished without a partial/failed/panic flag | 84.6% | 100.0% | 1.2x |
| 3 | pe-x64-ntdll.dll | 4 quality | lines per instruction (median) | 0.67 | 0.57 | 1.2x |
| 4 | elf-x64-tar | 1 sweep | share of functions finished without a partial/failed/panic flag | 86.3% | 100.0% | 1.2x |
| 5 | pe-x64-ntdll.dll | 4 quality | share with named call targets (functions with calls) | 76.1% | 85.8% | 1.1x |
| 6 | pe-x64-shell32.dll | 4 quality | share with named call targets (functions with calls) | 54.8% | 60.3% | 1.1x |
| 7 | elf-x64-tar | 4 quality | lines per instruction (median) | 0.63 | 0.58 | 1.1x |
| 8 | elf-a64-gofmt | 1 sweep | share of functions finished without a partial/failed/panic flag | 95.4% | 100.0% | 1.0x |
| 9 | pe-x64-notepad.exe | 1 sweep | share of functions finished without a partial/failed/panic flag | 96.2% | 100.0% | 1.0x |
| 10 | macho-arm64-BootabilityBrain | 1 sweep | share of functions finished without a partial/failed/panic flag | 96.2% | 100.0% | 1.0x |
| 11 | macho-arm64-gofmt | 1 sweep | share of functions finished without a partial/failed/panic flag | 96.2% | 100.0% | 1.0x |
| 12 | pe-x64-shell32.dll | 1 sweep | share of functions finished without a partial/failed/panic flag | 96.8% | 100.0% | 1.0x |
| 13 | macho-arm64-gofmt | 4 quality | lines per instruction (median) | 0.69 | 0.68 | 1.0x |
| 14 | pe-x64-shell32.dll | 5 native replay | functions structured (m4 definition) | 63 | 64 | 1.0x |
| 15 | elf-x64-tar | 4 quality | share with call arguments (functions with calls) | 87.8% | 88.5% | 1.0x |
| 16 | macho-arm64-BootabilityBrain | 4 quality | share with named call targets (functions with calls) | 99.4% | 100.0% | 1.0x |
| 17 | elf-x64-python3.12 | 4 quality | lines per instruction (median) | 0.57 | 0.56 | 1.0x |

## zword wins, largest gap first

| # | binary | metric | measure | zword | Borer | gap |
| ---: | --- | --- | --- | ---: | ---: | ---: |
| 1 | elf-x64-tar | 6 agent task | callers in one call | yes | no |  |
| 2 | pe-x64-shell32.dll | 3 warm read | CLI, fresh process: wall | 4.8 ms | 1.93 s | 403.3x |
| 3 | elf-x64-python3.12 | 3 warm read | CLI, fresh process: wall | 4.4 ms | 1.26 s | 284.2x |
| 4 | macho-arm64-BootabilityBrain | 3 warm read | CLI, fresh process: wall | 4.4 ms | 738.6 ms | 167.9x |
| 5 | pe-x64-ntdll.dll | 3 warm read | CLI, fresh process: wall | 4.3 ms | 413.8 ms | 95.4x |
| 6 | macho-arm64-gofmt | 3 warm read | CLI, fresh process: wall | 4.0 ms | 281.9 ms | 69.8x |
| 7 | elf-x64-python3.12 | 2 first answer | best complete route: wall | 19.6 ms | 1.22 s | 62.1x |
| 8 | elf-a64-gofmt | 3 warm read | CLI, fresh process: wall | 4.2 ms | 257.8 ms | 62.0x |
| 9 | elf-x64-python3.12 | 2 first answer | CLI: CPU | 28.8 ms | 1.18 s | 40.9x |
| 10 | macho-arm64-BootabilityBrain | 2 first answer | best complete route: wall | 20.5 ms | 734.3 ms | 35.8x |
| 11 | pe-x64-shell32.dll | 2 first answer | best complete route: wall | 55.1 ms | 1.93 s | 35.0x |
| 12 | elf-x64-python3.12 | 2 first answer | MCP stdio, fresh server: wall | 44.6 ms | 1.31 s | 29.3x |
| 13 | elf-x64-python3.12 | 2 first answer | CLI, fresh process: wall | 46.7 ms | 1.22 s | 26.0x |
| 14 | elf-x64-tar | 3 warm read | CLI, fresh process: wall | 4.1 ms | 105.4 ms | 25.6x |
| 15 | pe-x64-shell32.dll | 2 first answer | CLI: CPU | 73.5 ms | 1.86 s | 25.2x |
| 16 | pe-x64-ntdll.dll | 2 first answer | best complete route: wall | 18.8 ms | 418.0 ms | 22.2x |
| 17 | pe-x64-shell32.dll | 2 first answer | MCP stdio, fresh server: wall | 90.7 ms | 1.99 s | 22.0x |
| 18 | pe-x64-shell32.dll | 3 warm read | CLI: peak RSS | 10.3 MiB | 209.4 MiB | 20.4x |
| 19 | pe-x64-shell32.dll | 2 first answer | CLI, fresh process: wall | 95.4 ms | 1.93 s | 20.2x |
| 20 | elf-a64-gofmt | 2 first answer | best complete route: wall | 14.7 ms | 258.3 ms | 17.6x |
| 21 | macho-arm64-BootabilityBrain | 2 first answer | CLI: CPU | 42.3 ms | 712.7 ms | 16.8x |
| 22 | macho-arm64-BootabilityBrain | 2 first answer | MCP stdio, fresh server: wall | 56.9 ms | 826.7 ms | 14.5x |
| 23 | pe-x64-ntdll.dll | 2 first answer | CLI: CPU | 29.2 ms | 405.8 ms | 13.9x |
| 24 | pe-x64-notepad.exe | 3 warm read | CLI, fresh process: wall | 4.1 ms | 52.8 ms | 12.9x |
| 25 | elf-x64-python3.12 | 3 warm read | CLI: peak RSS | 10.0 MiB | 127.7 MiB | 12.7x |
| 26 | macho-arm64-BootabilityBrain | 2 first answer | CLI, fresh process: wall | 61.0 ms | 734.3 ms | 12.0x |
| 27 | pe-x64-shell32.dll | 2 first answer | CLI: peak RSS | 18.5 MiB | 212.2 MiB | 11.4x |
| 28 | macho-arm64-gofmt | 2 first answer | best complete route: wall | 25.3 ms | 274.1 ms | 10.8x |
| 29 | pe-x64-ntdll.dll | 2 first answer | MCP stdio, fresh server: wall | 43.7 ms | 461.9 ms | 10.6x |
| 30 | macho-arm64-BootabilityBrain | 3 warm read | CLI: peak RSS | 10.1 MiB | 104.6 MiB | 10.4x |
| 31 | elf-a64-gofmt | 2 first answer | CLI: CPU | 24.6 ms | 248.6 ms | 10.1x |
| 32 | elf-x64-tar | 2 first answer | best complete route: wall | 10.8 ms | 103.9 ms | 9.6x |
| 33 | pe-x64-shell32.dll | 3 warm read | live MCP server: peak RSS | 23.2 MiB | 217.3 MiB | 9.4x |
| 34 | pe-x64-ntdll.dll | 2 first answer | CLI, fresh process: wall | 46.7 ms | 418.0 ms | 9.0x |
| 35 | elf-x64-python3.12 | 2 first answer | CLI: peak RSS | 14.9 MiB | 127.3 MiB | 8.6x |
| 36 | macho-arm64-gofmt | 2 first answer | CLI: CPU | 35.8 ms | 268.4 ms | 7.5x |
| 37 | pe-x64-ntdll.dll | 3 warm read | CLI: peak RSS | 10.2 MiB | 76.2 MiB | 7.5x |
| 38 | elf-a64-gofmt | 2 first answer | MCP stdio, fresh server: wall | 40.4 ms | 293.8 ms | 7.3x |
| 39 | elf-x64-python3.12 | 1 sweep | peak RSS | 40.0 MiB | 277.7 MiB | 6.9x |
| 40 | macho-arm64-gofmt | 2 first answer | MCP stdio, fresh server: wall | 51.4 ms | 342.9 ms | 6.7x |
| 41 | pe-x64-shell32.dll | 1 sweep | peak RSS | 57.6 MiB | 382.1 MiB | 6.6x |
| 42 | macho-arm64-gofmt | 3 warm read | CLI: peak RSS | 10.1 MiB | 64.6 MiB | 6.4x |
| 43 | elf-a64-gofmt | 2 first answer | CLI, fresh process: wall | 41.5 ms | 258.3 ms | 6.2x |
| 44 | elf-a64-gofmt | 3 warm read | CLI: peak RSS | 10.0 MiB | 58.6 MiB | 5.8x |
| 45 | elf-x64-python3.12 | 3 warm read | live MCP server: peak RSS | 23.2 MiB | 134.9 MiB | 5.8x |
| 46 | pe-x64-notepad.exe | 3 warm read | CLI: peak RSS | 10.0 MiB | 54.7 MiB | 5.5x |
| 47 | pe-x64-notepad.exe | 1 sweep | CPU, process tree | 547.9 ms | 2.89 s | 5.3x |
| 48 | elf-x64-tar | 3 warm read | CLI: peak RSS | 10.1 MiB | 52.6 MiB | 5.2x |
| 49 | macho-arm64-gofmt | 2 first answer | CLI, fresh process: wall | 53.3 ms | 274.1 ms | 5.1x |
| 50 | pe-x64-shell32.dll | 1 sweep | CPU, process tree | 27.60 s | 141.75 s | 5.1x |
| 51 | pe-x64-ntdll.dll | 2 first answer | CLI: peak RSS | 14.9 MiB | 75.3 MiB | 5.1x |
| 52 | macho-arm64-BootabilityBrain | 2 first answer | CLI: peak RSS | 21.1 MiB | 103.8 MiB | 4.9x |
| 53 | elf-x64-tar | 2 first answer | CLI: CPU | 20.2 ms | 99.2 ms | 4.9x |
| 54 | macho-arm64-BootabilityBrain | 1 sweep | peak RSS | 45.5 MiB | 222.0 MiB | 4.9x |
| 55 | pe-x64-notepad.exe | 2 first answer | best complete route: wall | 11.1 ms | 53.9 ms | 4.9x |
| 56 | macho-arm64-BootabilityBrain | 3 warm read | live MCP server: peak RSS | 23.2 MiB | 109.9 MiB | 4.7x |
| 57 | pe-x64-shell32.dll | 1 sweep | throughput (functions/s) | 1094.5/s | 234.1/s | 4.7x |
| 58 | pe-x64-shell32.dll | 1 sweep | wall, whole sweep | 31.32 s | 146.35 s | 4.7x |
| 59 | pe-x64-notepad.exe | 1 sweep | wall, whole sweep | 661.0 ms | 2.98 s | 4.5x |
| 60 | pe-x64-notepad.exe | 1 sweep | throughput (functions/s) | 791.2/s | 175.6/s | 4.5x |
| 61 | elf-x64-python3.12 | 1 sweep | throughput (functions/s) | 685.5/s | 155.5/s | 4.4x |
| 62 | elf-x64-python3.12 | 1 sweep | CPU, process tree | 17.04 s | 74.08 s | 4.3x |
| 63 | elf-x64-python3.12 | 1 sweep | wall, whole sweep | 17.83 s | 76.41 s | 4.3x |
| 64 | macho-arm64-gofmt | 2 first answer | CLI: peak RSS | 16.2 MiB | 65.2 MiB | 4.0x |
| 65 | pe-x64-ntdll.dll | 1 sweep | throughput (functions/s) | 738.1/s | 186.0/s | 4.0x |
| 66 | elf-a64-gofmt | 2 first answer | CLI: peak RSS | 15.1 MiB | 59.2 MiB | 3.9x |
| 67 | pe-x64-ntdll.dll | 3 warm read | live MCP server: peak RSS | 21.7 MiB | 81.9 MiB | 3.8x |
| 68 | elf-x64-tar | 2 first answer | CLI: peak RSS | 14.5 MiB | 53.0 MiB | 3.7x |
| 69 | macho-arm64-gofmt | 1 sweep | CPU, process tree | 4.19 s | 15.07 s | 3.6x |
| 70 | pe-x64-notepad.exe | 2 first answer | CLI: peak RSS | 15.5 MiB | 55.3 MiB | 3.6x |
| 71 | elf-x64-tar | 2 first answer | MCP stdio, fresh server: wall | 33.0 ms | 116.2 ms | 3.5x |
| 72 | macho-arm64-gofmt | 1 sweep | peak RSS | 30.1 MiB | 105.9 MiB | 3.5x |
| 73 | elf-a64-gofmt | 1 sweep | CPU, process tree | 4.27 s | 15.02 s | 3.5x |
| 74 | macho-arm64-gofmt | 1 sweep | throughput (functions/s) | 723.4/s | 209.1/s | 3.5x |
| 75 | macho-arm64-gofmt | 1 sweep | wall, whole sweep | 4.50 s | 15.55 s | 3.5x |
| 76 | elf-a64-gofmt | 1 sweep | peak RSS | 28.2 MiB | 95.6 MiB | 3.4x |
| 77 | macho-arm64-BootabilityBrain | 1 sweep | CPU, process tree | 13.24 s | 44.55 s | 3.4x |
| 78 | elf-a64-gofmt | 1 sweep | throughput (functions/s) | 669.7/s | 201.2/s | 3.3x |
| 79 | elf-a64-gofmt | 1 sweep | wall, whole sweep | 4.75 s | 15.80 s | 3.3x |
| 80 | pe-x64-ntdll.dll | 1 sweep | peak RSS | 42.3 MiB | 136.4 MiB | 3.2x |
| 81 | macho-arm64-BootabilityBrain | 1 sweep | throughput (functions/s) | 951.8/s | 303.5/s | 3.1x |
| 82 | macho-arm64-BootabilityBrain | 1 sweep | wall, whole sweep | 14.66 s | 45.97 s | 3.1x |
| 83 | elf-a64-gofmt | 3 warm read | live MCP server: peak RSS | 23.2 MiB | 71.2 MiB | 3.1x |
| 84 | pe-x64-ntdll.dll | 1 sweep | CPU, process tree | 7.99 s | 24.49 s | 3.1x |
| 85 | pe-x64-notepad.exe | 1 sweep | peak RSS | 38.0 MiB | 115.1 MiB | 3.0x |
| 86 | macho-arm64-gofmt | 3 warm read | live MCP server: peak RSS | 23.2 MiB | 69.8 MiB | 3.0x |
| 87 | elf-x64-tar | 1 sweep | throughput (functions/s) | 502.4/s | 168.3/s | 3.0x |
| 88 | pe-x64-notepad.exe | 3 warm read | live MCP server: peak RSS | 20.6 MiB | 61.4 MiB | 3.0x |
| 89 | pe-x64-ntdll.dll | 1 sweep | wall, whole sweep | 8.61 s | 25.22 s | 2.9x |
| 90 | elf-x64-tar | 3 warm read | live MCP server: peak RSS | 23.2 MiB | 65.2 MiB | 2.8x |
| 91 | elf-x64-tar | 2 first answer | CLI, fresh process: wall | 37.3 ms | 103.9 ms | 2.8x |
| 92 | elf-x64-tar | 1 sweep | peak RSS | 28.6 MiB | 77.1 MiB | 2.7x |
| 93 | elf-x64-tar | 1 sweep | CPU, process tree | 1.80 s | 4.72 s | 2.6x |
| 94 | pe-x64-notepad.exe | 2 first answer | CLI: CPU | 20.6 ms | 51.6 ms | 2.5x |
| 95 | elf-x64-python3.12 | 5 native replay | functions structured AND passing replay | 38 | 16 | 2.4x |
| 96 | elf-x64-tar | 1 sweep | wall, whole sweep | 2.06 s | 4.87 s | 2.4x |
| 97 | elf-x64-python3.12 | 3 warm read | live MCP server: wall per read | 0.40 ms | 0.92 ms | 2.3x |
| 98 | macho-arm64-BootabilityBrain | 3 warm read | live MCP server: wall per read | 0.44 ms | 0.90 ms | 2.0x |
| 99 | pe-x64-shell32.dll | 3 warm read | live MCP server: wall per read | 0.42 ms | 0.86 ms | 2.0x |
| 100 | elf-a64-gofmt | 3 warm read | live MCP server: wall per read | 0.44 ms | 0.88 ms | 2.0x |
| 101 | macho-arm64-gofmt | 3 warm read | live MCP server: wall per read | 0.45 ms | 0.90 ms | 2.0x |
| 102 | elf-x64-tar | 3 warm read | live MCP server: wall per read | 0.45 ms | 0.89 ms | 2.0x |
| 103 | pe-x64-notepad.exe | 2 first answer | MCP stdio, fresh server: wall | 33.9 ms | 66.1 ms | 1.9x |
| 104 | elf-x64-python3.12 | 4 quality | share structured (control keyword, no goto, no raw fallback) | 68.0% | 36.0% | 1.9x |
| 105 | macho-arm64-BootabilityBrain | 5 native replay | functions structured AND passing replay | 34 | 18 | 1.9x |
| 106 | pe-x64-notepad.exe | 3 warm read | live MCP server: wall per read | 0.45 ms | 0.85 ms | 1.9x |
| 107 | pe-x64-ntdll.dll | 5 native replay | functions structured AND passing replay | 52 | 28 | 1.9x |
| 108 | elf-x64-python3.12 | 5 native replay | functions structured (m4 definition) | 57 | 33 | 1.7x |
| 109 | macho-arm64-gofmt | 5 native replay | functions structured AND passing replay | 60 | 35 | 1.7x |
| 110 | pe-x64-ntdll.dll | 3 warm read | live MCP server: wall per read | 0.48 ms | 0.82 ms | 1.7x |
| 111 | macho-arm64-BootabilityBrain | 1 sweep | retained disk (logical) | 20.6 MB | 34.7 MB | 1.7x |
| 112 | pe-x64-shell32.dll | 1 sweep | retained disk (logical) | 42.5 MB | 71.3 MB | 1.7x |
| 113 | pe-x64-ntdll.dll | 5 native replay | functions passing replay (every input agrees) | 65 | 40 | 1.6x |
| 114 | elf-x64-tar | 5 native replay | functions structured AND passing replay | 51 | 32 | 1.6x |
| 115 | elf-x64-python3.12 | 4 quality | share goto-free and fallback-free | 93.0% | 60.5% | 1.5x |
| 116 | elf-a64-gofmt | 1 sweep | retained disk (logical) | 8.5 MB | 12.9 MB | 1.5x |
| 117 | all binaries | 5 native replay | functions structured AND passing replay, all eight binaries | 400 | 263 | 1.5x |
| 118 | pe-x64-notepad.exe | 1 sweep | retained disk (logical) | 1.1 MB | 1.6 MB | 1.5x |
| 119 | pe-x64-notepad.exe | 2 first answer | CLI, fresh process: wall | 36.7 ms | 53.9 ms | 1.5x |
| 120 | elf-a64-gofmt | 5 native replay | functions structured AND passing replay | 63 | 44 | 1.4x |
| 121 | macho-arm64-gofmt | 5 native replay | functions passing replay (every input agrees) | 71 | 50 | 1.4x |
| 122 | elf-a64-gofmt | 5 native replay | functions passing replay (every input agrees) | 72 | 51 | 1.4x |
| 123 | macho-arm64-BootabilityBrain | 5 native replay | functions structured (m4 definition) | 48 | 34 | 1.4x |
| 124 | pe-x64-ntdll.dll | 1 sweep | functions discovered | 6352 | 4690 | 1.4x |
| 125 | macho-arm64-gofmt | 1 sweep | retained disk (logical) | 9.8 MB | 13.1 MB | 1.3x |
| 126 | pe-x64-ntdll.dll | 5 native replay | functions whose text ran to the end on an input | 70 | 53 | 1.3x |
| 127 | elf-x64-tar | 5 native replay | functions structured (m4 definition) | 66 | 50 | 1.3x |
| 128 | pe-x64-notepad.exe | 5 native replay | functions passing replay (every input agrees) | 84 | 64 | 1.3x |
| 129 | elf-x64-tar | 5 native replay | functions passing replay (every input agrees) | 76 | 58 | 1.3x |
| 130 | macho-arm64-BootabilityBrain | 4 quality | share structured (control keyword, no goto, no raw fallback) | 46.5% | 35.5% | 1.3x |
| 131 | all binaries | 5 native replay | functions passing replay, all eight binaries | 587 | 450 | 1.3x |
| 132 | macho-arm64-BootabilityBrain | 4 quality | lines per instruction (median) | 0.38 | 0.48 | 1.3x |
| 133 | elf-x64-python3.12 | 1 sweep | retained disk (logical) | 29.7 MB | 37.5 MB | 1.3x |
| 134 | elf-x64-tar | 1 sweep | functions discovered | 1034 | 820 | 1.3x |
| 135 | macho-arm64-BootabilityBrain | 4 quality | share goto-free and fallback-free | 98.5% | 78.5% | 1.3x |
| 136 | pe-x64-ntdll.dll | 5 native replay | functions whose text compiles as C | 100 | 81 | 1.2x |
| 137 | elf-x64-tar | 4 quality | share structured (control keyword, no goto, no raw fallback) | 62.5% | 51.0% | 1.2x |
| 138 | macho-arm64-gofmt | 5 native replay | functions structured (m4 definition) | 86 | 71 | 1.2x |
| 139 | pe-x64-shell32.dll | 5 native replay | functions passing replay (every input agrees) | 82 | 68 | 1.2x |
| 140 | pe-x64-ntdll.dll | 1 sweep | retained disk (logical) | 12.5 MB | 15.0 MB | 1.2x |
| 141 | elf-x64-python3.12 | 5 native replay | functions passing replay (every input agrees) | 62 | 53 | 1.2x |
| 142 | elf-a64-gofmt | 4 quality | share structured (control keyword, no goto, no raw fallback) | 87.0% | 74.5% | 1.2x |
| 143 | elf-a64-gofmt | 4 quality | share goto-free and fallback-free | 97.0% | 83.5% | 1.2x |
| 144 | pe-x64-notepad.exe | 5 native replay | functions structured AND passing replay | 53 | 46 | 1.2x |
| 145 | macho-arm64-gofmt | 4 quality | share structured (control keyword, no goto, no raw fallback) | 85.0% | 74.0% | 1.1x |
| 146 | elf-x64-tar | 4 quality | share goto-free and fallback-free | 82.5% | 72.0% | 1.1x |
| 147 | macho-arm64-BootabilityBrain | 5 native replay | functions whose text ran to the end on an input | 88 | 77 | 1.1x |
| 148 | macho-arm64-BootabilityBrain | 5 native replay | functions passing replay (every input agrees) | 75 | 66 | 1.1x |
| 149 | macho-arm64-gofmt | 4 quality | share goto-free and fallback-free | 96.0% | 84.5% | 1.1x |
| 150 | elf-x64-tar | 1 sweep | retained disk (logical) | 2.2 MB | 2.5 MB | 1.1x |
| 151 | elf-a64-gofmt | 5 native replay | functions structured (m4 definition) | 88 | 78 | 1.1x |
| 152 | pe-x64-shell32.dll | 5 native replay | functions structured AND passing replay | 49 | 44 | 1.1x |
| 153 | pe-x64-notepad.exe | 5 native replay | functions whose text compiles as C | 100 | 90 | 1.1x |
| 154 | macho-arm64-BootabilityBrain | 5 native replay | functions whose text compiles as C | 100 | 92 | 1.1x |
| 155 | elf-x64-tar | 5 native replay | functions whose text ran to the end on an input | 76 | 70 | 1.1x |
| 156 | pe-x64-ntdll.dll | 5 native replay | functions structured (m4 definition) | 78 | 72 | 1.1x |
| 157 | pe-x64-ntdll.dll | 4 quality | share structured (control keyword, no goto, no raw fallback) | 78.5% | 72.5% | 1.1x |
| 158 | elf-x64-python3.12 | 5 native replay | functions whose text compiles as C | 100 | 93 | 1.1x |
| 159 | macho-arm64-BootabilityBrain | 4 quality | share with call arguments (functions with calls) | 100.0% | 93.4% | 1.1x |
| 160 | pe-x64-ntdll.dll | 4 quality | share goto-free and fallback-free | 94.0% | 88.0% | 1.1x |
| 161 | elf-x64-tar | 5 native replay | functions whose text compiles as C | 100 | 94 | 1.1x |
| 162 | pe-x64-ntdll.dll | 4 quality | share with call arguments (functions with calls) | 100.0% | 95.3% | 1.0x |
| 163 | pe-x64-notepad.exe | 5 native replay | functions whose text ran to the end on an input | 85 | 81 | 1.0x |
| 164 | elf-x64-tar | 4 quality | share with named call targets (functions with calls) | 86.1% | 82.4% | 1.0x |
| 165 | elf-x64-python3.12 | 4 quality | share with named call targets (functions with calls) | 86.0% | 82.3% | 1.0x |
| 166 | elf-a64-gofmt | 4 quality | lines per instruction (median) | 0.67 | 0.70 | 1.0x |
| 167 | elf-a64-gofmt | 5 native replay | functions whose text compiles as C | 100 | 96 | 1.0x |
| 168 | macho-arm64-gofmt | 5 native replay | functions whose text compiles as C | 100 | 96 | 1.0x |
| 169 | pe-x64-notepad.exe | 4 quality | share with named call targets (functions with calls) | 70.6% | 68.2% | 1.0x |
| 170 | elf-x64-python3.12 | 4 quality | share with call arguments (functions with calls) | 99.4% | 96.0% | 1.0x |
| 171 | elf-x64-python3.12 | 5 native replay | functions whose text ran to the end on an input | 63 | 61 | 1.0x |
| 172 | pe-x64-notepad.exe | 5 native replay | functions structured (m4 definition) | 64 | 62 | 1.0x |
| 173 | pe-x64-shell32.dll | 5 native replay | functions whose text compiles as C | 100 | 97 | 1.0x |
| 174 | elf-a64-gofmt | 5 native replay | functions whose text ran to the end on an input | 72 | 70 | 1.0x |
| 175 | elf-x64-python3.12 | 1 sweep | functions discovered | 12221 | 11882 | 1.0x |
| 176 | pe-x64-shell32.dll | 5 native replay | functions whose text ran to the end on an input | 86 | 84 | 1.0x |
| 177 | pe-x64-shell32.dll | 4 quality | share structured (control keyword, no goto, no raw fallback) | 65.0% | 63.5% | 1.0x |
| 178 | pe-x64-shell32.dll | 4 quality | share goto-free and fallback-free | 99.5% | 97.5% | 1.0x |
| 179 | pe-x64-shell32.dll | 4 quality | lines per instruction (median) | 0.49 | 0.50 | 1.0x |
| 180 | pe-x64-notepad.exe | 4 quality | share with call arguments (functions with calls) | 96.0% | 94.3% | 1.0x |
| 181 | pe-x64-shell32.dll | 4 quality | share with call arguments (functions with calls) | 98.9% | 97.3% | 1.0x |
| 182 | pe-x64-notepad.exe | 4 quality | lines per instruction (median) | 0.51 | 0.52 | 1.0x |
| 183 | pe-x64-notepad.exe | 4 quality | share goto-free and fallback-free | 97.0% | 95.5% | 1.0x |
| 184 | macho-arm64-gofmt | 4 quality | share with call arguments (functions with calls) | 100.0% | 98.9% | 1.0x |
| 185 | elf-a64-gofmt | 4 quality | share with call arguments (functions with calls) | 100.0% | 98.9% | 1.0x |
| 186 | pe-x64-notepad.exe | 4 quality | share structured (control keyword, no goto, no raw fallback) | 68.0% | 67.5% | 1.0x |
| 187 | elf-a64-gofmt | 1 sweep | functions discovered | 3181 | 3179 | 1.0x |
| 188 | macho-arm64-gofmt | 1 sweep | functions discovered | 3254 | 3252 | 1.0x |
| 189 | pe-x64-shell32.dll | 1 sweep | functions discovered | 34280 | 34261 | 1.0x |
| 190 | macho-arm64-BootabilityBrain | 1 sweep | functions discovered | 13957 | 13952 | 1.0x |

## Not measured or not comparable

- metric 5 native replay: the original code is the oracle on generated inputs; callees are replaced by recorders in both runs, so a callee's own behaviour is not checked, and inputs on which the original faults are skipped

## Notes

- pe-x64-notepad.exe: native replay, zword failures: not_replayable 12, stopped 3, mismatch_calls 1
- pe-x64-notepad.exe: native replay, borer failures: mismatch_args 10, compile_error 10, not_replayable 9, mismatch_memory 3, mismatch_return 2, stopped 1, mismatch_calls 1
- pe-x64-ntdll.dll: native replay, zword failures: not_replayable 27, stopped 5, mismatch_args 3
- pe-x64-ntdll.dll: native replay, borer failures: not_replayable 23, compile_error 19, mismatch_args 6, crash 5, mismatch_return 3, mismatch_calls 3, stopped 1
- pe-x64-shell32.dll: native replay, zword failures: not_replayable 14, mismatch_calls 3, mismatch_args 1
- pe-x64-shell32.dll: native replay, borer failures: not_replayable 13, mismatch_args 9, compile_error 3, mismatch_calls 3, mismatch_memory 2, crash 1, mismatch_return 1
- elf-x64-tar: native replay, zword failures: not_replayable 20, stopped 4
- elf-x64-tar: native replay, borer failures: not_replayable 18, mismatch_args 7, compile_error 6, stopped 4, crash 4, mismatch_memory 3
- elf-x64-python3.12: Borer index logged 2 decompiler panic(s): crates/borer-engine/src/analysis/decompile/masks.rs:1005:50:
- elf-x64-python3.12: native replay, zword failures: not_replayable 36, stopped 1, mismatch_calls 1
- elf-x64-python3.12: native replay, borer failures: not_replayable 32, compile_error 7, mismatch_calls 3, stopped 2, mismatch_args 2, mismatch_return 1
- elf-a64-gofmt: native replay, zword failures: not_replayable 21, stopped 7
- elf-a64-gofmt: native replay, borer failures: not_replayable 20, mismatch_args 11, crash 4, compile_error 4, stopped 3, mismatch_return 3, mismatch_calls 2, mismatch_memory 2
- macho-arm64-BootabilityBrain: native replay, zword failures: not_replayable 12, mismatch_calls 10, mismatch_memory 1, stopped 1, mismatch_args 1
- macho-arm64-BootabilityBrain: native replay, borer failures: not_replayable 12, mismatch_args 10, compile_error 8, stopped 3, call_limit 1
- macho-arm64-gofmt: native replay, zword failures: not_replayable 21, stopped 8
- macho-arm64-gofmt: native replay, borer failures: not_replayable 20, mismatch_args 14, compile_error 3, mismatch_calls 3, stopped 3, mismatch_memory 2, crash 2, mismatch_outcome 1, mismatch_return 1, link_error 1
