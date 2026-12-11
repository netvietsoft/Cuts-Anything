# zword versus Borer gate summary

zword `a3c1c790b8e11c84` (), zword-mcp `b1e83b44a658bf4b`, Borer `borer 0.3.0-dev` `7c160f4d5dc06785`.
Host: AMD Ryzen 9 9950X3D 16-Core Processor, Linux 6.18.58.1-microsoft-standard-WSL2 #1 SMP PREEMPT_DYNAMIC Tue Oct 27 00:24:11 UTC 2026 x86_64, work dir on ext2/ext3, pinned CPU 12.
Tally of comparable rows: zword wins 171, Borer wins 38, tie or not comparable 66.


## pe-x64-notepad.exe

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 1.04 s | 2.97 s | zword | 2.9x |  |
| 1 sweep | CPU, process tree | 510.8 ms | 2.94 s | zword | 5.7x |  |
| 1 sweep | peak RSS | 35.1 MiB | 110.2 MiB | zword | 3.1x |  |
| 1 sweep | retained disk (logical) | 1.1 MB | 1.6 MB | zword | 1.5x | zword store includes its 0.4 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 523 | 523 | tie | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 503.4/s | 176.2/s | zword | 2.9x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 94.3% | 100.0% | borer | 1.1x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 55.2 ms | 58.0 ms | zword | 1.1x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 20.2 ms | 57.1 ms | zword | 2.8x |  |
| 2 first answer | CLI: peak RSS | 13.2 MiB | 55.1 MiB | zword | 4.2x |  |
| 2 first answer | MCP stdio, fresh server: wall | 49.2 ms | 75.9 ms | zword | 1.5x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 11.8 ms | 58.0 ms | zword | 4.9x |  |
| 3 warm read | CLI, fresh process: wall | 4.0 ms | 53.9 ms | zword | 13.6x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 9.0 MiB | 54.8 MiB | zword | 6.1x |  |
| 3 warm read | live MCP server: wall per read | 0.51 ms | 0.99 ms | zword | 1.9x |  |
| 3 warm read | live MCP server: peak RSS | 19.5 MiB | 61.0 MiB | zword | 3.1x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 64.0% | 67.5% | borer | 1.1x | n=200; zword ignoring its entry-label jump: 64.0% |
| 4 quality | share goto-free and fallback-free | 93.0% | 95.5% | borer | 1.0x | n=200; zword ignoring its entry-label jump: 93.0% |
| 4 quality | lines per instruction (median) | 0.57 | 0.52 | borer | 1.1x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 69.5% | 68.2% | zword | 1.0x |  |
| 4 quality | share with call arguments (functions with calls) | 89.3% | 94.3% | borer | 1.1x |  |
| 5 native replay | functions with output | 100 | 100 | tie | 1.0x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 57 | 62 | borer | 1.1x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 100 | 90 | zword | 1.1x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 85 | 81 | zword | 1.0x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 83 | 64 | zword | 1.3x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 48 | 46 | zword | 1.0x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 21.82 ms per call; Borer CLI 58.6 ms |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 35.56 ms per call; Borer CLI 48.7 ms [gate reference: zword 12/12 ok, Borer 12/12 ok] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 22.48 ms per call; Borer CLI 45.1 ms |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 39.14 ms per call; Borer CLI 54.5 ms |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 26.86 ms per call; Borer CLI 46.3 ms [gate reference: zword 2/2 ok, Borer 2/2 ok] |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 27.49 ms per call; Borer CLI 46.7 ms [gate reference: zword 2/2 ok, Borer 2/2 ok] |

## pe-x64-ntdll.dll

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 12.09 s | 25.88 s | zword | 2.1x |  |
| 1 sweep | CPU, process tree | 6.79 s | 25.87 s | zword | 3.8x |  |
| 1 sweep | peak RSS | 37.1 MiB | 141.1 MiB | zword | 3.8x |  |
| 1 sweep | retained disk (logical) | 12.6 MB | 15.0 MB | zword | 1.2x | zword store includes its 2.6 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 6352 | 4690 | zword | 1.4x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 525.5/s | 181.2/s | zword | 2.9x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 79.3% | 100.0% | borer | 1.3x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 66.4 ms | 452.4 ms | zword | 6.8x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 31.4 ms | 461.1 ms | zword | 14.7x |  |
| 2 first answer | CLI: peak RSS | 12.9 MiB | 76.1 MiB | zword | 5.9x |  |
| 2 first answer | MCP stdio, fresh server: wall | 65.4 ms | 495.3 ms | zword | 7.6x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 16.3 ms | 452.4 ms | zword | 27.7x |  |
| 3 warm read | CLI, fresh process: wall | 4.2 ms | 424.9 ms | zword | 100.9x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 9.0 MiB | 74.9 MiB | zword | 8.3x |  |
| 3 warm read | live MCP server: wall per read | 0.43 ms | 0.98 ms | zword | 2.3x |  |
| 3 warm read | live MCP server: peak RSS | 21.7 MiB | 83.1 MiB | zword | 3.8x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 71.5% | 72.5% | borer | 1.0x | n=200; zword ignoring its entry-label jump: 71.5% |
| 4 quality | share goto-free and fallback-free | 87.0% | 88.0% | borer | 1.0x | n=200; zword ignoring its entry-label jump: 87.0% |
| 4 quality | lines per instruction (median) | 0.69 | 0.57 | borer | 1.2x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 76.3% | 85.8% | borer | 1.1x |  |
| 4 quality | share with call arguments (functions with calls) | 97.4% | 95.3% | zword | 1.0x |  |
| 5 native replay | functions with output | 100 | 100 | tie | 1.0x | of 100 sampled; 73 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 73 | 72 | zword | 1.0x | of 100 sampled; 73 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 100 | 81 | zword | 1.2x | of 100 sampled; 73 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 67 | 53 | zword | 1.3x | of 100 sampled; 73 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 65 | 40 | zword | 1.6x | of 100 sampled; 73 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 48 | 28 | zword | 1.7x | of 100 sampled; 73 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 79.51 ms per call; Borer CLI 494.3 ms |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 132.96 ms per call; Borer CLI 518.3 ms [gate reference: zword 1/1 ok, Borer 1/1 ok] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 77.10 ms per call; Borer CLI 405.9 ms |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 96.11 ms per call; Borer CLI 411.2 ms |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 99.37 ms per call; Borer CLI 405.4 ms [gate reference: zword 5/5 ok, Borer 5/5 ok] |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 100.76 ms per call; Borer CLI 403.3 ms [gate reference: zword 5/5 ok, Borer 5/5 ok] |

## pe-x64-shell32.dll

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 62.81 s | 160.27 s | zword | 2.6x |  |
| 1 sweep | CPU, process tree | 28.75 s | 159.79 s | zword | 5.6x |  |
| 1 sweep | peak RSS | 43.1 MiB | 382.0 MiB | zword | 8.9x |  |
| 1 sweep | retained disk (logical) | 43.2 MB | 71.3 MB | zword | 1.7x | zword store includes its 8.1 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 34280 | 34261 | zword | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 545.8/s | 213.8/s | zword | 2.6x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 91.7% | 100.0% | borer | 1.1x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 98.4 ms | 2.00 s | zword | 20.4x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 62.1 ms | 1.98 s | zword | 31.9x |  |
| 2 first answer | CLI: peak RSS | 14.6 MiB | 209.3 MiB | zword | 14.3x |  |
| 2 first answer | MCP stdio, fresh server: wall | 96.5 ms | 2.10 s | zword | 21.8x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 38.4 ms | 2.00 s | zword | 52.1x |  |
| 3 warm read | CLI, fresh process: wall | 4.8 ms | 1.98 s | zword | 413.5x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 9.0 MiB | 209.2 MiB | zword | 23.2x |  |
| 3 warm read | live MCP server: wall per read | 0.48 ms | 0.80 ms | zword | 1.6x |  |
| 3 warm read | live MCP server: peak RSS | 23.2 MiB | 218.7 MiB | zword | 9.4x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 63.0% | 63.5% | borer | 1.0x | n=200; zword ignoring its entry-label jump: 63.0% |
| 4 quality | share goto-free and fallback-free | 97.5% | 97.5% | tie | 1.0x | n=200; zword ignoring its entry-label jump: 97.5% |
| 4 quality | lines per instruction (median) | 0.57 | 0.50 | borer | 1.1x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 43.5% | 60.3% | borer | 1.4x |  |
| 4 quality | share with call arguments (functions with calls) | 90.9% | 97.3% | borer | 1.1x |  |
| 5 native replay | functions with output | 100 | 100 | tie | 1.0x | of 100 sampled; 86 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 61 | 64 | borer | 1.0x | of 100 sampled; 86 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 100 | 97 | zword | 1.0x | of 100 sampled; 86 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 83 | 84 | borer | 1.0x | of 100 sampled; 86 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 80 | 68 | zword | 1.2x | of 100 sampled; 86 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 47 | 44 | zword | 1.1x | of 100 sampled; 86 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | no | yes | borer | cannot vs can | one call answered from a cold store but the answer was judged incorrect: {"binary_id":"c55a5f3b6ef059871fe2a0c8d82f086e0998d1154023e3ecf49698b97f9341f6","functions":[],"index":{"candidates_trun |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 560.18 ms per call; Borer CLI 1.90 s [gate reference: zword 3/3 ok, Borer 3/3 ok] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 323.25 ms per call; Borer CLI 2.21 s |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 332.42 ms per call; Borer CLI 2.41 s |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 365.02 ms per call; Borer CLI 1.99 s [gate reference: zword 1/1 ok, Borer 1/1 ok] |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 374.21 ms per call; Borer CLI 1.91 s [gate reference: zword 1/1 ok, Borer 1/1 ok] |

## elf-x64-tar

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 2.40 s | 4.90 s | zword | 2.0x |  |
| 1 sweep | CPU, process tree | 1.42 s | 4.98 s | zword | 3.5x |  |
| 1 sweep | peak RSS | 25.2 MiB | 76.2 MiB | zword | 3.0x |  |
| 1 sweep | retained disk (logical) | 2.2 MB | 2.5 MB | zword | 1.1x | zword store includes its 0.4 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 1034 | 820 | zword | 1.3x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 431.3/s | 167.3/s | zword | 2.6x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 84.6% | 100.0% | borer | 1.2x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 53.9 ms | 111.1 ms | zword | 2.1x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 19.8 ms | 110.7 ms | zword | 5.6x |  |
| 2 first answer | CLI: peak RSS | 12.1 MiB | 52.3 MiB | zword | 4.3x |  |
| 2 first answer | MCP stdio, fresh server: wall | 49.7 ms | 132.4 ms | zword | 2.7x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 11.2 ms | 111.1 ms | zword | 9.9x |  |
| 3 warm read | CLI, fresh process: wall | 4.0 ms | 109.5 ms | zword | 27.6x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 9.1 MiB | 52.2 MiB | zword | 5.7x |  |
| 3 warm read | live MCP server: wall per read | 0.51 ms | 1.02 ms | zword | 2.0x |  |
| 3 warm read | live MCP server: peak RSS | 23.2 MiB | 64.6 MiB | zword | 2.8x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 56.5% | 51.0% | zword | 1.1x | n=200; zword ignoring its entry-label jump: 56.5% |
| 4 quality | share goto-free and fallback-free | 76.0% | 72.0% | zword | 1.1x | n=200; zword ignoring its entry-label jump: 76.0% |
| 4 quality | lines per instruction (median) | 0.69 | 0.58 | borer | 1.2x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 85.6% | 82.4% | zword | 1.0x |  |
| 4 quality | share with call arguments (functions with calls) | 87.3% | 88.5% | borer | 1.0x |  |
| 5 native replay | functions with output | 100 | 100 | tie | 1.0x | of 100 sampled; 80 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 59 | 50 | zword | 1.2x | of 100 sampled; 80 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 100 | 94 | zword | 1.1x | of 100 sampled; 80 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 75 | 70 | zword | 1.1x | of 100 sampled; 80 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 75 | 58 | zword | 1.3x | of 100 sampled; 80 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 46 | 32 | zword | 1.4x | of 100 sampled; 80 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 25.73 ms per call; Borer CLI 100.3 ms |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 39.11 ms per call; Borer CLI 105.5 ms [gate reference: zword 7/7 ok, Borer 7/7 ok] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 25.86 ms per call; Borer CLI 100.8 ms |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 38.37 ms per call; Borer CLI 114.9 ms |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 27.94 ms per call; Borer CLI 116.3 ms [gate reference: zword 42/42 ok, Borer 42/42 ok] |
| 6 agent task | callers in one call | yes | no | zword |  | zword 29.72 ms per call; Borer CLI 97.6 ms [gate reference: zword 42/42 ok, Borer 16/42 FAIL] |

## elf-x64-python3.12

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 22.40 s | 85.66 s | zword | 3.8x |  |
| 1 sweep | CPU, process tree | 14.61 s | 85.60 s | zword | 5.9x |  |
| 1 sweep | peak RSS | 33.5 MiB | 277.9 MiB | zword | 8.3x |  |
| 1 sweep | retained disk (logical) | 29.0 MB | 37.5 MB | zword | 1.3x | zword store includes its 8.0 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 12221 | 11882 | zword | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 545.6/s | 138.7/s | zword | 3.9x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 84.1% | 100.0% | borer | 1.2x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 69.1 ms | 1.29 s | zword | 18.6x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 33.3 ms | 1.29 s | zword | 38.7x |  |
| 2 first answer | CLI: peak RSS | 12.4 MiB | 129.8 MiB | zword | 10.5x |  |
| 2 first answer | MCP stdio, fresh server: wall | 72.3 ms | 1.41 s | zword | 19.6x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 19.9 ms | 1.29 s | zword | 64.5x |  |
| 3 warm read | CLI, fresh process: wall | 4.3 ms | 1.31 s | zword | 304.3x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 9.0 MiB | 129.9 MiB | zword | 14.5x |  |
| 3 warm read | live MCP server: wall per read | 0.43 ms | 0.99 ms | zword | 2.3x |  |
| 3 warm read | live MCP server: peak RSS | 23.2 MiB | 133.5 MiB | zword | 5.8x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 60.0% | 36.0% | zword | 1.7x | n=200; zword ignoring its entry-label jump: 60.0% |
| 4 quality | share goto-free and fallback-free | 85.0% | 60.5% | zword | 1.4x | n=200; zword ignoring its entry-label jump: 85.0% |
| 4 quality | lines per instruction (median) | 0.58 | 0.56 | borer | 1.0x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 84.5% | 82.3% | zword | 1.0x |  |
| 4 quality | share with call arguments (functions with calls) | 94.3% | 96.0% | borer | 1.0x |  |
| 5 native replay | functions with output | 100 | 100 | tie | 1.0x | of 100 sampled; 64 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 50 | 33 | zword | 1.5x | of 100 sampled; 64 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 100 | 93 | zword | 1.1x | of 100 sampled; 64 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 63 | 61 | zword | 1.0x | of 100 sampled; 64 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 62 | 53 | zword | 1.2x | of 100 sampled; 64 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 34 | 16 | zword | 2.1x | of 100 sampled; 64 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 128.79 ms per call; Borer CLI 1.46 s |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 272.08 ms per call; Borer CLI 1.24 s [gate reference: zword 2/2 ok, Borer 2/2 ok] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 153.03 ms per call; Borer CLI 1.26 s |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 193.87 ms per call; Borer CLI 1.24 s |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 233.18 ms per call; Borer CLI 1.42 s [gate reference: zword 1/1 ok, Borer 1/1 ok] |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 192.19 ms per call; Borer CLI 1.33 s [gate reference: zword 1/1 ok, Borer 1/1 ok] |

## elf-a64-gofmt

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 5.26 s | 16.49 s | zword | 3.1x |  |
| 1 sweep | CPU, process tree | 3.73 s | 16.45 s | zword | 4.4x |  |
| 1 sweep | peak RSS | 23.1 MiB | 92.7 MiB | zword | 4.0x |  |
| 1 sweep | retained disk (logical) | 8.5 MB | 12.9 MB | zword | 1.5x | zword store includes its 2.8 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 3181 | 3179 | zword | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 605.2/s | 192.8/s | zword | 3.1x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 72.4% | 100.0% | borer | 1.4x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 42.6 ms | 273.8 ms | zword | 6.4x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 26.3 ms | 270.7 ms | zword | 10.3x |  |
| 2 first answer | CLI: peak RSS | 12.8 MiB | 58.4 MiB | zword | 4.6x |  |
| 2 first answer | MCP stdio, fresh server: wall | 40.2 ms | 307.1 ms | zword | 7.6x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 14.5 ms | 273.8 ms | zword | 18.9x |  |
| 3 warm read | CLI, fresh process: wall | 4.0 ms | 267.8 ms | zword | 66.2x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 9.0 MiB | 57.9 MiB | zword | 6.4x |  |
| 3 warm read | live MCP server: wall per read | 0.50 ms | 0.88 ms | zword | 1.7x |  |
| 3 warm read | live MCP server: peak RSS | 23.2 MiB | 68.6 MiB | zword | 3.0x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 84.5% | 74.5% | zword | 1.1x | n=200; zword ignoring its entry-label jump: 84.5% |
| 4 quality | share goto-free and fallback-free | 94.5% | 83.5% | zword | 1.1x | n=200; zword ignoring its entry-label jump: 94.5% |
| 4 quality | lines per instruction (median) | 0.71 | 0.70 | borer | 1.0x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 100.0% | 100.0% | tie | 1.0x |  |
| 4 quality | share with call arguments (functions with calls) | 92.6% | 98.9% | borer | 1.1x |  |
| 5 native replay | functions with output | 100 | 100 | tie | 1.0x | of 100 sampled; 79 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 84 | 78 | zword | 1.1x | of 100 sampled; 79 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 100 | 96 | zword | 1.0x | of 100 sampled; 79 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 68 | 70 | borer | 1.0x | of 100 sampled; 79 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 55 | 51 | zword | 1.1x | of 100 sampled; 79 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 47 | 44 | zword | 1.1x | of 100 sampled; 79 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 57.57 ms per call; Borer CLI 183.6 ms |
| 6 agent task | find_by_string in one call | no | n/a | n/a |  | baseline route: string references need strings-build, a prepared and run sweep, and xref-build --include-data before strings-xrefs answers [Borer not exercised: no plain string found in the sample] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 60.72 ms per call; Borer CLI 190.9 ms |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 74.51 ms per call; Borer CLI 261.6 ms |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 70.15 ms per call; Borer CLI 179.6 ms [gate reference: zword 2/2 ok, Borer 2/2 ok] |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 70.23 ms per call; Borer CLI 184.7 ms [gate reference: zword 1/1 ok, Borer 1/1 ok] |

## macho-arm64-BootabilityBrain

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 22.54 s | 47.72 s | zword | 2.1x |  |
| 1 sweep | CPU, process tree | 12.46 s | 47.75 s | zword | 3.8x |  |
| 1 sweep | peak RSS | 36.1 MiB | 216.9 MiB | zword | 6.0x |  |
| 1 sweep | retained disk (logical) | 20.4 MB | 34.7 MB | zword | 1.7x | zword store includes its 6.0 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 13957 | 13952 | zword | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 619.2/s | 292.3/s | zword | 2.1x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 90.0% | 100.0% | borer | 1.1x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 59.4 ms | 755.1 ms | zword | 12.7x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 42.6 ms | 753.0 ms | zword | 17.7x |  |
| 2 first answer | CLI: peak RSS | 17.6 MiB | 105.2 MiB | zword | 6.0x |  |
| 2 first answer | MCP stdio, fresh server: wall | 57.1 ms | 823.8 ms | zword | 14.4x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 19.3 ms | 755.1 ms | zword | 39.0x |  |
| 3 warm read | CLI, fresh process: wall | 4.5 ms | 775.0 ms | zword | 173.9x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 9.0 MiB | 104.6 MiB | zword | 11.7x |  |
| 3 warm read | live MCP server: wall per read | 0.53 ms | 0.93 ms | zword | 1.7x |  |
| 3 warm read | live MCP server: peak RSS | 23.2 MiB | 112.1 MiB | zword | 4.8x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 43.0% | 35.5% | zword | 1.2x | n=200; zword ignoring its entry-label jump: 43.0% |
| 4 quality | share goto-free and fallback-free | 95.0% | 78.5% | zword | 1.2x | n=200; zword ignoring its entry-label jump: 95.0% |
| 4 quality | lines per instruction (median) | 0.44 | 0.48 | zword | 1.1x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 99.4% | 100.0% | borer | 1.0x |  |
| 4 quality | share with call arguments (functions with calls) | 91.9% | 93.4% | borer | 1.0x |  |
| 5 native replay | functions with output | 100 | 100 | tie | 1.0x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 45 | 34 | zword | 1.3x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 100 | 92 | zword | 1.1x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 88 | 77 | zword | 1.1x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 75 | 66 | zword | 1.1x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 31 | 18 | zword | 1.7x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 128.18 ms per call; Borer CLI 572.9 ms |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 212.70 ms per call; Borer CLI 562.4 ms [gate reference: zword 31/31 ok, Borer 31/31 ok] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 117.35 ms per call; Borer CLI 558.9 ms |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 158.61 ms per call; Borer CLI 727.8 ms |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 156.08 ms per call; Borer CLI 581.9 ms [gate reference: zword 1/1 ok, Borer 1/1 ok] |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 160.48 ms per call; Borer CLI 599.5 ms [gate reference: zword 1/1 ok, Borer 1/1 ok] |

## macho-arm64-gofmt

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 4.98 s | 16.34 s | zword | 3.3x |  |
| 1 sweep | CPU, process tree | 4.32 s | 16.20 s | zword | 3.7x |  |
| 1 sweep | peak RSS | 24.5 MiB | 101.7 MiB | zword | 4.1x |  |
| 1 sweep | retained disk (logical) | 9.7 MB | 13.1 MB | zword | 1.3x | zword store includes its 4.2 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 3254 | 3252 | zword | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 653.5/s | 199.0/s | zword | 3.3x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 74.5% | 100.0% | borer | 1.3x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 53.7 ms | 271.5 ms | zword | 5.1x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 37.4 ms | 270.7 ms | zword | 7.2x |  |
| 2 first answer | CLI: peak RSS | 13.9 MiB | 67.1 MiB | zword | 4.8x |  |
| 2 first answer | MCP stdio, fresh server: wall | 52.0 ms | 328.8 ms | zword | 6.3x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 25.2 ms | 271.5 ms | zword | 10.8x |  |
| 3 warm read | CLI, fresh process: wall | 4.1 ms | 274.0 ms | zword | 67.4x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 9.0 MiB | 67.4 MiB | zword | 7.5x |  |
| 3 warm read | live MCP server: wall per read | 0.55 ms | 1.03 ms | zword | 1.9x |  |
| 3 warm read | live MCP server: peak RSS | 23.2 MiB | 71.7 MiB | zword | 3.1x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 78.5% | 74.0% | zword | 1.1x | n=200; zword ignoring its entry-label jump: 78.5% |
| 4 quality | share goto-free and fallback-free | 89.5% | 84.5% | zword | 1.1x | n=200; zword ignoring its entry-label jump: 89.5% |
| 4 quality | lines per instruction (median) | 0.70 | 0.68 | borer | 1.0x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 100.0% | 100.0% | tie | 1.0x |  |
| 4 quality | share with call arguments (functions with calls) | 94.8% | 98.9% | borer | 1.0x |  |
| 5 native replay | functions with output | 100 | 100 | tie | 1.0x | of 100 sampled; 79 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 84 | 71 | zword | 1.2x | of 100 sampled; 79 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 99 | 96 | zword | 1.0x | of 100 sampled; 79 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 65 | 73 | borer | 1.1x | of 100 sampled; 79 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 48 | 50 | borer | 1.0x | of 100 sampled; 79 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 40 | 35 | zword | 1.1x | of 100 sampled; 79 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 70.87 ms per call; Borer CLI 205.9 ms |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 133.16 ms per call; Borer CLI 262.5 ms [gate reference: zword inconclusive, Borer inconclusive] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 81.74 ms per call; Borer CLI 224.9 ms |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 131.16 ms per call; Borer CLI 323.4 ms |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 87.38 ms per call; Borer CLI 265.8 ms [gate reference: zword 2/2 ok, Borer 2/2 ok] |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 98.31 ms per call; Borer CLI 233.4 ms [gate reference: zword 1/1 ok, Borer 1/1 ok] |

## aarch64-whole fixture

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 5 behaviour replay | oracle vectors passed (share) | 0.0% | 87.5% | borer | inf | zword 0/3936, Borer 3444/3936; 97-function compiler fixture only |

## all binaries

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 5 native replay | functions passing replay, all eight binaries | 543 | 450 | zword | 1.2x | 800 functions sampled in all |
| 5 native replay | functions structured AND passing replay, all eight binaries | 341 | 263 | zword | 1.3x | 800 functions sampled in all |

## zword losses, largest gap first

| # | binary | metric | measure | zword | Borer | gap |
| ---: | --- | --- | --- | ---: | ---: | ---: |
| 1 | pe-x64-shell32.dll | 6 agent task | find_function_by_name in one call | no | yes | cannot vs can |
| 2 | aarch64-whole fixture | 5 behaviour replay | oracle vectors passed (share) | 0.0% | 87.5% | inf |
| 3 | pe-x64-shell32.dll | 4 quality | share with named call targets (functions with calls) | 43.5% | 60.3% | 1.4x |
| 4 | elf-a64-gofmt | 1 sweep | share of functions finished without a partial/failed/panic flag | 72.4% | 100.0% | 1.4x |
| 5 | macho-arm64-gofmt | 1 sweep | share of functions finished without a partial/failed/panic flag | 74.5% | 100.0% | 1.3x |
| 6 | pe-x64-ntdll.dll | 1 sweep | share of functions finished without a partial/failed/panic flag | 79.3% | 100.0% | 1.3x |
| 7 | pe-x64-ntdll.dll | 4 quality | lines per instruction (median) | 0.69 | 0.57 | 1.2x |
| 8 | elf-x64-python3.12 | 1 sweep | share of functions finished without a partial/failed/panic flag | 84.1% | 100.0% | 1.2x |
| 9 | elf-x64-tar | 4 quality | lines per instruction (median) | 0.69 | 0.58 | 1.2x |
| 10 | elf-x64-tar | 1 sweep | share of functions finished without a partial/failed/panic flag | 84.6% | 100.0% | 1.2x |
| 11 | pe-x64-shell32.dll | 4 quality | lines per instruction (median) | 0.57 | 0.50 | 1.1x |
| 12 | pe-x64-ntdll.dll | 4 quality | share with named call targets (functions with calls) | 76.3% | 85.8% | 1.1x |
| 13 | macho-arm64-gofmt | 5 native replay | functions whose text ran to the end on an input | 65 | 73 | 1.1x |
| 14 | macho-arm64-BootabilityBrain | 1 sweep | share of functions finished without a partial/failed/panic flag | 90.0% | 100.0% | 1.1x |
| 15 | pe-x64-shell32.dll | 1 sweep | share of functions finished without a partial/failed/panic flag | 91.7% | 100.0% | 1.1x |
| 16 | pe-x64-notepad.exe | 5 native replay | functions structured (m4 definition) | 57 | 62 | 1.1x |
| 17 | pe-x64-notepad.exe | 4 quality | lines per instruction (median) | 0.57 | 0.52 | 1.1x |
| 18 | pe-x64-shell32.dll | 4 quality | share with call arguments (functions with calls) | 90.9% | 97.3% | 1.1x |
| 19 | elf-a64-gofmt | 4 quality | share with call arguments (functions with calls) | 92.6% | 98.9% | 1.1x |
| 20 | pe-x64-notepad.exe | 1 sweep | share of functions finished without a partial/failed/panic flag | 94.3% | 100.0% | 1.1x |
| 21 | pe-x64-notepad.exe | 4 quality | share with call arguments (functions with calls) | 89.3% | 94.3% | 1.1x |
| 22 | pe-x64-notepad.exe | 4 quality | share structured (control keyword, no goto, no raw fallback) | 64.0% | 67.5% | 1.1x |
| 23 | pe-x64-shell32.dll | 5 native replay | functions structured (m4 definition) | 61 | 64 | 1.0x |
| 24 | macho-arm64-gofmt | 4 quality | share with call arguments (functions with calls) | 94.8% | 98.9% | 1.0x |
| 25 | macho-arm64-gofmt | 5 native replay | functions passing replay (every input agrees) | 48 | 50 | 1.0x |
| 26 | macho-arm64-gofmt | 4 quality | lines per instruction (median) | 0.70 | 0.68 | 1.0x |
| 27 | elf-a64-gofmt | 5 native replay | functions whose text ran to the end on an input | 68 | 70 | 1.0x |
| 28 | pe-x64-notepad.exe | 4 quality | share goto-free and fallback-free | 93.0% | 95.5% | 1.0x |
| 29 | elf-x64-python3.12 | 4 quality | lines per instruction (median) | 0.58 | 0.56 | 1.0x |
| 30 | elf-x64-python3.12 | 4 quality | share with call arguments (functions with calls) | 94.3% | 96.0% | 1.0x |
| 31 | macho-arm64-BootabilityBrain | 4 quality | share with call arguments (functions with calls) | 91.9% | 93.4% | 1.0x |
| 32 | pe-x64-ntdll.dll | 4 quality | share structured (control keyword, no goto, no raw fallback) | 71.5% | 72.5% | 1.0x |
| 33 | elf-x64-tar | 4 quality | share with call arguments (functions with calls) | 87.3% | 88.5% | 1.0x |
| 34 | pe-x64-shell32.dll | 5 native replay | functions whose text ran to the end on an input | 83 | 84 | 1.0x |
| 35 | pe-x64-ntdll.dll | 4 quality | share goto-free and fallback-free | 87.0% | 88.0% | 1.0x |
| 36 | pe-x64-shell32.dll | 4 quality | share structured (control keyword, no goto, no raw fallback) | 63.0% | 63.5% | 1.0x |
| 37 | macho-arm64-BootabilityBrain | 4 quality | share with named call targets (functions with calls) | 99.4% | 100.0% | 1.0x |
| 38 | elf-a64-gofmt | 4 quality | lines per instruction (median) | 0.71 | 0.70 | 1.0x |

## zword wins, largest gap first

| # | binary | metric | measure | zword | Borer | gap |
| ---: | --- | --- | --- | ---: | ---: | ---: |
| 1 | elf-x64-tar | 6 agent task | callers in one call | yes | no |  |
| 2 | pe-x64-shell32.dll | 3 warm read | CLI, fresh process: wall | 4.8 ms | 1.98 s | 413.5x |
| 3 | elf-x64-python3.12 | 3 warm read | CLI, fresh process: wall | 4.3 ms | 1.31 s | 304.3x |
| 4 | macho-arm64-BootabilityBrain | 3 warm read | CLI, fresh process: wall | 4.5 ms | 775.0 ms | 173.9x |
| 5 | pe-x64-ntdll.dll | 3 warm read | CLI, fresh process: wall | 4.2 ms | 424.9 ms | 100.9x |
| 6 | macho-arm64-gofmt | 3 warm read | CLI, fresh process: wall | 4.1 ms | 274.0 ms | 67.4x |
| 7 | elf-a64-gofmt | 3 warm read | CLI, fresh process: wall | 4.0 ms | 267.8 ms | 66.2x |
| 8 | elf-x64-python3.12 | 2 first answer | best complete route: wall | 19.9 ms | 1.29 s | 64.5x |
| 9 | pe-x64-shell32.dll | 2 first answer | best complete route: wall | 38.4 ms | 2.00 s | 52.1x |
| 10 | macho-arm64-BootabilityBrain | 2 first answer | best complete route: wall | 19.3 ms | 755.1 ms | 39.0x |
| 11 | elf-x64-python3.12 | 2 first answer | CLI: CPU | 33.3 ms | 1.29 s | 38.7x |
| 12 | pe-x64-shell32.dll | 2 first answer | CLI: CPU | 62.1 ms | 1.98 s | 31.9x |
| 13 | pe-x64-ntdll.dll | 2 first answer | best complete route: wall | 16.3 ms | 452.4 ms | 27.7x |
| 14 | elf-x64-tar | 3 warm read | CLI, fresh process: wall | 4.0 ms | 109.5 ms | 27.6x |
| 15 | pe-x64-shell32.dll | 3 warm read | CLI: peak RSS | 9.0 MiB | 209.2 MiB | 23.2x |
| 16 | pe-x64-shell32.dll | 2 first answer | MCP stdio, fresh server: wall | 96.5 ms | 2.10 s | 21.8x |
| 17 | pe-x64-shell32.dll | 2 first answer | CLI, fresh process: wall | 98.4 ms | 2.00 s | 20.4x |
| 18 | elf-x64-python3.12 | 2 first answer | MCP stdio, fresh server: wall | 72.3 ms | 1.41 s | 19.6x |
| 19 | elf-a64-gofmt | 2 first answer | best complete route: wall | 14.5 ms | 273.8 ms | 18.9x |
| 20 | elf-x64-python3.12 | 2 first answer | CLI, fresh process: wall | 69.1 ms | 1.29 s | 18.6x |
| 21 | macho-arm64-BootabilityBrain | 2 first answer | CLI: CPU | 42.6 ms | 753.0 ms | 17.7x |
| 22 | pe-x64-ntdll.dll | 2 first answer | CLI: CPU | 31.4 ms | 461.1 ms | 14.7x |
| 23 | elf-x64-python3.12 | 3 warm read | CLI: peak RSS | 9.0 MiB | 129.9 MiB | 14.5x |
| 24 | macho-arm64-BootabilityBrain | 2 first answer | MCP stdio, fresh server: wall | 57.1 ms | 823.8 ms | 14.4x |
| 25 | pe-x64-shell32.dll | 2 first answer | CLI: peak RSS | 14.6 MiB | 209.3 MiB | 14.3x |
| 26 | pe-x64-notepad.exe | 3 warm read | CLI, fresh process: wall | 4.0 ms | 53.9 ms | 13.6x |
| 27 | macho-arm64-BootabilityBrain | 2 first answer | CLI, fresh process: wall | 59.4 ms | 755.1 ms | 12.7x |
| 28 | macho-arm64-BootabilityBrain | 3 warm read | CLI: peak RSS | 9.0 MiB | 104.6 MiB | 11.7x |
| 29 | macho-arm64-gofmt | 2 first answer | best complete route: wall | 25.2 ms | 271.5 ms | 10.8x |
| 30 | elf-x64-python3.12 | 2 first answer | CLI: peak RSS | 12.4 MiB | 129.8 MiB | 10.5x |
| 31 | elf-a64-gofmt | 2 first answer | CLI: CPU | 26.3 ms | 270.7 ms | 10.3x |
| 32 | elf-x64-tar | 2 first answer | best complete route: wall | 11.2 ms | 111.1 ms | 9.9x |
| 33 | pe-x64-shell32.dll | 3 warm read | live MCP server: peak RSS | 23.2 MiB | 218.7 MiB | 9.4x |
| 34 | pe-x64-shell32.dll | 1 sweep | peak RSS | 43.1 MiB | 382.0 MiB | 8.9x |
| 35 | elf-x64-python3.12 | 1 sweep | peak RSS | 33.5 MiB | 277.9 MiB | 8.3x |
| 36 | pe-x64-ntdll.dll | 3 warm read | CLI: peak RSS | 9.0 MiB | 74.9 MiB | 8.3x |
| 37 | elf-a64-gofmt | 2 first answer | MCP stdio, fresh server: wall | 40.2 ms | 307.1 ms | 7.6x |
| 38 | pe-x64-ntdll.dll | 2 first answer | MCP stdio, fresh server: wall | 65.4 ms | 495.3 ms | 7.6x |
| 39 | macho-arm64-gofmt | 3 warm read | CLI: peak RSS | 9.0 MiB | 67.4 MiB | 7.5x |
| 40 | macho-arm64-gofmt | 2 first answer | CLI: CPU | 37.4 ms | 270.7 ms | 7.2x |
| 41 | pe-x64-ntdll.dll | 2 first answer | CLI, fresh process: wall | 66.4 ms | 452.4 ms | 6.8x |
| 42 | elf-a64-gofmt | 3 warm read | CLI: peak RSS | 9.0 MiB | 57.9 MiB | 6.4x |
| 43 | elf-a64-gofmt | 2 first answer | CLI, fresh process: wall | 42.6 ms | 273.8 ms | 6.4x |
| 44 | macho-arm64-gofmt | 2 first answer | MCP stdio, fresh server: wall | 52.0 ms | 328.8 ms | 6.3x |
| 45 | pe-x64-notepad.exe | 3 warm read | CLI: peak RSS | 9.0 MiB | 54.8 MiB | 6.1x |
| 46 | macho-arm64-BootabilityBrain | 1 sweep | peak RSS | 36.1 MiB | 216.9 MiB | 6.0x |
| 47 | macho-arm64-BootabilityBrain | 2 first answer | CLI: peak RSS | 17.6 MiB | 105.2 MiB | 6.0x |
| 48 | pe-x64-ntdll.dll | 2 first answer | CLI: peak RSS | 12.9 MiB | 76.1 MiB | 5.9x |
| 49 | elf-x64-python3.12 | 1 sweep | CPU, process tree | 14.61 s | 85.60 s | 5.9x |
| 50 | elf-x64-python3.12 | 3 warm read | live MCP server: peak RSS | 23.2 MiB | 133.5 MiB | 5.8x |
| 51 | pe-x64-notepad.exe | 1 sweep | CPU, process tree | 510.8 ms | 2.94 s | 5.7x |
| 52 | elf-x64-tar | 3 warm read | CLI: peak RSS | 9.1 MiB | 52.2 MiB | 5.7x |
| 53 | elf-x64-tar | 2 first answer | CLI: CPU | 19.8 ms | 110.7 ms | 5.6x |
| 54 | pe-x64-shell32.dll | 1 sweep | CPU, process tree | 28.75 s | 159.79 s | 5.6x |
| 55 | macho-arm64-gofmt | 2 first answer | CLI, fresh process: wall | 53.7 ms | 271.5 ms | 5.1x |
| 56 | pe-x64-notepad.exe | 2 first answer | best complete route: wall | 11.8 ms | 58.0 ms | 4.9x |
| 57 | macho-arm64-gofmt | 2 first answer | CLI: peak RSS | 13.9 MiB | 67.1 MiB | 4.8x |
| 58 | macho-arm64-BootabilityBrain | 3 warm read | live MCP server: peak RSS | 23.2 MiB | 112.1 MiB | 4.8x |
| 59 | elf-a64-gofmt | 2 first answer | CLI: peak RSS | 12.8 MiB | 58.4 MiB | 4.6x |
| 60 | elf-a64-gofmt | 1 sweep | CPU, process tree | 3.73 s | 16.45 s | 4.4x |
| 61 | elf-x64-tar | 2 first answer | CLI: peak RSS | 12.1 MiB | 52.3 MiB | 4.3x |
| 62 | pe-x64-notepad.exe | 2 first answer | CLI: peak RSS | 13.2 MiB | 55.1 MiB | 4.2x |
| 63 | macho-arm64-gofmt | 1 sweep | peak RSS | 24.5 MiB | 101.7 MiB | 4.1x |
| 64 | elf-a64-gofmt | 1 sweep | peak RSS | 23.1 MiB | 92.7 MiB | 4.0x |
| 65 | elf-x64-python3.12 | 1 sweep | throughput (functions/s) | 545.6/s | 138.7/s | 3.9x |
| 66 | macho-arm64-BootabilityBrain | 1 sweep | CPU, process tree | 12.46 s | 47.75 s | 3.8x |
| 67 | pe-x64-ntdll.dll | 3 warm read | live MCP server: peak RSS | 21.7 MiB | 83.1 MiB | 3.8x |
| 68 | elf-x64-python3.12 | 1 sweep | wall, whole sweep | 22.40 s | 85.66 s | 3.8x |
| 69 | pe-x64-ntdll.dll | 1 sweep | CPU, process tree | 6.79 s | 25.87 s | 3.8x |
| 70 | pe-x64-ntdll.dll | 1 sweep | peak RSS | 37.1 MiB | 141.1 MiB | 3.8x |
| 71 | macho-arm64-gofmt | 1 sweep | CPU, process tree | 4.32 s | 16.20 s | 3.7x |
| 72 | elf-x64-tar | 1 sweep | CPU, process tree | 1.42 s | 4.98 s | 3.5x |
| 73 | macho-arm64-gofmt | 1 sweep | throughput (functions/s) | 653.5/s | 199.0/s | 3.3x |
| 74 | macho-arm64-gofmt | 1 sweep | wall, whole sweep | 4.98 s | 16.34 s | 3.3x |
| 75 | pe-x64-notepad.exe | 1 sweep | peak RSS | 35.1 MiB | 110.2 MiB | 3.1x |
| 76 | elf-a64-gofmt | 1 sweep | throughput (functions/s) | 605.2/s | 192.8/s | 3.1x |
| 77 | elf-a64-gofmt | 1 sweep | wall, whole sweep | 5.26 s | 16.49 s | 3.1x |
| 78 | pe-x64-notepad.exe | 3 warm read | live MCP server: peak RSS | 19.5 MiB | 61.0 MiB | 3.1x |
| 79 | macho-arm64-gofmt | 3 warm read | live MCP server: peak RSS | 23.2 MiB | 71.7 MiB | 3.1x |
| 80 | elf-x64-tar | 1 sweep | peak RSS | 25.2 MiB | 76.2 MiB | 3.0x |
| 81 | elf-a64-gofmt | 3 warm read | live MCP server: peak RSS | 23.2 MiB | 68.6 MiB | 3.0x |
| 82 | pe-x64-ntdll.dll | 1 sweep | throughput (functions/s) | 525.5/s | 181.2/s | 2.9x |
| 83 | pe-x64-notepad.exe | 1 sweep | wall, whole sweep | 1.04 s | 2.97 s | 2.9x |
| 84 | pe-x64-notepad.exe | 1 sweep | throughput (functions/s) | 503.4/s | 176.2/s | 2.9x |
| 85 | pe-x64-notepad.exe | 2 first answer | CLI: CPU | 20.2 ms | 57.1 ms | 2.8x |
| 86 | elf-x64-tar | 3 warm read | live MCP server: peak RSS | 23.2 MiB | 64.6 MiB | 2.8x |
| 87 | elf-x64-tar | 2 first answer | MCP stdio, fresh server: wall | 49.7 ms | 132.4 ms | 2.7x |
| 88 | elf-x64-tar | 1 sweep | throughput (functions/s) | 431.3/s | 167.3/s | 2.6x |
| 89 | pe-x64-shell32.dll | 1 sweep | throughput (functions/s) | 545.8/s | 213.8/s | 2.6x |
| 90 | pe-x64-shell32.dll | 1 sweep | wall, whole sweep | 62.81 s | 160.27 s | 2.6x |
| 91 | elf-x64-python3.12 | 3 warm read | live MCP server: wall per read | 0.43 ms | 0.99 ms | 2.3x |
| 92 | pe-x64-ntdll.dll | 3 warm read | live MCP server: wall per read | 0.43 ms | 0.98 ms | 2.3x |
| 93 | pe-x64-ntdll.dll | 1 sweep | wall, whole sweep | 12.09 s | 25.88 s | 2.1x |
| 94 | elf-x64-python3.12 | 5 native replay | functions structured AND passing replay | 34 | 16 | 2.1x |
| 95 | macho-arm64-BootabilityBrain | 1 sweep | throughput (functions/s) | 619.2/s | 292.3/s | 2.1x |
| 96 | macho-arm64-BootabilityBrain | 1 sweep | wall, whole sweep | 22.54 s | 47.72 s | 2.1x |
| 97 | elf-x64-tar | 2 first answer | CLI, fresh process: wall | 53.9 ms | 111.1 ms | 2.1x |
| 98 | elf-x64-tar | 1 sweep | wall, whole sweep | 2.40 s | 4.90 s | 2.0x |
| 99 | elf-x64-tar | 3 warm read | live MCP server: wall per read | 0.51 ms | 1.02 ms | 2.0x |
| 100 | pe-x64-notepad.exe | 3 warm read | live MCP server: wall per read | 0.51 ms | 0.99 ms | 1.9x |
| 101 | macho-arm64-gofmt | 3 warm read | live MCP server: wall per read | 0.55 ms | 1.03 ms | 1.9x |
| 102 | macho-arm64-BootabilityBrain | 3 warm read | live MCP server: wall per read | 0.53 ms | 0.93 ms | 1.7x |
| 103 | elf-a64-gofmt | 3 warm read | live MCP server: wall per read | 0.50 ms | 0.88 ms | 1.7x |
| 104 | macho-arm64-BootabilityBrain | 5 native replay | functions structured AND passing replay | 31 | 18 | 1.7x |
| 105 | pe-x64-ntdll.dll | 5 native replay | functions structured AND passing replay | 48 | 28 | 1.7x |
| 106 | macho-arm64-BootabilityBrain | 1 sweep | retained disk (logical) | 20.4 MB | 34.7 MB | 1.7x |
| 107 | elf-x64-python3.12 | 4 quality | share structured (control keyword, no goto, no raw fallback) | 60.0% | 36.0% | 1.7x |
| 108 | pe-x64-shell32.dll | 1 sweep | retained disk (logical) | 43.2 MB | 71.3 MB | 1.7x |
| 109 | pe-x64-shell32.dll | 3 warm read | live MCP server: wall per read | 0.48 ms | 0.80 ms | 1.6x |
| 110 | pe-x64-ntdll.dll | 5 native replay | functions passing replay (every input agrees) | 65 | 40 | 1.6x |
| 111 | pe-x64-notepad.exe | 2 first answer | MCP stdio, fresh server: wall | 49.2 ms | 75.9 ms | 1.5x |
| 112 | elf-a64-gofmt | 1 sweep | retained disk (logical) | 8.5 MB | 12.9 MB | 1.5x |
| 113 | elf-x64-python3.12 | 5 native replay | functions structured (m4 definition) | 50 | 33 | 1.5x |
| 114 | pe-x64-notepad.exe | 1 sweep | retained disk (logical) | 1.1 MB | 1.6 MB | 1.5x |
| 115 | elf-x64-tar | 5 native replay | functions structured AND passing replay | 46 | 32 | 1.4x |
| 116 | elf-x64-python3.12 | 4 quality | share goto-free and fallback-free | 85.0% | 60.5% | 1.4x |
| 117 | pe-x64-ntdll.dll | 1 sweep | functions discovered | 6352 | 4690 | 1.4x |
| 118 | macho-arm64-gofmt | 1 sweep | retained disk (logical) | 9.7 MB | 13.1 MB | 1.3x |
| 119 | macho-arm64-BootabilityBrain | 5 native replay | functions structured (m4 definition) | 45 | 34 | 1.3x |
| 120 | pe-x64-notepad.exe | 5 native replay | functions passing replay (every input agrees) | 83 | 64 | 1.3x |
| 121 | all binaries | 5 native replay | functions structured AND passing replay, all eight binaries | 341 | 263 | 1.3x |
| 122 | elf-x64-tar | 5 native replay | functions passing replay (every input agrees) | 75 | 58 | 1.3x |
| 123 | elf-x64-python3.12 | 1 sweep | retained disk (logical) | 29.0 MB | 37.5 MB | 1.3x |
| 124 | pe-x64-ntdll.dll | 5 native replay | functions whose text ran to the end on an input | 67 | 53 | 1.3x |
| 125 | elf-x64-tar | 1 sweep | functions discovered | 1034 | 820 | 1.3x |
| 126 | pe-x64-ntdll.dll | 5 native replay | functions whose text compiles as C | 100 | 81 | 1.2x |
| 127 | macho-arm64-BootabilityBrain | 4 quality | share structured (control keyword, no goto, no raw fallback) | 43.0% | 35.5% | 1.2x |
| 128 | macho-arm64-BootabilityBrain | 4 quality | share goto-free and fallback-free | 95.0% | 78.5% | 1.2x |
| 129 | all binaries | 5 native replay | functions passing replay, all eight binaries | 543 | 450 | 1.2x |
| 130 | pe-x64-ntdll.dll | 1 sweep | retained disk (logical) | 12.6 MB | 15.0 MB | 1.2x |
| 131 | macho-arm64-gofmt | 5 native replay | functions structured (m4 definition) | 84 | 71 | 1.2x |
| 132 | elf-x64-tar | 5 native replay | functions structured (m4 definition) | 59 | 50 | 1.2x |
| 133 | pe-x64-shell32.dll | 5 native replay | functions passing replay (every input agrees) | 80 | 68 | 1.2x |
| 134 | elf-x64-python3.12 | 5 native replay | functions passing replay (every input agrees) | 62 | 53 | 1.2x |
| 135 | macho-arm64-BootabilityBrain | 5 native replay | functions whose text ran to the end on an input | 88 | 77 | 1.1x |
| 136 | macho-arm64-gofmt | 5 native replay | functions structured AND passing replay | 40 | 35 | 1.1x |
| 137 | macho-arm64-BootabilityBrain | 5 native replay | functions passing replay (every input agrees) | 75 | 66 | 1.1x |
| 138 | elf-a64-gofmt | 4 quality | share structured (control keyword, no goto, no raw fallback) | 84.5% | 74.5% | 1.1x |
| 139 | elf-a64-gofmt | 4 quality | share goto-free and fallback-free | 94.5% | 83.5% | 1.1x |
| 140 | elf-x64-tar | 1 sweep | retained disk (logical) | 2.2 MB | 2.5 MB | 1.1x |
| 141 | pe-x64-notepad.exe | 5 native replay | functions whose text compiles as C | 100 | 90 | 1.1x |
| 142 | elf-x64-tar | 4 quality | share structured (control keyword, no goto, no raw fallback) | 56.5% | 51.0% | 1.1x |
| 143 | macho-arm64-BootabilityBrain | 4 quality | lines per instruction (median) | 0.44 | 0.48 | 1.1x |
| 144 | macho-arm64-BootabilityBrain | 5 native replay | functions whose text compiles as C | 100 | 92 | 1.1x |
| 145 | elf-a64-gofmt | 5 native replay | functions passing replay (every input agrees) | 55 | 51 | 1.1x |
| 146 | elf-a64-gofmt | 5 native replay | functions structured (m4 definition) | 84 | 78 | 1.1x |
| 147 | elf-x64-python3.12 | 5 native replay | functions whose text compiles as C | 100 | 93 | 1.1x |
| 148 | elf-x64-tar | 5 native replay | functions whose text ran to the end on an input | 75 | 70 | 1.1x |
| 149 | pe-x64-shell32.dll | 5 native replay | functions structured AND passing replay | 47 | 44 | 1.1x |
| 150 | elf-a64-gofmt | 5 native replay | functions structured AND passing replay | 47 | 44 | 1.1x |
| 151 | elf-x64-tar | 5 native replay | functions whose text compiles as C | 100 | 94 | 1.1x |
| 152 | macho-arm64-gofmt | 4 quality | share structured (control keyword, no goto, no raw fallback) | 78.5% | 74.0% | 1.1x |
| 153 | macho-arm64-gofmt | 4 quality | share goto-free and fallback-free | 89.5% | 84.5% | 1.1x |
| 154 | elf-x64-tar | 4 quality | share goto-free and fallback-free | 76.0% | 72.0% | 1.1x |
| 155 | pe-x64-notepad.exe | 2 first answer | CLI, fresh process: wall | 55.2 ms | 58.0 ms | 1.1x |
| 156 | pe-x64-notepad.exe | 5 native replay | functions whose text ran to the end on an input | 85 | 81 | 1.0x |
| 157 | pe-x64-notepad.exe | 5 native replay | functions structured AND passing replay | 48 | 46 | 1.0x |
| 158 | elf-a64-gofmt | 5 native replay | functions whose text compiles as C | 100 | 96 | 1.0x |
| 159 | elf-x64-tar | 4 quality | share with named call targets (functions with calls) | 85.6% | 82.4% | 1.0x |
| 160 | elf-x64-python3.12 | 5 native replay | functions whose text ran to the end on an input | 63 | 61 | 1.0x |
| 161 | macho-arm64-gofmt | 5 native replay | functions whose text compiles as C | 99 | 96 | 1.0x |
| 162 | pe-x64-shell32.dll | 5 native replay | functions whose text compiles as C | 100 | 97 | 1.0x |
| 163 | elf-x64-python3.12 | 1 sweep | functions discovered | 12221 | 11882 | 1.0x |
| 164 | elf-x64-python3.12 | 4 quality | share with named call targets (functions with calls) | 84.5% | 82.3% | 1.0x |
| 165 | pe-x64-ntdll.dll | 4 quality | share with call arguments (functions with calls) | 97.4% | 95.3% | 1.0x |
| 166 | pe-x64-notepad.exe | 4 quality | share with named call targets (functions with calls) | 69.5% | 68.2% | 1.0x |
| 167 | pe-x64-ntdll.dll | 5 native replay | functions structured (m4 definition) | 73 | 72 | 1.0x |
| 168 | elf-a64-gofmt | 1 sweep | functions discovered | 3181 | 3179 | 1.0x |
| 169 | macho-arm64-gofmt | 1 sweep | functions discovered | 3254 | 3252 | 1.0x |
| 170 | pe-x64-shell32.dll | 1 sweep | functions discovered | 34280 | 34261 | 1.0x |
| 171 | macho-arm64-BootabilityBrain | 1 sweep | functions discovered | 13957 | 13952 | 1.0x |

## Not measured or not comparable

- metric 5 native replay: the original code is the oracle on generated inputs; callees are replaced by recorders in both runs, so a callee's own behaviour is not checked, and inputs on which the original faults are skipped

## Notes

- pe-x64-notepad.exe: native replay, zword failures: not_replayable 12, stopped 4, mismatch_calls 1
- pe-x64-notepad.exe: native replay, borer failures: mismatch_args 10, compile_error 10, not_replayable 9, mismatch_memory 3, mismatch_return 2, stopped 1, mismatch_calls 1
- pe-x64-ntdll.dll: native replay, zword failures: not_replayable 27, stopped 8
- pe-x64-ntdll.dll: native replay, borer failures: not_replayable 23, compile_error 19, mismatch_args 6, crash 5, mismatch_return 3, mismatch_calls 3, stopped 1
- pe-x64-shell32.dll: native replay, zword failures: not_replayable 14, mismatch_calls 3, stopped 3
- pe-x64-shell32.dll: native replay, borer failures: not_replayable 13, mismatch_args 9, compile_error 3, mismatch_calls 3, mismatch_memory 2, crash 1, mismatch_return 1
- elf-x64-tar: native replay, zword failures: not_replayable 20, stopped 5
- elf-x64-tar: native replay, borer failures: not_replayable 18, mismatch_args 7, compile_error 6, stopped 4, crash 4, mismatch_memory 3
- elf-x64-python3.12: Borer index logged 2 decompiler panic(s): crates/borer-engine/src/analysis/decompile/masks.rs:1005:50:
- elf-x64-python3.12: native replay, zword failures: not_replayable 36, stopped 1, mismatch_calls 1
- elf-x64-python3.12: native replay, borer failures: not_replayable 32, compile_error 7, mismatch_calls 3, stopped 2, mismatch_args 2, mismatch_return 1
- elf-a64-gofmt: native replay, zword failures: not_replayable 21, mismatch_calls 13, stopped 11
- elf-a64-gofmt: native replay, borer failures: not_replayable 20, mismatch_args 11, crash 4, compile_error 4, stopped 3, mismatch_return 3, mismatch_calls 2, mismatch_memory 2
- macho-arm64-BootabilityBrain: native replay, zword failures: not_replayable 12, mismatch_calls 10, mismatch_memory 1, stopped 1, mismatch_args 1
- macho-arm64-BootabilityBrain: native replay, borer failures: not_replayable 12, mismatch_args 10, compile_error 8, stopped 3, call_limit 1
- macho-arm64-gofmt: native replay, zword failures: not_replayable 21, stopped 15, mismatch_calls 15, compile_error 1
- macho-arm64-gofmt: native replay, borer failures: not_replayable 20, mismatch_args 14, compile_error 3, mismatch_calls 3, stopped 3, mismatch_memory 2, crash 2, mismatch_outcome 1, mismatch_return 1, link_error 1
