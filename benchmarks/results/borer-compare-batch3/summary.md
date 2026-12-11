# zword versus Borer gate summary

zword `9583546e4809e71b` (), zword-mcp `47e4153ffad3af85`, Borer `borer 0.3.0-dev` `7c160f4d5dc06785`.
Host: AMD Ryzen 9 9950X3D 16-Core Processor, Linux 6.18.58.1-microsoft-standard-WSL2 #1 SMP PREEMPT_DYNAMIC Tue Oct 27 00:24:11 UTC 2026 x86_64, work dir on ext2/ext3, pinned CPU 12.
Tally of comparable rows: zword wins 151, Borer wins 55, tie or not comparable 68.


## pe-x64-notepad.exe

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 595.3 ms | 3.88 s | zword | 6.5x |  |
| 1 sweep | CPU, process tree | 444.3 ms | 3.86 s | zword | 8.7x |  |
| 1 sweep | peak RSS | 34.1 MiB | 116.0 MiB | zword | 3.4x |  |
| 1 sweep | retained disk (logical) | 1.1 MB | 1.6 MB | zword | 1.5x | zword store includes its 0.4 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 518 | 523 | borer | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 870.2/s | 134.8/s | zword | 6.5x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 87.3% | 100.0% | borer | 1.1x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 31.9 ms | 51.4 ms | zword | 1.6x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 18.6 ms | 50.7 ms | zword | 2.7x |  |
| 2 first answer | CLI: peak RSS | 12.7 MiB | 58.2 MiB | zword | 4.6x |  |
| 2 first answer | MCP stdio, fresh server: wall | 30.1 ms | 62.7 ms | zword | 2.1x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 10.4 ms | 51.4 ms | zword | 4.9x |  |
| 3 warm read | CLI, fresh process: wall | 3.6 ms | 47.5 ms | zword | 13.3x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 8.2 MiB | 59.3 MiB | zword | 7.2x |  |
| 3 warm read | live MCP server: wall per read | 0.50 ms | 0.79 ms | zword | 1.6x |  |
| 3 warm read | live MCP server: peak RSS | 19.5 MiB | 64.4 MiB | zword | 3.3x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 66.0% | 66.5% | borer | 1.0x | n=200; zword ignoring its entry-label jump: 66.0% |
| 4 quality | share goto-free and fallback-free | 93.0% | 95.0% | borer | 1.0x | n=200; zword ignoring its entry-label jump: 93.0% |
| 4 quality | lines per instruction (median) | 0.50 | 0.52 | zword | 1.0x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 73.0% | 68.8% | zword | 1.1x |  |
| 4 quality | share with call arguments (functions with calls) | 96.6% | 95.5% | zword | 1.0x |  |
| 5 native replay | functions with output | 50 | 50 | tie | 1.0x | of 50 sampled; 45 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 24 | 27 | borer | 1.1x | of 50 sampled; 45 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 50 | 47 | zword | 1.1x | of 50 sampled; 45 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 39 | 42 | borer | 1.1x | of 50 sampled; 45 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 33 | 34 | borer | 1.0x | of 50 sampled; 45 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 18 | 22 | borer | 1.2x | of 50 sampled; 45 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 16.47 ms per call; Borer CLI 40.2 ms |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 27.98 ms per call; Borer CLI 40.4 ms |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 16.29 ms per call; Borer CLI 40.6 ms |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 29.84 ms per call; Borer CLI 49.6 ms |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 17.66 ms per call; Borer CLI 41.7 ms |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 17.69 ms per call; Borer CLI 43.1 ms |

## pe-x64-ntdll.dll

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 7.36 s | 31.99 s | zword | 4.3x |  |
| 1 sweep | CPU, process tree | 6.90 s | 31.88 s | zword | 4.6x |  |
| 1 sweep | peak RSS | 36.2 MiB | 142.1 MiB | zword | 3.9x |  |
| 1 sweep | retained disk (logical) | 13.7 MB | 15.0 MB | zword | 1.1x | zword store includes its 2.6 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 6335 | 4690 | zword | 1.4x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 860.9/s | 146.6/s | zword | 5.9x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 75.5% | 100.0% | borer | 1.3x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 42.9 ms | 404.0 ms | zword | 9.4x | zword needs 4 processes; Borer 1 |
| 2 first answer | CLI: CPU | 29.1 ms | 402.7 ms | zword | 13.8x |  |
| 2 first answer | CLI: peak RSS | 13.2 MiB | 80.0 MiB | zword | 6.1x |  |
| 2 first answer | MCP stdio, fresh server: wall | 39.0 ms | 442.0 ms | zword | 11.3x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 39.0 ms | 404.0 ms | zword | 10.4x |  |
| 3 warm read | CLI, fresh process: wall | 6.9 ms | 388.3 ms | zword | 55.9x | zword pages by pin (2 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 8.5 MiB | 80.5 MiB | zword | 9.5x |  |
| 3 warm read | live MCP server: wall per read | 1.20 ms | 0.87 ms | borer | 1.4x |  |
| 3 warm read | live MCP server: peak RSS | 21.5 MiB | 85.2 MiB | zword | 4.0x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 72.0% | 75.0% | borer | 1.0x | n=200; zword ignoring its entry-label jump: 72.0% |
| 4 quality | share goto-free and fallback-free | 80.0% | 85.0% | borer | 1.1x | n=200; zword ignoring its entry-label jump: 80.0% |
| 4 quality | lines per instruction (median) | 0.69 | 0.57 | borer | 1.2x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 79.5% | 83.7% | borer | 1.1x |  |
| 4 quality | share with call arguments (functions with calls) | 96.6% | 95.3% | zword | 1.0x |  |
| 5 native replay | functions with output | 50 | 50 | tie | 1.0x | of 50 sampled; 36 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 37 | 38 | borer | 1.0x | of 50 sampled; 36 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 50 | 41 | zword | 1.2x | of 50 sampled; 36 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 32 | 29 | zword | 1.1x | of 50 sampled; 36 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 30 | 22 | zword | 1.4x | of 50 sampled; 36 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 21 | 15 | zword | 1.4x | of 50 sampled; 36 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 61.89 ms per call; Borer CLI 384.7 ms |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 105.34 ms per call; Borer CLI 371.4 ms |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 58.81 ms per call; Borer CLI 367.3 ms |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 83.79 ms per call; Borer CLI 375.8 ms |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 82.27 ms per call; Borer CLI 367.2 ms |
| 6 agent task | callers in one call | no | yes | borer | cannot vs can | one call answered from a cold store but the answer was judged incorrect: {"binary_id":"651ac9041af8e6b5ebd331d53163244c0a27d36d1433f0f15cac1f28c5f2e82c","callers":[{"address":"0x180027290","cal |

## pe-x64-shell32.dll

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 26.38 s | 146.61 s | zword | 5.6x |  |
| 1 sweep | CPU, process tree | 23.02 s | 146.12 s | zword | 6.3x |  |
| 1 sweep | peak RSS | 42.0 MiB | 379.0 MiB | zword | 9.0x |  |
| 1 sweep | retained disk (logical) | 45.2 MB | 71.3 MB | zword | 1.6x | zword store includes its 8.1 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 32839 | 34261 | borer | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 1244.8/s | 233.7/s | zword | 5.3x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 81.7% | 100.0% | borer | 1.2x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 74.1 ms | 1.82 s | zword | 24.6x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 58.4 ms | 1.81 s | zword | 31.0x |  |
| 2 first answer | CLI: peak RSS | 13.7 MiB | 212.7 MiB | zword | 15.5x |  |
| 2 first answer | MCP stdio, fresh server: wall | 71.7 ms | 1.95 s | zword | 27.1x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 35.7 ms | 1.82 s | zword | 50.9x |  |
| 3 warm read | CLI, fresh process: wall | 4.3 ms | 1.82 s | zword | 423.2x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 8.6 MiB | 213.2 MiB | zword | 24.9x |  |
| 3 warm read | live MCP server: wall per read | 0.42 ms | 0.79 ms | zword | 1.9x |  |
| 3 warm read | live MCP server: peak RSS | 23.0 MiB | 222.6 MiB | zword | 9.7x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 67.5% | 58.5% | zword | 1.2x | n=200; zword ignoring its entry-label jump: 67.5% |
| 4 quality | share goto-free and fallback-free | 94.0% | 95.0% | borer | 1.0x | n=200; zword ignoring its entry-label jump: 94.0% |
| 4 quality | lines per instruction (median) | 0.48 | 0.50 | zword | 1.0x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 58.3% | 62.5% | borer | 1.1x |  |
| 4 quality | share with call arguments (functions with calls) | 94.6% | 95.5% | borer | 1.0x |  |
| 5 native replay | functions with output | 50 | 50 | tie | 1.0x | of 50 sampled; 44 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 32 | 25 | zword | 1.3x | of 50 sampled; 44 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 50 | 49 | zword | 1.0x | of 50 sampled; 44 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 39 | 44 | borer | 1.1x | of 50 sampled; 44 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 27 | 37 | borer | 1.4x | of 50 sampled; 44 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 18 | 18 | tie | 1.0x | of 50 sampled; 44 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 212.09 ms per call; Borer CLI 1.71 s |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 375.90 ms per call; Borer CLI 1.74 s |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 209.95 ms per call; Borer CLI 1.69 s |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 260.13 ms per call; Borer CLI 1.80 s |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 289.72 ms per call; Borer CLI 1.78 s |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 287.01 ms per call; Borer CLI 1.82 s |

## elf-x64-tar

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 1.60 s | 4.65 s | zword | 2.9x |  |
| 1 sweep | CPU, process tree | 1.34 s | 4.62 s | zword | 3.5x |  |
| 1 sweep | peak RSS | 21.6 MiB | 78.7 MiB | zword | 3.6x |  |
| 1 sweep | retained disk (logical) | 2.2 MB | 2.5 MB | zword | 1.1x | zword store includes its 0.4 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 1034 | 820 | zword | 1.3x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 647.8/s | 176.2/s | zword | 3.7x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 34.2% | 100.0% | borer | 2.9x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 33.1 ms | 98.8 ms | zword | 3.0x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 18.1 ms | 98.5 ms | zword | 5.4x |  |
| 2 first answer | CLI: peak RSS | 11.7 MiB | 54.7 MiB | zword | 4.7x |  |
| 2 first answer | MCP stdio, fresh server: wall | 30.7 ms | 111.5 ms | zword | 3.6x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 10.4 ms | 98.8 ms | zword | 9.5x |  |
| 3 warm read | CLI, fresh process: wall | 3.7 ms | 97.9 ms | zword | 26.5x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 8.6 MiB | 54.6 MiB | zword | 6.4x |  |
| 3 warm read | live MCP server: wall per read | 0.50 ms | 0.95 ms | zword | 1.9x |  |
| 3 warm read | live MCP server: peak RSS | 23.3 MiB | 63.0 MiB | zword | 2.7x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 55.0% | 51.0% | zword | 1.1x | n=200; zword ignoring its entry-label jump: 55.0% |
| 4 quality | share goto-free and fallback-free | 71.5% | 72.0% | borer | 1.0x | n=200; zword ignoring its entry-label jump: 71.5% |
| 4 quality | lines per instruction (median) | 0.70 | 0.58 | borer | 1.2x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 89.9% | 82.4% | zword | 1.1x |  |
| 4 quality | share with call arguments (functions with calls) | 87.6% | 88.5% | borer | 1.0x |  |
| 5 native replay | functions with output | 50 | 50 | tie | 1.0x | of 50 sampled; 39 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 30 | 31 | borer | 1.0x | of 50 sampled; 39 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 49 | 46 | zword | 1.1x | of 50 sampled; 39 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 32 | 32 | tie | 1.0x | of 50 sampled; 39 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 29 | 30 | borer | 1.0x | of 50 sampled; 39 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 20 | 20 | tie | 1.0x | of 50 sampled; 39 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 23.71 ms per call; Borer CLI 88.1 ms |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 36.60 ms per call; Borer CLI 87.9 ms |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 23.10 ms per call; Borer CLI 87.5 ms |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 37.20 ms per call; Borer CLI 101.0 ms |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 27.19 ms per call; Borer CLI 89.8 ms |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 27.36 ms per call; Borer CLI 92.5 ms |

## elf-x64-python3.12

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 16.91 s | 75.87 s | zword | 4.5x |  |
| 1 sweep | CPU, process tree | 16.29 s | 75.69 s | zword | 4.6x |  |
| 1 sweep | peak RSS | 31.9 MiB | 278.4 MiB | zword | 8.7x |  |
| 1 sweep | retained disk (logical) | 32.7 MB | 37.5 MB | zword | 1.1x | zword store includes its 8.0 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 12221 | 11882 | zword | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 722.9/s | 156.6/s | zword | 4.6x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 68.8% | 100.0% | borer | 1.5x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 47.5 ms | 1.19 s | zword | 25.0x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 31.1 ms | 1.18 s | zword | 38.0x |  |
| 2 first answer | CLI: peak RSS | 11.9 MiB | 134.2 MiB | zword | 11.2x |  |
| 2 first answer | MCP stdio, fresh server: wall | 43.5 ms | 1.27 s | zword | 29.1x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 17.8 ms | 1.19 s | zword | 66.7x |  |
| 3 warm read | CLI, fresh process: wall | 3.8 ms | 1.16 s | zword | 306.9x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 8.6 MiB | 134.3 MiB | zword | 15.6x |  |
| 3 warm read | live MCP server: wall per read | 0.46 ms | 0.93 ms | zword | 2.0x |  |
| 3 warm read | live MCP server: peak RSS | 23.3 MiB | 140.4 MiB | zword | 6.0x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 57.5% | 36.0% | zword | 1.6x | n=200; zword ignoring its entry-label jump: 57.5% |
| 4 quality | share goto-free and fallback-free | 77.0% | 60.5% | zword | 1.3x | n=200; zword ignoring its entry-label jump: 77.0% |
| 4 quality | lines per instruction (median) | 0.58 | 0.56 | borer | 1.0x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 85.0% | 82.3% | zword | 1.0x |  |
| 4 quality | share with call arguments (functions with calls) | 97.6% | 96.0% | zword | 1.0x |  |
| 5 native replay | functions with output | 50 | 50 | tie | 1.0x | of 50 sampled; 31 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 25 | 19 | zword | 1.3x | of 50 sampled; 31 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 50 | 47 | zword | 1.1x | of 50 sampled; 31 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 26 | 29 | borer | 1.1x | of 50 sampled; 31 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 19 | 26 | borer | 1.4x | of 50 sampled; 31 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 12 | 9 | zword | 1.3x | of 50 sampled; 31 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 124.26 ms per call; Borer CLI 1.15 s |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 237.40 ms per call; Borer CLI 1.16 s |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 115.99 ms per call; Borer CLI 1.15 s |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 135.40 ms per call; Borer CLI 1.18 s |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 171.43 ms per call; Borer CLI 1.18 s |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 164.15 ms per call; Borer CLI 1.18 s |

## elf-a64-gofmt

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 3.34 s | 17.62 s | zword | 5.3x |  |
| 1 sweep | CPU, process tree | 3.18 s | 17.58 s | zword | 5.5x |  |
| 1 sweep | peak RSS | 22.0 MiB | 97.6 MiB | zword | 4.4x |  |
| 1 sweep | retained disk (logical) | 8.1 MB | 12.9 MB | zword | 1.6x | zword store includes its 2.8 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 3181 | 3179 | zword | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 953.0/s | 180.5/s | zword | 5.3x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 11.3% | 100.0% | borer | 8.9x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 40.0 ms | 244.0 ms | zword | 6.1x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 24.1 ms | 243.3 ms | zword | 10.1x |  |
| 2 first answer | CLI: peak RSS | 11.9 MiB | 62.4 MiB | zword | 5.2x |  |
| 2 first answer | MCP stdio, fresh server: wall | 36.3 ms | 292.4 ms | zword | 8.1x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 13.5 ms | 244.0 ms | zword | 18.1x |  |
| 3 warm read | CLI, fresh process: wall | 3.6 ms | 243.9 ms | zword | 67.4x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 8.3 MiB | 62.0 MiB | zword | 7.4x |  |
| 3 warm read | live MCP server: wall per read | 0.43 ms | 0.82 ms | zword | 1.9x |  |
| 3 warm read | live MCP server: peak RSS | 23.3 MiB | 69.0 MiB | zword | 3.0x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 86.0% | 74.5% | zword | 1.2x | n=200; zword ignoring its entry-label jump: 86.0% |
| 4 quality | share goto-free and fallback-free | 94.5% | 83.5% | zword | 1.1x | n=200; zword ignoring its entry-label jump: 94.5% |
| 4 quality | lines per instruction (median) | 0.94 | 0.70 | borer | 1.3x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 100.0% | 100.0% | tie | 1.0x |  |
| 4 quality | share with call arguments (functions with calls) | 74.4% | 98.9% | borer | 1.3x |  |
| 5 native replay | functions with output | 50 | 50 | tie | 1.0x | of 50 sampled; 40 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 39 | 37 | zword | 1.1x | of 50 sampled; 40 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 49 | 48 | zword | 1.0x | of 50 sampled; 40 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 20 | 33 | borer | 1.6x | of 50 sampled; 40 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 15 | 26 | borer | 1.7x | of 50 sampled; 40 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 10 | 22 | borer | 2.2x | of 50 sampled; 40 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 54.70 ms per call; Borer CLI 179.3 ms |
| 6 agent task | find_by_string in one call | no | n/a | n/a |  | baseline route: string references need strings-build, a prepared and run sweep, and xref-build --include-data before strings-xrefs answers [Borer not exercised: no plain string found in the sample] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 55.64 ms per call; Borer CLI 171.5 ms |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 68.20 ms per call; Borer CLI 243.6 ms |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 66.93 ms per call; Borer CLI 181.9 ms |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 68.63 ms per call; Borer CLI 183.9 ms |

## macho-arm64-BootabilityBrain

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 14.72 s | 46.35 s | zword | 3.1x |  |
| 1 sweep | CPU, process tree | 13.71 s | 46.18 s | zword | 3.4x |  |
| 1 sweep | peak RSS | 37.7 MiB | 221.1 MiB | zword | 5.9x |  |
| 1 sweep | retained disk (logical) | 26.5 MB | 34.7 MB | zword | 1.3x | zword store includes its 6.0 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 13945 | 13952 | borer | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 947.1/s | 301.0/s | zword | 3.1x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 56.4% | 100.0% | borer | 1.8x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 49.9 ms | 694.0 ms | zword | 13.9x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 35.0 ms | 686.5 ms | zword | 19.6x |  |
| 2 first answer | CLI: peak RSS | 17.0 MiB | 108.5 MiB | zword | 6.4x |  |
| 2 first answer | MCP stdio, fresh server: wall | 47.0 ms | 770.4 ms | zword | 16.4x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 14.0 ms | 694.0 ms | zword | 49.4x |  |
| 3 warm read | CLI, fresh process: wall | 3.8 ms | 689.0 ms | zword | 182.6x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 8.7 MiB | 108.3 MiB | zword | 12.5x |  |
| 3 warm read | live MCP server: wall per read | 0.45 ms | 0.74 ms | zword | 1.7x |  |
| 3 warm read | live MCP server: peak RSS | 23.3 MiB | 118.7 MiB | zword | 5.1x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 51.0% | 35.5% | zword | 1.4x | n=200; zword ignoring its entry-label jump: 51.0% |
| 4 quality | share goto-free and fallback-free | 87.5% | 78.5% | zword | 1.1x | n=200; zword ignoring its entry-label jump: 87.5% |
| 4 quality | lines per instruction (median) | 0.56 | 0.48 | borer | 1.2x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 99.3% | 100.0% | borer | 1.0x |  |
| 4 quality | share with call arguments (functions with calls) | 99.3% | 93.4% | zword | 1.1x |  |
| 5 native replay | functions with output | 50 | 50 | tie | 1.0x | of 50 sampled; 47 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 28 | 17 | zword | 1.6x | of 50 sampled; 47 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 50 | 44 | zword | 1.1x | of 50 sampled; 47 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 6 | 40 | borer | 6.7x | of 50 sampled; 47 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 5 | 33 | borer | 6.6x | of 50 sampled; 47 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 2 | 10 | borer | 5.0x | of 50 sampled; 47 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 105.11 ms per call; Borer CLI 539.5 ms |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 187.00 ms per call; Borer CLI 538.1 ms |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 100.31 ms per call; Borer CLI 534.0 ms |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 125.65 ms per call; Borer CLI 690.8 ms |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 133.49 ms per call; Borer CLI 554.3 ms |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 141.72 ms per call; Borer CLI 553.3 ms |

## macho-arm64-gofmt

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 3.44 s | 14.95 s | zword | 4.4x |  |
| 1 sweep | CPU, process tree | 3.17 s | 14.92 s | zword | 4.7x |  |
| 1 sweep | peak RSS | 22.4 MiB | 103.6 MiB | zword | 4.6x |  |
| 1 sweep | retained disk (logical) | 9.6 MB | 13.1 MB | zword | 1.4x | zword store includes its 4.2 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 3232 | 3252 | borer | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 940.8/s | 217.6/s | zword | 4.3x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 10.9% | 100.0% | borer | 9.2x | zword status=complete share of candidates; Borer indexed functions minus panics. Borer has no partial state, so this favours Borer by construction |
| 2 first answer | CLI, fresh process: wall | 40.8 ms | 256.5 ms | zword | 6.3x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 27.1 ms | 256.2 ms | zword | 9.4x |  |
| 2 first answer | CLI: peak RSS | 12.8 MiB | 70.6 MiB | zword | 5.5x |  |
| 2 first answer | MCP stdio, fresh server: wall | 38.7 ms | 304.8 ms | zword | 7.9x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 14.8 ms | 256.5 ms | zword | 17.3x |  |
| 3 warm read | CLI, fresh process: wall | 3.6 ms | 256.7 ms | zword | 70.7x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 8.7 MiB | 70.9 MiB | zword | 8.2x |  |
| 3 warm read | live MCP server: wall per read | 0.55 ms | 0.74 ms | zword | 1.3x |  |
| 3 warm read | live MCP server: peak RSS | 23.3 MiB | 76.5 MiB | zword | 3.3x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 79.0% | 74.0% | zword | 1.1x | n=200; zword ignoring its entry-label jump: 79.0% |
| 4 quality | share goto-free and fallback-free | 89.5% | 84.5% | zword | 1.1x | n=200; zword ignoring its entry-label jump: 89.5% |
| 4 quality | lines per instruction (median) | 0.91 | 0.68 | borer | 1.3x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 100.0% | 100.0% | tie | 1.0x |  |
| 4 quality | share with call arguments (functions with calls) | 83.6% | 98.9% | borer | 1.2x |  |
| 5 native replay | functions with output | 50 | 50 | tie | 1.0x | of 50 sampled; 35 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 43 | 37 | zword | 1.2x | of 50 sampled; 35 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 50 | 48 | zword | 1.0x | of 50 sampled; 35 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 18 | 33 | borer | 1.8x | of 50 sampled; 35 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 15 | 22 | borer | 1.5x | of 50 sampled; 35 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 14 | 18 | borer | 1.3x | of 50 sampled; 35 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 58.51 ms per call; Borer CLI 185.8 ms |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 116.06 ms per call; Borer CLI 192.8 ms |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 57.53 ms per call; Borer CLI 181.1 ms |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 76.65 ms per call; Borer CLI 258.9 ms |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 71.29 ms per call; Borer CLI 191.3 ms |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 71.54 ms per call; Borer CLI 191.2 ms |

## all binaries

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 5 native replay | functions passing replay, all eight binaries | 173 | 230 | borer | 1.3x | 400 functions sampled in all |
| 5 native replay | functions structured AND passing replay, all eight binaries | 115 | 134 | borer | 1.2x | 400 functions sampled in all |

## zword losses, largest gap first

| # | binary | metric | measure | zword | Borer | gap |
| ---: | --- | --- | --- | ---: | ---: | ---: |
| 1 | pe-x64-ntdll.dll | 6 agent task | callers in one call | no | yes | cannot vs can |
| 2 | macho-arm64-gofmt | 1 sweep | share of functions finished without a partial/failed/panic flag | 10.9% | 100.0% | 9.2x |
| 3 | elf-a64-gofmt | 1 sweep | share of functions finished without a partial/failed/panic flag | 11.3% | 100.0% | 8.9x |
| 4 | macho-arm64-BootabilityBrain | 5 native replay | functions whose text ran to the end on an input | 6 | 40 | 6.7x |
| 5 | macho-arm64-BootabilityBrain | 5 native replay | functions passing replay (every input agrees) | 5 | 33 | 6.6x |
| 6 | macho-arm64-BootabilityBrain | 5 native replay | functions structured AND passing replay | 2 | 10 | 5.0x |
| 7 | elf-x64-tar | 1 sweep | share of functions finished without a partial/failed/panic flag | 34.2% | 100.0% | 2.9x |
| 8 | elf-a64-gofmt | 5 native replay | functions structured AND passing replay | 10 | 22 | 2.2x |
| 9 | macho-arm64-gofmt | 5 native replay | functions whose text ran to the end on an input | 18 | 33 | 1.8x |
| 10 | macho-arm64-BootabilityBrain | 1 sweep | share of functions finished without a partial/failed/panic flag | 56.4% | 100.0% | 1.8x |
| 11 | elf-a64-gofmt | 5 native replay | functions passing replay (every input agrees) | 15 | 26 | 1.7x |
| 12 | elf-a64-gofmt | 5 native replay | functions whose text ran to the end on an input | 20 | 33 | 1.6x |
| 13 | macho-arm64-gofmt | 5 native replay | functions passing replay (every input agrees) | 15 | 22 | 1.5x |
| 14 | elf-x64-python3.12 | 1 sweep | share of functions finished without a partial/failed/panic flag | 68.8% | 100.0% | 1.5x |
| 15 | pe-x64-shell32.dll | 5 native replay | functions passing replay (every input agrees) | 27 | 37 | 1.4x |
| 16 | pe-x64-ntdll.dll | 3 warm read | live MCP server: wall per read | 1.20 ms | 0.87 ms | 1.4x |
| 17 | elf-x64-python3.12 | 5 native replay | functions passing replay (every input agrees) | 19 | 26 | 1.4x |
| 18 | macho-arm64-gofmt | 4 quality | lines per instruction (median) | 0.91 | 0.68 | 1.3x |
| 19 | elf-a64-gofmt | 4 quality | lines per instruction (median) | 0.94 | 0.70 | 1.3x |
| 20 | all binaries | 5 native replay | functions passing replay, all eight binaries | 173 | 230 | 1.3x |
| 21 | elf-a64-gofmt | 4 quality | share with call arguments (functions with calls) | 74.4% | 98.9% | 1.3x |
| 22 | pe-x64-ntdll.dll | 1 sweep | share of functions finished without a partial/failed/panic flag | 75.5% | 100.0% | 1.3x |
| 23 | macho-arm64-gofmt | 5 native replay | functions structured AND passing replay | 14 | 18 | 1.3x |
| 24 | pe-x64-shell32.dll | 1 sweep | share of functions finished without a partial/failed/panic flag | 81.7% | 100.0% | 1.2x |
| 25 | pe-x64-notepad.exe | 5 native replay | functions structured AND passing replay | 18 | 22 | 1.2x |
| 26 | pe-x64-ntdll.dll | 4 quality | lines per instruction (median) | 0.69 | 0.57 | 1.2x |
| 27 | elf-x64-tar | 4 quality | lines per instruction (median) | 0.70 | 0.58 | 1.2x |
| 28 | macho-arm64-gofmt | 4 quality | share with call arguments (functions with calls) | 83.6% | 98.9% | 1.2x |
| 29 | all binaries | 5 native replay | functions structured AND passing replay, all eight binaries | 115 | 134 | 1.2x |
| 30 | macho-arm64-BootabilityBrain | 4 quality | lines per instruction (median) | 0.56 | 0.48 | 1.2x |
| 31 | pe-x64-notepad.exe | 1 sweep | share of functions finished without a partial/failed/panic flag | 87.3% | 100.0% | 1.1x |
| 32 | pe-x64-shell32.dll | 5 native replay | functions whose text ran to the end on an input | 39 | 44 | 1.1x |
| 33 | pe-x64-notepad.exe | 5 native replay | functions structured (m4 definition) | 24 | 27 | 1.1x |
| 34 | elf-x64-python3.12 | 5 native replay | functions whose text ran to the end on an input | 26 | 29 | 1.1x |
| 35 | pe-x64-notepad.exe | 5 native replay | functions whose text ran to the end on an input | 39 | 42 | 1.1x |
| 36 | pe-x64-shell32.dll | 4 quality | share with named call targets (functions with calls) | 58.3% | 62.5% | 1.1x |
| 37 | pe-x64-ntdll.dll | 4 quality | share goto-free and fallback-free | 80.0% | 85.0% | 1.1x |
| 38 | pe-x64-ntdll.dll | 4 quality | share with named call targets (functions with calls) | 79.5% | 83.7% | 1.1x |
| 39 | pe-x64-shell32.dll | 1 sweep | functions discovered | 32839 | 34261 | 1.0x |
| 40 | pe-x64-ntdll.dll | 4 quality | share structured (control keyword, no goto, no raw fallback) | 72.0% | 75.0% | 1.0x |
| 41 | elf-x64-tar | 5 native replay | functions passing replay (every input agrees) | 29 | 30 | 1.0x |
| 42 | elf-x64-tar | 5 native replay | functions structured (m4 definition) | 30 | 31 | 1.0x |
| 43 | pe-x64-notepad.exe | 5 native replay | functions passing replay (every input agrees) | 33 | 34 | 1.0x |
| 44 | pe-x64-ntdll.dll | 5 native replay | functions structured (m4 definition) | 37 | 38 | 1.0x |
| 45 | elf-x64-python3.12 | 4 quality | lines per instruction (median) | 0.58 | 0.56 | 1.0x |
| 46 | pe-x64-notepad.exe | 4 quality | share goto-free and fallback-free | 93.0% | 95.0% | 1.0x |
| 47 | pe-x64-shell32.dll | 4 quality | share goto-free and fallback-free | 94.0% | 95.0% | 1.0x |
| 48 | pe-x64-notepad.exe | 1 sweep | functions discovered | 518 | 523 | 1.0x |
| 49 | elf-x64-tar | 4 quality | share with call arguments (functions with calls) | 87.6% | 88.5% | 1.0x |
| 50 | pe-x64-shell32.dll | 4 quality | share with call arguments (functions with calls) | 94.6% | 95.5% | 1.0x |
| 51 | pe-x64-notepad.exe | 4 quality | share structured (control keyword, no goto, no raw fallback) | 66.0% | 66.5% | 1.0x |
| 52 | macho-arm64-BootabilityBrain | 4 quality | share with named call targets (functions with calls) | 99.3% | 100.0% | 1.0x |
| 53 | elf-x64-tar | 4 quality | share goto-free and fallback-free | 71.5% | 72.0% | 1.0x |
| 54 | macho-arm64-gofmt | 1 sweep | functions discovered | 3232 | 3252 | 1.0x |
| 55 | macho-arm64-BootabilityBrain | 1 sweep | functions discovered | 13945 | 13952 | 1.0x |

## zword wins, largest gap first

| # | binary | metric | measure | zword | Borer | gap |
| ---: | --- | --- | --- | ---: | ---: | ---: |
| 1 | pe-x64-shell32.dll | 3 warm read | CLI, fresh process: wall | 4.3 ms | 1.82 s | 423.2x |
| 2 | elf-x64-python3.12 | 3 warm read | CLI, fresh process: wall | 3.8 ms | 1.16 s | 306.9x |
| 3 | macho-arm64-BootabilityBrain | 3 warm read | CLI, fresh process: wall | 3.8 ms | 689.0 ms | 182.6x |
| 4 | macho-arm64-gofmt | 3 warm read | CLI, fresh process: wall | 3.6 ms | 256.7 ms | 70.7x |
| 5 | elf-a64-gofmt | 3 warm read | CLI, fresh process: wall | 3.6 ms | 243.9 ms | 67.4x |
| 6 | elf-x64-python3.12 | 2 first answer | best complete route: wall | 17.8 ms | 1.19 s | 66.7x |
| 7 | pe-x64-ntdll.dll | 3 warm read | CLI, fresh process: wall | 6.9 ms | 388.3 ms | 55.9x |
| 8 | pe-x64-shell32.dll | 2 first answer | best complete route: wall | 35.7 ms | 1.82 s | 50.9x |
| 9 | macho-arm64-BootabilityBrain | 2 first answer | best complete route: wall | 14.0 ms | 694.0 ms | 49.4x |
| 10 | elf-x64-python3.12 | 2 first answer | CLI: CPU | 31.1 ms | 1.18 s | 38.0x |
| 11 | pe-x64-shell32.dll | 2 first answer | CLI: CPU | 58.4 ms | 1.81 s | 31.0x |
| 12 | elf-x64-python3.12 | 2 first answer | MCP stdio, fresh server: wall | 43.5 ms | 1.27 s | 29.1x |
| 13 | pe-x64-shell32.dll | 2 first answer | MCP stdio, fresh server: wall | 71.7 ms | 1.95 s | 27.1x |
| 14 | elf-x64-tar | 3 warm read | CLI, fresh process: wall | 3.7 ms | 97.9 ms | 26.5x |
| 15 | elf-x64-python3.12 | 2 first answer | CLI, fresh process: wall | 47.5 ms | 1.19 s | 25.0x |
| 16 | pe-x64-shell32.dll | 3 warm read | CLI: peak RSS | 8.6 MiB | 213.2 MiB | 24.9x |
| 17 | pe-x64-shell32.dll | 2 first answer | CLI, fresh process: wall | 74.1 ms | 1.82 s | 24.6x |
| 18 | macho-arm64-BootabilityBrain | 2 first answer | CLI: CPU | 35.0 ms | 686.5 ms | 19.6x |
| 19 | elf-a64-gofmt | 2 first answer | best complete route: wall | 13.5 ms | 244.0 ms | 18.1x |
| 20 | macho-arm64-gofmt | 2 first answer | best complete route: wall | 14.8 ms | 256.5 ms | 17.3x |
| 21 | macho-arm64-BootabilityBrain | 2 first answer | MCP stdio, fresh server: wall | 47.0 ms | 770.4 ms | 16.4x |
| 22 | elf-x64-python3.12 | 3 warm read | CLI: peak RSS | 8.6 MiB | 134.3 MiB | 15.6x |
| 23 | pe-x64-shell32.dll | 2 first answer | CLI: peak RSS | 13.7 MiB | 212.7 MiB | 15.5x |
| 24 | macho-arm64-BootabilityBrain | 2 first answer | CLI, fresh process: wall | 49.9 ms | 694.0 ms | 13.9x |
| 25 | pe-x64-ntdll.dll | 2 first answer | CLI: CPU | 29.1 ms | 402.7 ms | 13.8x |
| 26 | pe-x64-notepad.exe | 3 warm read | CLI, fresh process: wall | 3.6 ms | 47.5 ms | 13.3x |
| 27 | macho-arm64-BootabilityBrain | 3 warm read | CLI: peak RSS | 8.7 MiB | 108.3 MiB | 12.5x |
| 28 | pe-x64-ntdll.dll | 2 first answer | MCP stdio, fresh server: wall | 39.0 ms | 442.0 ms | 11.3x |
| 29 | elf-x64-python3.12 | 2 first answer | CLI: peak RSS | 11.9 MiB | 134.2 MiB | 11.2x |
| 30 | pe-x64-ntdll.dll | 2 first answer | best complete route: wall | 39.0 ms | 404.0 ms | 10.4x |
| 31 | elf-a64-gofmt | 2 first answer | CLI: CPU | 24.1 ms | 243.3 ms | 10.1x |
| 32 | pe-x64-shell32.dll | 3 warm read | live MCP server: peak RSS | 23.0 MiB | 222.6 MiB | 9.7x |
| 33 | elf-x64-tar | 2 first answer | best complete route: wall | 10.4 ms | 98.8 ms | 9.5x |
| 34 | pe-x64-ntdll.dll | 3 warm read | CLI: peak RSS | 8.5 MiB | 80.5 MiB | 9.5x |
| 35 | macho-arm64-gofmt | 2 first answer | CLI: CPU | 27.1 ms | 256.2 ms | 9.4x |
| 36 | pe-x64-ntdll.dll | 2 first answer | CLI, fresh process: wall | 42.9 ms | 404.0 ms | 9.4x |
| 37 | pe-x64-shell32.dll | 1 sweep | peak RSS | 42.0 MiB | 379.0 MiB | 9.0x |
| 38 | elf-x64-python3.12 | 1 sweep | peak RSS | 31.9 MiB | 278.4 MiB | 8.7x |
| 39 | pe-x64-notepad.exe | 1 sweep | CPU, process tree | 444.3 ms | 3.86 s | 8.7x |
| 40 | macho-arm64-gofmt | 3 warm read | CLI: peak RSS | 8.7 MiB | 70.9 MiB | 8.2x |
| 41 | elf-a64-gofmt | 2 first answer | MCP stdio, fresh server: wall | 36.3 ms | 292.4 ms | 8.1x |
| 42 | macho-arm64-gofmt | 2 first answer | MCP stdio, fresh server: wall | 38.7 ms | 304.8 ms | 7.9x |
| 43 | elf-a64-gofmt | 3 warm read | CLI: peak RSS | 8.3 MiB | 62.0 MiB | 7.4x |
| 44 | pe-x64-notepad.exe | 3 warm read | CLI: peak RSS | 8.2 MiB | 59.3 MiB | 7.2x |
| 45 | pe-x64-notepad.exe | 1 sweep | wall, whole sweep | 595.3 ms | 3.88 s | 6.5x |
| 46 | pe-x64-notepad.exe | 1 sweep | throughput (functions/s) | 870.2/s | 134.8/s | 6.5x |
| 47 | macho-arm64-BootabilityBrain | 2 first answer | CLI: peak RSS | 17.0 MiB | 108.5 MiB | 6.4x |
| 48 | elf-x64-tar | 3 warm read | CLI: peak RSS | 8.6 MiB | 54.6 MiB | 6.4x |
| 49 | pe-x64-shell32.dll | 1 sweep | CPU, process tree | 23.02 s | 146.12 s | 6.3x |
| 50 | macho-arm64-gofmt | 2 first answer | CLI, fresh process: wall | 40.8 ms | 256.5 ms | 6.3x |
| 51 | elf-a64-gofmt | 2 first answer | CLI, fresh process: wall | 40.0 ms | 244.0 ms | 6.1x |
| 52 | pe-x64-ntdll.dll | 2 first answer | CLI: peak RSS | 13.2 MiB | 80.0 MiB | 6.1x |
| 53 | elf-x64-python3.12 | 3 warm read | live MCP server: peak RSS | 23.3 MiB | 140.4 MiB | 6.0x |
| 54 | pe-x64-ntdll.dll | 1 sweep | throughput (functions/s) | 860.9/s | 146.6/s | 5.9x |
| 55 | macho-arm64-BootabilityBrain | 1 sweep | peak RSS | 37.7 MiB | 221.1 MiB | 5.9x |
| 56 | pe-x64-shell32.dll | 1 sweep | wall, whole sweep | 26.38 s | 146.61 s | 5.6x |
| 57 | elf-a64-gofmt | 1 sweep | CPU, process tree | 3.18 s | 17.58 s | 5.5x |
| 58 | macho-arm64-gofmt | 2 first answer | CLI: peak RSS | 12.8 MiB | 70.6 MiB | 5.5x |
| 59 | elf-x64-tar | 2 first answer | CLI: CPU | 18.1 ms | 98.5 ms | 5.4x |
| 60 | pe-x64-shell32.dll | 1 sweep | throughput (functions/s) | 1244.8/s | 233.7/s | 5.3x |
| 61 | elf-a64-gofmt | 1 sweep | throughput (functions/s) | 953.0/s | 180.5/s | 5.3x |
| 62 | elf-a64-gofmt | 1 sweep | wall, whole sweep | 3.34 s | 17.62 s | 5.3x |
| 63 | elf-a64-gofmt | 2 first answer | CLI: peak RSS | 11.9 MiB | 62.4 MiB | 5.2x |
| 64 | macho-arm64-BootabilityBrain | 3 warm read | live MCP server: peak RSS | 23.3 MiB | 118.7 MiB | 5.1x |
| 65 | pe-x64-notepad.exe | 2 first answer | best complete route: wall | 10.4 ms | 51.4 ms | 4.9x |
| 66 | macho-arm64-gofmt | 1 sweep | CPU, process tree | 3.17 s | 14.92 s | 4.7x |
| 67 | elf-x64-tar | 2 first answer | CLI: peak RSS | 11.7 MiB | 54.7 MiB | 4.7x |
| 68 | elf-x64-python3.12 | 1 sweep | CPU, process tree | 16.29 s | 75.69 s | 4.6x |
| 69 | macho-arm64-gofmt | 1 sweep | peak RSS | 22.4 MiB | 103.6 MiB | 4.6x |
| 70 | pe-x64-ntdll.dll | 1 sweep | CPU, process tree | 6.90 s | 31.88 s | 4.6x |
| 71 | elf-x64-python3.12 | 1 sweep | throughput (functions/s) | 722.9/s | 156.6/s | 4.6x |
| 72 | pe-x64-notepad.exe | 2 first answer | CLI: peak RSS | 12.7 MiB | 58.2 MiB | 4.6x |
| 73 | elf-x64-python3.12 | 1 sweep | wall, whole sweep | 16.91 s | 75.87 s | 4.5x |
| 74 | elf-a64-gofmt | 1 sweep | peak RSS | 22.0 MiB | 97.6 MiB | 4.4x |
| 75 | macho-arm64-gofmt | 1 sweep | wall, whole sweep | 3.44 s | 14.95 s | 4.4x |
| 76 | pe-x64-ntdll.dll | 1 sweep | wall, whole sweep | 7.36 s | 31.99 s | 4.3x |
| 77 | macho-arm64-gofmt | 1 sweep | throughput (functions/s) | 940.8/s | 217.6/s | 4.3x |
| 78 | pe-x64-ntdll.dll | 3 warm read | live MCP server: peak RSS | 21.5 MiB | 85.2 MiB | 4.0x |
| 79 | pe-x64-ntdll.dll | 1 sweep | peak RSS | 36.2 MiB | 142.1 MiB | 3.9x |
| 80 | elf-x64-tar | 1 sweep | throughput (functions/s) | 647.8/s | 176.2/s | 3.7x |
| 81 | elf-x64-tar | 1 sweep | peak RSS | 21.6 MiB | 78.7 MiB | 3.6x |
| 82 | elf-x64-tar | 2 first answer | MCP stdio, fresh server: wall | 30.7 ms | 111.5 ms | 3.6x |
| 83 | elf-x64-tar | 1 sweep | CPU, process tree | 1.34 s | 4.62 s | 3.5x |
| 84 | pe-x64-notepad.exe | 1 sweep | peak RSS | 34.1 MiB | 116.0 MiB | 3.4x |
| 85 | macho-arm64-BootabilityBrain | 1 sweep | CPU, process tree | 13.71 s | 46.18 s | 3.4x |
| 86 | pe-x64-notepad.exe | 3 warm read | live MCP server: peak RSS | 19.5 MiB | 64.4 MiB | 3.3x |
| 87 | macho-arm64-gofmt | 3 warm read | live MCP server: peak RSS | 23.3 MiB | 76.5 MiB | 3.3x |
| 88 | macho-arm64-BootabilityBrain | 1 sweep | wall, whole sweep | 14.72 s | 46.35 s | 3.1x |
| 89 | macho-arm64-BootabilityBrain | 1 sweep | throughput (functions/s) | 947.1/s | 301.0/s | 3.1x |
| 90 | elf-x64-tar | 2 first answer | CLI, fresh process: wall | 33.1 ms | 98.8 ms | 3.0x |
| 91 | elf-a64-gofmt | 3 warm read | live MCP server: peak RSS | 23.3 MiB | 69.0 MiB | 3.0x |
| 92 | elf-x64-tar | 1 sweep | wall, whole sweep | 1.60 s | 4.65 s | 2.9x |
| 93 | pe-x64-notepad.exe | 2 first answer | CLI: CPU | 18.6 ms | 50.7 ms | 2.7x |
| 94 | elf-x64-tar | 3 warm read | live MCP server: peak RSS | 23.3 MiB | 63.0 MiB | 2.7x |
| 95 | pe-x64-notepad.exe | 2 first answer | MCP stdio, fresh server: wall | 30.1 ms | 62.7 ms | 2.1x |
| 96 | elf-x64-python3.12 | 3 warm read | live MCP server: wall per read | 0.46 ms | 0.93 ms | 2.0x |
| 97 | elf-a64-gofmt | 3 warm read | live MCP server: wall per read | 0.43 ms | 0.82 ms | 1.9x |
| 98 | elf-x64-tar | 3 warm read | live MCP server: wall per read | 0.50 ms | 0.95 ms | 1.9x |
| 99 | pe-x64-shell32.dll | 3 warm read | live MCP server: wall per read | 0.42 ms | 0.79 ms | 1.9x |
| 100 | macho-arm64-BootabilityBrain | 3 warm read | live MCP server: wall per read | 0.45 ms | 0.74 ms | 1.7x |
| 101 | macho-arm64-BootabilityBrain | 5 native replay | functions structured (m4 definition) | 28 | 17 | 1.6x |
| 102 | pe-x64-notepad.exe | 2 first answer | CLI, fresh process: wall | 31.9 ms | 51.4 ms | 1.6x |
| 103 | elf-x64-python3.12 | 4 quality | share structured (control keyword, no goto, no raw fallback) | 57.5% | 36.0% | 1.6x |
| 104 | pe-x64-notepad.exe | 3 warm read | live MCP server: wall per read | 0.50 ms | 0.79 ms | 1.6x |
| 105 | elf-a64-gofmt | 1 sweep | retained disk (logical) | 8.1 MB | 12.9 MB | 1.6x |
| 106 | pe-x64-shell32.dll | 1 sweep | retained disk (logical) | 45.2 MB | 71.3 MB | 1.6x |
| 107 | pe-x64-notepad.exe | 1 sweep | retained disk (logical) | 1.1 MB | 1.6 MB | 1.5x |
| 108 | macho-arm64-BootabilityBrain | 4 quality | share structured (control keyword, no goto, no raw fallback) | 51.0% | 35.5% | 1.4x |
| 109 | pe-x64-ntdll.dll | 5 native replay | functions structured AND passing replay | 21 | 15 | 1.4x |
| 110 | pe-x64-ntdll.dll | 5 native replay | functions passing replay (every input agrees) | 30 | 22 | 1.4x |
| 111 | macho-arm64-gofmt | 1 sweep | retained disk (logical) | 9.6 MB | 13.1 MB | 1.4x |
| 112 | pe-x64-ntdll.dll | 1 sweep | functions discovered | 6335 | 4690 | 1.4x |
| 113 | macho-arm64-gofmt | 3 warm read | live MCP server: wall per read | 0.55 ms | 0.74 ms | 1.3x |
| 114 | elf-x64-python3.12 | 5 native replay | functions structured AND passing replay | 12 | 9 | 1.3x |
| 115 | elf-x64-python3.12 | 5 native replay | functions structured (m4 definition) | 25 | 19 | 1.3x |
| 116 | macho-arm64-BootabilityBrain | 1 sweep | retained disk (logical) | 26.5 MB | 34.7 MB | 1.3x |
| 117 | pe-x64-shell32.dll | 5 native replay | functions structured (m4 definition) | 32 | 25 | 1.3x |
| 118 | elf-x64-python3.12 | 4 quality | share goto-free and fallback-free | 77.0% | 60.5% | 1.3x |
| 119 | elf-x64-tar | 1 sweep | functions discovered | 1034 | 820 | 1.3x |
| 120 | pe-x64-ntdll.dll | 5 native replay | functions whose text compiles as C | 50 | 41 | 1.2x |
| 121 | macho-arm64-gofmt | 5 native replay | functions structured (m4 definition) | 43 | 37 | 1.2x |
| 122 | elf-a64-gofmt | 4 quality | share structured (control keyword, no goto, no raw fallback) | 86.0% | 74.5% | 1.2x |
| 123 | pe-x64-shell32.dll | 4 quality | share structured (control keyword, no goto, no raw fallback) | 67.5% | 58.5% | 1.2x |
| 124 | elf-x64-python3.12 | 1 sweep | retained disk (logical) | 32.7 MB | 37.5 MB | 1.1x |
| 125 | macho-arm64-BootabilityBrain | 5 native replay | functions whose text compiles as C | 50 | 44 | 1.1x |
| 126 | elf-a64-gofmt | 4 quality | share goto-free and fallback-free | 94.5% | 83.5% | 1.1x |
| 127 | elf-x64-tar | 1 sweep | retained disk (logical) | 2.2 MB | 2.5 MB | 1.1x |
| 128 | macho-arm64-BootabilityBrain | 4 quality | share goto-free and fallback-free | 87.5% | 78.5% | 1.1x |
| 129 | pe-x64-ntdll.dll | 5 native replay | functions whose text ran to the end on an input | 32 | 29 | 1.1x |
| 130 | elf-x64-tar | 4 quality | share with named call targets (functions with calls) | 89.9% | 82.4% | 1.1x |
| 131 | pe-x64-ntdll.dll | 1 sweep | retained disk (logical) | 13.7 MB | 15.0 MB | 1.1x |
| 132 | elf-x64-tar | 4 quality | share structured (control keyword, no goto, no raw fallback) | 55.0% | 51.0% | 1.1x |
| 133 | macho-arm64-gofmt | 4 quality | share structured (control keyword, no goto, no raw fallback) | 79.0% | 74.0% | 1.1x |
| 134 | elf-x64-tar | 5 native replay | functions whose text compiles as C | 49 | 46 | 1.1x |
| 135 | pe-x64-notepad.exe | 5 native replay | functions whose text compiles as C | 50 | 47 | 1.1x |
| 136 | elf-x64-python3.12 | 5 native replay | functions whose text compiles as C | 50 | 47 | 1.1x |
| 137 | macho-arm64-BootabilityBrain | 4 quality | share with call arguments (functions with calls) | 99.3% | 93.4% | 1.1x |
| 138 | pe-x64-notepad.exe | 4 quality | share with named call targets (functions with calls) | 73.0% | 68.8% | 1.1x |
| 139 | macho-arm64-gofmt | 4 quality | share goto-free and fallback-free | 89.5% | 84.5% | 1.1x |
| 140 | elf-a64-gofmt | 5 native replay | functions structured (m4 definition) | 39 | 37 | 1.1x |
| 141 | pe-x64-notepad.exe | 4 quality | lines per instruction (median) | 0.50 | 0.52 | 1.0x |
| 142 | macho-arm64-gofmt | 5 native replay | functions whose text compiles as C | 50 | 48 | 1.0x |
| 143 | elf-x64-python3.12 | 4 quality | share with named call targets (functions with calls) | 85.0% | 82.3% | 1.0x |
| 144 | pe-x64-shell32.dll | 4 quality | lines per instruction (median) | 0.48 | 0.50 | 1.0x |
| 145 | elf-x64-python3.12 | 1 sweep | functions discovered | 12221 | 11882 | 1.0x |
| 146 | elf-a64-gofmt | 5 native replay | functions whose text compiles as C | 49 | 48 | 1.0x |
| 147 | pe-x64-shell32.dll | 5 native replay | functions whose text compiles as C | 50 | 49 | 1.0x |
| 148 | elf-x64-python3.12 | 4 quality | share with call arguments (functions with calls) | 97.6% | 96.0% | 1.0x |
| 149 | pe-x64-ntdll.dll | 4 quality | share with call arguments (functions with calls) | 96.6% | 95.3% | 1.0x |
| 150 | pe-x64-notepad.exe | 4 quality | share with call arguments (functions with calls) | 96.6% | 95.5% | 1.0x |
| 151 | elf-a64-gofmt | 1 sweep | functions discovered | 3181 | 3179 | 1.0x |

## Not measured or not comparable

- metric 5 fixture replay: partial; missing []
- metric 5 native replay: the original code is the oracle on generated inputs; callees are replaced by recorders in both runs, so a callee's own behaviour is not checked, and inputs on which the original faults are skipped

## Notes

- pe-x64-notepad.exe: native replay, zword failures: stopped 6, mismatch_calls 6, not_replayable 5
- pe-x64-notepad.exe: native replay, borer failures: mismatch_args 6, not_replayable 5, compile_error 3, mismatch_memory 1, mismatch_return 1
- pe-x64-ntdll.dll: zword's one-call preview answered in 15.5 ms but returned 128 of 177 pseudocode lines (128-line cap), so it does not count as the full answer
- pe-x64-ntdll.dll: native replay, zword failures: not_replayable 14, stopped 4, mismatch_return 1, mismatch_calls 1
- pe-x64-ntdll.dll: native replay, borer failures: not_replayable 10, compile_error 9, mismatch_args 5, crash 2, mismatch_return 2
- pe-x64-shell32.dll: native replay, zword failures: mismatch_calls 12, not_replayable 6, stopped 5
- pe-x64-shell32.dll: native replay, borer failures: not_replayable 5, mismatch_args 4, mismatch_calls 2, mismatch_memory 1, compile_error 1
- elf-x64-tar: native replay, zword failures: not_replayable 10, stopped 7, mismatch_return 2, compile_error 1, mismatch_outcome 1
- elf-x64-tar: native replay, borer failures: not_replayable 11, compile_error 4, stopped 3, mismatch_memory 1, mismatch_args 1
- elf-x64-python3.12: Borer index logged 2 decompiler panic(s): crates/borer-engine/src/analysis/decompile/masks.rs:1005:50:
- elf-x64-python3.12: native replay, zword failures: not_replayable 19, mismatch_calls 5, crash 4, stopped 2, mismatch_return 1
- elf-x64-python3.12: native replay, borer failures: not_replayable 18, compile_error 3, mismatch_calls 2, stopped 1
- elf-a64-gofmt: native replay, zword failures: stopped 22, not_replayable 10, mismatch_calls 1, mismatch_return 1, compile_error 1
- elf-a64-gofmt: native replay, borer failures: not_replayable 9, crash 5, mismatch_args 4, stopped 2, compile_error 2, mismatch_return 1, mismatch_calls 1
- macho-arm64-BootabilityBrain: native replay, zword failures: stopped 42, not_replayable 3
- macho-arm64-BootabilityBrain: native replay, borer failures: mismatch_args 6, compile_error 6, not_replayable 3, stopped 1, mismatch_calls 1
- macho-arm64-gofmt: native replay, zword failures: stopped 17, not_replayable 15, mismatch_calls 2, mismatch_return 1
- macho-arm64-gofmt: native replay, borer failures: not_replayable 14, mismatch_args 6, mismatch_calls 3, compile_error 2, mismatch_outcome 1, stopped 1, mismatch_memory 1
