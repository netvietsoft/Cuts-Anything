# zword versus Borer gate summary

zword `d1ad72145154d12c` (3a7c67b8), zword-mcp `bd9a72bd1f5230dc`, Borer `borer 0.3.0-dev` `7c160f4d5dc06785`.
Host: AMD Ryzen 9 9950X3D 16-Core Processor, Linux 6.18.58.1-microsoft-standard-WSL2 #1 SMP PREEMPT_DYNAMIC Tue Oct 27 00:24:11 UTC 2026 x86_64, work dir on ext2/ext3, pinned CPU 16.
Tally of comparable rows: zword wins 201, Borer wins 6, tie or not comparable 68; 8 informational row(s) published but not counted (informational, not counted as a win or loss (owner decision 2026-11-25: Borer has no partial state, so its value is 100% by construction)).
Gate self-check: 0 FAILED (newest committed batch in the repository: borer-compare-batch11).


## Gate self-check

A FAILED row is a step where a tool produced no evidence, a fixture it passed in the previous committed batch that it passes none of now, or an agent-task answer judged correct before and wrong or missing now. The rules are the same for both tools.

No check failed.

## pe-x64-notepad.exe

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 527.2 ms | 2.83 s | zword | 5.4x |  |
| 1 sweep | CPU, process tree | 482.8 ms | 2.74 s | zword | 5.7x |  |
| 1 sweep | peak RSS | 38.1 MiB | 115.4 MiB | zword | 3.0x |  |
| 1 sweep | retained disk (logical) | 1.3 MB | 1.6 MB | zword | 1.2x | zword store includes its 0.4 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 523 | 523 | tie | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 992.1/s | 184.8/s | zword | 5.4x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 96.4% | 100.0% | informational (borer ahead) | 1.0x | informational, not counted as a win or loss (owner decision 2026-11-25: Borer has no partial state, so its value is 100% by construction); zword status=complete share of candidates; Borer indexed functions minus panics |
| 5 native replay | share of the replay sample finished without a partial/failed/panic flag AND passing replay | 87.0% | 65.0% | zword | 1.3x | of 100 native replay functions sampled (seed 20261119): zword 87, Borer 65; complete = zword sweep status=complete, Borer produced text (no partial state, so this is its passing share); seed 20261120: zword 86/100, Borer 57/100 |
| 2 first answer | CLI, fresh process: wall | 46.2 ms | 56.7 ms | zword | 1.2x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 27.7 ms | 54.5 ms | zword | 2.0x |  |
| 2 first answer | CLI: peak RSS | 18.8 MiB | 59.1 MiB | zword | 3.1x |  |
| 2 first answer | MCP stdio, fresh server: wall | 37.6 ms | 66.4 ms | zword | 1.8x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 13.6 ms | 56.7 ms | zword | 4.2x |  |
| 3 warm read | CLI, fresh process: wall | 5.2 ms | 54.7 ms | zword | 10.5x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 10.7 MiB | 59.5 MiB | zword | 5.5x |  |
| 3 warm read | live MCP server: wall per read | 0.21 ms | 0.57 ms | zword | 2.7x |  |
| 3 warm read | live MCP server: peak RSS | 21.9 MiB | 70.1 MiB | zword | 3.2x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 62.5% | 59.5% | zword | 1.1x | n=200; zword ignoring its entry-label jump: 62.5% |
| 4 quality | share goto-free and fallback-free | 97.5% | 94.5% | zword | 1.0x | n=200; zword ignoring its entry-label jump: 97.5% |
| 4 quality | lines per instruction (median) | 0.52 | 0.53 | zword | 1.0x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 76.3% | 62.5% | zword | 1.2x |  |
| 4 quality | share with call arguments (functions with calls) | 94.9% | 93.2% | zword | 1.0x |  |
| 5 native replay | functions with output | 100 | 100 | tie | 1.0x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 63 | 60 | zword | 1.1x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 100 | 95 | zword | 1.1x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 88 | 84 | zword | 1.0x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 88 | 65 | zword | 1.4x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 56 | 42 | zword | 1.3x | of 100 sampled; 88 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 20.80 ms per call; Borer CLI 44.9 ms |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 38.27 ms per call; Borer CLI 44.6 ms [gate reference: zword 1/1 ok, Borer 1/1 ok] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 24.82 ms per call; Borer CLI 47.8 ms |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 54.43 ms per call; Borer CLI 56.9 ms |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 22.45 ms per call; Borer CLI 45.5 ms [gate reference: zword 1/1 ok, Borer 1/1 ok] |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 29.85 ms per call; Borer CLI 43.8 ms [gate reference: zword 1/1 ok, Borer 1/1 ok] |

## pe-x64-ntdll.dll

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 6.84 s | 24.78 s | zword | 3.6x |  |
| 1 sweep | CPU, process tree | 6.56 s | 23.92 s | zword | 3.6x |  |
| 1 sweep | peak RSS | 35.5 MiB | 139.6 MiB | zword | 3.9x |  |
| 1 sweep | retained disk (logical) | 14.0 MB | 15.0 MB | zword | 1.1x | zword store includes its 2.6 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 6352 | 4690 | zword | 1.4x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 929.0/s | 189.3/s | zword | 4.9x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 92.6% | 100.0% | informational (borer ahead) | 1.1x | informational, not counted as a win or loss (owner decision 2026-11-25: Borer has no partial state, so its value is 100% by construction); zword status=complete share of candidates; Borer indexed functions minus panics |
| 5 native replay | share of the replay sample finished without a partial/failed/panic flag AND passing replay | 67.0% | 55.0% | zword | 1.2x | of 100 native replay functions sampled (seed 20261119): zword 67, Borer 55; complete = zword sweep status=complete, Borer produced text (no partial state, so this is its passing share); seed 20261120: zword 53/100, Borer 44/100 |
| 2 first answer | CLI, fresh process: wall | 62.9 ms | 406.7 ms | zword | 6.5x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 44.5 ms | 392.5 ms | zword | 8.8x |  |
| 2 first answer | CLI: peak RSS | 17.4 MiB | 77.2 MiB | zword | 4.4x |  |
| 2 first answer | MCP stdio, fresh server: wall | 57.2 ms | 458.5 ms | zword | 8.0x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 32.3 ms | 406.7 ms | zword | 12.6x |  |
| 3 warm read | CLI, fresh process: wall | 5.3 ms | 418.6 ms | zword | 78.5x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 10.7 MiB | 73.7 MiB | zword | 6.9x |  |
| 3 warm read | live MCP server: wall per read | 0.15 ms | 0.63 ms | zword | 4.2x |  |
| 3 warm read | live MCP server: peak RSS | 22.3 MiB | 79.7 MiB | zword | 3.6x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 76.5% | 71.0% | zword | 1.1x | n=200; zword ignoring its entry-label jump: 76.5% |
| 4 quality | share goto-free and fallback-free | 92.0% | 87.0% | zword | 1.1x | n=200; zword ignoring its entry-label jump: 92.0% |
| 4 quality | lines per instruction (median) | 0.58 | 0.57 | borer | 1.0x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 76.6% | 75.2% | zword | 1.0x |  |
| 4 quality | share with call arguments (functions with calls) | 98.6% | 97.9% | zword | 1.0x |  |
| 5 native replay | functions with output | 100 | 100 | tie | 1.0x | of 100 sampled; 74 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 73 | 69 | zword | 1.1x | of 100 sampled; 74 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 100 | 88 | zword | 1.1x | of 100 sampled; 74 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 72 | 65 | zword | 1.1x | of 100 sampled; 74 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 72 | 55 | zword | 1.3x | of 100 sampled; 74 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 53 | 36 | zword | 1.5x | of 100 sampled; 74 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 69.56 ms per call; Borer CLI 381.2 ms |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 122.68 ms per call; Borer CLI 407.5 ms [gate reference: zword 5/5 ok, Borer 5/5 ok] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 77.96 ms per call; Borer CLI 392.4 ms |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 99.20 ms per call; Borer CLI 417.2 ms |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 90.58 ms per call; Borer CLI 405.1 ms [gate reference: zword 1/1 ok, Borer 1/1 ok] |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 97.73 ms per call; Borer CLI 402.6 ms [gate reference: zword 1/1 ok, Borer 1/1 ok] |

## pe-x64-shell32.dll

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 20.95 s | 142.67 s | zword | 6.8x |  |
| 1 sweep | CPU, process tree | 20.09 s | 137.57 s | zword | 6.8x |  |
| 1 sweep | peak RSS | 56.1 MiB | 386.8 MiB | zword | 6.9x |  |
| 1 sweep | retained disk (logical) | 52.1 MB | 71.3 MB | zword | 1.4x | zword store includes its 8.1 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 34280 | 34261 | zword | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 1636.6/s | 240.1/s | zword | 6.8x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 98.0% | 100.0% | informational (borer ahead) | 1.0x | informational, not counted as a win or loss (owner decision 2026-11-25: Borer has no partial state, so its value is 100% by construction); zword status=complete share of candidates; Borer indexed functions minus panics |
| 5 native replay | share of the replay sample finished without a partial/failed/panic flag AND passing replay | 84.0% | 65.0% | zword | 1.3x | of 100 native replay functions sampled (seed 20261119): zword 84, Borer 65; complete = zword sweep status=complete, Borer produced text (no partial state, so this is its passing share); seed 20261120: zword 81/100, Borer 65/100 |
| 2 first answer | CLI, fresh process: wall | 141.9 ms | 1.95 s | zword | 13.8x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 117.7 ms | 1.88 s | zword | 16.0x |  |
| 2 first answer | CLI: peak RSS | 25.5 MiB | 214.6 MiB | zword | 8.4x |  |
| 2 first answer | MCP stdio, fresh server: wall | 134.6 ms | 2.08 s | zword | 15.5x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 108.5 ms | 1.95 s | zword | 18.0x |  |
| 3 warm read | CLI, fresh process: wall | 5.4 ms | 1.95 s | zword | 361.6x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 10.7 MiB | 214.5 MiB | zword | 20.0x |  |
| 3 warm read | live MCP server: wall per read | 0.15 ms | 0.51 ms | zword | 3.3x |  |
| 3 warm read | live MCP server: peak RSS | 23.8 MiB | 221.0 MiB | zword | 9.3x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 60.5% | 56.5% | zword | 1.1x | n=200; zword ignoring its entry-label jump: 60.5% |
| 4 quality | share goto-free and fallback-free | 100.0% | 96.5% | zword | 1.0x | n=200; zword ignoring its entry-label jump: 100.0% |
| 4 quality | lines per instruction (median) | 0.50 | 0.50 | tie | 1.0x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 62.8% | 50.0% | zword | 1.3x |  |
| 4 quality | share with call arguments (functions with calls) | 98.9% | 97.3% | zword | 1.0x |  |
| 5 native replay | functions with output | 100 | 100 | tie | 1.0x | of 100 sampled; 95 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 62 | 58 | zword | 1.1x | of 100 sampled; 95 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 100 | 95 | zword | 1.1x | of 100 sampled; 95 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 95 | 90 | zword | 1.1x | of 100 sampled; 95 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 85 | 65 | zword | 1.3x | of 100 sampled; 95 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 50 | 34 | zword | 1.5x | of 100 sampled; 95 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 249.17 ms per call; Borer CLI 1.88 s |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 399.21 ms per call; Borer CLI 1.87 s [gate reference: zword 2/2 ok, Borer 2/2 ok] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 254.85 ms per call; Borer CLI 1.89 s |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 115.54 ms per call; Borer CLI 1.89 s |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 318.80 ms per call; Borer CLI 1.91 s [gate reference: zword 1/1 ok, Borer 1/1 ok] |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 357.91 ms per call; Borer CLI 1.98 s [gate reference: zword 1/1 ok, Borer 1/1 ok] |

## elf-x64-tar

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 1.22 s | 4.71 s | zword | 3.9x |  |
| 1 sweep | CPU, process tree | 1.14 s | 4.56 s | zword | 4.0x |  |
| 1 sweep | peak RSS | 25.6 MiB | 78.9 MiB | zword | 3.1x |  |
| 1 sweep | retained disk (logical) | 1.9 MB | 2.5 MB | zword | 1.3x | zword store includes its 0.4 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 1034 | 820 | zword | 1.3x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 848.3/s | 174.2/s | zword | 4.9x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 97.2% | 100.0% | informational (borer ahead) | 1.0x | informational, not counted as a win or loss (owner decision 2026-11-25: Borer has no partial state, so its value is 100% by construction); zword status=complete share of candidates; Borer indexed functions minus panics |
| 5 native replay | share of the replay sample finished without a partial/failed/panic flag AND passing replay | 78.0% | 56.0% | zword | 1.4x | of 100 native replay functions sampled (seed 20261119): zword 78, Borer 56; complete = zword sweep status=complete, Borer produced text (no partial state, so this is its passing share); seed 20261120: zword 81/100, Borer 63/100 |
| 2 first answer | CLI, fresh process: wall | 50.5 ms | 104.0 ms | zword | 2.1x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 32.9 ms | 100.1 ms | zword | 3.0x |  |
| 2 first answer | CLI: peak RSS | 18.1 MiB | 49.7 MiB | zword | 2.7x |  |
| 2 first answer | MCP stdio, fresh server: wall | 43.5 ms | 115.5 ms | zword | 2.7x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 13.7 ms | 104.0 ms | zword | 7.6x |  |
| 3 warm read | CLI, fresh process: wall | 5.1 ms | 102.7 ms | zword | 20.3x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 10.8 MiB | 50.3 MiB | zword | 4.7x |  |
| 3 warm read | live MCP server: wall per read | 0.17 ms | 0.55 ms | zword | 3.3x |  |
| 3 warm read | live MCP server: peak RSS | 23.8 MiB | 58.9 MiB | zword | 2.5x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 67.5% | 53.0% | zword | 1.3x | n=200; zword ignoring its entry-label jump: 67.5% |
| 4 quality | share goto-free and fallback-free | 84.0% | 70.0% | zword | 1.2x | n=200; zword ignoring its entry-label jump: 84.0% |
| 4 quality | lines per instruction (median) | 0.58 | 0.56 | borer | 1.0x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 84.4% | 83.8% | zword | 1.0x |  |
| 4 quality | share with call arguments (functions with calls) | 91.6% | 90.5% | zword | 1.0x |  |
| 5 native replay | functions with output | 100 | 100 | tie | 1.0x | of 100 sampled; 84 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 76 | 53 | zword | 1.4x | of 100 sampled; 84 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 100 | 89 | zword | 1.1x | of 100 sampled; 84 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 81 | 72 | zword | 1.1x | of 100 sampled; 84 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 81 | 56 | zword | 1.4x | of 100 sampled; 84 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 62 | 30 | zword | 2.1x | of 100 sampled; 84 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 27.24 ms per call; Borer CLI 91.9 ms |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 40.52 ms per call; Borer CLI 91.2 ms [gate reference: zword 2/2 ok, Borer 2/2 ok] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 29.97 ms per call; Borer CLI 92.2 ms |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 35.55 ms per call; Borer CLI 102.2 ms |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 29.96 ms per call; Borer CLI 93.2 ms [gate reference: zword 3/3 ok, Borer 3/3 ok] |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 36.30 ms per call; Borer CLI 94.2 ms [gate reference: zword 3/3 ok, Borer 3/3 ok] |

## elf-x64-python3.12

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 13.77 s | 75.68 s | zword | 5.5x |  |
| 1 sweep | CPU, process tree | 13.26 s | 72.88 s | zword | 5.5x |  |
| 1 sweep | peak RSS | 33.5 MiB | 276.9 MiB | zword | 8.3x |  |
| 1 sweep | retained disk (logical) | 28.8 MB | 37.5 MB | zword | 1.3x | zword store includes its 8.0 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 12221 | 11882 | zword | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 887.8/s | 157.0/s | zword | 5.7x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 93.7% | 100.0% | informational (borer ahead) | 1.1x | informational, not counted as a win or loss (owner decision 2026-11-25: Borer has no partial state, so its value is 100% by construction); zword status=complete share of candidates; Borer indexed functions minus panics |
| 5 native replay | share of the replay sample finished without a partial/failed/panic flag AND passing replay | 54.0% | 51.0% | zword | 1.1x | of 100 native replay functions sampled (seed 20261119): zword 54, Borer 51; complete = zword sweep status=complete, Borer produced text (no partial state, so this is its passing share); seed 20261120: zword 56/100, Borer 46/100 |
| 2 first answer | CLI, fresh process: wall | 63.6 ms | 1.24 s | zword | 19.5x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 44.6 ms | 1.20 s | zword | 26.9x |  |
| 2 first answer | CLI: peak RSS | 21.5 MiB | 132.2 MiB | zword | 6.2x |  |
| 2 first answer | MCP stdio, fresh server: wall | 60.4 ms | 1.37 s | zword | 22.6x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 23.1 ms | 1.24 s | zword | 53.6x |  |
| 3 warm read | CLI, fresh process: wall | 5.4 ms | 1.25 s | zword | 233.6x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 10.7 MiB | 132.4 MiB | zword | 12.3x |  |
| 3 warm read | live MCP server: wall per read | 0.15 ms | 0.55 ms | zword | 3.7x |  |
| 3 warm read | live MCP server: peak RSS | 23.8 MiB | 137.9 MiB | zword | 5.8x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 67.0% | 37.5% | zword | 1.8x | n=200; zword ignoring its entry-label jump: 67.0% |
| 4 quality | share goto-free and fallback-free | 93.5% | 63.0% | zword | 1.5x | n=200; zword ignoring its entry-label jump: 93.5% |
| 4 quality | lines per instruction (median) | 0.50 | 0.54 | zword | 1.1x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 89.1% | 88.4% | zword | 1.0x |  |
| 4 quality | share with call arguments (functions with calls) | 99.4% | 97.1% | zword | 1.0x |  |
| 5 native replay | functions with output | 100 | 100 | tie | 1.0x | of 100 sampled; 56 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 67 | 37 | zword | 1.8x | of 100 sampled; 56 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 100 | 98 | zword | 1.0x | of 100 sampled; 56 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 56 | 53 | zword | 1.1x | of 100 sampled; 56 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 55 | 51 | zword | 1.1x | of 100 sampled; 56 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 42 | 18 | zword | 2.3x | of 100 sampled; 56 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 109.18 ms per call; Borer CLI 1.20 s |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 222.32 ms per call; Borer CLI 1.23 s [gate reference: zword 2/2 ok, Borer 2/2 ok] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 109.84 ms per call; Borer CLI 1.23 s |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 151.71 ms per call; Borer CLI 1.26 s |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 160.92 ms per call; Borer CLI 1.29 s [gate reference: zword 1/1 ok, Borer 1/1 ok] |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 170.99 ms per call; Borer CLI 1.28 s [gate reference: zword 0/0 ok, Borer 0/0 ok] |

## elf-a64-gofmt

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 3.69 s | 15.83 s | zword | 4.3x |  |
| 1 sweep | CPU, process tree | 3.52 s | 15.26 s | zword | 4.3x |  |
| 1 sweep | peak RSS | 25.8 MiB | 96.3 MiB | zword | 3.7x |  |
| 1 sweep | retained disk (logical) | 8.8 MB | 12.9 MB | zword | 1.5x | zword store includes its 2.8 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 3181 | 3179 | zword | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 862.7/s | 200.9/s | zword | 4.3x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 94.0% | 100.0% | informational (borer ahead) | 1.1x | informational, not counted as a win or loss (owner decision 2026-11-25: Borer has no partial state, so its value is 100% by construction); zword status=complete share of candidates; Borer indexed functions minus panics |
| 5 native replay | share of the replay sample finished without a partial/failed/panic flag AND passing replay | 71.0% | 55.0% | zword | 1.3x | of 100 native replay functions sampled (seed 20261119): zword 71, Borer 55; complete = zword sweep status=complete, Borer produced text (no partial state, so this is its passing share); seed 20261120: zword 74/100, Borer 55/100 |
| 2 first answer | CLI, fresh process: wall | 45.2 ms | 261.8 ms | zword | 5.8x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 27.3 ms | 252.7 ms | zword | 9.3x |  |
| 2 first answer | CLI: peak RSS | 16.4 MiB | 62.3 MiB | zword | 3.8x |  |
| 2 first answer | MCP stdio, fresh server: wall | 37.3 ms | 308.1 ms | zword | 8.3x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 14.5 ms | 261.8 ms | zword | 18.1x |  |
| 3 warm read | CLI, fresh process: wall | 5.2 ms | 258.3 ms | zword | 49.6x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 10.7 MiB | 62.3 MiB | zword | 5.8x |  |
| 3 warm read | live MCP server: wall per read | 0.16 ms | 0.61 ms | zword | 3.8x |  |
| 3 warm read | live MCP server: peak RSS | 23.8 MiB | 77.2 MiB | zword | 3.2x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 87.0% | 76.0% | zword | 1.1x | n=200; zword ignoring its entry-label jump: 87.0% |
| 4 quality | share goto-free and fallback-free | 96.5% | 85.0% | zword | 1.1x | n=200; zword ignoring its entry-label jump: 96.5% |
| 4 quality | lines per instruction (median) | 0.65 | 0.68 | zword | 1.1x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 99.4% | 99.5% | borer | 1.0x |  |
| 4 quality | share with call arguments (functions with calls) | 98.9% | 97.3% | zword | 1.0x |  |
| 5 native replay | functions with output | 100 | 100 | tie | 1.0x | of 100 sampled; 84 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 86 | 75 | zword | 1.1x | of 100 sampled; 84 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 100 | 96 | zword | 1.0x | of 100 sampled; 84 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 77 | 73 | zword | 1.1x | of 100 sampled; 84 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 73 | 55 | zword | 1.3x | of 100 sampled; 84 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 61 | 41 | zword | 1.5x | of 100 sampled; 84 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 52.92 ms per call; Borer CLI 192.2 ms |
| 6 agent task | find_by_string in one call | no | n/a | n/a |  | baseline route: string references need strings-build, a prepared and run sweep, and xref-build --include-data before strings-xrefs answers [Borer not exercised: no plain string found in the sample] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 54.09 ms per call; Borer CLI 193.5 ms |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 80.46 ms per call; Borer CLI 275.9 ms |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 66.70 ms per call; Borer CLI 193.9 ms [gate reference: zword 3/3 ok, Borer 3/3 ok] |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 75.40 ms per call; Borer CLI 186.3 ms [gate reference: zword 2/2 ok, Borer 2/2 ok] |

## macho-arm64-BootabilityBrain

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 10.02 s | 47.20 s | zword | 4.7x |  |
| 1 sweep | CPU, process tree | 9.58 s | 45.56 s | zword | 4.8x |  |
| 1 sweep | peak RSS | 44.8 MiB | 222.5 MiB | zword | 5.0x |  |
| 1 sweep | retained disk (logical) | 20.7 MB | 34.7 MB | zword | 1.7x | zword store includes its 6.0 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 13905 | 13952 | borer | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 1387.6/s | 295.6/s | zword | 4.7x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 96.8% | 100.0% | informational (borer ahead) | 1.0x | informational, not counted as a win or loss (owner decision 2026-11-25: Borer has no partial state, so its value is 100% by construction); zword status=complete share of candidates; Borer indexed functions minus panics |
| 5 native replay | share of the replay sample finished without a partial/failed/panic flag AND passing replay | 74.0% | 52.0% | zword | 1.4x | of 100 native replay functions sampled (seed 20261119): zword 74, Borer 52; complete = zword sweep status=complete, Borer produced text (no partial state, so this is its passing share); seed 20261120: zword 73/100, Borer 59/100 |
| 2 first answer | CLI, fresh process: wall | 70.4 ms | 739.6 ms | zword | 10.5x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 51.5 ms | 714.6 ms | zword | 13.9x |  |
| 2 first answer | CLI: peak RSS | 24.2 MiB | 106.1 MiB | zword | 4.4x |  |
| 2 first answer | MCP stdio, fresh server: wall | 63.7 ms | 808.8 ms | zword | 12.7x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 22.4 ms | 739.6 ms | zword | 32.9x |  |
| 3 warm read | CLI, fresh process: wall | 5.1 ms | 721.5 ms | zword | 140.4x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 10.7 MiB | 105.6 MiB | zword | 9.8x |  |
| 3 warm read | live MCP server: wall per read | 0.22 ms | 0.58 ms | zword | 2.6x |  |
| 3 warm read | live MCP server: peak RSS | 29.8 MiB | 109.9 MiB | zword | 3.7x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 44.0% | 35.0% | zword | 1.3x | n=200; zword ignoring its entry-label jump: 44.0% |
| 4 quality | share goto-free and fallback-free | 98.5% | 78.0% | zword | 1.3x | n=200; zword ignoring its entry-label jump: 98.5% |
| 4 quality | lines per instruction (median) | 0.33 | 0.52 | zword | 1.6x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 96.5% | 100.0% | borer | 1.0x |  |
| 4 quality | share with call arguments (functions with calls) | 98.2% | 91.0% | zword | 1.1x |  |
| 5 native replay | functions with output | 100 | 100 | tie | 1.0x | of 100 sampled; 92 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 46 | 34 | zword | 1.4x | of 100 sampled; 92 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 100 | 82 | zword | 1.2x | of 100 sampled; 92 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 88 | 71 | zword | 1.2x | of 100 sampled; 92 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 75 | 52 | zword | 1.4x | of 100 sampled; 92 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 30 | 17 | zword | 1.8x | of 100 sampled; 92 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 138.45 ms per call; Borer CLI 563.6 ms |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 198.84 ms per call; Borer CLI 582.5 ms [gate reference: zword 1/1 ok, Borer 1/1 ok] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 118.63 ms per call; Borer CLI 569.2 ms |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 54.42 ms per call; Borer CLI 742.8 ms |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 147.95 ms per call; Borer CLI 597.9 ms [gate reference: zword 2/2 ok, Borer 2/2 ok] |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 172.59 ms per call; Borer CLI 600.3 ms [gate reference: zword 2/2 ok, Borer 2/2 ok] |

## macho-arm64-gofmt

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 1 sweep | wall, whole sweep | 3.60 s | 15.70 s | zword | 4.4x |  |
| 1 sweep | CPU, process tree | 3.43 s | 15.14 s | zword | 4.4x |  |
| 1 sweep | peak RSS | 27.3 MiB | 108.5 MiB | zword | 4.0x |  |
| 1 sweep | retained disk (logical) | 10.1 MB | 13.1 MB | zword | 1.3x | zword store includes its 4.2 MB input snapshot; Borer keeps one index file |
| 1 sweep | functions discovered | 3254 | 3252 | zword | 1.0x | zword candidates vs Borer indexed functions (different discovery rules) |
| 1 sweep | throughput (functions/s) | 904.1/s | 207.1/s | zword | 4.4x |  |
| 1 sweep | share of functions finished without a partial/failed/panic flag | 95.2% | 100.0% | informational (borer ahead) | 1.1x | informational, not counted as a win or loss (owner decision 2026-11-25: Borer has no partial state, so its value is 100% by construction); zword status=complete share of candidates; Borer indexed functions minus panics |
| 5 native replay | share of the replay sample finished without a partial/failed/panic flag AND passing replay | 74.0% | 66.0% | zword | 1.1x | of 100 native replay functions sampled (seed 20261119): zword 74, Borer 66; complete = zword sweep status=complete, Borer produced text (no partial state, so this is its passing share); seed 20261120: zword 79/100, Borer 64/100 |
| 2 first answer | CLI, fresh process: wall | 64.0 ms | 269.0 ms | zword | 4.2x | zword needs 3 processes; Borer 1 |
| 2 first answer | CLI: CPU | 43.6 ms | 259.7 ms | zword | 6.0x |  |
| 2 first answer | CLI: peak RSS | 17.6 MiB | 67.2 MiB | zword | 3.8x |  |
| 2 first answer | MCP stdio, fresh server: wall | 55.7 ms | 333.1 ms | zword | 6.0x | zword: import+analyze+decompile+read pages; Borer: load_binary+decompile |
| 2 first answer | best complete route: wall | 22.6 ms | 269.0 ms | zword | 11.9x |  |
| 3 warm read | CLI, fresh process: wall | 5.2 ms | 273.0 ms | zword | 52.4x | zword pages by pin (1 processes); Borer re-runs decompile |
| 3 warm read | CLI: peak RSS | 10.7 MiB | 66.9 MiB | zword | 6.2x |  |
| 3 warm read | live MCP server: wall per read | 0.24 ms | 0.59 ms | zword | 2.5x |  |
| 3 warm read | live MCP server: peak RSS | 24.8 MiB | 70.8 MiB | zword | 2.8x |  |
| 4 quality | share with any output | 100.0% | 100.0% | tie | 1.0x | n=200 |
| 4 quality | share structured (control keyword, no goto, no raw fallback) | 78.5% | 65.0% | zword | 1.2x | n=200; zword ignoring its entry-label jump: 78.5% |
| 4 quality | share goto-free and fallback-free | 94.5% | 80.5% | zword | 1.2x | n=200; zword ignoring its entry-label jump: 94.5% |
| 4 quality | lines per instruction (median) | 0.66 | 0.66 | borer | 1.0x | fewer lines per instruction reads as more condensed output; each tool's own instruction count |
| 4 quality | share with named call targets (functions with calls) | 100.0% | 100.0% | tie | 1.0x |  |
| 4 quality | share with call arguments (functions with calls) | 98.8% | 96.5% | zword | 1.0x |  |
| 5 native replay | functions with output | 100 | 100 | tie | 1.0x | of 100 sampled; 84 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured (m4 definition) | 83 | 71 | zword | 1.2x | of 100 sampled; 84 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text compiles as C | 100 | 96 | zword | 1.0x | of 100 sampled; 84 replayable (the original code completed on at least one input) |
| 5 native replay | functions whose text ran to the end on an input | 78 | 77 | zword | 1.0x | of 100 sampled; 84 replayable (the original code completed on at least one input) |
| 5 native replay | functions passing replay (every input agrees) | 77 | 66 | zword | 1.2x | of 100 sampled; 84 replayable (the original code completed on at least one input) |
| 5 native replay | functions structured AND passing replay | 61 | 45 | zword | 1.4x | of 100 sampled; 84 replayable (the original code completed on at least one input) |
| 6 agent task | find_function_by_name in one call | yes | yes | tie |  | zword 63.84 ms per call; Borer CLI 202.8 ms |
| 6 agent task | find_by_string in one call | yes | yes | tie |  | zword 132.90 ms per call; Borer CLI 220.6 ms [gate reference: zword inconclusive, Borer inconclusive] |
| 6 agent task | find_by_address in one call | yes | yes | tie |  | zword 65.04 ms per call; Borer CLI 193.5 ms |
| 6 agent task | decompile in one call | yes | yes | tie |  | zword 103.48 ms per call; Borer CLI 274.2 ms |
| 6 agent task | xrefs_to in one call | yes | yes | tie |  | zword 77.17 ms per call; Borer CLI 197.0 ms [gate reference: zword 2/2 ok, Borer 2/2 ok] |
| 6 agent task | callers in one call | yes | yes | tie |  | zword 86.82 ms per call; Borer CLI 202.2 ms [gate reference: zword 1/1 ok, Borer 1/1 ok] |

## aarch64-whole fixture

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 5 behaviour replay | oracle vectors passed (share) | 87.5% | 87.5% | tie | 1.0x | zword 3444/3936, Borer 3444/3936; 97-function compiler fixture only |

## all binaries

| metric | measure | zword | Borer | winner | gap | note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| 5 native replay | functions passing replay, all eight binaries | 606 | 465 | zword | 1.3x | 800 functions sampled in all |
| 5 native replay | functions structured AND passing replay, all eight binaries | 415 | 263 | zword | 1.6x | 800 functions sampled in all |

## zword losses, largest gap first

| # | binary | metric | measure | zword | Borer | gap |
| ---: | --- | --- | --- | ---: | ---: | ---: |
| 1 | macho-arm64-BootabilityBrain | 4 quality | share with named call targets (functions with calls) | 96.5% | 100.0% | 1.0x |
| 2 | elf-x64-tar | 4 quality | lines per instruction (median) | 0.58 | 0.56 | 1.0x |
| 3 | pe-x64-ntdll.dll | 4 quality | lines per instruction (median) | 0.58 | 0.57 | 1.0x |
| 4 | macho-arm64-gofmt | 4 quality | lines per instruction (median) | 0.66 | 0.66 | 1.0x |
| 5 | macho-arm64-BootabilityBrain | 1 sweep | functions discovered | 13905 | 13952 | 1.0x |
| 6 | elf-a64-gofmt | 4 quality | share with named call targets (functions with calls) | 99.4% | 99.5% | 1.0x |

## zword wins, largest gap first

| # | binary | metric | measure | zword | Borer | gap |
| ---: | --- | --- | --- | ---: | ---: | ---: |
| 1 | pe-x64-shell32.dll | 3 warm read | CLI, fresh process: wall | 5.4 ms | 1.95 s | 361.6x |
| 2 | elf-x64-python3.12 | 3 warm read | CLI, fresh process: wall | 5.4 ms | 1.25 s | 233.6x |
| 3 | macho-arm64-BootabilityBrain | 3 warm read | CLI, fresh process: wall | 5.1 ms | 721.5 ms | 140.4x |
| 4 | pe-x64-ntdll.dll | 3 warm read | CLI, fresh process: wall | 5.3 ms | 418.6 ms | 78.5x |
| 5 | elf-x64-python3.12 | 2 first answer | best complete route: wall | 23.1 ms | 1.24 s | 53.6x |
| 6 | macho-arm64-gofmt | 3 warm read | CLI, fresh process: wall | 5.2 ms | 273.0 ms | 52.4x |
| 7 | elf-a64-gofmt | 3 warm read | CLI, fresh process: wall | 5.2 ms | 258.3 ms | 49.6x |
| 8 | macho-arm64-BootabilityBrain | 2 first answer | best complete route: wall | 22.4 ms | 739.6 ms | 32.9x |
| 9 | elf-x64-python3.12 | 2 first answer | CLI: CPU | 44.6 ms | 1.20 s | 26.9x |
| 10 | elf-x64-python3.12 | 2 first answer | MCP stdio, fresh server: wall | 60.4 ms | 1.37 s | 22.6x |
| 11 | elf-x64-tar | 3 warm read | CLI, fresh process: wall | 5.1 ms | 102.7 ms | 20.3x |
| 12 | pe-x64-shell32.dll | 3 warm read | CLI: peak RSS | 10.7 MiB | 214.5 MiB | 20.0x |
| 13 | elf-x64-python3.12 | 2 first answer | CLI, fresh process: wall | 63.6 ms | 1.24 s | 19.5x |
| 14 | elf-a64-gofmt | 2 first answer | best complete route: wall | 14.5 ms | 261.8 ms | 18.1x |
| 15 | pe-x64-shell32.dll | 2 first answer | best complete route: wall | 108.5 ms | 1.95 s | 18.0x |
| 16 | pe-x64-shell32.dll | 2 first answer | CLI: CPU | 117.7 ms | 1.88 s | 16.0x |
| 17 | pe-x64-shell32.dll | 2 first answer | MCP stdio, fresh server: wall | 134.6 ms | 2.08 s | 15.5x |
| 18 | macho-arm64-BootabilityBrain | 2 first answer | CLI: CPU | 51.5 ms | 714.6 ms | 13.9x |
| 19 | pe-x64-shell32.dll | 2 first answer | CLI, fresh process: wall | 141.9 ms | 1.95 s | 13.8x |
| 20 | macho-arm64-BootabilityBrain | 2 first answer | MCP stdio, fresh server: wall | 63.7 ms | 808.8 ms | 12.7x |
| 21 | pe-x64-ntdll.dll | 2 first answer | best complete route: wall | 32.3 ms | 406.7 ms | 12.6x |
| 22 | elf-x64-python3.12 | 3 warm read | CLI: peak RSS | 10.7 MiB | 132.4 MiB | 12.3x |
| 23 | macho-arm64-gofmt | 2 first answer | best complete route: wall | 22.6 ms | 269.0 ms | 11.9x |
| 24 | pe-x64-notepad.exe | 3 warm read | CLI, fresh process: wall | 5.2 ms | 54.7 ms | 10.5x |
| 25 | macho-arm64-BootabilityBrain | 2 first answer | CLI, fresh process: wall | 70.4 ms | 739.6 ms | 10.5x |
| 26 | macho-arm64-BootabilityBrain | 3 warm read | CLI: peak RSS | 10.7 MiB | 105.6 MiB | 9.8x |
| 27 | pe-x64-shell32.dll | 3 warm read | live MCP server: peak RSS | 23.8 MiB | 221.0 MiB | 9.3x |
| 28 | elf-a64-gofmt | 2 first answer | CLI: CPU | 27.3 ms | 252.7 ms | 9.3x |
| 29 | pe-x64-ntdll.dll | 2 first answer | CLI: CPU | 44.5 ms | 392.5 ms | 8.8x |
| 30 | pe-x64-shell32.dll | 2 first answer | CLI: peak RSS | 25.5 MiB | 214.6 MiB | 8.4x |
| 31 | elf-x64-python3.12 | 1 sweep | peak RSS | 33.5 MiB | 276.9 MiB | 8.3x |
| 32 | elf-a64-gofmt | 2 first answer | MCP stdio, fresh server: wall | 37.3 ms | 308.1 ms | 8.3x |
| 33 | pe-x64-ntdll.dll | 2 first answer | MCP stdio, fresh server: wall | 57.2 ms | 458.5 ms | 8.0x |
| 34 | elf-x64-tar | 2 first answer | best complete route: wall | 13.7 ms | 104.0 ms | 7.6x |
| 35 | pe-x64-shell32.dll | 1 sweep | peak RSS | 56.1 MiB | 386.8 MiB | 6.9x |
| 36 | pe-x64-ntdll.dll | 3 warm read | CLI: peak RSS | 10.7 MiB | 73.7 MiB | 6.9x |
| 37 | pe-x64-shell32.dll | 1 sweep | CPU, process tree | 20.09 s | 137.57 s | 6.8x |
| 38 | pe-x64-shell32.dll | 1 sweep | throughput (functions/s) | 1636.6/s | 240.1/s | 6.8x |
| 39 | pe-x64-shell32.dll | 1 sweep | wall, whole sweep | 20.95 s | 142.67 s | 6.8x |
| 40 | pe-x64-ntdll.dll | 2 first answer | CLI, fresh process: wall | 62.9 ms | 406.7 ms | 6.5x |
| 41 | macho-arm64-gofmt | 3 warm read | CLI: peak RSS | 10.7 MiB | 66.9 MiB | 6.2x |
| 42 | elf-x64-python3.12 | 2 first answer | CLI: peak RSS | 21.5 MiB | 132.2 MiB | 6.2x |
| 43 | macho-arm64-gofmt | 2 first answer | MCP stdio, fresh server: wall | 55.7 ms | 333.1 ms | 6.0x |
| 44 | macho-arm64-gofmt | 2 first answer | CLI: CPU | 43.6 ms | 259.7 ms | 6.0x |
| 45 | elf-a64-gofmt | 3 warm read | CLI: peak RSS | 10.7 MiB | 62.3 MiB | 5.8x |
| 46 | elf-x64-python3.12 | 3 warm read | live MCP server: peak RSS | 23.8 MiB | 137.9 MiB | 5.8x |
| 47 | elf-a64-gofmt | 2 first answer | CLI, fresh process: wall | 45.2 ms | 261.8 ms | 5.8x |
| 48 | pe-x64-notepad.exe | 1 sweep | CPU, process tree | 482.8 ms | 2.74 s | 5.7x |
| 49 | elf-x64-python3.12 | 1 sweep | throughput (functions/s) | 887.8/s | 157.0/s | 5.7x |
| 50 | pe-x64-notepad.exe | 3 warm read | CLI: peak RSS | 10.7 MiB | 59.5 MiB | 5.5x |
| 51 | elf-x64-python3.12 | 1 sweep | wall, whole sweep | 13.77 s | 75.68 s | 5.5x |
| 52 | elf-x64-python3.12 | 1 sweep | CPU, process tree | 13.26 s | 72.88 s | 5.5x |
| 53 | pe-x64-notepad.exe | 1 sweep | wall, whole sweep | 527.2 ms | 2.83 s | 5.4x |
| 54 | pe-x64-notepad.exe | 1 sweep | throughput (functions/s) | 992.1/s | 184.8/s | 5.4x |
| 55 | macho-arm64-BootabilityBrain | 1 sweep | peak RSS | 44.8 MiB | 222.5 MiB | 5.0x |
| 56 | pe-x64-ntdll.dll | 1 sweep | throughput (functions/s) | 929.0/s | 189.3/s | 4.9x |
| 57 | elf-x64-tar | 1 sweep | throughput (functions/s) | 848.3/s | 174.2/s | 4.9x |
| 58 | macho-arm64-BootabilityBrain | 1 sweep | CPU, process tree | 9.58 s | 45.56 s | 4.8x |
| 59 | macho-arm64-BootabilityBrain | 1 sweep | wall, whole sweep | 10.02 s | 47.20 s | 4.7x |
| 60 | macho-arm64-BootabilityBrain | 1 sweep | throughput (functions/s) | 1387.6/s | 295.6/s | 4.7x |
| 61 | elf-x64-tar | 3 warm read | CLI: peak RSS | 10.8 MiB | 50.3 MiB | 4.7x |
| 62 | pe-x64-ntdll.dll | 2 first answer | CLI: peak RSS | 17.4 MiB | 77.2 MiB | 4.4x |
| 63 | macho-arm64-gofmt | 1 sweep | CPU, process tree | 3.43 s | 15.14 s | 4.4x |
| 64 | macho-arm64-BootabilityBrain | 2 first answer | CLI: peak RSS | 24.2 MiB | 106.1 MiB | 4.4x |
| 65 | macho-arm64-gofmt | 1 sweep | throughput (functions/s) | 904.1/s | 207.1/s | 4.4x |
| 66 | macho-arm64-gofmt | 1 sweep | wall, whole sweep | 3.60 s | 15.70 s | 4.4x |
| 67 | elf-a64-gofmt | 1 sweep | CPU, process tree | 3.52 s | 15.26 s | 4.3x |
| 68 | elf-a64-gofmt | 1 sweep | throughput (functions/s) | 862.7/s | 200.9/s | 4.3x |
| 69 | elf-a64-gofmt | 1 sweep | wall, whole sweep | 3.69 s | 15.83 s | 4.3x |
| 70 | pe-x64-ntdll.dll | 3 warm read | live MCP server: wall per read | 0.15 ms | 0.63 ms | 4.2x |
| 71 | macho-arm64-gofmt | 2 first answer | CLI, fresh process: wall | 64.0 ms | 269.0 ms | 4.2x |
| 72 | pe-x64-notepad.exe | 2 first answer | best complete route: wall | 13.6 ms | 56.7 ms | 4.2x |
| 73 | elf-x64-tar | 1 sweep | CPU, process tree | 1.14 s | 4.56 s | 4.0x |
| 74 | macho-arm64-gofmt | 1 sweep | peak RSS | 27.3 MiB | 108.5 MiB | 4.0x |
| 75 | pe-x64-ntdll.dll | 1 sweep | peak RSS | 35.5 MiB | 139.6 MiB | 3.9x |
| 76 | elf-x64-tar | 1 sweep | wall, whole sweep | 1.22 s | 4.71 s | 3.9x |
| 77 | elf-a64-gofmt | 3 warm read | live MCP server: wall per read | 0.16 ms | 0.61 ms | 3.8x |
| 78 | macho-arm64-gofmt | 2 first answer | CLI: peak RSS | 17.6 MiB | 67.2 MiB | 3.8x |
| 79 | elf-a64-gofmt | 2 first answer | CLI: peak RSS | 16.4 MiB | 62.3 MiB | 3.8x |
| 80 | elf-a64-gofmt | 1 sweep | peak RSS | 25.8 MiB | 96.3 MiB | 3.7x |
| 81 | elf-x64-python3.12 | 3 warm read | live MCP server: wall per read | 0.15 ms | 0.55 ms | 3.7x |
| 82 | macho-arm64-BootabilityBrain | 3 warm read | live MCP server: peak RSS | 29.8 MiB | 109.9 MiB | 3.7x |
| 83 | pe-x64-ntdll.dll | 1 sweep | CPU, process tree | 6.56 s | 23.92 s | 3.6x |
| 84 | pe-x64-ntdll.dll | 1 sweep | wall, whole sweep | 6.84 s | 24.78 s | 3.6x |
| 85 | pe-x64-ntdll.dll | 3 warm read | live MCP server: peak RSS | 22.3 MiB | 79.7 MiB | 3.6x |
| 86 | pe-x64-shell32.dll | 3 warm read | live MCP server: wall per read | 0.15 ms | 0.51 ms | 3.3x |
| 87 | elf-x64-tar | 3 warm read | live MCP server: wall per read | 0.17 ms | 0.55 ms | 3.3x |
| 88 | elf-a64-gofmt | 3 warm read | live MCP server: peak RSS | 23.8 MiB | 77.2 MiB | 3.2x |
| 89 | pe-x64-notepad.exe | 3 warm read | live MCP server: peak RSS | 21.9 MiB | 70.1 MiB | 3.2x |
| 90 | pe-x64-notepad.exe | 2 first answer | CLI: peak RSS | 18.8 MiB | 59.1 MiB | 3.1x |
| 91 | elf-x64-tar | 1 sweep | peak RSS | 25.6 MiB | 78.9 MiB | 3.1x |
| 92 | elf-x64-tar | 2 first answer | CLI: CPU | 32.9 ms | 100.1 ms | 3.0x |
| 93 | pe-x64-notepad.exe | 1 sweep | peak RSS | 38.1 MiB | 115.4 MiB | 3.0x |
| 94 | macho-arm64-gofmt | 3 warm read | live MCP server: peak RSS | 24.8 MiB | 70.8 MiB | 2.8x |
| 95 | elf-x64-tar | 2 first answer | CLI: peak RSS | 18.1 MiB | 49.7 MiB | 2.7x |
| 96 | pe-x64-notepad.exe | 3 warm read | live MCP server: wall per read | 0.21 ms | 0.57 ms | 2.7x |
| 97 | elf-x64-tar | 2 first answer | MCP stdio, fresh server: wall | 43.5 ms | 115.5 ms | 2.7x |
| 98 | macho-arm64-BootabilityBrain | 3 warm read | live MCP server: wall per read | 0.22 ms | 0.58 ms | 2.6x |
| 99 | elf-x64-tar | 3 warm read | live MCP server: peak RSS | 23.8 MiB | 58.9 MiB | 2.5x |
| 100 | macho-arm64-gofmt | 3 warm read | live MCP server: wall per read | 0.24 ms | 0.59 ms | 2.5x |
| 101 | elf-x64-python3.12 | 5 native replay | functions structured AND passing replay | 42 | 18 | 2.3x |
| 102 | elf-x64-tar | 5 native replay | functions structured AND passing replay | 62 | 30 | 2.1x |
| 103 | elf-x64-tar | 2 first answer | CLI, fresh process: wall | 50.5 ms | 104.0 ms | 2.1x |
| 104 | pe-x64-notepad.exe | 2 first answer | CLI: CPU | 27.7 ms | 54.5 ms | 2.0x |
| 105 | elf-x64-python3.12 | 5 native replay | functions structured (m4 definition) | 67 | 37 | 1.8x |
| 106 | elf-x64-python3.12 | 4 quality | share structured (control keyword, no goto, no raw fallback) | 67.0% | 37.5% | 1.8x |
| 107 | pe-x64-notepad.exe | 2 first answer | MCP stdio, fresh server: wall | 37.6 ms | 66.4 ms | 1.8x |
| 108 | macho-arm64-BootabilityBrain | 5 native replay | functions structured AND passing replay | 30 | 17 | 1.8x |
| 109 | macho-arm64-BootabilityBrain | 1 sweep | retained disk (logical) | 20.7 MB | 34.7 MB | 1.7x |
| 110 | all binaries | 5 native replay | functions structured AND passing replay, all eight binaries | 415 | 263 | 1.6x |
| 111 | macho-arm64-BootabilityBrain | 4 quality | lines per instruction (median) | 0.33 | 0.52 | 1.6x |
| 112 | elf-a64-gofmt | 5 native replay | functions structured AND passing replay | 61 | 41 | 1.5x |
| 113 | elf-x64-python3.12 | 4 quality | share goto-free and fallback-free | 93.5% | 63.0% | 1.5x |
| 114 | pe-x64-ntdll.dll | 5 native replay | functions structured AND passing replay | 53 | 36 | 1.5x |
| 115 | pe-x64-shell32.dll | 5 native replay | functions structured AND passing replay | 50 | 34 | 1.5x |
| 116 | elf-a64-gofmt | 1 sweep | retained disk (logical) | 8.8 MB | 12.9 MB | 1.5x |
| 117 | elf-x64-tar | 5 native replay | functions passing replay (every input agrees) | 81 | 56 | 1.4x |
| 118 | macho-arm64-BootabilityBrain | 5 native replay | functions passing replay (every input agrees) | 75 | 52 | 1.4x |
| 119 | elf-x64-tar | 5 native replay | functions structured (m4 definition) | 76 | 53 | 1.4x |
| 120 | macho-arm64-BootabilityBrain | 5 native replay | share of the replay sample finished without a partial/failed/panic flag AND passing replay | 74.0% | 52.0% | 1.4x |
| 121 | elf-x64-tar | 5 native replay | share of the replay sample finished without a partial/failed/panic flag AND passing replay | 78.0% | 56.0% | 1.4x |
| 122 | pe-x64-shell32.dll | 1 sweep | retained disk (logical) | 52.1 MB | 71.3 MB | 1.4x |
| 123 | macho-arm64-gofmt | 5 native replay | functions structured AND passing replay | 61 | 45 | 1.4x |
| 124 | pe-x64-ntdll.dll | 1 sweep | functions discovered | 6352 | 4690 | 1.4x |
| 125 | pe-x64-notepad.exe | 5 native replay | functions passing replay (every input agrees) | 88 | 65 | 1.4x |
| 126 | macho-arm64-BootabilityBrain | 5 native replay | functions structured (m4 definition) | 46 | 34 | 1.4x |
| 127 | pe-x64-notepad.exe | 5 native replay | share of the replay sample finished without a partial/failed/panic flag AND passing replay | 87.0% | 65.0% | 1.3x |
| 128 | pe-x64-notepad.exe | 5 native replay | functions structured AND passing replay | 56 | 42 | 1.3x |
| 129 | elf-a64-gofmt | 5 native replay | functions passing replay (every input agrees) | 73 | 55 | 1.3x |
| 130 | pe-x64-ntdll.dll | 5 native replay | functions passing replay (every input agrees) | 72 | 55 | 1.3x |
| 131 | pe-x64-shell32.dll | 5 native replay | functions passing replay (every input agrees) | 85 | 65 | 1.3x |
| 132 | all binaries | 5 native replay | functions passing replay, all eight binaries | 606 | 465 | 1.3x |
| 133 | elf-x64-python3.12 | 1 sweep | retained disk (logical) | 28.8 MB | 37.5 MB | 1.3x |
| 134 | pe-x64-shell32.dll | 5 native replay | share of the replay sample finished without a partial/failed/panic flag AND passing replay | 84.0% | 65.0% | 1.3x |
| 135 | macho-arm64-gofmt | 1 sweep | retained disk (logical) | 10.1 MB | 13.1 MB | 1.3x |
| 136 | elf-a64-gofmt | 5 native replay | share of the replay sample finished without a partial/failed/panic flag AND passing replay | 71.0% | 55.0% | 1.3x |
| 137 | elf-x64-tar | 1 sweep | retained disk (logical) | 1.9 MB | 2.5 MB | 1.3x |
| 138 | elf-x64-tar | 4 quality | share structured (control keyword, no goto, no raw fallback) | 67.5% | 53.0% | 1.3x |
| 139 | macho-arm64-BootabilityBrain | 4 quality | share goto-free and fallback-free | 98.5% | 78.0% | 1.3x |
| 140 | elf-x64-tar | 1 sweep | functions discovered | 1034 | 820 | 1.3x |
| 141 | macho-arm64-BootabilityBrain | 4 quality | share structured (control keyword, no goto, no raw fallback) | 44.0% | 35.0% | 1.3x |
| 142 | pe-x64-shell32.dll | 4 quality | share with named call targets (functions with calls) | 62.8% | 50.0% | 1.3x |
| 143 | macho-arm64-BootabilityBrain | 5 native replay | functions whose text ran to the end on an input | 88 | 71 | 1.2x |
| 144 | pe-x64-notepad.exe | 2 first answer | CLI, fresh process: wall | 46.2 ms | 56.7 ms | 1.2x |
| 145 | pe-x64-notepad.exe | 4 quality | share with named call targets (functions with calls) | 76.3% | 62.5% | 1.2x |
| 146 | macho-arm64-BootabilityBrain | 5 native replay | functions whose text compiles as C | 100 | 82 | 1.2x |
| 147 | pe-x64-ntdll.dll | 5 native replay | share of the replay sample finished without a partial/failed/panic flag AND passing replay | 67.0% | 55.0% | 1.2x |
| 148 | pe-x64-notepad.exe | 1 sweep | retained disk (logical) | 1.3 MB | 1.6 MB | 1.2x |
| 149 | macho-arm64-gofmt | 4 quality | share structured (control keyword, no goto, no raw fallback) | 78.5% | 65.0% | 1.2x |
| 150 | elf-x64-tar | 4 quality | share goto-free and fallback-free | 84.0% | 70.0% | 1.2x |
| 151 | macho-arm64-gofmt | 4 quality | share goto-free and fallback-free | 94.5% | 80.5% | 1.2x |
| 152 | macho-arm64-gofmt | 5 native replay | functions structured (m4 definition) | 83 | 71 | 1.2x |
| 153 | macho-arm64-gofmt | 5 native replay | functions passing replay (every input agrees) | 77 | 66 | 1.2x |
| 154 | elf-a64-gofmt | 5 native replay | functions structured (m4 definition) | 86 | 75 | 1.1x |
| 155 | elf-a64-gofmt | 4 quality | share structured (control keyword, no goto, no raw fallback) | 87.0% | 76.0% | 1.1x |
| 156 | pe-x64-ntdll.dll | 5 native replay | functions whose text compiles as C | 100 | 88 | 1.1x |
| 157 | elf-a64-gofmt | 4 quality | share goto-free and fallback-free | 96.5% | 85.0% | 1.1x |
| 158 | elf-x64-tar | 5 native replay | functions whose text ran to the end on an input | 81 | 72 | 1.1x |
| 159 | elf-x64-tar | 5 native replay | functions whose text compiles as C | 100 | 89 | 1.1x |
| 160 | macho-arm64-gofmt | 5 native replay | share of the replay sample finished without a partial/failed/panic flag AND passing replay | 74.0% | 66.0% | 1.1x |
| 161 | pe-x64-ntdll.dll | 5 native replay | functions whose text ran to the end on an input | 72 | 65 | 1.1x |
| 162 | macho-arm64-BootabilityBrain | 4 quality | share with call arguments (functions with calls) | 98.2% | 91.0% | 1.1x |
| 163 | elf-x64-python3.12 | 5 native replay | functions passing replay (every input agrees) | 55 | 51 | 1.1x |
| 164 | pe-x64-ntdll.dll | 4 quality | share structured (control keyword, no goto, no raw fallback) | 76.5% | 71.0% | 1.1x |
| 165 | elf-x64-python3.12 | 4 quality | lines per instruction (median) | 0.50 | 0.54 | 1.1x |
| 166 | pe-x64-shell32.dll | 4 quality | share structured (control keyword, no goto, no raw fallback) | 60.5% | 56.5% | 1.1x |
| 167 | pe-x64-ntdll.dll | 1 sweep | retained disk (logical) | 14.0 MB | 15.0 MB | 1.1x |
| 168 | pe-x64-shell32.dll | 5 native replay | functions structured (m4 definition) | 62 | 58 | 1.1x |
| 169 | elf-x64-python3.12 | 5 native replay | share of the replay sample finished without a partial/failed/panic flag AND passing replay | 54.0% | 51.0% | 1.1x |
| 170 | pe-x64-ntdll.dll | 5 native replay | functions structured (m4 definition) | 73 | 69 | 1.1x |
| 171 | pe-x64-ntdll.dll | 4 quality | share goto-free and fallback-free | 92.0% | 87.0% | 1.1x |
| 172 | elf-x64-python3.12 | 5 native replay | functions whose text ran to the end on an input | 56 | 53 | 1.1x |
| 173 | pe-x64-shell32.dll | 5 native replay | functions whose text ran to the end on an input | 95 | 90 | 1.1x |
| 174 | elf-a64-gofmt | 4 quality | lines per instruction (median) | 0.65 | 0.68 | 1.1x |
| 175 | elf-a64-gofmt | 5 native replay | functions whose text ran to the end on an input | 77 | 73 | 1.1x |
| 176 | pe-x64-notepad.exe | 5 native replay | functions whose text compiles as C | 100 | 95 | 1.1x |
| 177 | pe-x64-shell32.dll | 5 native replay | functions whose text compiles as C | 100 | 95 | 1.1x |
| 178 | pe-x64-notepad.exe | 4 quality | share structured (control keyword, no goto, no raw fallback) | 62.5% | 59.5% | 1.1x |
| 179 | pe-x64-notepad.exe | 5 native replay | functions structured (m4 definition) | 63 | 60 | 1.1x |
| 180 | pe-x64-notepad.exe | 5 native replay | functions whose text ran to the end on an input | 88 | 84 | 1.0x |
| 181 | elf-a64-gofmt | 5 native replay | functions whose text compiles as C | 100 | 96 | 1.0x |
| 182 | macho-arm64-gofmt | 5 native replay | functions whose text compiles as C | 100 | 96 | 1.0x |
| 183 | pe-x64-shell32.dll | 4 quality | share goto-free and fallback-free | 100.0% | 96.5% | 1.0x |
| 184 | pe-x64-notepad.exe | 4 quality | share goto-free and fallback-free | 97.5% | 94.5% | 1.0x |
| 185 | elf-x64-python3.12 | 1 sweep | functions discovered | 12221 | 11882 | 1.0x |
| 186 | macho-arm64-gofmt | 4 quality | share with call arguments (functions with calls) | 98.8% | 96.5% | 1.0x |
| 187 | elf-x64-python3.12 | 4 quality | share with call arguments (functions with calls) | 99.4% | 97.1% | 1.0x |
| 188 | elf-x64-python3.12 | 5 native replay | functions whose text compiles as C | 100 | 98 | 1.0x |
| 189 | pe-x64-notepad.exe | 4 quality | share with call arguments (functions with calls) | 94.9% | 93.2% | 1.0x |
| 190 | pe-x64-ntdll.dll | 4 quality | share with named call targets (functions with calls) | 76.6% | 75.2% | 1.0x |
| 191 | elf-a64-gofmt | 4 quality | share with call arguments (functions with calls) | 98.9% | 97.3% | 1.0x |
| 192 | pe-x64-shell32.dll | 4 quality | share with call arguments (functions with calls) | 98.9% | 97.3% | 1.0x |
| 193 | macho-arm64-gofmt | 5 native replay | functions whose text ran to the end on an input | 78 | 77 | 1.0x |
| 194 | elf-x64-tar | 4 quality | share with call arguments (functions with calls) | 91.6% | 90.5% | 1.0x |
| 195 | pe-x64-notepad.exe | 4 quality | lines per instruction (median) | 0.52 | 0.53 | 1.0x |
| 196 | elf-x64-python3.12 | 4 quality | share with named call targets (functions with calls) | 89.1% | 88.4% | 1.0x |
| 197 | pe-x64-ntdll.dll | 4 quality | share with call arguments (functions with calls) | 98.6% | 97.9% | 1.0x |
| 198 | elf-x64-tar | 4 quality | share with named call targets (functions with calls) | 84.4% | 83.8% | 1.0x |
| 199 | elf-a64-gofmt | 1 sweep | functions discovered | 3181 | 3179 | 1.0x |
| 200 | macho-arm64-gofmt | 1 sweep | functions discovered | 3254 | 3252 | 1.0x |
| 201 | pe-x64-shell32.dll | 1 sweep | functions discovered | 34280 | 34261 | 1.0x |

## Not measured or not comparable

- metric 5 native replay: the original code is the oracle on generated inputs; callees are replaced by recorders in both runs, so a callee's own behaviour is not checked, and inputs on which the original faults are skipped

## Notes

- pe-x64-notepad.exe: metric 1 single-CPU runs, wall seconds: zword [0.54, 0.55, 0.53], Borer [2.83, 2.84, 2.99] (CPU seconds: zword [0.49, 0.47, 0.48], Borer [2.74, 2.74, 2.89]); the table uses each tool's fastest complete run
- pe-x64-notepad.exe: native replay, zword failures: not_replayable 12
- pe-x64-notepad.exe: native replay, borer failures: mismatch_args 11, not_replayable 11, compile_error 5, mismatch_memory 4, mismatch_calls 3, crash 1
- pe-x64-ntdll.dll: metric 1 single-CPU runs, wall seconds: zword [6.84, 6.97, 6.84], Borer [25.23, 24.78, 25.38] (CPU seconds: zword [6.57, 6.65, 6.56], Borer [24.07, 23.92, 24.49]); the table uses each tool's fastest complete run
- pe-x64-ntdll.dll: native replay, zword failures: not_replayable 26, stopped 2
- pe-x64-ntdll.dll: native replay, borer failures: not_replayable 21, compile_error 12, mismatch_return 3, mismatch_args 3, crash 3, mismatch_calls 2, mismatch_memory 1
- pe-x64-shell32.dll: metric 1 single-CPU runs, wall seconds: zword [20.95, 21.23, 21.24], Borer [142.85, 143.22, 142.67] (CPU seconds: zword [20.09, 20.37, 20.08], Borer [137.71, 138.22, 137.57]); the table uses each tool's fastest complete run
- pe-x64-shell32.dll: native replay, zword failures: mismatch_calls 6, not_replayable 5, mismatch_args 3, stopped 1
- pe-x64-shell32.dll: native replay, borer failures: mismatch_args 16, mismatch_return 5, compile_error 5, not_replayable 5, mismatch_calls 3, mismatch_memory 1
- elf-x64-tar: metric 1 single-CPU runs, wall seconds: zword [1.22, 1.24, 1.24], Borer [4.71, 4.82, 4.84] (CPU seconds: zword [1.14, 1.16, 1.17], Borer [4.56, 4.63, 4.68]); the table uses each tool's fastest complete run
- elf-x64-tar: native replay, zword failures: not_replayable 16, stopped 3
- elf-x64-tar: native replay, borer failures: not_replayable 13, compile_error 11, mismatch_memory 5, mismatch_args 4, mismatch_calls 4, stopped 3, mismatch_return 2, crash 2
- elf-x64-python3.12: metric 1 single-CPU runs, wall seconds: zword [14.06, 14.11, 13.77], Borer [75.81, 76.85, 75.68] (CPU seconds: zword [13.56, 13.59, 13.26], Borer [73.23, 74.23, 72.88]); the table uses each tool's fastest complete run
- elf-x64-python3.12: Borer index logged 2 decompiler panic(s): crates/borer-engine/src/analysis/decompile/masks.rs:1005:50:
- elf-x64-python3.12: native replay, zword failures: not_replayable 44, mismatch_calls 1
- elf-x64-python3.12: native replay, borer failures: not_replayable 42, stopped 3, mismatch_args 2, compile_error 2
- elf-a64-gofmt: metric 1 single-CPU runs, wall seconds: zword [3.69, 3.7, 3.7], Borer [16.09, 15.91, 15.83] (CPU seconds: zword [3.52, 3.53, 3.54], Borer [15.48, 15.37, 15.26]); the table uses each tool's fastest complete run
- elf-a64-gofmt: native replay, zword failures: not_replayable 16, stopped 11
- elf-a64-gofmt: native replay, borer failures: not_replayable 16, mismatch_args 8, stopped 5, mismatch_memory 4, crash 4, compile_error 4, mismatch_calls 3, mismatch_outcome 1
- macho-arm64-BootabilityBrain: metric 1 single-CPU runs, wall seconds: zword [10.03, 10.07, 10.02], Borer [47.35, 47.69, 47.2] (CPU seconds: zword [9.64, 9.6, 9.58], Borer [45.73, 46.0, 45.56]); the table uses each tool's fastest complete run
- macho-arm64-BootabilityBrain: native replay, zword failures: mismatch_calls 12, not_replayable 8, stopped 5
- macho-arm64-BootabilityBrain: native replay, borer failures: compile_error 18, mismatch_args 11, stopped 5, not_replayable 5, mismatch_calls 3, mismatch_memory 3, crash 2, mismatch_return 1
- macho-arm64-gofmt: metric 1 single-CPU runs, wall seconds: zword [3.6, 3.6, 3.63], Borer [15.7, 16.08, 16.07] (CPU seconds: zword [3.43, 3.42, 3.46], Borer [15.14, 15.52, 15.5]); the table uses each tool's fastest complete run
- macho-arm64-gofmt: native replay, zword failures: not_replayable 16, stopped 7
- macho-arm64-gofmt: native replay, borer failures: not_replayable 16, compile_error 4, mismatch_args 3, stopped 3, mismatch_memory 2, mismatch_return 2, mismatch_calls 2, crash 1, mismatch_outcome 1
