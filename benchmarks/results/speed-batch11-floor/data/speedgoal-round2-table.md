| Feature | Cell | Target | dist `f89b8302`, median (min-max), unit | verdict | release int8 `5db97b0a`, median | verdict |
|---|---|---|---|---|---|---|
| Saved annotations: read and set | warm (read) | under 10 ms | 0.316 (0.252-0.389) ms | met (0.32 ms) | 0.445 | met (0.45 ms) |
| Saved annotations: read and set | warm (set) | under 10 ms | 4.96 (4.53-5.27) ms | met (4.96 ms) | 12 | NOT met (12.0 ms) |
| Saved annotations: read and set | cold (read) | under 50 ms | 5.22 (4.64-6.15) ms | met (5.22 ms) | 6.2 | met (6.20 ms) |
| Saved annotations: read and set | cold (set) | under 50 ms | 27.9 (27-29.9) ms | met (27.9 ms) | 45.5 | met (45.5 ms) |
| Saved annotations: read and set (read) | peak RSS | at most reference + 2 MiB (reference median 36.5 MiB, so <= 38.5 MiB) | 15.6 (15.4-15.6) MiB | met (15.6 MiB) | 19.1 | met (19.1 MiB) |
| Saved annotations: read and set (set) | peak RSS | at most reference + 2 MiB (reference median 36.5 MiB, so <= 38.5 MiB) | 15.6 (15.5-15.7) MiB | met (15.6 MiB) | 19.2 | met (19.2 MiB) |
| Saved annotations: read and set | large input (id 277) | 1,000 listed in under 50 ms | 1.74 (1.44-2.45) ms | met (1.74 ms) | 1.72 | met (1.72 ms) |
| Decompile with annotations applied | warm | at most 5% slower than without (ratio <= 1.05) | 1.03 (0.977-1.04) ratio | met (1.033 ratio) | 0.97 | met (0.970 ratio) |
| Decompile with annotations applied | cold | at most 5% slower (ratio <= 1.05) | 0.995 (0.995-0.995) ratio | met (0.995 ratio) | 0.942 | met (0.942 ratio) |
| Decompile with annotations applied | peak RSS | at most reference + 2 MiB (reference median 36.5 MiB, so <= 38.5 MiB) | 36.5 (36.2-36.5) MiB | met (36.5 MiB) | 43.1 | met (43.1 MiB) |
| Code search: bytes | warm (bytes) | under 50 ms | 9.32 (9.1-10.2) ms | met (9.32 ms) | 8.92 | met (8.92 ms) |
| Code search: bytes | cold (bytes) | under 200 ms | 33 (29.1-37.7) ms | met (33.0 ms) | 32.6 | met (32.6 ms) |
| Code search: bytes (bytes) | peak RSS | at most reference (reference median 36.3 MiB) | 18.5 (18.1-18.6) MiB | met (18.5 MiB) | 23 | met (23.0 MiB) |
| Code search: instructions, constants | warm (instructions) | under 200 ms | 8.67 (8.22-9.05) ms | met (8.67 ms) | 10.6 | met (10.6 ms) |
| Code search: instructions, constants | cold (instructions) | under 1 s | 252 (242-282) ms | met (252.2 ms) | 259 | met (258.9 ms) |
| Code search: instructions, constants (instructions) | peak RSS | at most reference (reference median 36.3 MiB) | 21.1 (21.1-32.7) MiB | met (21.1 MiB) | 26.3 | met (26.3 MiB) |
| Code search: instructions, constants | warm (constants) | under 200 ms | 2.94 (2.58-3.4) ms | met (2.94 ms) | 2.92 | met (2.92 ms) |
| Code search: instructions, constants | cold (constants) | under 1 s | 235 (235-265) ms | met (235.4 ms) | 243 | met (242.8 ms) |
| Code search: instructions, constants (constants) | peak RSS | at most reference (reference median 36.3 MiB) | 22.1 (21.6-22.2) MiB | met (22.1 MiB) | 27.5 | met (27.5 MiB) |
| Code search: bytes | large input (id 277, bytes), index built | whole-image scan in under 1 s, one call | 333 (315-382) ms | met (333.2 ms) | n/a | n/a |
| Code search: instructions, constants | large input (id 277, instructions), index built | one call, under 2 s | 195 (191-235) ms | met (195.2 ms) | n/a | n/a |
| Code search: instructions, constants | large input (id 277, constants), index built | one call, under 2 s | 29.1 (27.8-29.6) ms | met (29.1 ms) | n/a | n/a |
| Code search: instructions, constants | large input (id 277, instructions), cold: total until answered | one call, under 2 s | 2.01e+04 (1.99e+04-2.01e+04) ms | NOT met (20058.0 ms) | n/a | n/a |
| Code search: instructions, constants | large input (id 277, instructions), cold: longest single call | each call within its 2 s budget | 3.2e+03 (3.11e+03-3.22e+03) ms | NOT met (3199.0 ms) | n/a | n/a |
| Code search: instructions, constants | large input (id 277, constants), cold: total until answered | one call, under 2 s | 2e+04 (1.97e+04-2.04e+04) ms | NOT met (20048.0 ms) | n/a | n/a |
| Code search: instructions, constants | large input (id 277, constants), cold: longest single call | each call within its 2 s budget | 3.08e+03 (3.01e+03-3.35e+03) ms | NOT met (3075.0 ms) | n/a | n/a |
| Data flow: value_origin, value_uses | warm (value_origin) | under 50 ms | 0.403 (0.344-0.499) ms | met (0.40 ms) | 0.37 | met (0.37 ms) |
| Data flow: value_origin, value_uses | cold (value_origin) | under 300 ms | 348 (339-404) ms | NOT met (348.3 ms) | 384 | NOT met (384.0 ms) |
| Data flow: value_origin, value_uses (value_origin) | peak RSS | at most reference (reference median 36.3 MiB) | 33.4 (33-33.6) MiB | met (33.4 MiB) | 39.5 | met (39.5 MiB) |
| Data flow: value_origin, value_uses | warm (value_uses) | under 50 ms | 0.415 (0.383-0.438) ms | met (0.42 ms) | 0.538 | met (0.54 ms) |
| Data flow: value_origin, value_uses | cold (value_uses) | under 300 ms | 352 (339-385) ms | NOT met (352.2 ms) | 374 | NOT met (373.8 ms) |
| Data flow: value_origin, value_uses (value_uses) | peak RSS | at most reference (reference median 36.3 MiB) | 33.2 (33-33.4) MiB | met (33.2 MiB) | 39.5 | met (39.5 MiB) |
| Data flow: caller_args, 32 call sites | warm (caller_args) | under 200 ms | 33.6 (33.5-35.9) ms | met (33.6 ms) | 36.8 | met (36.8 ms) |
| Data flow: caller_args, 32 call sites | cold (caller_args) | under 1 s | 739 (716-796) ms | met (739.0 ms) | 785 | met (785.2 ms) |
| Data flow: caller_args, 32 call sites (caller_args) | peak RSS | at most reference (reference median 36.3 MiB) | 47.1 (46.9-53.2) MiB | NOT met (47.1 MiB) | 53.6 | NOT met (53.6 MiB) |
| Comparing two binaries (ntdll-sized pair) | warm (summary) | under 100 ms | 8.96 (5.76-10.9) ms | met (8.96 ms) | 5.14 | met (5.14 ms) |
| Comparing two binaries (ntdll-sized pair) | warm (pair) | under 100 ms | 9.76 (6.45-10.6) ms | met (9.76 ms) | 10 | met (10.0 ms) |
| Comparing two binaries (ntdll-sized pair) | cold | whole diff under 2x the time of sweeping both (ratio < 2) | 0.0175 (0.0175-0.0175) ratio | met (0.018 ratio) | 0.0184 | met (0.018 ratio) |
| Comparing two binaries (ntdll-sized pair) | peak RSS | under 2x a one-worker sweep of the larger input (ratio < 2) | 1.04 (1.04-1.04) ratio | met (1.043 ratio) | 0.994 | met (0.994 ratio) |
| Emulation | warm | at least 5 million emulated instructions per second | 9.11 (8.08-9.66) M insn/s | met (9.11 M insn/s) | 8.91 | met (8.91 M insn/s) |
| Emulation | cold | first run under 300 ms | 99.8 (97.9-132) ms | met (99.8 ms) | 107 | met (106.8 ms) |
| Emulation | peak RSS | at most reference + 16 MiB (reference median 20.2 MiB, so <= 36.2 MiB) | 28.5 (28.3-28.8) MiB | met (28.5 MiB) | 35.1 | met (35.1 MiB) |
| RISC-V sweep | CPU per instruction | within 1.5x AArch64 | 0.807 (0.807-0.807) ratio | met (0.807 ratio) | 0.798 | met (0.798 ratio) |
| RISC-V sweep | peak RSS per function | within 1.2x AArch64 | 0.996 (0.996-0.996) ratio | met (0.996 ratio) | 0.998 | met (0.998 ratio) |
| Types and debug info: apply a PDB or DWARF set | load (DWARF big20.so (python3.12-sized, .debug_info 29 MB)) | load under 2 s | 0.98 (0.88-1.12) s | met (0.980 s) | 0.884 | met (0.884 s) |
| Types and debug info: apply a PDB or DWARF set | peak RSS while loading (DWARF big20.so (python3.12-sized, .debug_info 29 MB)) | at most reference + 32 MiB (reference 34.3 MiB, so <= 66.3 MiB) | 376 (376-376) MiB | NOT met (375.9 MiB) | 379 | NOT met (378.7 MiB) |
| Types and debug info: apply a PDB or DWARF set | load (PDB big.exe + big.pdb (42 MB, larger than ntdll's)) | load under 2 s | 2.53 (2.49-2.76) s | NOT met (2.533 s) | 2.39 | NOT met (2.389 s) |
| Types and debug info: apply a PDB or DWARF set | peak RSS while loading (PDB big.exe + big.pdb (42 MB, larger than ntdll's)) | at most reference + 32 MiB (reference 14.1 MiB, so <= 46.1 MiB) | 933 (933-933) MiB | NOT met (933.0 MiB) | 936 | NOT met (936.4 MiB) |
| IDA/Ghidra import or export | 10,000 names (import) | under 1 s | 0.0406 (0.0397-0.0438) s | met (0.041 s) | 0.0391 | met (0.039 s) |
| IDA/Ghidra import or export | peak RSS (import) | at most reference + 16 MiB (reference 22.3 MiB, so <= 38.3 MiB) | 25.5 (25-25.5) MiB | met (25.5 MiB) | 27.7 | met (27.7 MiB) |
| IDA/Ghidra import or export | 10,000 names (export idapython) | under 1 s | 0.0176 (0.0155-0.0606) s | met (0.018 s) | 0.0162 | met (0.016 s) |
| IDA/Ghidra import or export | peak RSS (export idapython) | at most reference + 16 MiB (reference 22.3 MiB, so <= 38.3 MiB) | 18.1 (17.9-18.1) MiB | met (18.1 MiB) | 20.3 | met (20.3 MiB) |
| IDA/Ghidra import or export | 10,000 names (export ghidra_script) | under 1 s | 0.0175 (0.0172-0.0186) s | met (0.017 s) | 0.0176 | met (0.018 s) |
| IDA/Ghidra import or export | peak RSS (export ghidra_script) | at most reference + 16 MiB (reference 22.3 MiB, so <= 38.3 MiB) | 19.4 (19.4-19.4) MiB | met (19.4 MiB) | 21.7 | met (21.7 MiB) |
| IDA/Ghidra import or export | 10,000 names (export map) | under 1 s | 0.0178 (0.0165-0.0189) s | met (0.018 s) | 0.0176 | met (0.018 s) |
| IDA/Ghidra import or export | peak RSS (export map) | at most reference + 16 MiB (reference 22.3 MiB, so <= 38.3 MiB) | 18.4 (18.1-18.4) MiB | met (18.4 MiB) | 20.6 | met (20.6 MiB) |
| IDA/Ghidra import or export | 10,000 names (export symbols) | under 1 s | 0.0162 (0.0154-0.0176) s | met (0.016 s) | 0.0158 | met (0.016 s) |
| IDA/Ghidra import or export | peak RSS (export symbols) | at most reference + 16 MiB (reference 22.3 MiB, so <= 38.3 MiB) | 18.1 (17.9-18.1) MiB | met (18.1 MiB) | 20.5 | met (20.5 MiB) |
| IDA/Ghidra import or export | 10,000 names (export csv) | under 1 s | 0.0173 (0.0167-0.0182) s | met (0.017 s) | 0.0165 | met (0.017 s) |
| IDA/Ghidra import or export | peak RSS (export csv) | at most reference + 16 MiB (reference 22.3 MiB, so <= 38.3 MiB) | 18.1 (17.9-18.1) MiB | met (18.1 MiB) | 20.3 | met (20.3 MiB) |
| Library signatures (extra row; no SPEED-GOAL target) | warm (MCP) | none (track: warm 0.58 s) | 0.504 (0.503-0.508) s | no target | 0.454 | no target |
| Library signatures (extra row; no SPEED-GOAL target) | warm (CLI) | none (track: warm 0.58 s, 113 MB) | 0.578 (0.55-0.608) s | no target | 0.52 | no target |
| Library signatures (extra row; no SPEED-GOAL target) | cold | none (track: cold 0.73-1.05 s, 115 MB) | 0.731 (0.684-0.795) s | no target | 0.716 | no target |
| Library signatures (extra row; no SPEED-GOAL target) | peak RSS | none (track: about 115 MB) | 165 (165-165) MiB | no target | 171 | no target |

