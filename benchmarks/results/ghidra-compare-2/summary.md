# zword versus Borer versus Ghidra

Ghidra 12.2 PUBLIC (build 20261016), zip SHA-256 `2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67` (matches the release page: True), from https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip; JDK Temurin 25.0.5.1+2 (Ghidra 12.2 requires Java 25) SHA-256 `760f91b22c3efc9bd1b64ff950598231be82928cc807e30691a0e7a2995a62c0`.
zword bbf46c8 (int6: batch 6 merged and repaired), Borer SHA-256 `7c160f4d5dc067855576567774b328539315986dd8aab5950176d8974c20cf6a`.
Host AMD Ryzen 9 9950X3D 16-Core Processor, kernel 6.18.58.1-microsoft-standard-WSL2; every measured process pinned to CPU 28 inside the same bubblewrap sandbox.

Tally of rows: zword 327, tie (zword, Borer, Ghidra) 53, Ghidra 22, tie (zword, Borer) 14, tie (zword, Ghidra) 8, Borer 4, n/a 4

## 1 whole binary

| binary | measure | zword | Borer | Ghidra | winner | note |
| --- | --- | ---: | ---: | ---: | --- | --- |
| pe-x64-notepad.exe | wall, analysis + decompile every function | 829.9 ms | 3.65 s | 75.41 s | zword | Ghidra speed rows: the fastest configuration (fast; CPU default (reused) 285 s, tuned (reused) 107 s, fast 72 s); one run each; that run found 519 functions, decompiled 518, timeouts 1 |
| pe-x64-notepad.exe | CPU time | 702.4 ms | 3.44 s | 71.59 s | zword |  |
| pe-x64-notepad.exe | peak RSS (all processes) | 38.7 MiB | 111.7 MiB | 1656.1 MiB | zword | Ghidra -Xmx4G; JVM and decompiler process summed |
| pe-x64-notepad.exe | retained disk (durable store) | 1.1 MB | 1.6 MB | 6.3 MB | zword | Ghidra: project database (default config); it keeps no decompiled C. With the exported C text: 6.4 MB |
| pe-x64-notepad.exe | functions found | 523 | 523 | 519 | tie (zword, Borer) | different discovery rules; zword candidates, Borer indexed, Ghidra non-external functions |
| pe-x64-notepad.exe | functions decompiled | 523 | 523 | 518 | tie (zword, Borer) | zword complete+partial (failed 0, unsupported 0); Borer indexed minus panics; Ghidra timeouts 1 (30 s default), failures 0 |
| pe-x64-notepad.exe | share decompiled without timeout/failure | 100.0% | 100.0% | 99.8% | tie (zword, Borer) | zword counts partial as decompiled here |
| elf-x64-tar | wall, analysis + decompile every function | 2.42 s | 6.04 s | 40.27 s | zword | Ghidra speed rows: the fastest configuration (tuned; CPU default (reused) 93 s, tuned (reused) 39 s, fast 54 s); one run each; that run found 826 functions, decompiled 826, timeouts 0 |
| elf-x64-tar | CPU time | 2.14 s | 5.71 s | 38.99 s | zword |  |
| elf-x64-tar | peak RSS (all processes) | 28.9 MiB | 76.3 MiB | 689.4 MiB | zword | Ghidra -Xmx4G; JVM and decompiler process summed |
| elf-x64-tar | retained disk (durable store) | 2.2 MB | 2.5 MB | 8.1 MB | zword | Ghidra: project database (default config); it keeps no decompiled C. With the exported C text: 8.3 MB |
| elf-x64-tar | functions found | 1034 | 820 | 826 | zword | different discovery rules; zword candidates, Borer indexed, Ghidra non-external functions |
| elf-x64-tar | functions decompiled | 1034 | 820 | 826 | zword | zword complete+partial (failed 0, unsupported 0); Borer indexed minus panics; Ghidra timeouts 0 (30 s default), failures 0 |
| elf-x64-tar | share decompiled without timeout/failure | 100.0% | 100.0% | 100.0% | tie (zword, Borer, Ghidra) | zword counts partial as decompiled here |
| macho-arm64-gofmt | wall, analysis + decompile every function | 5.55 s | 20.05 s | 117.13 s | zword | Ghidra speed rows: the fastest configuration (tuned; CPU default (reused) 246 s, tuned (reused) 114 s, fast 159 s); one run each; that run found 3321 functions, decompiled 3321, timeouts 0 |
| macho-arm64-gofmt | CPU time | 5.13 s | 19.00 s | 113.72 s | zword |  |
| macho-arm64-gofmt | peak RSS (all processes) | 31.0 MiB | 100.9 MiB | 766.2 MiB | zword | Ghidra -Xmx8G; JVM and decompiler process summed |
| macho-arm64-gofmt | retained disk (durable store) | 9.8 MB | 13.1 MB | 52.6 MB | zword | Ghidra: project database (default config); it keeps no decompiled C. With the exported C text: 54.1 MB |
| macho-arm64-gofmt | functions found | 3254 | 3252 | 3321 | Ghidra | different discovery rules; zword candidates, Borer indexed, Ghidra non-external functions |
| macho-arm64-gofmt | functions decompiled | 3254 | 3252 | 3321 | Ghidra | zword complete+partial (failed 0, unsupported 0); Borer indexed minus panics; Ghidra timeouts 0 (30 s default), failures 0 |
| macho-arm64-gofmt | share decompiled without timeout/failure | 100.0% | 100.0% | 100.0% | tie (zword, Borer, Ghidra) | zword counts partial as decompiled here |
| elf-a64-gofmt | wall, analysis + decompile every function | 5.73 s | 20.48 s | 67.93 s | zword | Ghidra speed rows: the fastest configuration (tuned; CPU default (reused) 198 s, tuned (reused) 66 s, fast 100 s); one run each; that run found 2192 functions, decompiled 2192, timeouts 0 |
| elf-a64-gofmt | CPU time | 5.36 s | 19.35 s | 65.59 s | zword |  |
| elf-a64-gofmt | peak RSS (all processes) | 29.1 MiB | 91.8 MiB | 673.1 MiB | zword | Ghidra -Xmx4G; JVM and decompiler process summed |
| elf-a64-gofmt | retained disk (durable store) | 8.5 MB | 12.9 MB | 26.9 MB | zword | Ghidra: project database (default config); it keeps no decompiled C. With the exported C text: 28.6 MB |
| elf-a64-gofmt | functions found | 3181 | 3179 | 2192 | zword | different discovery rules; zword candidates, Borer indexed, Ghidra non-external functions |
| elf-a64-gofmt | functions decompiled | 3181 | 3179 | 2192 | zword | zword complete+partial (failed 0, unsupported 0); Borer indexed minus panics; Ghidra timeouts 0 (30 s default), failures 0 |
| elf-a64-gofmt | share decompiled without timeout/failure | 100.0% | 100.0% | 100.0% | tie (zword, Borer, Ghidra) | zword counts partial as decompiled here |
| pe-x64-ntdll.dll | wall, analysis + decompile every function | 10.75 s | 32.70 s | 113.44 s | zword | Ghidra speed rows: the fastest configuration (tuned; CPU default (reused) 227 s, tuned (reused) 110 s, fast 142 s); one run each; that run found 4656 functions, decompiled 4656, timeouts 0 |
| pe-x64-ntdll.dll | CPU time | 10.00 s | 31.01 s | 110.34 s | zword |  |
| pe-x64-ntdll.dll | peak RSS (all processes) | 43.3 MiB | 134.7 MiB | 894.8 MiB | zword | Ghidra -Xmx4G; JVM and decompiler process summed |
| pe-x64-ntdll.dll | retained disk (durable store) | 12.5 MB | 15.0 MB | 33.6 MB | zword | Ghidra: project database (default config); it keeps no decompiled C. With the exported C text: 35.1 MB |
| pe-x64-ntdll.dll | functions found | 6352 | 4690 | 4656 | zword | different discovery rules; zword candidates, Borer indexed, Ghidra non-external functions |
| pe-x64-ntdll.dll | functions decompiled | 6352 | 4690 | 4656 | zword | zword complete+partial (failed 0, unsupported 0); Borer indexed minus panics; Ghidra timeouts 0 (30 s default), failures 0 |
| pe-x64-ntdll.dll | share decompiled without timeout/failure | 100.0% | 100.0% | 100.0% | tie (zword, Borer, Ghidra) | zword counts partial as decompiled here |
| elf-x64-python3.12 | wall, analysis + decompile every function | 24.43 s | 99.05 s | 1233.79 s | zword | Ghidra speed rows: the fastest configuration (fast; CPU default (reused) 5937 s, tuned (reused) 5760 s, fast 1171 s); one run each; that run found 7204 functions, decompiled 7178, timeouts 26 |
| elf-x64-python3.12 | CPU time | 23.01 s | 93.74 s | 1170.64 s | zword |  |
| elf-x64-python3.12 | peak RSS (all processes) | 43.2 MiB | 273.7 MiB | 2936.8 MiB | zword | Ghidra -Xmx8G; JVM and decompiler process summed |
| elf-x64-python3.12 | retained disk (durable store) | 29.4 MB | 37.5 MB | 92.9 MB | zword | Ghidra: project database (default config); it keeps no decompiled C. With the exported C text: 95.7 MB |
| elf-x64-python3.12 | functions found | 12221 | 11882 | 7269 | zword | different discovery rules; zword candidates, Borer indexed, Ghidra non-external functions |
| elf-x64-python3.12 | functions decompiled | 12221 | 11880 | 7243 | zword | zword complete+partial (failed 0, unsupported 0); Borer indexed minus panics; Ghidra timeouts 26 (30 s default), failures 0 |
| elf-x64-python3.12 | share decompiled without timeout/failure | 100.0% | 100.0% | 99.6% | zword | zword counts partial as decompiled here |
| macho-arm64-BootabilityBrain | wall, analysis + decompile every function | 18.92 s | 62.89 s | 356.19 s | zword | Ghidra speed rows: the fastest configuration (tuned; CPU default (reused) 511 s, tuned (reused) 343 s, fast 412 s); one run each; that run found 14228 functions, decompiled 14228, timeouts 0 |
| macho-arm64-BootabilityBrain | CPU time | 17.22 s | 59.48 s | 343.47 s | zword |  |
| macho-arm64-BootabilityBrain | peak RSS (all processes) | 47.7 MiB | 219.5 MiB | 969.9 MiB | zword | Ghidra -Xmx8G; JVM and decompiler process summed |
| macho-arm64-BootabilityBrain | retained disk (durable store) | 20.6 MB | 34.7 MB | 90.1 MB | zword | Ghidra: project database (default config); it keeps no decompiled C. With the exported C text: 92.5 MB |
| macho-arm64-BootabilityBrain | functions found | 13957 | 13952 | 14228 | Ghidra | different discovery rules; zword candidates, Borer indexed, Ghidra non-external functions |
| macho-arm64-BootabilityBrain | functions decompiled | 13957 | 13952 | 14228 | Ghidra | zword complete+partial (failed 0, unsupported 0); Borer indexed minus panics; Ghidra timeouts 0 (30 s default), failures 0 |
| macho-arm64-BootabilityBrain | share decompiled without timeout/failure | 100.0% | 100.0% | 100.0% | tie (zword, Borer, Ghidra) | zword counts partial as decompiled here |
| pe-x64-shell32.dll | wall, analysis + decompile every function | 42.25 s | 204.46 s | 995.67 s | zword | Ghidra speed rows: the fastest configuration (fast; CPU default (reused) 1535 s, tuned (reused) 1084 s, fast 949 s); one run each; that run found 32447 functions, decompiled 32438, timeouts 9 |
| pe-x64-shell32.dll | CPU time | 37.83 s | 192.90 s | 948.69 s | zword |  |
| pe-x64-shell32.dll | peak RSS (all processes) | 59.5 MiB | 381.8 MiB | 3001.2 MiB | zword | Ghidra -Xmx8G; JVM and decompiler process summed |
| pe-x64-shell32.dll | retained disk (durable store) | 42.4 MB | 71.3 MB | 147.5 MB | zword | Ghidra: project database (default config); it keeps no decompiled C. With the exported C text: 152.1 MB |
| pe-x64-shell32.dll | functions found | 34280 | 34261 | 32455 | zword | different discovery rules; zword candidates, Borer indexed, Ghidra non-external functions |
| pe-x64-shell32.dll | functions decompiled | 34280 | 34261 | 32443 | zword | zword complete+partial (failed 0, unsupported 0); Borer indexed minus panics; Ghidra timeouts 12 (30 s default), failures 0 |
| pe-x64-shell32.dll | share decompiled without timeout/failure | 100.0% | 100.0% | 100.0% | tie (zword, Borer) | zword counts partial as decompiled here |

## 2 first answer

| binary | measure | zword | Borer | Ghidra | winner | note |
| --- | --- | ---: | ---: | ---: | --- | --- |
| pe-x64-notepad.exe | cold, one process: wall | 40.7 ms | 65.8 ms | 7.46 s | zword | Ghidra without auto-analysis, JVM -XX:TieredStopAtLevel=1 (3/3 ok); with default auto-analysis: 243.96 s |
| pe-x64-notepad.exe | cold: CPU | 22.8 ms | 61.9 ms | 6.86 s | zword | with auto-analysis: 85.67 s (JVM plus the decompiler processes alive at the answer; the analyzers' finished decompiler processes are not counted, so a lower bound) |
| pe-x64-notepad.exe | cold: peak RSS | 17.8 MiB | 50.9 MiB | 443.5 MiB | zword | with auto-analysis: 809.3 MiB |
| elf-x64-tar | cold, one process: wall | 48.8 ms | 146.5 ms | 7.38 s | zword | Ghidra without auto-analysis, JVM -XX:TieredStopAtLevel=1 (3/3 ok); with default auto-analysis: 69.68 s |
| elf-x64-tar | cold: CPU | 29.8 ms | 138.7 ms | 6.80 s | zword | with auto-analysis: 67.74 s (JVM plus the decompiler processes alive at the answer; the analyzers' finished decompiler processes are not counted, so a lower bound) |
| elf-x64-tar | cold: peak RSS | 17.0 MiB | 51.8 MiB | 448.2 MiB | zword | with auto-analysis: 715.4 MiB |
| macho-arm64-gofmt | cold, one process: wall | 120.6 ms | 340.4 ms | 13.45 s | zword | Ghidra without auto-analysis, JVM -XX:TieredStopAtLevel=1 (3/3 ok); with default auto-analysis: 206.23 s |
| macho-arm64-gofmt | cold: CPU | 97.5 ms | 323.4 ms | 12.60 s | zword | with auto-analysis: 170.21 s (JVM plus the decompiler processes alive at the answer; the analyzers' finished decompiler processes are not counted, so a lower bound) |
| macho-arm64-gofmt | cold: peak RSS | 20.4 MiB | 61.6 MiB | 498.9 MiB | zword | with auto-analysis: 777.5 MiB |
| elf-a64-gofmt | cold, one process: wall | 88.6 ms | 321.8 ms | 9.26 s | zword | Ghidra without auto-analysis, JVM -XX:TieredStopAtLevel=1 (3/3 ok); with default auto-analysis: 106.87 s |
| elf-a64-gofmt | cold: CPU | 67.0 ms | 305.5 ms | 8.58 s | zword | with auto-analysis: 103.45 s (JVM plus the decompiler processes alive at the answer; the analyzers' finished decompiler processes are not counted, so a lower bound) |
| elf-a64-gofmt | cold: peak RSS | 18.3 MiB | 57.8 MiB | 489.7 MiB | zword | with auto-analysis: 639.5 MiB |
| pe-x64-ntdll.dll | cold, one process: wall | 124.4 ms | 559.4 ms | 9.55 s | zword | Ghidra without auto-analysis, JVM -XX:TieredStopAtLevel=1 (3/3 ok); with default auto-analysis: 164.48 s |
| pe-x64-ntdll.dll | cold: CPU | 100.2 ms | 532.2 ms | 8.86 s | zword | with auto-analysis: 138.34 s (JVM plus the decompiler processes alive at the answer; the analyzers' finished decompiler processes are not counted, so a lower bound) |
| pe-x64-ntdll.dll | cold: peak RSS | 23.8 MiB | 68.8 MiB | 494.5 MiB | zword | with auto-analysis: 823.5 MiB |
| elf-x64-python3.12 | cold, one process: wall | 176.5 ms | 1.63 s | 12.09 s | zword | Ghidra without auto-analysis, JVM -XX:TieredStopAtLevel=1 (3/3 ok); with default auto-analysis: 4970.49 s |
| elf-x64-python3.12 | cold: CPU | 150.7 ms | 1.55 s | 11.20 s | zword | with auto-analysis: 351.46 s (JVM plus the decompiler processes alive at the answer; the analyzers' finished decompiler processes are not counted, so a lower bound) |
| elf-x64-python3.12 | cold: peak RSS | 23.1 MiB | 128.1 MiB | 526.6 MiB | zword | with auto-analysis: 867.1 MiB |
| macho-arm64-BootabilityBrain | cold, one process: wall | 171.8 ms | 915.9 ms | 11.34 s | zword | Ghidra without auto-analysis, JVM -XX:TieredStopAtLevel=1 (3/3 ok); with default auto-analysis: 427.47 s |
| macho-arm64-BootabilityBrain | cold: CPU | 144.1 ms | 872.3 ms | 10.56 s | zword | with auto-analysis: 246.67 s (JVM plus the decompiler processes alive at the answer; the analyzers' finished decompiler processes are not counted, so a lower bound) |
| macho-arm64-BootabilityBrain | cold: peak RSS | 33.3 MiB | 101.4 MiB | 511.0 MiB | zword | with auto-analysis: 888.3 MiB |
| pe-x64-shell32.dll | cold, one process: wall | 473.4 ms | 2.61 s | 12.36 s | zword | Ghidra without auto-analysis, JVM -XX:TieredStopAtLevel=1 (3/3 ok); with default auto-analysis: 746.11 s |
| pe-x64-shell32.dll | cold: CPU | 431.6 ms | 2.49 s | 11.56 s | zword | with auto-analysis: 293.02 s (JVM plus the decompiler processes alive at the answer; the analyzers' finished decompiler processes are not counted, so a lower bound) |
| pe-x64-shell32.dll | cold: peak RSS | 47.8 MiB | 207.4 MiB | 509.8 MiB | zword | with auto-analysis: 3686.9 MiB |

## 3 warm read

| binary | measure | zword | Borer | Ghidra | winner | note |
| --- | --- | ---: | ---: | ---: | --- | --- |
| pe-x64-notepad.exe | CLI, fresh process on the durable store: wall | 7.0 ms | 61.8 ms | 4.96 s | zword | Ghidra: analyzeHeadless -process on the saved project, -noanalysis -readOnly, decompile one function; JVM -XX:TieredStopAtLevel=1 |
| pe-x64-notepad.exe | CLI: CPU | 5.8 ms | 57.9 ms | 4.41 s | zword |  |
| pe-x64-notepad.exe | CLI: peak RSS | 14.0 MiB | 54.4 MiB | 325.4 MiB | zword |  |
| pe-x64-notepad.exe | live process: wall per read | 0.6 ms | 1.3 ms | 62.1 ms | zword | zword/Borer: stdio MCP server; Ghidra: one analyzeHeadless process serving requests on stdin |
| pe-x64-notepad.exe | live process: peak RSS | 20.2 MiB | 60.8 MiB | 369.1 MiB | zword |  |
| elf-x64-tar | CLI, fresh process on the durable store: wall | 6.9 ms | 125.9 ms | 5.13 s | zword | Ghidra: analyzeHeadless -process on the saved project, -noanalysis -readOnly, decompile one function; JVM -XX:TieredStopAtLevel=1 |
| elf-x64-tar | CLI: CPU | 5.7 ms | 119.0 ms | 4.62 s | zword |  |
| elf-x64-tar | CLI: peak RSS | 14.2 MiB | 51.4 MiB | 441.5 MiB | zword |  |
| elf-x64-tar | live process: wall per read | 0.6 ms | 1.2 ms | 38.4 ms | zword | zword/Borer: stdio MCP server; Ghidra: one analyzeHeadless process serving requests on stdin |
| elf-x64-tar | live process: peak RSS | 20.5 MiB | 58.0 MiB | 479.0 MiB | zword |  |
| macho-arm64-gofmt | CLI, fresh process on the durable store: wall | 7.0 ms | 301.5 ms | 4.91 s | zword | Ghidra: analyzeHeadless -process on the saved project, -noanalysis -readOnly, decompile one function; JVM -XX:TieredStopAtLevel=1 |
| macho-arm64-gofmt | CLI: CPU | 5.8 ms | 286.1 ms | 4.39 s | zword |  |
| macho-arm64-gofmt | CLI: peak RSS | 13.5 MiB | 64.1 MiB | 324.6 MiB | zword |  |
| macho-arm64-gofmt | live process: wall per read | 0.6 ms | 1.2 ms | 39.3 ms | zword | zword/Borer: stdio MCP server; Ghidra: one analyzeHeadless process serving requests on stdin |
| macho-arm64-gofmt | live process: peak RSS | 20.1 MiB | 73.7 MiB | 359.4 MiB | zword |  |
| elf-a64-gofmt | CLI, fresh process on the durable store: wall | 6.4 ms | 311.1 ms | 4.69 s | zword | Ghidra: analyzeHeadless -process on the saved project, -noanalysis -readOnly, decompile one function; JVM -XX:TieredStopAtLevel=1 |
| elf-a64-gofmt | CLI: CPU | 5.3 ms | 268.1 ms | 4.22 s | zword |  |
| elf-a64-gofmt | CLI: peak RSS | 13.5 MiB | 58.5 MiB | 322.3 MiB | zword |  |
| elf-a64-gofmt | live process: wall per read | 0.5 ms | 1.2 ms | 20.3 ms | zword | zword/Borer: stdio MCP server; Ghidra: one analyzeHeadless process serving requests on stdin |
| elf-a64-gofmt | live process: peak RSS | 20.2 MiB | 79.8 MiB | 358.5 MiB | zword |  |
| pe-x64-ntdll.dll | CLI, fresh process on the durable store: wall | 7.4 ms | 493.5 ms | 5.05 s | zword | Ghidra: analyzeHeadless -process on the saved project, -noanalysis -readOnly, decompile one function; JVM -XX:TieredStopAtLevel=1 |
| pe-x64-ntdll.dll | CLI: CPU | 6.2 ms | 469.1 ms | 4.53 s | zword |  |
| pe-x64-ntdll.dll | CLI: peak RSS | 13.9 MiB | 70.1 MiB | 414.3 MiB | zword |  |
| pe-x64-ntdll.dll | live process: wall per read | 0.6 ms | 1.2 ms | 39.6 ms | zword | zword/Borer: stdio MCP server; Ghidra: one analyzeHeadless process serving requests on stdin |
| pe-x64-ntdll.dll | live process: peak RSS | 20.7 MiB | 94.4 MiB | 447.7 MiB | zword |  |
| elf-x64-python3.12 | CLI, fresh process on the durable store: wall | 7.8 ms | 1.46 s | 5.34 s | zword | Ghidra: analyzeHeadless -process on the saved project, -noanalysis -readOnly, decompile one function; JVM -XX:TieredStopAtLevel=1 |
| elf-x64-python3.12 | CLI: CPU | 6.7 ms | 1.37 s | 4.81 s | zword |  |
| elf-x64-python3.12 | CLI: peak RSS | 13.7 MiB | 128.2 MiB | 445.3 MiB | zword |  |
| elf-x64-python3.12 | live process: wall per read | 0.5 ms | 1.2 ms | 49.9 ms | zword | zword/Borer: stdio MCP server; Ghidra: one analyzeHeadless process serving requests on stdin |
| elf-x64-python3.12 | live process: peak RSS | 20.6 MiB | 145.7 MiB | 488.2 MiB | zword |  |
| macho-arm64-BootabilityBrain | CLI, fresh process on the durable store: wall | 8.9 ms | 838.8 ms | 5.00 s | zword | Ghidra: analyzeHeadless -process on the saved project, -noanalysis -readOnly, decompile one function; JVM -XX:TieredStopAtLevel=1 |
| macho-arm64-BootabilityBrain | CLI: CPU | 7.7 ms | 798.1 ms | 4.49 s | zword |  |
| macho-arm64-BootabilityBrain | CLI: peak RSS | 13.4 MiB | 101.5 MiB | 379.9 MiB | zword |  |
| macho-arm64-BootabilityBrain | live process: wall per read | 0.5 ms | 1.0 ms | 103.3 ms | zword | zword/Borer: stdio MCP server; Ghidra: one analyzeHeadless process serving requests on stdin |
| macho-arm64-BootabilityBrain | live process: peak RSS | 22.0 MiB | 126.8 MiB | 448.5 MiB | zword |  |
| pe-x64-shell32.dll | CLI, fresh process on the durable store: wall | 9.0 ms | 2.24 s | 5.12 s | zword | Ghidra: analyzeHeadless -process on the saved project, -noanalysis -readOnly, decompile one function; JVM -XX:TieredStopAtLevel=1 |
| pe-x64-shell32.dll | CLI: CPU | 7.7 ms | 2.13 s | 4.58 s | zword |  |
| pe-x64-shell32.dll | CLI: peak RSS | 14.2 MiB | 208.3 MiB | 373.4 MiB | zword |  |
| pe-x64-shell32.dll | live process: wall per read | 0.6 ms | 1.1 ms | 80.7 ms | zword | zword/Borer: stdio MCP server; Ghidra: one analyzeHeadless process serving requests on stdin |
| pe-x64-shell32.dll | live process: peak RSS | 21.8 MiB | 225.7 MiB | 416.4 MiB | zword |  |

## 4 quality

| binary | measure | zword | Borer | Ghidra | winner | note |
| --- | --- | ---: | ---: | ---: | --- | --- |
| pe-x64-notepad.exe | share with any output | 100.0% | 100.0% | 100.0% | tie (zword, Borer, Ghidra) | n=200; Ghidra texts: {'ok': 200}, functions Ghidra lacked and the export created: 0 |
| pe-x64-notepad.exe | share structured (control keyword, no goto, no raw fallback) | 68.0% | 67.0% | 57.5% | zword |  |
| pe-x64-notepad.exe | share goto-free and fallback-free | 97.0% | 95.5% | 83.0% | zword |  |
| pe-x64-notepad.exe | lines per instruction (median) | 0.492 | 0.522 | 0.625 | zword |  |
| pe-x64-notepad.exe | share with named call targets | 64.8% | 64.3% | 71.1% | Ghidra |  |
| pe-x64-notepad.exe | share with call arguments | 96.2% | 90.7% | 92.8% | zword |  |
| elf-x64-tar | share with any output | 100.0% | 100.0% | 100.0% | tie (zword, Borer, Ghidra) | n=200; Ghidra texts: {'ok': 200}, functions Ghidra lacked and the export created: 67 |
| elf-x64-tar | share structured (control keyword, no goto, no raw fallback) | 62.0% | 51.0% | 45.5% | zword |  |
| elf-x64-tar | share goto-free and fallback-free | 82.0% | 72.0% | 65.0% | zword |  |
| elf-x64-tar | lines per instruction (median) | 0.584 | 0.585 | 0.608 | zword |  |
| elf-x64-tar | share with named call targets | 85.9% | 85.9% | 86.6% | Ghidra |  |
| elf-x64-tar | share with call arguments | 89.1% | 88.6% | 86.6% | zword |  |
| macho-arm64-gofmt | share with any output | 100.0% | 100.0% | 100.0% | tie (zword, Borer, Ghidra) | n=200; Ghidra texts: {'ok': 200}, functions Ghidra lacked and the export created: 0 |
| macho-arm64-gofmt | share structured (control keyword, no goto, no raw fallback) | 85.0% | 74.5% | 69.0% | zword |  |
| macho-arm64-gofmt | share goto-free and fallback-free | 96.0% | 85.0% | 80.0% | zword |  |
| macho-arm64-gofmt | lines per instruction (median) | 0.654 | 0.678 | 0.942 | zword |  |
| macho-arm64-gofmt | share with named call targets | 100.0% | 100.0% | 98.8% | tie (zword, Borer) |  |
| macho-arm64-gofmt | share with call arguments | 100.0% | 98.3% | 91.9% | zword |  |
| elf-a64-gofmt | share with any output | 100.0% | 100.0% | 99.5% | tie (zword, Borer) | n=200; Ghidra texts: {'ok': 199, 'no_function': 1}, functions Ghidra lacked and the export created: 73 |
| elf-a64-gofmt | share structured (control keyword, no goto, no raw fallback) | 87.0% | 75.0% | 65.5% | zword |  |
| elf-a64-gofmt | share goto-free and fallback-free | 97.0% | 84.0% | 74.0% | zword |  |
| elf-a64-gofmt | lines per instruction (median) | 0.636 | 0.702 | 0.951 | zword |  |
| elf-a64-gofmt | share with named call targets | 100.0% | 100.0% | 17.1% | tie (zword, Borer) |  |
| elf-a64-gofmt | share with call arguments | 100.0% | 98.9% | 88.6% | zword |  |
| pe-x64-ntdll.dll | share with any output | 100.0% | 100.0% | 100.0% | tie (zword, Borer, Ghidra) | n=200; Ghidra texts: {'ok': 200}, functions Ghidra lacked and the export created: 0 |
| pe-x64-ntdll.dll | share structured (control keyword, no goto, no raw fallback) | 78.5% | 72.0% | 66.0% | zword |  |
| pe-x64-ntdll.dll | share goto-free and fallback-free | 94.0% | 88.0% | 80.0% | zword |  |
| pe-x64-ntdll.dll | lines per instruction (median) | 0.625 | 0.571 | 0.732 | Borer |  |
| pe-x64-ntdll.dll | share with named call targets | 74.4% | 74.6% | 57.4% | Borer |  |
| pe-x64-ntdll.dll | share with call arguments | 96.8% | 95.2% | 71.6% | zword |  |
| elf-x64-python3.12 | share with any output | 100.0% | 100.0% | 100.0% | tie (zword, Borer, Ghidra) | n=200; Ghidra texts: {'ok': 200}, functions Ghidra lacked and the export created: 111 |
| elf-x64-python3.12 | share structured (control keyword, no goto, no raw fallback) | 68.0% | 36.5% | 45.5% | zword |  |
| elf-x64-python3.12 | share goto-free and fallback-free | 93.0% | 61.0% | 68.5% | zword |  |
| elf-x64-python3.12 | lines per instruction (median) | 0.550 | 0.564 | 0.680 | zword |  |
| elf-x64-python3.12 | share with named call targets | 83.6% | 80.3% | 83.7% | Ghidra |  |
| elf-x64-python3.12 | share with call arguments | 99.4% | 95.5% | 85.4% | zword |  |
| macho-arm64-BootabilityBrain | share with any output | 100.0% | 100.0% | 100.0% | tie (zword, Borer, Ghidra) | n=200; Ghidra texts: {'ok': 200}, functions Ghidra lacked and the export created: 0 |
| macho-arm64-BootabilityBrain | share structured (control keyword, no goto, no raw fallback) | 47.0% | 35.5% | 41.5% | zword |  |
| macho-arm64-BootabilityBrain | share goto-free and fallback-free | 98.5% | 78.5% | 85.5% | zword |  |
| macho-arm64-BootabilityBrain | lines per instruction (median) | 0.333 | 0.484 | 0.667 | zword |  |
| macho-arm64-BootabilityBrain | share with named call targets | 100.0% | 100.0% | 92.5% | tie (zword, Borer) |  |
| macho-arm64-BootabilityBrain | share with call arguments | 100.0% | 87.6% | 95.0% | zword |  |
| pe-x64-shell32.dll | share with any output | 100.0% | 100.0% | 100.0% | tie (zword, Borer, Ghidra) | n=200; Ghidra texts: {'ok': 200}, functions Ghidra lacked and the export created: 15 |
| pe-x64-shell32.dll | share structured (control keyword, no goto, no raw fallback) | 65.0% | 62.5% | 59.5% | zword |  |
| pe-x64-shell32.dll | share goto-free and fallback-free | 99.5% | 97.5% | 87.5% | zword |  |
| pe-x64-shell32.dll | lines per instruction (median) | 0.469 | 0.500 | 0.613 | zword |  |
| pe-x64-shell32.dll | share with named call targets | 46.6% | 53.4% | 37.2% | Borer |  |
| pe-x64-shell32.dll | share with call arguments | 99.0% | 95.8% | 85.9% | zword |  |

## 5 native replay

| binary | measure | zword | Borer | Ghidra | winner | note |
| --- | --- | ---: | ---: | ---: | --- | --- |
| pe-x64-notepad.exe | seed 20261119: functions passing replay (every input agrees) | 85 | 64 | 76 | zword | of 100 sampled; 88 replayable |
| pe-x64-notepad.exe | seed 20261119: functions structured AND passing | 54 | 45 | 45 | zword |  |
| pe-x64-notepad.exe | seed 20261119: functions whose text compiles as C | 100 | 90 | 95 | zword |  |
| pe-x64-notepad.exe | seed 20261119: functions whose text ran to the end on an input | 86 | 81 | 85 | zword |  |
| elf-x64-tar | seed 20261119: functions passing replay (every input agrees) | 77 | 58 | 70 | zword | of 100 sampled; 80 replayable |
| elf-x64-tar | seed 20261119: functions structured AND passing | 52 | 32 | 32 | zword |  |
| elf-x64-tar | seed 20261119: functions whose text compiles as C | 100 | 94 | 100 | tie (zword, Ghidra) |  |
| elf-x64-tar | seed 20261119: functions whose text ran to the end on an input | 77 | 70 | 75 | zword |  |
| macho-arm64-gofmt | seed 20261119: functions passing replay (every input agrees) | 71 | 50 | 24 | zword | of 100 sampled; 79 replayable |
| macho-arm64-gofmt | seed 20261119: functions structured AND passing | 60 | 35 | 16 | zword |  |
| macho-arm64-gofmt | seed 20261119: functions whose text compiles as C | 100 | 96 | 75 | zword |  |
| macho-arm64-gofmt | seed 20261119: functions whose text ran to the end on an input | 73 | 73 | 53 | tie (zword, Borer) |  |
| elf-a64-gofmt | seed 20261119: functions passing replay (every input agrees) | 72 | 51 | 40 | zword | of 100 sampled; 79 replayable |
| elf-a64-gofmt | seed 20261119: functions structured AND passing | 63 | 44 | 31 | zword |  |
| elf-a64-gofmt | seed 20261119: functions whose text compiles as C | 100 | 96 | 95 | zword |  |
| elf-a64-gofmt | seed 20261119: functions whose text ran to the end on an input | 72 | 70 | 64 | zword |  |
| pe-x64-ntdll.dll | seed 20261119: functions passing replay (every input agrees) | 68 | 40 | 61 | zword | of 100 sampled; 73 replayable |
| pe-x64-ntdll.dll | seed 20261119: functions structured AND passing | 53 | 28 | 36 | zword |  |
| pe-x64-ntdll.dll | seed 20261119: functions whose text compiles as C | 100 | 81 | 100 | tie (zword, Ghidra) |  |
| pe-x64-ntdll.dll | seed 20261119: functions whose text ran to the end on an input | 73 | 53 | 73 | tie (zword, Ghidra) |  |
| elf-x64-python3.12 | seed 20261119: functions passing replay (every input agrees) | 62 | 53 | 57 | zword | of 100 sampled; 64 replayable |
| elf-x64-python3.12 | seed 20261119: functions structured AND passing | 38 | 16 | 28 | zword |  |
| elf-x64-python3.12 | seed 20261119: functions whose text compiles as C | 100 | 93 | 99 | zword |  |
| elf-x64-python3.12 | seed 20261119: functions whose text ran to the end on an input | 63 | 61 | 62 | zword |  |
| macho-arm64-BootabilityBrain | seed 20261119: functions passing replay (every input agrees) | 75 | 66 | 68 | zword | of 100 sampled; 88 replayable |
| macho-arm64-BootabilityBrain | seed 20261119: functions structured AND passing | 34 | 18 | 27 | zword |  |
| macho-arm64-BootabilityBrain | seed 20261119: functions whose text compiles as C | 100 | 92 | 99 | zword |  |
| macho-arm64-BootabilityBrain | seed 20261119: functions whose text ran to the end on an input | 88 | 77 | 83 | zword |  |
| pe-x64-shell32.dll | seed 20261119: functions passing replay (every input agrees) | 82 | 68 | 75 | zword | of 100 sampled; 86 replayable |
| pe-x64-shell32.dll | seed 20261119: functions structured AND passing | 49 | 41 | 43 | zword |  |
| pe-x64-shell32.dll | seed 20261119: functions whose text compiles as C | 100 | 97 | 96 | zword |  |
| pe-x64-shell32.dll | seed 20261119: functions whose text ran to the end on an input | 86 | 84 | 83 | zword |  |
| pe-x64-notepad.exe | seed 20261120: functions passing replay (every input agrees) | 90 | 65 | 84 | zword | of 100 sampled; 91 replayable |
| pe-x64-notepad.exe | seed 20261120: functions structured AND passing | 58 | 40 | 41 | zword |  |
| pe-x64-notepad.exe | seed 20261120: functions whose text compiles as C | 100 | 93 | 100 | tie (zword, Ghidra) |  |
| pe-x64-notepad.exe | seed 20261120: functions whose text ran to the end on an input | 90 | 84 | 90 | tie (zword, Ghidra) |  |
| elf-x64-tar | seed 20261120: functions passing replay (every input agrees) | 82 | 57 | 73 | zword | of 100 sampled; 87 replayable |
| elf-x64-tar | seed 20261120: functions structured AND passing | 57 | 34 | 37 | zword |  |
| elf-x64-tar | seed 20261120: functions whose text compiles as C | 100 | 87 | 99 | zword |  |
| elf-x64-tar | seed 20261120: functions whose text ran to the end on an input | 83 | 71 | 83 | tie (zword, Ghidra) |  |
| macho-arm64-gofmt | seed 20261120: functions passing replay (every input agrees) | 70 | 55 | 33 | zword | of 100 sampled; 81 replayable |
| macho-arm64-gofmt | seed 20261120: functions structured AND passing | 59 | 40 | 26 | zword |  |
| macho-arm64-gofmt | seed 20261120: functions whose text compiles as C | 100 | 97 | 82 | zword |  |
| macho-arm64-gofmt | seed 20261120: functions whose text ran to the end on an input | 72 | 77 | 55 | Borer |  |
| elf-a64-gofmt | seed 20261120: functions passing replay (every input agrees) | 72 | 48 | 45 | zword | of 100 sampled; 79 replayable |
| elf-a64-gofmt | seed 20261120: functions structured AND passing | 61 | 37 | 28 | zword |  |
| elf-a64-gofmt | seed 20261120: functions whose text compiles as C | 100 | 94 | 95 | zword |  |
| elf-a64-gofmt | seed 20261120: functions whose text ran to the end on an input | 72 | 68 | 64 | zword |  |
| pe-x64-ntdll.dll | seed 20261120: functions passing replay (every input agrees) | 72 | 45 | 69 | zword | of 100 sampled; 75 replayable |
| pe-x64-ntdll.dll | seed 20261120: functions structured AND passing | 55 | 35 | 43 | zword |  |
| pe-x64-ntdll.dll | seed 20261120: functions whose text compiles as C | 100 | 82 | 97 | zword |  |
| pe-x64-ntdll.dll | seed 20261120: functions whose text ran to the end on an input | 73 | 59 | 74 | Ghidra |  |
| elf-x64-python3.12 | seed 20261120: functions passing replay (every input agrees) | 51 | 44 | 51 | tie (zword, Ghidra) | of 100 sampled; 55 replayable |
| elf-x64-python3.12 | seed 20261120: functions structured AND passing | 38 | 21 | 24 | zword |  |
| elf-x64-python3.12 | seed 20261120: functions whose text compiles as C | 100 | 95 | 100 | tie (zword, Ghidra) |  |
| elf-x64-python3.12 | seed 20261120: functions whose text ran to the end on an input | 53 | 52 | 54 | Ghidra |  |
| macho-arm64-BootabilityBrain | seed 20261120: functions passing replay (every input agrees) | 74 | 59 | 65 | zword | of 100 sampled; 91 replayable |
| macho-arm64-BootabilityBrain | seed 20261120: functions structured AND passing | 27 | 14 | 22 | zword |  |
| macho-arm64-BootabilityBrain | seed 20261120: functions whose text compiles as C | 100 | 85 | 94 | zword |  |
| macho-arm64-BootabilityBrain | seed 20261120: functions whose text ran to the end on an input | 90 | 72 | 81 | zword |  |
| pe-x64-shell32.dll | seed 20261120: functions passing replay (every input agrees) | 85 | 64 | 80 | zword | of 100 sampled; 93 replayable |
| pe-x64-shell32.dll | seed 20261120: functions structured AND passing | 43 | 32 | 38 | zword |  |
| pe-x64-shell32.dll | seed 20261120: functions whose text compiles as C | 100 | 95 | 99 | zword |  |
| pe-x64-shell32.dll | seed 20261120: functions whose text ran to the end on an input | 91 | 87 | 89 | zword |  |
| all eight | seed 20261119: functions whose text compiles as C (total) | 800 | 739 | 759 | zword |  |
| all eight | seed 20261119: functions passing replay (every input agrees) (total) | 592 | 450 | 471 | zword |  |
| all eight | seed 20261119: functions whose text ran to the end on an input (total) | 618 | 569 | 578 | zword |  |
| all eight | seed 20261119: functions structured AND passing (total) | 403 | 259 | 258 | zword |  |
| all eight | seed 20261120: functions whose text compiles as C (total) | 800 | 728 | 766 | zword |  |
| all eight | seed 20261120: functions passing replay (every input agrees) (total) | 596 | 437 | 500 | zword |  |
| all eight | seed 20261120: functions whose text ran to the end on an input (total) | 624 | 570 | 590 | zword |  |
| all eight | seed 20261120: functions structured AND passing (total) | 398 | 253 | 259 | zword |  |

## 6 agent task

| binary | measure | zword | Borer | Ghidra | winner | note |
| --- | --- | ---: | ---: | ---: | --- | --- |
| pe-x64-notepad.exe | find_function_by_name: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| pe-x64-notepad.exe | find_function_by_name: CLI warm wall | 4.8 ms | 50.7 ms | 4.51 s | zword |  |
| pe-x64-notepad.exe | find_function_by_name: CLI cold wall | 23.2 ms | 51.9 ms | 243.97 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| pe-x64-notepad.exe | find_function_by_name: live wall per call | 0.6 ms | 1.1 ms | 0.8 ms | zword |  |
| pe-x64-notepad.exe | find_by_string: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| pe-x64-notepad.exe | find_by_string: CLI warm wall | 5.5 ms | 49.2 ms | 4.58 s | zword |  |
| pe-x64-notepad.exe | find_by_string: CLI cold wall | 34.6 ms | 51.6 ms | 244.01 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| pe-x64-notepad.exe | find_by_string: live wall per call | 0.6 ms | 0.9 ms | 23.2 ms | zword |  |
| pe-x64-notepad.exe | find_by_address: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| pe-x64-notepad.exe | find_by_address: CLI warm wall | 4.9 ms | 49.8 ms | 4.47 s | zword |  |
| pe-x64-notepad.exe | find_by_address: CLI cold wall | 23.3 ms | 49.5 ms | 244.01 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| pe-x64-notepad.exe | find_by_address: live wall per call | 0.4 ms | 0.9 ms | 0.7 ms | zword |  |
| pe-x64-notepad.exe | decompile: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| pe-x64-notepad.exe | decompile: CLI warm wall | 5.6 ms | 69.1 ms | 4.90 s | zword |  |
| pe-x64-notepad.exe | decompile: CLI cold wall | 39.8 ms | 61.7 ms | 243.96 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| pe-x64-notepad.exe | decompile: live wall per call | 0.5 ms | 1.2 ms | 67.8 ms | zword |  |
| pe-x64-notepad.exe | xrefs_to: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| pe-x64-notepad.exe | xrefs_to: CLI warm wall | 5.6 ms | 53.4 ms | 4.56 s | zword |  |
| pe-x64-notepad.exe | xrefs_to: CLI cold wall | 26.2 ms | 52.4 ms | 244.01 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| pe-x64-notepad.exe | xrefs_to: live wall per call | 0.5 ms | 0.9 ms | 0.3 ms | Ghidra |  |
| pe-x64-notepad.exe | callers: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| pe-x64-notepad.exe | callers: CLI warm wall | 5.0 ms | 52.3 ms | 4.48 s | zword |  |
| pe-x64-notepad.exe | callers: CLI cold wall | 26.1 ms | 53.4 ms | 244.01 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| pe-x64-notepad.exe | callers: live wall per call | 0.6 ms | 1.2 ms | 2.4 ms | zword |  |
| elf-x64-tar | find_function_by_name: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| elf-x64-tar | find_function_by_name: CLI warm wall | 5.0 ms | 104.8 ms | 4.79 s | zword |  |
| elf-x64-tar | find_function_by_name: CLI cold wall | 30.8 ms | 114.3 ms | 69.69 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| elf-x64-tar | find_function_by_name: live wall per call | 0.5 ms | 1.0 ms | 0.8 ms | zword |  |
| elf-x64-tar | find_by_string: answered correctly in one call | yes | yes | no | tie (zword, Borer) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged False, live False) |
| elf-x64-tar | find_by_string: CLI warm wall | 5.6 ms | 106.0 ms | 4.90 s | zword |  |
| elf-x64-tar | find_by_string: CLI cold wall | 45.3 ms | 105.9 ms | 69.72 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| elf-x64-tar | find_by_string: live wall per call | 0.5 ms | 0.7 ms | 45.0 ms | zword |  |
| elf-x64-tar | find_by_address: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| elf-x64-tar | find_by_address: CLI warm wall | 5.3 ms | 105.9 ms | 4.83 s | zword |  |
| elf-x64-tar | find_by_address: CLI cold wall | 30.9 ms | 104.8 ms | 69.73 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| elf-x64-tar | find_by_address: live wall per call | 0.6 ms | 1.0 ms | 1.3 ms | zword |  |
| elf-x64-tar | decompile: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| elf-x64-tar | decompile: CLI warm wall | 5.5 ms | 116.2 ms | 5.01 s | zword |  |
| elf-x64-tar | decompile: CLI cold wall | 46.8 ms | 120.0 ms | 69.68 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| elf-x64-tar | decompile: live wall per call | 0.4 ms | 1.1 ms | 36.1 ms | zword |  |
| elf-x64-tar | xrefs_to: answered correctly in one call | yes | yes | no | tie (zword, Borer) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged False, live False) |
| elf-x64-tar | xrefs_to: CLI warm wall | 5.6 ms | 104.5 ms | 4.83 s | zword |  |
| elf-x64-tar | xrefs_to: CLI cold wall | 35.2 ms | 117.0 ms | 69.74 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| elf-x64-tar | xrefs_to: live wall per call | 0.4 ms | 0.9 ms | 1.8 ms | zword |  |
| elf-x64-tar | callers: answered correctly in one call | yes | no | no | zword | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged False, live False) |
| elf-x64-tar | callers: CLI warm wall | 5.2 ms | 110.2 ms | 4.78 s | zword |  |
| elf-x64-tar | callers: CLI cold wall | 34.8 ms | 113.6 ms | 69.74 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| elf-x64-tar | callers: live wall per call | 0.6 ms | 1.3 ms | 1.7 ms | zword |  |
| macho-arm64-gofmt | find_function_by_name: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| macho-arm64-gofmt | find_function_by_name: CLI warm wall | 5.5 ms | 216.3 ms | 4.41 s | zword |  |
| macho-arm64-gofmt | find_function_by_name: CLI cold wall | 91.1 ms | 244.3 ms | 206.23 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| macho-arm64-gofmt | find_function_by_name: live wall per call | 0.6 ms | 1.1 ms | 1.3 ms | zword |  |
| macho-arm64-gofmt | find_by_string: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged False, live True) |
| macho-arm64-gofmt | find_by_string: CLI warm wall | 11.0 ms | 252.7 ms | 4.96 s | zword |  |
| macho-arm64-gofmt | find_by_string: CLI cold wall | 152.5 ms | 261.7 ms | 206.48 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| macho-arm64-gofmt | find_by_string: live wall per call | 0.7 ms | 0.9 ms | 384.3 ms | zword |  |
| macho-arm64-gofmt | find_by_address: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| macho-arm64-gofmt | find_by_address: CLI warm wall | 5.6 ms | 206.8 ms | 4.41 s | zword |  |
| macho-arm64-gofmt | find_by_address: CLI cold wall | 85.5 ms | 240.4 ms | 206.48 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| macho-arm64-gofmt | find_by_address: live wall per call | 0.5 ms | 0.8 ms | 0.6 ms | zword |  |
| macho-arm64-gofmt | decompile: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| macho-arm64-gofmt | decompile: CLI warm wall | 5.9 ms | 303.3 ms | 4.76 s | zword |  |
| macho-arm64-gofmt | decompile: CLI cold wall | 126.2 ms | 295.0 ms | 206.23 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| macho-arm64-gofmt | decompile: live wall per call | 0.6 ms | 1.1 ms | 29.5 ms | zword |  |
| macho-arm64-gofmt | xrefs_to: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| macho-arm64-gofmt | xrefs_to: CLI warm wall | 7.0 ms | 232.2 ms | 4.40 s | zword |  |
| macho-arm64-gofmt | xrefs_to: CLI cold wall | 97.2 ms | 234.8 ms | 206.49 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| macho-arm64-gofmt | xrefs_to: live wall per call | 0.6 ms | 0.9 ms | 1.7 ms | zword |  |
| macho-arm64-gofmt | callers: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| macho-arm64-gofmt | callers: CLI warm wall | 6.5 ms | 223.0 ms | 4.45 s | zword |  |
| macho-arm64-gofmt | callers: CLI cold wall | 101.1 ms | 242.6 ms | 206.49 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| macho-arm64-gofmt | callers: live wall per call | 0.5 ms | 1.3 ms | 0.2 ms | Ghidra |  |
| elf-a64-gofmt | find_function_by_name: answered correctly in one call | yes | yes | no | tie (zword, Borer) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged False, live False) |
| elf-a64-gofmt | find_function_by_name: CLI warm wall | 5.3 ms | 199.4 ms | 4.43 s | zword |  |
| elf-a64-gofmt | find_function_by_name: CLI cold wall | 67.3 ms | 211.7 ms | 106.90 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| elf-a64-gofmt | find_function_by_name: live wall per call | 0.5 ms | 1.2 ms | 52.4 ms | zword |  |
| elf-a64-gofmt | find_by_string: answered correctly in one call | n/a | n/a | n/a | n/a | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged None, live None) |
| elf-a64-gofmt | find_by_string: CLI warm wall | n/a | n/a | n/a | n/a |  |
| elf-a64-gofmt | find_by_string: CLI cold wall | n/a | n/a | n/a | n/a | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| elf-a64-gofmt | find_by_string: live wall per call | n/a | n/a | n/a | n/a |  |
| elf-a64-gofmt | find_by_address: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| elf-a64-gofmt | find_by_address: CLI warm wall | 5.5 ms | 207.8 ms | 4.39 s | zword |  |
| elf-a64-gofmt | find_by_address: CLI cold wall | 68.0 ms | 201.2 ms | 106.90 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| elf-a64-gofmt | find_by_address: live wall per call | 0.5 ms | 0.9 ms | 0.5 ms | Ghidra |  |
| elf-a64-gofmt | decompile: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| elf-a64-gofmt | decompile: CLI warm wall | 6.1 ms | 284.6 ms | 4.61 s | zword |  |
| elf-a64-gofmt | decompile: CLI cold wall | 85.2 ms | 302.4 ms | 106.87 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| elf-a64-gofmt | decompile: live wall per call | 0.7 ms | 1.2 ms | 20.1 ms | zword |  |
| elf-a64-gofmt | xrefs_to: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| elf-a64-gofmt | xrefs_to: CLI warm wall | 6.5 ms | 252.3 ms | 4.35 s | zword |  |
| elf-a64-gofmt | xrefs_to: CLI cold wall | 90.0 ms | 209.6 ms | 106.91 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| elf-a64-gofmt | xrefs_to: live wall per call | 0.5 ms | 0.9 ms | 0.5 ms | Ghidra |  |
| elf-a64-gofmt | callers: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| elf-a64-gofmt | callers: CLI warm wall | 6.6 ms | 220.1 ms | 4.32 s | zword |  |
| elf-a64-gofmt | callers: CLI cold wall | 81.2 ms | 207.5 ms | 106.91 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| elf-a64-gofmt | callers: live wall per call | 0.5 ms | 1.0 ms | 0.3 ms | Ghidra |  |
| pe-x64-ntdll.dll | find_function_by_name: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| pe-x64-ntdll.dll | find_function_by_name: CLI warm wall | 5.4 ms | 465.8 ms | 4.41 s | zword |  |
| pe-x64-ntdll.dll | find_function_by_name: CLI cold wall | 92.6 ms | 461.5 ms | 164.48 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| pe-x64-ntdll.dll | find_function_by_name: live wall per call | 0.6 ms | 1.3 ms | 3.9 ms | zword |  |
| pe-x64-ntdll.dll | find_by_string: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| pe-x64-ntdll.dll | find_by_string: CLI warm wall | 8.4 ms | 435.0 ms | 4.59 s | zword |  |
| pe-x64-ntdll.dll | find_by_string: CLI cold wall | 161.1 ms | 467.5 ms | 164.57 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| pe-x64-ntdll.dll | find_by_string: live wall per call | 0.5 ms | 0.7 ms | 68.7 ms | zword |  |
| pe-x64-ntdll.dll | find_by_address: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| pe-x64-ntdll.dll | find_by_address: CLI warm wall | 4.8 ms | 497.3 ms | 4.31 s | zword |  |
| pe-x64-ntdll.dll | find_by_address: CLI cold wall | 89.7 ms | 482.4 ms | 164.57 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| pe-x64-ntdll.dll | find_by_address: live wall per call | 0.5 ms | 1.0 ms | 9.4 ms | zword |  |
| pe-x64-ntdll.dll | decompile: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| pe-x64-ntdll.dll | decompile: CLI warm wall | 5.5 ms | 478.8 ms | 4.95 s | zword |  |
| pe-x64-ntdll.dll | decompile: CLI cold wall | 130.4 ms | 485.5 ms | 164.48 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| pe-x64-ntdll.dll | decompile: live wall per call | 0.5 ms | 1.4 ms | 33.2 ms | zword |  |
| pe-x64-ntdll.dll | xrefs_to: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| pe-x64-ntdll.dll | xrefs_to: CLI warm wall | 6.2 ms | 447.5 ms | 4.58 s | zword |  |
| pe-x64-ntdll.dll | xrefs_to: CLI cold wall | 112.0 ms | 437.4 ms | 164.57 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| pe-x64-ntdll.dll | xrefs_to: live wall per call | 0.5 ms | 0.8 ms | 1.2 ms | zword |  |
| pe-x64-ntdll.dll | callers: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| pe-x64-ntdll.dll | callers: CLI warm wall | 6.3 ms | 458.2 ms | 4.53 s | zword |  |
| pe-x64-ntdll.dll | callers: CLI cold wall | 112.4 ms | 486.5 ms | 164.58 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| pe-x64-ntdll.dll | callers: live wall per call | 0.6 ms | 1.4 ms | 0.4 ms | Ghidra |  |
| elf-x64-python3.12 | find_function_by_name: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| elf-x64-python3.12 | find_function_by_name: CLI warm wall | 5.6 ms | 1.42 s | 4.77 s | zword |  |
| elf-x64-python3.12 | find_function_by_name: CLI cold wall | 144.1 ms | 1.38 s | 4970.49 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| elf-x64-python3.12 | find_function_by_name: live wall per call | 0.5 ms | 1.3 ms | 7.3 ms | zword |  |
| elf-x64-python3.12 | find_by_string: answered correctly in one call | yes | yes | no | tie (zword, Borer) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged False, live False) |
| elf-x64-python3.12 | find_by_string: CLI warm wall | 14.7 ms | 1.41 s | 5.21 s | zword |  |
| elf-x64-python3.12 | find_by_string: CLI cold wall | 282.7 ms | 1.43 s | 4970.82 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| elf-x64-python3.12 | find_by_string: live wall per call | 0.6 ms | 1.1 ms | 431.2 ms | zword |  |
| elf-x64-python3.12 | find_by_address: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| elf-x64-python3.12 | find_by_address: CLI warm wall | 5.5 ms | 1.36 s | 4.81 s | zword |  |
| elf-x64-python3.12 | find_by_address: CLI cold wall | 153.1 ms | 1.37 s | 4970.82 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| elf-x64-python3.12 | find_by_address: live wall per call | 0.5 ms | 0.9 ms | 0.5 ms | Ghidra |  |
| elf-x64-python3.12 | decompile: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| elf-x64-python3.12 | decompile: CLI warm wall | 5.7 ms | 1.44 s | 5.12 s | zword |  |
| elf-x64-python3.12 | decompile: CLI cold wall | 182.0 ms | 1.45 s | 4970.49 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| elf-x64-python3.12 | decompile: live wall per call | 0.6 ms | 8.3 ms | 31.4 ms | zword |  |
| elf-x64-python3.12 | xrefs_to: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| elf-x64-python3.12 | xrefs_to: CLI warm wall | 9.8 ms | 1.42 s | 4.79 s | zword |  |
| elf-x64-python3.12 | xrefs_to: CLI cold wall | 207.2 ms | 1.45 s | 4970.82 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| elf-x64-python3.12 | xrefs_to: live wall per call | 0.5 ms | 0.9 ms | 4.7 ms | zword |  |
| elf-x64-python3.12 | callers: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| elf-x64-python3.12 | callers: CLI warm wall | 10.1 ms | 1.44 s | 4.74 s | zword |  |
| elf-x64-python3.12 | callers: CLI cold wall | 203.7 ms | 1.42 s | 4970.82 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| elf-x64-python3.12 | callers: live wall per call | 0.5 ms | 1.1 ms | 0.4 ms | Ghidra |  |
| macho-arm64-BootabilityBrain | find_function_by_name: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged False, live True) |
| macho-arm64-BootabilityBrain | find_function_by_name: CLI warm wall | 7.2 ms | 617.3 ms | 4.42 s | zword |  |
| macho-arm64-BootabilityBrain | find_function_by_name: CLI cold wall | 141.6 ms | 630.5 ms | 427.53 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| macho-arm64-BootabilityBrain | find_function_by_name: live wall per call | 0.6 ms | 1.6 ms | 0.5 ms | Ghidra |  |
| macho-arm64-BootabilityBrain | find_by_string: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| macho-arm64-BootabilityBrain | find_by_string: CLI warm wall | 15.9 ms | 635.1 ms | 5.19 s | zword |  |
| macho-arm64-BootabilityBrain | find_by_string: CLI cold wall | 257.7 ms | 651.8 ms | 427.92 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| macho-arm64-BootabilityBrain | find_by_string: live wall per call | 0.7 ms | 1.1 ms | 630.6 ms | zword |  |
| macho-arm64-BootabilityBrain | find_by_address: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| macho-arm64-BootabilityBrain | find_by_address: CLI warm wall | 8.1 ms | 621.0 ms | 4.35 s | zword |  |
| macho-arm64-BootabilityBrain | find_by_address: CLI cold wall | 142.9 ms | 647.2 ms | 427.92 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| macho-arm64-BootabilityBrain | find_by_address: live wall per call | 0.6 ms | 0.8 ms | 0.5 ms | Ghidra |  |
| macho-arm64-BootabilityBrain | decompile: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| macho-arm64-BootabilityBrain | decompile: CLI warm wall | 8.1 ms | 865.3 ms | 4.73 s | zword |  |
| macho-arm64-BootabilityBrain | decompile: CLI cold wall | 170.0 ms | 831.4 ms | 427.47 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| macho-arm64-BootabilityBrain | decompile: live wall per call | 0.5 ms | 1.2 ms | 26.2 ms | zword |  |
| macho-arm64-BootabilityBrain | xrefs_to: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| macho-arm64-BootabilityBrain | xrefs_to: CLI warm wall | 10.1 ms | 677.0 ms | 4.34 s | zword |  |
| macho-arm64-BootabilityBrain | xrefs_to: CLI cold wall | 195.4 ms | 691.7 ms | 427.92 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| macho-arm64-BootabilityBrain | xrefs_to: live wall per call | 0.5 ms | 0.9 ms | 1.0 ms | zword |  |
| macho-arm64-BootabilityBrain | callers: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| macho-arm64-BootabilityBrain | callers: CLI warm wall | 10.7 ms | 691.6 ms | 4.37 s | zword |  |
| macho-arm64-BootabilityBrain | callers: CLI cold wall | 173.9 ms | 725.1 ms | 427.92 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| macho-arm64-BootabilityBrain | callers: live wall per call | 0.5 ms | 1.0 ms | 0.2 ms | Ghidra |  |
| pe-x64-shell32.dll | find_function_by_name: answered correctly in one call | yes | yes | no | tie (zword, Borer) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged False, live False) |
| pe-x64-shell32.dll | find_function_by_name: CLI warm wall | 6.8 ms | 2.20 s | 4.68 s | zword |  |
| pe-x64-shell32.dll | find_function_by_name: CLI cold wall | 304.2 ms | 2.20 s | 746.21 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| pe-x64-shell32.dll | find_function_by_name: live wall per call | 0.5 ms | 1.8 ms | 164.2 ms | zword |  |
| pe-x64-shell32.dll | find_by_string: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| pe-x64-shell32.dll | find_by_string: CLI warm wall | 19.7 ms | 2.10 s | 4.77 s | zword |  |
| pe-x64-shell32.dll | find_by_string: CLI cold wall | 529.2 ms | 2.13 s | 746.38 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| pe-x64-shell32.dll | find_by_string: live wall per call | 0.6 ms | 0.9 ms | 164.1 ms | zword |  |
| pe-x64-shell32.dll | find_by_address: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| pe-x64-shell32.dll | find_by_address: CLI warm wall | 5.5 ms | 2.07 s | 4.49 s | zword |  |
| pe-x64-shell32.dll | find_by_address: CLI cold wall | 294.1 ms | 2.14 s | 746.39 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| pe-x64-shell32.dll | find_by_address: live wall per call | 0.7 ms | 0.9 ms | 0.6 ms | Ghidra |  |
| pe-x64-shell32.dll | decompile: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| pe-x64-shell32.dll | decompile: CLI warm wall | 6.8 ms | 2.20 s | 4.74 s | zword |  |
| pe-x64-shell32.dll | decompile: CLI cold wall | 400.2 ms | 2.26 s | 746.11 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| pe-x64-shell32.dll | decompile: live wall per call | 0.5 ms | 1.5 ms | 34.6 ms | zword |  |
| pe-x64-shell32.dll | xrefs_to: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| pe-x64-shell32.dll | xrefs_to: CLI warm wall | 12.0 ms | 2.19 s | 4.38 s | zword |  |
| pe-x64-shell32.dll | xrefs_to: CLI cold wall | 405.0 ms | 2.24 s | 746.39 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| pe-x64-shell32.dll | xrefs_to: live wall per call | 0.5 ms | 1.0 ms | 1.2 ms | zword |  |
| pe-x64-shell32.dll | callers: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: int6 bbf46c8 gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| pe-x64-shell32.dll | callers: CLI warm wall | 12.8 ms | 2.14 s | 4.55 s | zword |  |
| pe-x64-shell32.dll | callers: CLI cold wall | 414.1 ms | 2.25 s | 746.39 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| pe-x64-shell32.dll | callers: live wall per call | 0.5 ms | 1.3 ms | 0.2 ms | Ghidra |  |

## zword and Borer replay: this run against the int6 bbf46c8 gate

| seed | binary | zword passed (int6 bbf46c8 gate) | Borer passed (int6 bbf46c8 gate) |
| --- | --- | ---: | ---: |
| 20261119 | pe-x64-notepad.exe | 85 (85) | 64 (64) |
| 20261119 | elf-x64-tar | 77 (77) | 58 (58) |
| 20261119 | macho-arm64-gofmt | 71 (71) | 50 (50) |
| 20261119 | elf-a64-gofmt | 72 (72) | 51 (51) |
| 20261119 | pe-x64-ntdll.dll | 68 (68) | 40 (40) |
| 20261119 | elf-x64-python3.12 | 62 (62) | 53 (53) |
| 20261119 | macho-arm64-BootabilityBrain | 75 (75) | 66 (66) |
| 20261119 | pe-x64-shell32.dll | 82 (82) | 68 (68) |
| 20261120 | pe-x64-notepad.exe | 90 (90) | 65 (65) |
| 20261120 | elf-x64-tar | 82 (82) | 57 (57) |
| 20261120 | macho-arm64-gofmt | 70 (70) | 55 (55) |
| 20261120 | elf-a64-gofmt | 72 (72) | 48 (48) |
| 20261120 | pe-x64-ntdll.dll | 72 (72) | 45 (45) |
| 20261120 | elf-x64-python3.12 | 51 (51) | 44 (44) |
| 20261120 | macho-arm64-BootabilityBrain | 74 (74) | 59 (59) |
| 20261120 | pe-x64-shell32.dll | 85 (85) | 64 (64) |

## Against ghidra-compare-1

Tally earlier: zword 300, tie (zword, Borer, Ghidra) 54, Borer 29, Ghidra 26, tie (zword, Borer) 12, tie (zword, Ghidra) 6, n/a 4, tie (Borer, Ghidra) 1

| seed | binary | zword | Borer | Ghidra |
| --- | --- | ---: | ---: | ---: |
| 20261119 | pe-x64-notepad.exe | 83 -> 85 | 64 -> 64 | 76 -> 76 |
| 20261119 | elf-x64-tar | 75 -> 77 | 58 -> 58 | 70 -> 70 |
| 20261119 | macho-arm64-gofmt | 48 -> 71 | 50 -> 50 | 24 -> 24 |
| 20261119 | elf-a64-gofmt | 55 -> 72 | 51 -> 51 | 40 -> 40 |
| 20261119 | pe-x64-ntdll.dll | 65 -> 68 | 40 -> 40 | 61 -> 61 |
| 20261119 | elf-x64-python3.12 | 62 -> 62 | 53 -> 53 | 57 -> 57 |
| 20261119 | macho-arm64-BootabilityBrain | 75 -> 75 | 66 -> 66 | 68 -> 68 |
| 20261119 | pe-x64-shell32.dll | 80 -> 82 | 68 -> 68 | 75 -> 75 |
| 20261120 | pe-x64-notepad.exe | 86 -> 90 | 65 -> 65 | 84 -> 84 |
| 20261120 | elf-x64-tar | 80 -> 82 | 56 -> 57 | 72 -> 73 |
| 20261120 | macho-arm64-gofmt | 53 -> 70 | 55 -> 55 | 33 -> 33 |
| 20261120 | elf-a64-gofmt | 55 -> 72 | 48 -> 48 | 45 -> 45 |
| 20261120 | pe-x64-ntdll.dll | 69 -> 72 | 45 -> 45 | 68 -> 69 |
| 20261120 | elf-x64-python3.12 | 47 -> 51 | 43 -> 44 | 51 -> 51 |
| 20261120 | macho-arm64-BootabilityBrain | 74 -> 74 | 58 -> 59 | 64 -> 65 |
| 20261120 | pe-x64-shell32.dll | 84 -> 85 | 64 -> 64 | 80 -> 80 |

## Every row Ghidra wins (22)

- 1 whole binary, macho-arm64-gofmt, functions found: zword 3254, Borer 3252, Ghidra 3321
- 1 whole binary, macho-arm64-gofmt, functions decompiled: zword 3254, Borer 3252, Ghidra 3321
- 1 whole binary, macho-arm64-BootabilityBrain, functions found: zword 13957, Borer 13952, Ghidra 14228
- 1 whole binary, macho-arm64-BootabilityBrain, functions decompiled: zword 13957, Borer 13952, Ghidra 14228
- 4 quality, pe-x64-notepad.exe, share with named call targets: zword 64.8%, Borer 64.3%, Ghidra 71.1%
- 4 quality, elf-x64-tar, share with named call targets: zword 85.9%, Borer 85.9%, Ghidra 86.6%
- 4 quality, elf-x64-python3.12, share with named call targets: zword 83.6%, Borer 80.3%, Ghidra 83.7%
- 5 native replay, pe-x64-ntdll.dll, seed 20261120: functions whose text ran to the end on an input: zword 73, Borer 59, Ghidra 74
- 5 native replay, elf-x64-python3.12, seed 20261120: functions whose text ran to the end on an input: zword 53, Borer 52, Ghidra 54
- 6 agent task, pe-x64-notepad.exe, xrefs_to: live wall per call: zword 0.5 ms, Borer 0.9 ms, Ghidra 0.3 ms
- 6 agent task, macho-arm64-gofmt, callers: live wall per call: zword 0.5 ms, Borer 1.3 ms, Ghidra 0.2 ms
- 6 agent task, elf-a64-gofmt, find_by_address: live wall per call: zword 0.5 ms, Borer 0.9 ms, Ghidra 0.5 ms
- 6 agent task, elf-a64-gofmt, xrefs_to: live wall per call: zword 0.5 ms, Borer 0.9 ms, Ghidra 0.5 ms
- 6 agent task, elf-a64-gofmt, callers: live wall per call: zword 0.5 ms, Borer 1.0 ms, Ghidra 0.3 ms
- 6 agent task, pe-x64-ntdll.dll, callers: live wall per call: zword 0.6 ms, Borer 1.4 ms, Ghidra 0.4 ms
- 6 agent task, elf-x64-python3.12, find_by_address: live wall per call: zword 0.5 ms, Borer 0.9 ms, Ghidra 0.5 ms
- 6 agent task, elf-x64-python3.12, callers: live wall per call: zword 0.5 ms, Borer 1.1 ms, Ghidra 0.4 ms
- 6 agent task, macho-arm64-BootabilityBrain, find_function_by_name: live wall per call: zword 0.6 ms, Borer 1.6 ms, Ghidra 0.5 ms
- 6 agent task, macho-arm64-BootabilityBrain, find_by_address: live wall per call: zword 0.6 ms, Borer 0.8 ms, Ghidra 0.5 ms
- 6 agent task, macho-arm64-BootabilityBrain, callers: live wall per call: zword 0.5 ms, Borer 1.0 ms, Ghidra 0.2 ms
- 6 agent task, pe-x64-shell32.dll, find_by_address: live wall per call: zword 0.7 ms, Borer 0.9 ms, Ghidra 0.6 ms
- 6 agent task, pe-x64-shell32.dll, callers: live wall per call: zword 0.5 ms, Borer 1.3 ms, Ghidra 0.2 ms

Rows where Ghidra ties for best: 61

