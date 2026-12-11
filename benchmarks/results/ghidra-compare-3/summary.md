# zword versus Borer versus Ghidra

Ghidra 12.2 PUBLIC (build 20261016), zip SHA-256 `2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67` (matches the release page: True), from https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip; JDK Temurin 25.0.5.1+2 (Ghidra 12.2 requires Java 25) SHA-256 `760f91b22c3efc9bd1b64ff950598231be82928cc807e30691a0e7a2995a62c0`.
zword 3a7c67b8 (int8, dist profile), Borer SHA-256 `7c160f4d5dc067855576567774b328539315986dd8aab5950176d8974c20cf6a`.
Host AMD Ryzen 9 9950X3D 16-Core Processor, kernel 6.18.58.1-microsoft-standard-WSL2; every measured process pinned to CPU 18 inside the same bubblewrap sandbox.

Tally of rows: zword 341, tie (zword, Borer, Ghidra) 49, tie (zword, Borer) 18, Ghidra 8, Borer 6, tie (zword, Ghidra) 6, n/a 4

## 1 whole binary

| binary | measure | zword | Borer | Ghidra | winner | note |
| --- | --- | ---: | ---: | ---: | --- | --- |
| pe-x64-notepad.exe | wall, analysis + decompile every function | 523.9 ms | 2.87 s | 56.35 s | zword | Ghidra speed rows: the fastest configuration (fast; CPU default 216 s, tuned 95 s, fast 54 s); one run each; that run found 519 functions, decompiled 518, timeouts 1 |
| pe-x64-notepad.exe | CPU time | 475.9 ms | 2.76 s | 53.95 s | zword |  |
| pe-x64-notepad.exe | peak RSS (all processes) | 38.3 MiB | 115.2 MiB | 1599.7 MiB | zword | Ghidra -Xmx4G; JVM and decompiler process summed |
| pe-x64-notepad.exe | retained disk (durable store) | 1.3 MB | 1.6 MB | 6.3 MB | zword | Ghidra: project database (default config); it keeps no decompiled C. With the exported C text: 6.4 MB |
| pe-x64-notepad.exe | functions found | 523 | 523 | 519 | tie (zword, Borer) | different discovery rules; zword candidates, Borer indexed, Ghidra non-external functions |
| pe-x64-notepad.exe | functions decompiled | 523 | 523 | 518 | tie (zword, Borer) | zword complete+partial (failed 0, unsupported 0); Borer indexed minus panics; Ghidra timeouts 1 (30 s default), failures 0 |
| pe-x64-notepad.exe | share decompiled without timeout/failure | 100.0% | 100.0% | 99.8% | tie (zword, Borer) | zword counts partial as decompiled here |
| elf-x64-tar | wall, analysis + decompile every function | 1.24 s | 4.72 s | 34.77 s | zword | Ghidra speed rows: the fastest configuration (fast; CPU default 45 s, tuned 38 s, fast 33 s); one run each; that run found 816 functions, decompiled 816, timeouts 0 |
| elf-x64-tar | CPU time | 1.17 s | 4.53 s | 33.10 s | zword |  |
| elf-x64-tar | peak RSS (all processes) | 25.8 MiB | 78.6 MiB | 610.6 MiB | zword | Ghidra -Xmx4G; JVM and decompiler process summed |
| elf-x64-tar | retained disk (durable store) | 1.9 MB | 2.5 MB | 8.1 MB | zword | Ghidra: project database (default config); it keeps no decompiled C. With the exported C text: 8.3 MB |
| elf-x64-tar | functions found | 1034 | 820 | 827 | zword | different discovery rules; zword candidates, Borer indexed, Ghidra non-external functions |
| elf-x64-tar | functions decompiled | 1034 | 820 | 827 | zword | zword complete+partial (failed 0, unsupported 0); Borer indexed minus panics; Ghidra timeouts 0 (30 s default), failures 0 |
| elf-x64-tar | share decompiled without timeout/failure | 100.0% | 100.0% | 100.0% | tie (zword, Borer, Ghidra) | zword counts partial as decompiled here |
| macho-arm64-gofmt | wall, analysis + decompile every function | 3.62 s | 16.02 s | 104.22 s | zword | Ghidra speed rows: the fastest configuration (fast; CPU default 131 s, tuned 108 s, fast 100 s); one run each; that run found 3321 functions, decompiled 3321, timeouts 0 |
| macho-arm64-gofmt | CPU time | 3.46 s | 15.32 s | 99.74 s | zword |  |
| macho-arm64-gofmt | peak RSS (all processes) | 27.2 MiB | 101.9 MiB | 715.8 MiB | zword | Ghidra -Xmx8G; JVM and decompiler process summed |
| macho-arm64-gofmt | retained disk (durable store) | 10.1 MB | 13.1 MB | 52.6 MB | zword | Ghidra: project database (default config); it keeps no decompiled C. With the exported C text: 54.1 MB |
| macho-arm64-gofmt | functions found | 3254 | 3252 | 3321 | Ghidra | different discovery rules; zword candidates, Borer indexed, Ghidra non-external functions |
| macho-arm64-gofmt | functions decompiled | 3254 | 3252 | 3321 | Ghidra | zword complete+partial (failed 0, unsupported 0); Borer indexed minus panics; Ghidra timeouts 0 (30 s default), failures 0 |
| macho-arm64-gofmt | share decompiled without timeout/failure | 100.0% | 100.0% | 100.0% | tie (zword, Borer, Ghidra) | zword counts partial as decompiled here |
| elf-a64-gofmt | wall, analysis + decompile every function | 3.66 s | 15.69 s | 63.37 s | zword | Ghidra speed rows: the fastest configuration (fast; CPU default 83 s, tuned 61 s, fast 61 s); one run each; that run found 2190 functions, decompiled 2190, timeouts 0 |
| elf-a64-gofmt | CPU time | 3.49 s | 14.97 s | 60.59 s | zword |  |
| elf-a64-gofmt | peak RSS (all processes) | 26.2 MiB | 93.9 MiB | 582.6 MiB | zword | Ghidra -Xmx4G; JVM and decompiler process summed |
| elf-a64-gofmt | retained disk (durable store) | 8.8 MB | 12.9 MB | 26.9 MB | zword | Ghidra: project database (default config); it keeps no decompiled C. With the exported C text: 28.6 MB |
| elf-a64-gofmt | functions found | 3181 | 3179 | 2192 | zword | different discovery rules; zword candidates, Borer indexed, Ghidra non-external functions |
| elf-a64-gofmt | functions decompiled | 3181 | 3179 | 2192 | zword | zword complete+partial (failed 0, unsupported 0); Borer indexed minus panics; Ghidra timeouts 0 (30 s default), failures 0 |
| elf-a64-gofmt | share decompiled without timeout/failure | 100.0% | 100.0% | 100.0% | tie (zword, Borer, Ghidra) | zword counts partial as decompiled here |
| pe-x64-ntdll.dll | wall, analysis + decompile every function | 6.92 s | 25.01 s | 96.59 s | zword | Ghidra speed rows: the fastest configuration (fast; CPU default 140 s, tuned 103 s, fast 93 s); one run each; that run found 4655 functions, decompiled 4655, timeouts 0 |
| pe-x64-ntdll.dll | CPU time | 6.58 s | 23.94 s | 92.95 s | zword |  |
| pe-x64-ntdll.dll | peak RSS (all processes) | 35.9 MiB | 138.0 MiB | 809.0 MiB | zword | Ghidra -Xmx4G; JVM and decompiler process summed |
| pe-x64-ntdll.dll | retained disk (durable store) | 14.0 MB | 15.0 MB | 33.6 MB | zword | Ghidra: project database (default config); it keeps no decompiled C. With the exported C text: 35.1 MB |
| pe-x64-ntdll.dll | functions found | 6352 | 4690 | 4656 | zword | different discovery rules; zword candidates, Borer indexed, Ghidra non-external functions |
| pe-x64-ntdll.dll | functions decompiled | 6352 | 4690 | 4656 | zword | zword complete+partial (failed 0, unsupported 0); Borer indexed minus panics; Ghidra timeouts 0 (30 s default), failures 0 |
| pe-x64-ntdll.dll | share decompiled without timeout/failure | 100.0% | 100.0% | 100.0% | tie (zword, Borer, Ghidra) | zword counts partial as decompiled here |
| elf-x64-python3.12 | wall, analysis + decompile every function | 13.93 s | 75.39 s | 1021.68 s | zword | Ghidra speed rows: the fastest configuration (fast; CPU default 5789 s, fast 978 s); one run each; that run found 7204 functions, decompiled 7178, timeouts 26 |
| elf-x64-python3.12 | CPU time | 13.39 s | 72.38 s | 977.84 s | zword |  |
| elf-x64-python3.12 | peak RSS (all processes) | 33.1 MiB | 276.8 MiB | 2903.6 MiB | zword | Ghidra -Xmx8G; JVM and decompiler process summed |
| elf-x64-python3.12 | retained disk (durable store) | 28.8 MB | 37.5 MB | 92.8 MB | zword | Ghidra: project database (default config); it keeps no decompiled C. With the exported C text: 95.6 MB |
| elf-x64-python3.12 | functions found | 12221 | 11882 | 7270 | zword | different discovery rules; zword candidates, Borer indexed, Ghidra non-external functions |
| elf-x64-python3.12 | functions decompiled | 12221 | 11880 | 7244 | zword | zword complete+partial (failed 0, unsupported 0); Borer indexed minus panics; Ghidra timeouts 26 (30 s default), failures 0 |
| elf-x64-python3.12 | share decompiled without timeout/failure | 100.0% | 100.0% | 99.6% | zword | zword counts partial as decompiled here |
| macho-arm64-BootabilityBrain | wall, analysis + decompile every function | 9.89 s | 46.95 s | 301.07 s | zword | Ghidra speed rows: the fastest configuration (fast; CPU default 379 s, tuned 315 s, fast 288 s); one run each; that run found 14228 functions, decompiled 14228, timeouts 0 |
| macho-arm64-BootabilityBrain | CPU time | 9.43 s | 44.94 s | 287.63 s | zword |  |
| macho-arm64-BootabilityBrain | peak RSS (all processes) | 44.7 MiB | 223.8 MiB | 1666.7 MiB | zword | Ghidra -Xmx8G; JVM and decompiler process summed |
| macho-arm64-BootabilityBrain | retained disk (durable store) | 20.7 MB | 34.7 MB | 90.2 MB | zword | Ghidra: project database (default config); it keeps no decompiled C. With the exported C text: 92.6 MB |
| macho-arm64-BootabilityBrain | functions found | 13905 | 13952 | 14228 | Ghidra | different discovery rules; zword candidates, Borer indexed, Ghidra non-external functions |
| macho-arm64-BootabilityBrain | functions decompiled | 13905 | 13952 | 14228 | Ghidra | zword complete+partial (failed 0, unsupported 0); Borer indexed minus panics; Ghidra timeouts 0 (30 s default), failures 0 |
| macho-arm64-BootabilityBrain | share decompiled without timeout/failure | 100.0% | 100.0% | 100.0% | tie (zword, Borer, Ghidra) | zword counts partial as decompiled here |
| pe-x64-shell32.dll | wall, analysis + decompile every function | 20.98 s | 143.21 s | 682.83 s | zword | Ghidra speed rows: the fastest configuration (fast; CPU default 1243 s, fast 656 s); one run each; that run found 32447 functions, decompiled 32444, timeouts 3 |
| pe-x64-shell32.dll | CPU time | 20.07 s | 137.05 s | 656.08 s | zword |  |
| pe-x64-shell32.dll | peak RSS (all processes) | 56.3 MiB | 383.3 MiB | 2990.8 MiB | zword | Ghidra -Xmx8G; JVM and decompiler process summed |
| pe-x64-shell32.dll | retained disk (durable store) | 52.1 MB | 71.3 MB | 147.7 MB | zword | Ghidra: project database (default config); it keeps no decompiled C. With the exported C text: 152.6 MB |
| pe-x64-shell32.dll | functions found | 34280 | 34261 | 32455 | zword | different discovery rules; zword candidates, Borer indexed, Ghidra non-external functions |
| pe-x64-shell32.dll | functions decompiled | 34280 | 34261 | 32452 | zword | zword complete+partial (failed 0, unsupported 0); Borer indexed minus panics; Ghidra timeouts 3 (30 s default), failures 0 |
| pe-x64-shell32.dll | share decompiled without timeout/failure | 100.0% | 100.0% | 100.0% | tie (zword, Borer) | zword counts partial as decompiled here |

## 2 first answer

| binary | measure | zword | Borer | Ghidra | winner | note |
| --- | --- | ---: | ---: | ---: | --- | --- |
| pe-x64-notepad.exe | cold, one process: wall | 49.0 ms | 56.9 ms | 4.75 s | zword | Ghidra without auto-analysis, JVM -XX:TieredStopAtLevel=1 (3/3 ok); with default auto-analysis: 181.38 s |
| pe-x64-notepad.exe | cold: CPU | 26.1 ms | 54.1 ms | 4.30 s | zword | with auto-analysis: 39.82 s (JVM plus the decompiler processes alive at the answer; the analyzers' finished decompiler processes are not counted, so a lower bound) |
| pe-x64-notepad.exe | cold: peak RSS | 22.4 MiB | 59.1 MiB | 386.1 MiB | zword | with auto-analysis: 800.1 MiB |
| elf-x64-tar | cold, one process: wall | 35.4 ms | 134.4 ms | 5.67 s | zword | Ghidra without auto-analysis, JVM -XX:TieredStopAtLevel=1 (3/3 ok); with default auto-analysis: 32.63 s |
| elf-x64-tar | cold: CPU | 23.7 ms | 128.7 ms | 5.21 s | zword | with auto-analysis: 31.25 s (JVM plus the decompiler processes alive at the answer; the analyzers' finished decompiler processes are not counted, so a lower bound) |
| elf-x64-tar | cold: peak RSS | 20.0 MiB | 50.4 MiB | 431.6 MiB | zword | with auto-analysis: 591.1 MiB |
| macho-arm64-gofmt | cold, one process: wall | 102.5 ms | 264.2 ms | 6.77 s | zword | Ghidra without auto-analysis, JVM -XX:TieredStopAtLevel=1 (3/3 ok); with default auto-analysis: 100.09 s |
| macho-arm64-gofmt | cold: CPU | 76.5 ms | 253.7 ms | 6.20 s | zword | with auto-analysis: 81.33 s (JVM plus the decompiler processes alive at the answer; the analyzers' finished decompiler processes are not counted, so a lower bound) |
| macho-arm64-gofmt | cold: peak RSS | 23.8 MiB | 67.1 MiB | 428.0 MiB | zword | with auto-analysis: 684.3 MiB |
| elf-a64-gofmt | cold, one process: wall | 77.5 ms | 259.2 ms | 5.75 s | zword | Ghidra without auto-analysis, JVM -XX:TieredStopAtLevel=1 (3/3 ok); with default auto-analysis: 57.48 s |
| elf-a64-gofmt | cold: CPU | 54.1 ms | 244.1 ms | 5.28 s | zword | with auto-analysis: 55.65 s (JVM plus the decompiler processes alive at the answer; the analyzers' finished decompiler processes are not counted, so a lower bound) |
| elf-a64-gofmt | cold: peak RSS | 23.2 MiB | 63.7 MiB | 420.4 MiB | zword | with auto-analysis: 577.8 MiB |
| pe-x64-ntdll.dll | cold, one process: wall | 102.4 ms | 461.2 ms | 5.64 s | zword | Ghidra without auto-analysis, JVM -XX:TieredStopAtLevel=1 (3/3 ok); with default auto-analysis: 91.76 s |
| pe-x64-ntdll.dll | cold: CPU | 88.2 ms | 444.0 ms | 5.17 s | zword | with auto-analysis: 78.60 s (JVM plus the decompiler processes alive at the answer; the analyzers' finished decompiler processes are not counted, so a lower bound) |
| pe-x64-ntdll.dll | cold: peak RSS | 26.7 MiB | 72.1 MiB | 420.0 MiB | zword | with auto-analysis: 761.1 MiB |
| elf-x64-python3.12 | cold, one process: wall | 152.0 ms | 1.28 s | 8.43 s | zword | Ghidra without auto-analysis, JVM -XX:TieredStopAtLevel=1 (3/3 ok); with default auto-analysis: 4889.16 s |
| elf-x64-python3.12 | cold: CPU | 124.0 ms | 1.23 s | 7.90 s | zword | with auto-analysis: 237.20 s (JVM plus the decompiler processes alive at the answer; the analyzers' finished decompiler processes are not counted, so a lower bound) |
| elf-x64-python3.12 | cold: peak RSS | 34.2 MiB | 132.3 MiB | 447.5 MiB | zword | with auto-analysis: 816.9 MiB |
| macho-arm64-BootabilityBrain | cold, one process: wall | 59.6 ms | 748.5 ms | 8.30 s | zword | Ghidra without auto-analysis, JVM -XX:TieredStopAtLevel=1 (3/3 ok); with default auto-analysis: 293.82 s |
| macho-arm64-BootabilityBrain | cold: CPU | 43.7 ms | 721.2 ms | 7.69 s | zword | with auto-analysis: 168.89 s (JVM plus the decompiler processes alive at the answer; the analyzers' finished decompiler processes are not counted, so a lower bound) |
| macho-arm64-BootabilityBrain | cold: peak RSS | 27.5 MiB | 107.5 MiB | 440.0 MiB | zword | with auto-analysis: 866.3 MiB |
| pe-x64-shell32.dll | cold, one process: wall | 129.4 ms | 1.96 s | 9.36 s | zword | Ghidra without auto-analysis, JVM -XX:TieredStopAtLevel=1 (3/3 ok); with default auto-analysis: 654.71 s |
| pe-x64-shell32.dll | cold: CPU | 106.4 ms | 1.89 s | 8.78 s | zword | with auto-analysis: 256.84 s (JVM plus the decompiler processes alive at the answer; the analyzers' finished decompiler processes are not counted, so a lower bound) |
| pe-x64-shell32.dll | cold: peak RSS | 29.2 MiB | 212.0 MiB | 441.7 MiB | zword | with auto-analysis: 4039.3 MiB |

## 3 warm read

| binary | measure | zword | Borer | Ghidra | winner | note |
| --- | --- | ---: | ---: | ---: | --- | --- |
| pe-x64-notepad.exe | CLI, fresh process on the durable store: wall | 8.7 ms | 56.8 ms | 3.83 s | zword | Ghidra: analyzeHeadless -process on the saved project, -noanalysis -readOnly, decompile one function; JVM -XX:TieredStopAtLevel=1 |
| pe-x64-notepad.exe | CLI: CPU | 7.6 ms | 53.9 ms | 3.47 s | zword |  |
| pe-x64-notepad.exe | CLI: peak RSS | 16.3 MiB | 59.2 MiB | 319.7 MiB | zword |  |
| pe-x64-notepad.exe | live process: wall per read | 0.1 ms | 0.6 ms | 72.6 ms | zword | zword/Borer: stdio MCP server; Ghidra: one analyzeHeadless process serving requests on stdin |
| pe-x64-notepad.exe | live process: peak RSS | 21.4 MiB | 79.6 MiB | 373.4 MiB | zword |  |
| elf-x64-tar | CLI, fresh process on the durable store: wall | 8.7 ms | 106.9 ms | 4.13 s | zword | Ghidra: analyzeHeadless -process on the saved project, -noanalysis -readOnly, decompile one function; JVM -XX:TieredStopAtLevel=1 |
| elf-x64-tar | CLI: CPU | 7.7 ms | 102.4 ms | 3.73 s | zword |  |
| elf-x64-tar | CLI: peak RSS | 16.2 MiB | 51.6 MiB | 378.9 MiB | zword |  |
| elf-x64-tar | live process: wall per read | 0.2 ms | 0.9 ms | 25.0 ms | zword | zword/Borer: stdio MCP server; Ghidra: one analyzeHeadless process serving requests on stdin |
| elf-x64-tar | live process: peak RSS | 20.8 MiB | 66.4 MiB | 406.5 MiB | zword |  |
| macho-arm64-gofmt | CLI, fresh process on the durable store: wall | 18.3 ms | 291.3 ms | 4.47 s | zword | Ghidra: analyzeHeadless -process on the saved project, -noanalysis -readOnly, decompile one function; JVM -XX:TieredStopAtLevel=1 |
| macho-arm64-gofmt | CLI: CPU | 16.8 ms | 279.0 ms | 4.05 s | zword |  |
| macho-arm64-gofmt | CLI: peak RSS | 18.8 MiB | 65.9 MiB | 324.5 MiB | zword |  |
| macho-arm64-gofmt | live process: wall per read | 0.1 ms | 0.8 ms | 50.7 ms | zword | zword/Borer: stdio MCP server; Ghidra: one analyzeHeadless process serving requests on stdin |
| macho-arm64-gofmt | live process: peak RSS | 24.9 MiB | 79.4 MiB | 393.8 MiB | zword |  |
| elf-a64-gofmt | CLI, fresh process on the durable store: wall | 9.3 ms | 254.4 ms | 3.79 s | zword | Ghidra: analyzeHeadless -process on the saved project, -noanalysis -readOnly, decompile one function; JVM -XX:TieredStopAtLevel=1 |
| elf-a64-gofmt | CLI: CPU | 8.3 ms | 244.4 ms | 3.41 s | zword |  |
| elf-a64-gofmt | CLI: peak RSS | 16.6 MiB | 63.5 MiB | 319.6 MiB | zword |  |
| elf-a64-gofmt | live process: wall per read | 0.1 ms | 1.2 ms | 16.9 ms | zword | zword/Borer: stdio MCP server; Ghidra: one analyzeHeadless process serving requests on stdin |
| elf-a64-gofmt | live process: peak RSS | 22.8 MiB | 75.6 MiB | 359.8 MiB | zword |  |
| pe-x64-ntdll.dll | CLI, fresh process on the durable store: wall | 8.8 ms | 416.6 ms | 4.15 s | zword | Ghidra: analyzeHeadless -process on the saved project, -noanalysis -readOnly, decompile one function; JVM -XX:TieredStopAtLevel=1 |
| pe-x64-ntdll.dll | CLI: CPU | 7.8 ms | 393.2 ms | 3.77 s | zword |  |
| pe-x64-ntdll.dll | CLI: peak RSS | 16.1 MiB | 74.0 MiB | 375.2 MiB | zword |  |
| pe-x64-ntdll.dll | live process: wall per read | 0.1 ms | 0.7 ms | 23.4 ms | zword | zword/Borer: stdio MCP server; Ghidra: one analyzeHeadless process serving requests on stdin |
| pe-x64-ntdll.dll | live process: peak RSS | 20.8 MiB | 91.1 MiB | 410.0 MiB | zword |  |
| elf-x64-python3.12 | CLI, fresh process on the durable store: wall | 9.9 ms | 1.26 s | 4.34 s | zword | Ghidra: analyzeHeadless -process on the saved project, -noanalysis -readOnly, decompile one function; JVM -XX:TieredStopAtLevel=1 |
| elf-x64-python3.12 | CLI: CPU | 8.8 ms | 1.22 s | 3.93 s | zword |  |
| elf-x64-python3.12 | CLI: peak RSS | 16.9 MiB | 132.1 MiB | 375.4 MiB | zword |  |
| elf-x64-python3.12 | live process: wall per read | 0.1 ms | 0.7 ms | 42.4 ms | zword | zword/Borer: stdio MCP server; Ghidra: one analyzeHeadless process serving requests on stdin |
| elf-x64-python3.12 | live process: peak RSS | 22.3 MiB | 141.4 MiB | 410.0 MiB | zword |  |
| macho-arm64-BootabilityBrain | CLI, fresh process on the durable store: wall | 24.6 ms | 760.0 ms | 4.01 s | zword | Ghidra: analyzeHeadless -process on the saved project, -noanalysis -readOnly, decompile one function; JVM -XX:TieredStopAtLevel=1 |
| macho-arm64-BootabilityBrain | CLI: CPU | 22.9 ms | 722.0 ms | 3.62 s | zword |  |
| macho-arm64-BootabilityBrain | CLI: peak RSS | 23.7 MiB | 107.8 MiB | 370.5 MiB | zword |  |
| macho-arm64-BootabilityBrain | live process: wall per read | 0.2 ms | 0.6 ms | 84.0 ms | zword | zword/Borer: stdio MCP server; Ghidra: one analyzeHeadless process serving requests on stdin |
| macho-arm64-BootabilityBrain | live process: peak RSS | 29.9 MiB | 126.0 MiB | 406.3 MiB | zword |  |
| pe-x64-shell32.dll | CLI, fresh process on the durable store: wall | 10.0 ms | 1.98 s | 4.21 s | zword | Ghidra: analyzeHeadless -process on the saved project, -noanalysis -readOnly, decompile one function; JVM -XX:TieredStopAtLevel=1 |
| pe-x64-shell32.dll | CLI: CPU | 9.0 ms | 1.91 s | 3.81 s | zword |  |
| pe-x64-shell32.dll | CLI: peak RSS | 17.0 MiB | 212.0 MiB | 375.4 MiB | zword |  |
| pe-x64-shell32.dll | live process: wall per read | 0.2 ms | 0.7 ms | 51.5 ms | zword | zword/Borer: stdio MCP server; Ghidra: one analyzeHeadless process serving requests on stdin |
| pe-x64-shell32.dll | live process: peak RSS | 23.6 MiB | 228.8 MiB | 402.9 MiB | zword |  |

## 4 quality

| binary | measure | zword | Borer | Ghidra | winner | note |
| --- | --- | ---: | ---: | ---: | --- | --- |
| pe-x64-notepad.exe | share with any output | 100.0% | 100.0% | 100.0% | tie (zword, Borer, Ghidra) | n=200; Ghidra texts: {'ok': 200}, functions Ghidra lacked and the export created: 1 |
| pe-x64-notepad.exe | share structured (control keyword, no goto, no raw fallback) | 62.5% | 59.5% | 51.0% | zword |  |
| pe-x64-notepad.exe | share goto-free and fallback-free | 97.5% | 94.5% | 85.0% | zword |  |
| pe-x64-notepad.exe | lines per instruction (median) | 0.520 | 0.525 | 0.657 | zword |  |
| pe-x64-notepad.exe | share with named call targets | 76.3% | 62.5% | 64.6% | zword |  |
| pe-x64-notepad.exe | share with call arguments | 94.9% | 93.2% | 93.1% | zword |  |
| elf-x64-tar | share with any output | 100.0% | 100.0% | 100.0% | tie (zword, Borer, Ghidra) | n=200; Ghidra texts: {'ok': 200}, functions Ghidra lacked and the export created: 67 |
| elf-x64-tar | share structured (control keyword, no goto, no raw fallback) | 67.5% | 53.0% | 45.0% | zword |  |
| elf-x64-tar | share goto-free and fallback-free | 84.0% | 70.0% | 60.0% | zword |  |
| elf-x64-tar | lines per instruction (median) | 0.576 | 0.562 | 0.606 | Borer |  |
| elf-x64-tar | share with named call targets | 84.4% | 83.8% | 86.3% | Ghidra |  |
| elf-x64-tar | share with call arguments | 91.6% | 90.5% | 87.9% | zword |  |
| macho-arm64-gofmt | share with any output | 100.0% | 100.0% | 100.0% | tie (zword, Borer, Ghidra) | n=200; Ghidra texts: {'ok': 200}, functions Ghidra lacked and the export created: 0 |
| macho-arm64-gofmt | share structured (control keyword, no goto, no raw fallback) | 78.5% | 65.0% | 65.0% | zword |  |
| macho-arm64-gofmt | share goto-free and fallback-free | 94.5% | 80.5% | 81.0% | zword |  |
| macho-arm64-gofmt | lines per instruction (median) | 0.660 | 0.657 | 0.976 | Borer |  |
| macho-arm64-gofmt | share with named call targets | 100.0% | 100.0% | 99.4% | tie (zword, Borer) |  |
| macho-arm64-gofmt | share with call arguments | 98.8% | 96.5% | 90.2% | zword |  |
| elf-a64-gofmt | share with any output | 100.0% | 100.0% | 99.5% | tie (zword, Borer) | n=200; Ghidra texts: {'ok': 199, 'no_function': 1}, functions Ghidra lacked and the export created: 54 |
| elf-a64-gofmt | share structured (control keyword, no goto, no raw fallback) | 87.0% | 76.0% | 66.5% | zword |  |
| elf-a64-gofmt | share goto-free and fallback-free | 96.5% | 85.0% | 75.0% | zword |  |
| elf-a64-gofmt | lines per instruction (median) | 0.647 | 0.683 | 0.957 | zword |  |
| elf-a64-gofmt | share with named call targets | 99.4% | 99.5% | 17.7% | Borer |  |
| elf-a64-gofmt | share with call arguments | 98.9% | 97.3% | 85.1% | zword |  |
| pe-x64-ntdll.dll | share with any output | 100.0% | 100.0% | 100.0% | tie (zword, Borer, Ghidra) | n=200; Ghidra texts: {'ok': 200}, functions Ghidra lacked and the export created: 0 |
| pe-x64-ntdll.dll | share structured (control keyword, no goto, no raw fallback) | 76.5% | 71.0% | 60.0% | zword |  |
| pe-x64-ntdll.dll | share goto-free and fallback-free | 92.0% | 87.0% | 74.0% | zword |  |
| pe-x64-ntdll.dll | lines per instruction (median) | 0.583 | 0.571 | 0.707 | Borer |  |
| pe-x64-ntdll.dll | share with named call targets | 76.6% | 75.2% | 66.5% | zword |  |
| pe-x64-ntdll.dll | share with call arguments | 98.6% | 97.9% | 81.7% | zword |  |
| elf-x64-python3.12 | share with any output | 100.0% | 100.0% | 100.0% | tie (zword, Borer, Ghidra) | n=200; Ghidra texts: {'ok': 200}, functions Ghidra lacked and the export created: 121 |
| elf-x64-python3.12 | share structured (control keyword, no goto, no raw fallback) | 67.0% | 37.5% | 47.5% | zword |  |
| elf-x64-python3.12 | share goto-free and fallback-free | 93.5% | 63.0% | 72.0% | zword |  |
| elf-x64-python3.12 | lines per instruction (median) | 0.500 | 0.536 | 0.678 | zword |  |
| elf-x64-python3.12 | share with named call targets | 89.1% | 88.4% | 89.8% | Ghidra |  |
| elf-x64-python3.12 | share with call arguments | 99.4% | 97.1% | 84.7% | zword |  |
| macho-arm64-BootabilityBrain | share with any output | 100.0% | 100.0% | 100.0% | tie (zword, Borer, Ghidra) | n=200; Ghidra texts: {'ok': 200}, functions Ghidra lacked and the export created: 0 |
| macho-arm64-BootabilityBrain | share structured (control keyword, no goto, no raw fallback) | 44.0% | 35.0% | 36.5% | zword |  |
| macho-arm64-BootabilityBrain | share goto-free and fallback-free | 98.5% | 78.0% | 84.5% | zword |  |
| macho-arm64-BootabilityBrain | lines per instruction (median) | 0.333 | 0.519 | 0.667 | zword |  |
| macho-arm64-BootabilityBrain | share with named call targets | 96.5% | 100.0% | 89.7% | Borer |  |
| macho-arm64-BootabilityBrain | share with call arguments | 98.2% | 91.0% | 90.3% | zword |  |
| pe-x64-shell32.dll | share with any output | 100.0% | 100.0% | 100.0% | tie (zword, Borer, Ghidra) | n=200; Ghidra texts: {'ok': 200}, functions Ghidra lacked and the export created: 12 |
| pe-x64-shell32.dll | share structured (control keyword, no goto, no raw fallback) | 60.5% | 56.5% | 57.5% | zword |  |
| pe-x64-shell32.dll | share goto-free and fallback-free | 100.0% | 96.5% | 89.5% | zword |  |
| pe-x64-shell32.dll | lines per instruction (median) | 0.500 | 0.500 | 0.644 | tie (zword, Borer) |  |
| pe-x64-shell32.dll | share with named call targets | 62.8% | 50.0% | 44.7% | zword |  |
| pe-x64-shell32.dll | share with call arguments | 98.9% | 97.3% | 86.2% | zword |  |

## 5 native replay

| binary | measure | zword | Borer | Ghidra | winner | note |
| --- | --- | ---: | ---: | ---: | --- | --- |
| pe-x64-notepad.exe | seed 20261119: functions passing replay (every input agrees) | 88 | 65 | 77 | zword | of 100 sampled; 88 replayable |
| pe-x64-notepad.exe | seed 20261119: functions structured AND passing | 56 | 42 | 42 | zword |  |
| pe-x64-notepad.exe | seed 20261119: functions whose text compiles as C | 100 | 95 | 97 | zword |  |
| pe-x64-notepad.exe | seed 20261119: functions whose text ran to the end on an input | 88 | 84 | 88 | tie (zword, Ghidra) |  |
| elf-x64-tar | seed 20261119: functions passing replay (every input agrees) | 81 | 56 | 73 | zword | of 100 sampled; 84 replayable |
| elf-x64-tar | seed 20261119: functions structured AND passing | 62 | 30 | 30 | zword |  |
| elf-x64-tar | seed 20261119: functions whose text compiles as C | 100 | 89 | 97 | zword |  |
| elf-x64-tar | seed 20261119: functions whose text ran to the end on an input | 81 | 72 | 79 | zword |  |
| macho-arm64-gofmt | seed 20261119: functions passing replay (every input agrees) | 77 | 66 | 40 | zword | of 100 sampled; 84 replayable |
| macho-arm64-gofmt | seed 20261119: functions structured AND passing | 61 | 45 | 25 | zword |  |
| macho-arm64-gofmt | seed 20261119: functions whose text compiles as C | 100 | 96 | 85 | zword |  |
| macho-arm64-gofmt | seed 20261119: functions whose text ran to the end on an input | 78 | 77 | 60 | zword |  |
| elf-a64-gofmt | seed 20261119: functions passing replay (every input agrees) | 73 | 55 | 53 | zword | of 100 sampled; 84 replayable |
| elf-a64-gofmt | seed 20261119: functions structured AND passing | 61 | 41 | 36 | zword |  |
| elf-a64-gofmt | seed 20261119: functions whose text compiles as C | 100 | 96 | 97 | zword |  |
| elf-a64-gofmt | seed 20261119: functions whose text ran to the end on an input | 77 | 73 | 71 | zword |  |
| pe-x64-ntdll.dll | seed 20261119: functions passing replay (every input agrees) | 72 | 55 | 62 | zword | of 100 sampled; 74 replayable |
| pe-x64-ntdll.dll | seed 20261119: functions structured AND passing | 53 | 36 | 40 | zword |  |
| pe-x64-ntdll.dll | seed 20261119: functions whose text compiles as C | 100 | 88 | 100 | tie (zword, Ghidra) |  |
| pe-x64-ntdll.dll | seed 20261119: functions whose text ran to the end on an input | 72 | 65 | 70 | zword |  |
| elf-x64-python3.12 | seed 20261119: functions passing replay (every input agrees) | 55 | 51 | 53 | zword | of 100 sampled; 56 replayable |
| elf-x64-python3.12 | seed 20261119: functions structured AND passing | 42 | 18 | 24 | zword |  |
| elf-x64-python3.12 | seed 20261119: functions whose text compiles as C | 100 | 98 | 100 | tie (zword, Ghidra) |  |
| elf-x64-python3.12 | seed 20261119: functions whose text ran to the end on an input | 56 | 53 | 54 | zword |  |
| macho-arm64-BootabilityBrain | seed 20261119: functions passing replay (every input agrees) | 75 | 52 | 62 | zword | of 100 sampled; 92 replayable |
| macho-arm64-BootabilityBrain | seed 20261119: functions structured AND passing | 30 | 17 | 22 | zword |  |
| macho-arm64-BootabilityBrain | seed 20261119: functions whose text compiles as C | 100 | 82 | 96 | zword |  |
| macho-arm64-BootabilityBrain | seed 20261119: functions whose text ran to the end on an input | 88 | 71 | 81 | zword |  |
| pe-x64-shell32.dll | seed 20261119: functions passing replay (every input agrees) | 85 | 65 | 75 | zword | of 100 sampled; 95 replayable |
| pe-x64-shell32.dll | seed 20261119: functions structured AND passing | 50 | 34 | 40 | zword |  |
| pe-x64-shell32.dll | seed 20261119: functions whose text compiles as C | 100 | 95 | 98 | zword |  |
| pe-x64-shell32.dll | seed 20261119: functions whose text ran to the end on an input | 95 | 90 | 89 | zword |  |
| pe-x64-notepad.exe | seed 20261120: functions passing replay (every input agrees) | 87 | 57 | 76 | zword | of 100 sampled; 88 replayable |
| pe-x64-notepad.exe | seed 20261120: functions structured AND passing | 54 | 34 | 43 | zword |  |
| pe-x64-notepad.exe | seed 20261120: functions whose text compiles as C | 100 | 88 | 98 | zword |  |
| pe-x64-notepad.exe | seed 20261120: functions whose text ran to the end on an input | 87 | 77 | 85 | zword |  |
| elf-x64-tar | seed 20261120: functions passing replay (every input agrees) | 82 | 63 | 76 | zword | of 100 sampled; 83 replayable |
| elf-x64-tar | seed 20261120: functions structured AND passing | 64 | 38 | 38 | zword |  |
| elf-x64-tar | seed 20261120: functions whose text compiles as C | 100 | 92 | 100 | tie (zword, Ghidra) |  |
| elf-x64-tar | seed 20261120: functions whose text ran to the end on an input | 82 | 76 | 81 | zword |  |
| macho-arm64-gofmt | seed 20261120: functions passing replay (every input agrees) | 81 | 64 | 36 | zword | of 100 sampled; 85 replayable |
| macho-arm64-gofmt | seed 20261120: functions structured AND passing | 64 | 43 | 17 | zword |  |
| macho-arm64-gofmt | seed 20261120: functions whose text compiles as C | 100 | 94 | 85 | zword |  |
| macho-arm64-gofmt | seed 20261120: functions whose text ran to the end on an input | 81 | 77 | 64 | zword |  |
| elf-a64-gofmt | seed 20261120: functions passing replay (every input agrees) | 75 | 55 | 44 | zword | of 100 sampled; 81 replayable |
| elf-a64-gofmt | seed 20261120: functions structured AND passing | 57 | 35 | 23 | zword |  |
| elf-a64-gofmt | seed 20261120: functions whose text compiles as C | 100 | 100 | 95 | tie (zword, Borer) |  |
| elf-a64-gofmt | seed 20261120: functions whose text ran to the end on an input | 77 | 74 | 66 | zword |  |
| pe-x64-ntdll.dll | seed 20261120: functions passing replay (every input agrees) | 60 | 44 | 56 | zword | of 100 sampled; 65 replayable |
| pe-x64-ntdll.dll | seed 20261120: functions structured AND passing | 45 | 29 | 33 | zword |  |
| pe-x64-ntdll.dll | seed 20261120: functions whose text compiles as C | 100 | 82 | 100 | tie (zword, Ghidra) |  |
| pe-x64-ntdll.dll | seed 20261120: functions whose text ran to the end on an input | 62 | 53 | 63 | Ghidra |  |
| elf-x64-python3.12 | seed 20261120: functions passing replay (every input agrees) | 57 | 46 | 55 | zword | of 100 sampled; 58 replayable |
| elf-x64-python3.12 | seed 20261120: functions structured AND passing | 39 | 15 | 24 | zword |  |
| elf-x64-python3.12 | seed 20261120: functions whose text compiles as C | 100 | 96 | 99 | zword |  |
| elf-x64-python3.12 | seed 20261120: functions whose text ran to the end on an input | 58 | 55 | 56 | zword |  |
| macho-arm64-BootabilityBrain | seed 20261120: functions passing replay (every input agrees) | 73 | 59 | 63 | zword | of 100 sampled; 89 replayable |
| macho-arm64-BootabilityBrain | seed 20261120: functions structured AND passing | 26 | 16 | 15 | zword |  |
| macho-arm64-BootabilityBrain | seed 20261120: functions whose text compiles as C | 100 | 92 | 94 | zword |  |
| macho-arm64-BootabilityBrain | seed 20261120: functions whose text ran to the end on an input | 85 | 79 | 79 | zword |  |
| pe-x64-shell32.dll | seed 20261120: functions passing replay (every input agrees) | 82 | 65 | 73 | zword | of 100 sampled; 90 replayable |
| pe-x64-shell32.dll | seed 20261120: functions structured AND passing | 46 | 35 | 39 | zword |  |
| pe-x64-shell32.dll | seed 20261120: functions whose text compiles as C | 100 | 97 | 100 | tie (zword, Ghidra) |  |
| pe-x64-shell32.dll | seed 20261120: functions whose text ran to the end on an input | 90 | 88 | 86 | zword |  |
| all eight | seed 20261119: functions whose text compiles as C (total) | 800 | 739 | 770 | zword |  |
| all eight | seed 20261119: functions passing replay (every input agrees) (total) | 606 | 465 | 495 | zword |  |
| all eight | seed 20261119: functions whose text ran to the end on an input (total) | 635 | 585 | 592 | zword |  |
| all eight | seed 20261119: functions structured AND passing (total) | 415 | 263 | 259 | zword |  |
| all eight | seed 20261120: functions whose text compiles as C (total) | 800 | 741 | 771 | zword |  |
| all eight | seed 20261120: functions passing replay (every input agrees) (total) | 597 | 453 | 479 | zword |  |
| all eight | seed 20261120: functions whose text ran to the end on an input (total) | 622 | 579 | 580 | zword |  |
| all eight | seed 20261120: functions structured AND passing (total) | 395 | 245 | 232 | zword |  |

## 6 agent task

| binary | measure | zword | Borer | Ghidra | winner | note |
| --- | --- | ---: | ---: | ---: | --- | --- |
| pe-x64-notepad.exe | find_function_by_name: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| pe-x64-notepad.exe | find_function_by_name: CLI warm wall | 5.9 ms | 42.6 ms | 3.57 s | zword |  |
| pe-x64-notepad.exe | find_function_by_name: CLI cold wall | 20.4 ms | 43.6 ms | 181.38 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| pe-x64-notepad.exe | find_function_by_name: live wall per call | 0.1 ms | 0.5 ms | 0.9 ms | zword |  |
| pe-x64-notepad.exe | find_by_string: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| pe-x64-notepad.exe | find_by_string: CLI warm wall | 5.9 ms | 43.4 ms | 3.45 s | zword |  |
| pe-x64-notepad.exe | find_by_string: CLI cold wall | 31.8 ms | 44.5 ms | 181.39 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| pe-x64-notepad.exe | find_by_string: live wall per call | 0.1 ms | 0.4 ms | 38.2 ms | zword |  |
| pe-x64-notepad.exe | find_by_address: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| pe-x64-notepad.exe | find_by_address: CLI warm wall | 8.3 ms | 46.1 ms | 3.43 s | zword |  |
| pe-x64-notepad.exe | find_by_address: CLI cold wall | 22.0 ms | 42.9 ms | 181.39 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| pe-x64-notepad.exe | find_by_address: live wall per call | 0.1 ms | 0.4 ms | 0.9 ms | zword |  |
| pe-x64-notepad.exe | decompile: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| pe-x64-notepad.exe | decompile: CLI warm wall | 6.2 ms | 66.3 ms | 3.87 s | zword |  |
| pe-x64-notepad.exe | decompile: CLI cold wall | 58.6 ms | 54.7 ms | 181.38 s | Borer | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| pe-x64-notepad.exe | decompile: live wall per call | 0.1 ms | 0.7 ms | 34.0 ms | zword |  |
| pe-x64-notepad.exe | xrefs_to: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| pe-x64-notepad.exe | xrefs_to: CLI warm wall | 5.9 ms | 56.7 ms | 3.57 s | zword |  |
| pe-x64-notepad.exe | xrefs_to: CLI cold wall | 21.9 ms | 46.1 ms | 181.40 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| pe-x64-notepad.exe | xrefs_to: live wall per call | 0.1 ms | 0.4 ms | 1.1 ms | zword |  |
| pe-x64-notepad.exe | callers: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| pe-x64-notepad.exe | callers: CLI warm wall | 10.7 ms | 45.3 ms | 3.53 s | zword |  |
| pe-x64-notepad.exe | callers: CLI cold wall | 29.6 ms | 46.7 ms | 181.40 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| pe-x64-notepad.exe | callers: live wall per call | 0.1 ms | 0.5 ms | 0.2 ms | zword |  |
| elf-x64-tar | find_function_by_name: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| elf-x64-tar | find_function_by_name: CLI warm wall | 6.0 ms | 92.3 ms | 3.99 s | zword |  |
| elf-x64-tar | find_function_by_name: CLI cold wall | 25.5 ms | 93.8 ms | 32.63 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| elf-x64-tar | find_function_by_name: live wall per call | 0.1 ms | 0.8 ms | 6.0 ms | zword |  |
| elf-x64-tar | find_by_string: answered correctly in one call | yes | yes | no | tie (zword, Borer) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged False, live False) |
| elf-x64-tar | find_by_string: CLI warm wall | 6.1 ms | 96.9 ms | 3.71 s | zword |  |
| elf-x64-tar | find_by_string: CLI cold wall | 39.7 ms | 92.1 ms | 32.66 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| elf-x64-tar | find_by_string: live wall per call | 0.1 ms | 0.4 ms | 31.7 ms | zword |  |
| elf-x64-tar | find_by_address: answered correctly in one call | yes | yes | no | tie (zword, Borer) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live False) |
| elf-x64-tar | find_by_address: CLI warm wall | 10.7 ms | 92.9 ms | 3.73 s | zword |  |
| elf-x64-tar | find_by_address: CLI cold wall | 30.8 ms | 92.3 ms | 32.66 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| elf-x64-tar | find_by_address: live wall per call | 0.2 ms | 0.4 ms | 0.4 ms | zword |  |
| elf-x64-tar | decompile: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| elf-x64-tar | decompile: CLI warm wall | 6.4 ms | 102.3 ms | 4.14 s | zword |  |
| elf-x64-tar | decompile: CLI cold wall | 33.6 ms | 101.5 ms | 32.63 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| elf-x64-tar | decompile: live wall per call | 0.3 ms | 0.7 ms | 24.7 ms | zword |  |
| elf-x64-tar | xrefs_to: answered correctly in one call | yes | yes | no | tie (zword, Borer) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged False, live False) |
| elf-x64-tar | xrefs_to: CLI warm wall | 5.8 ms | 92.5 ms | 3.83 s | zword |  |
| elf-x64-tar | xrefs_to: CLI cold wall | 36.5 ms | 93.7 ms | 32.66 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| elf-x64-tar | xrefs_to: live wall per call | 0.2 ms | 0.4 ms | 0.1 ms | Ghidra |  |
| elf-x64-tar | callers: answered correctly in one call | yes | yes | no | tie (zword, Borer) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged False, live False) |
| elf-x64-tar | callers: CLI warm wall | 6.1 ms | 94.7 ms | 3.76 s | zword |  |
| elf-x64-tar | callers: CLI cold wall | 36.8 ms | 95.1 ms | 32.66 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| elf-x64-tar | callers: live wall per call | 0.1 ms | 0.5 ms | 0.3 ms | zword |  |
| macho-arm64-gofmt | find_function_by_name: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| macho-arm64-gofmt | find_function_by_name: CLI warm wall | 6.3 ms | 204.3 ms | 3.59 s | zword |  |
| macho-arm64-gofmt | find_function_by_name: CLI cold wall | 79.6 ms | 196.7 ms | 100.09 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| macho-arm64-gofmt | find_function_by_name: live wall per call | 0.2 ms | 0.9 ms | 1.8 ms | zword |  |
| macho-arm64-gofmt | find_by_string: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| macho-arm64-gofmt | find_by_string: CLI warm wall | 13.4 ms | 213.2 ms | 4.55 s | zword |  |
| macho-arm64-gofmt | find_by_string: CLI cold wall | 130.0 ms | 204.0 ms | 100.49 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| macho-arm64-gofmt | find_by_string: live wall per call | 0.2 ms | 0.6 ms | 352.4 ms | zword |  |
| macho-arm64-gofmt | find_by_address: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| macho-arm64-gofmt | find_by_address: CLI warm wall | 16.4 ms | 191.2 ms | 3.71 s | zword |  |
| macho-arm64-gofmt | find_by_address: CLI cold wall | 67.6 ms | 190.1 ms | 100.49 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| macho-arm64-gofmt | find_by_address: live wall per call | 0.1 ms | 0.4 ms | 0.3 ms | zword |  |
| macho-arm64-gofmt | decompile: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| macho-arm64-gofmt | decompile: CLI warm wall | 16.8 ms | 272.8 ms | 4.04 s | zword |  |
| macho-arm64-gofmt | decompile: CLI cold wall | 104.6 ms | 283.5 ms | 100.09 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| macho-arm64-gofmt | decompile: live wall per call | 0.2 ms | 1.1 ms | 43.3 ms | zword |  |
| macho-arm64-gofmt | xrefs_to: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| macho-arm64-gofmt | xrefs_to: CLI warm wall | 7.2 ms | 202.3 ms | 3.76 s | zword |  |
| macho-arm64-gofmt | xrefs_to: CLI cold wall | 77.1 ms | 233.5 ms | 100.49 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| macho-arm64-gofmt | xrefs_to: live wall per call | 0.1 ms | 0.4 ms | 1.1 ms | zword |  |
| macho-arm64-gofmt | callers: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| macho-arm64-gofmt | callers: CLI warm wall | 7.4 ms | 219.8 ms | 3.78 s | zword |  |
| macho-arm64-gofmt | callers: CLI cold wall | 90.9 ms | 212.0 ms | 100.49 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| macho-arm64-gofmt | callers: live wall per call | 0.2 ms | 0.6 ms | 0.2 ms | zword |  |
| elf-a64-gofmt | find_function_by_name: answered correctly in one call | yes | yes | no | tie (zword, Borer) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged False, live False) |
| elf-a64-gofmt | find_function_by_name: CLI warm wall | 5.8 ms | 190.2 ms | 4.04 s | zword |  |
| elf-a64-gofmt | find_function_by_name: CLI cold wall | 53.8 ms | 186.5 ms | 57.50 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| elf-a64-gofmt | find_function_by_name: live wall per call | 0.2 ms | 0.9 ms | 79.5 ms | zword |  |
| elf-a64-gofmt | find_by_string: answered correctly in one call | n/a | n/a | n/a | n/a | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged None, live None) |
| elf-a64-gofmt | find_by_string: CLI warm wall | n/a | n/a | n/a | n/a |  |
| elf-a64-gofmt | find_by_string: CLI cold wall | n/a | n/a | n/a | n/a | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| elf-a64-gofmt | find_by_string: live wall per call | n/a | n/a | n/a | n/a |  |
| elf-a64-gofmt | find_by_address: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| elf-a64-gofmt | find_by_address: CLI warm wall | 9.9 ms | 183.2 ms | 4.82 s | zword |  |
| elf-a64-gofmt | find_by_address: CLI cold wall | 58.2 ms | 181.8 ms | 57.50 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| elf-a64-gofmt | find_by_address: live wall per call | 0.1 ms | 0.7 ms | 0.6 ms | zword |  |
| elf-a64-gofmt | decompile: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| elf-a64-gofmt | decompile: CLI warm wall | 6.4 ms | 267.9 ms | 4.64 s | zword |  |
| elf-a64-gofmt | decompile: CLI cold wall | 78.9 ms | 254.9 ms | 57.48 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| elf-a64-gofmt | decompile: live wall per call | 0.2 ms | 0.6 ms | 17.9 ms | zword |  |
| elf-a64-gofmt | xrefs_to: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| elf-a64-gofmt | xrefs_to: CLI warm wall | 6.9 ms | 185.9 ms | 4.21 s | zword |  |
| elf-a64-gofmt | xrefs_to: CLI cold wall | 65.8 ms | 189.2 ms | 57.50 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| elf-a64-gofmt | xrefs_to: live wall per call | 0.1 ms | 0.4 ms | 0.9 ms | zword |  |
| elf-a64-gofmt | callers: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| elf-a64-gofmt | callers: CLI warm wall | 8.0 ms | 193.0 ms | 4.83 s | zword |  |
| elf-a64-gofmt | callers: CLI cold wall | 80.5 ms | 190.7 ms | 57.50 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| elf-a64-gofmt | callers: live wall per call | 0.1 ms | 0.6 ms | 0.2 ms | zword |  |
| pe-x64-ntdll.dll | find_function_by_name: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| pe-x64-ntdll.dll | find_function_by_name: CLI warm wall | 5.7 ms | 373.5 ms | 4.99 s | zword |  |
| pe-x64-ntdll.dll | find_function_by_name: CLI cold wall | 72.3 ms | 391.0 ms | 91.76 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| pe-x64-ntdll.dll | find_function_by_name: live wall per call | 0.1 ms | 0.8 ms | 0.6 ms | zword |  |
| pe-x64-ntdll.dll | find_by_string: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| pe-x64-ntdll.dll | find_by_string: CLI warm wall | 9.2 ms | 398.0 ms | 5.30 s | zword |  |
| pe-x64-ntdll.dll | find_by_string: CLI cold wall | 122.6 ms | 423.6 ms | 91.81 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| pe-x64-ntdll.dll | find_by_string: live wall per call | 0.1 ms | 0.4 ms | 70.6 ms | zword |  |
| pe-x64-ntdll.dll | find_by_address: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| pe-x64-ntdll.dll | find_by_address: CLI warm wall | 18.4 ms | 386.1 ms | 5.32 s | zword |  |
| pe-x64-ntdll.dll | find_by_address: CLI cold wall | 81.8 ms | 420.2 ms | 91.81 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| pe-x64-ntdll.dll | find_by_address: live wall per call | 0.1 ms | 0.4 ms | 0.4 ms | zword |  |
| pe-x64-ntdll.dll | decompile: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| pe-x64-ntdll.dll | decompile: CLI warm wall | 6.7 ms | 406.5 ms | 4.10 s | zword |  |
| pe-x64-ntdll.dll | decompile: CLI cold wall | 99.6 ms | 408.0 ms | 91.76 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| pe-x64-ntdll.dll | decompile: live wall per call | 0.1 ms | 0.6 ms | 14.7 ms | zword |  |
| pe-x64-ntdll.dll | xrefs_to: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| pe-x64-ntdll.dll | xrefs_to: CLI warm wall | 7.0 ms | 399.1 ms | 3.68 s | zword |  |
| pe-x64-ntdll.dll | xrefs_to: CLI cold wall | 93.3 ms | 417.9 ms | 91.81 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| pe-x64-ntdll.dll | xrefs_to: live wall per call | 0.1 ms | 0.5 ms | 0.9 ms | zword |  |
| pe-x64-ntdll.dll | callers: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| pe-x64-ntdll.dll | callers: CLI warm wall | 7.1 ms | 429.6 ms | 3.75 s | zword |  |
| pe-x64-ntdll.dll | callers: CLI cold wall | 99.2 ms | 405.8 ms | 91.81 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| pe-x64-ntdll.dll | callers: live wall per call | 0.1 ms | 0.6 ms | 0.2 ms | zword |  |
| elf-x64-python3.12 | find_function_by_name: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| elf-x64-python3.12 | find_function_by_name: CLI warm wall | 5.8 ms | 1.20 s | 4.54 s | zword |  |
| elf-x64-python3.12 | find_function_by_name: CLI cold wall | 123.6 ms | 1.20 s | 4889.16 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| elf-x64-python3.12 | find_function_by_name: live wall per call | 0.2 ms | 1.0 ms | 0.7 ms | zword |  |
| elf-x64-python3.12 | find_by_string: answered correctly in one call | yes | yes | no | tie (zword, Borer) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged False, live False) |
| elf-x64-python3.12 | find_by_string: CLI warm wall | 13.7 ms | 1.25 s | 4.38 s | zword |  |
| elf-x64-python3.12 | find_by_string: CLI cold wall | 223.8 ms | 1.21 s | 4889.43 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| elf-x64-python3.12 | find_by_string: live wall per call | 0.1 ms | 0.8 ms | 468.4 ms | zword |  |
| elf-x64-python3.12 | find_by_address: answered correctly in one call | yes | yes | no | tie (zword, Borer) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live False) |
| elf-x64-python3.12 | find_by_address: CLI warm wall | 11.6 ms | 1.19 s | 3.90 s | zword |  |
| elf-x64-python3.12 | find_by_address: CLI cold wall | 116.6 ms | 1.19 s | 4889.43 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| elf-x64-python3.12 | find_by_address: live wall per call | 0.2 ms | 0.5 ms | 0.6 ms | zword |  |
| elf-x64-python3.12 | decompile: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| elf-x64-python3.12 | decompile: CLI warm wall | 6.7 ms | 1.28 s | 4.19 s | zword |  |
| elf-x64-python3.12 | decompile: CLI cold wall | 157.4 ms | 1.28 s | 4889.16 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| elf-x64-python3.12 | decompile: live wall per call | 0.2 ms | 0.6 ms | 26.7 ms | zword |  |
| elf-x64-python3.12 | xrefs_to: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| elf-x64-python3.12 | xrefs_to: CLI warm wall | 10.0 ms | 1.26 s | 3.80 s | zword |  |
| elf-x64-python3.12 | xrefs_to: CLI cold wall | 172.1 ms | 1.24 s | 4889.43 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| elf-x64-python3.12 | xrefs_to: live wall per call | 0.2 ms | 0.5 ms | 0.3 ms | zword |  |
| elf-x64-python3.12 | callers: answered correctly in one call | yes | yes | no | tie (zword, Borer) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged False, live False) |
| elf-x64-python3.12 | callers: CLI warm wall | 10.4 ms | 1.25 s | 4.12 s | zword |  |
| elf-x64-python3.12 | callers: CLI cold wall | 175.7 ms | 1.27 s | 4889.43 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| elf-x64-python3.12 | callers: live wall per call | 0.1 ms | 0.8 ms | 0.2 ms | zword |  |
| macho-arm64-BootabilityBrain | find_function_by_name: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| macho-arm64-BootabilityBrain | find_function_by_name: CLI warm wall | 7.3 ms | 567.9 ms | 3.75 s | zword |  |
| macho-arm64-BootabilityBrain | find_function_by_name: CLI cold wall | 120.4 ms | 575.8 ms | 293.82 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| macho-arm64-BootabilityBrain | find_function_by_name: live wall per call | 0.2 ms | 1.2 ms | 1.0 ms | zword |  |
| macho-arm64-BootabilityBrain | find_by_string: answered correctly in one call | yes | yes | no | tie (zword, Borer) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged False, live False) |
| macho-arm64-BootabilityBrain | find_by_string: CLI warm wall | 15.0 ms | 572.5 ms | 4.38 s | zword |  |
| macho-arm64-BootabilityBrain | find_by_string: CLI cold wall | 208.6 ms | 568.1 ms | 294.21 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| macho-arm64-BootabilityBrain | find_by_string: live wall per call | 0.2 ms | 0.9 ms | 644.8 ms | zword |  |
| macho-arm64-BootabilityBrain | find_by_address: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| macho-arm64-BootabilityBrain | find_by_address: CLI warm wall | 14.0 ms | 563.0 ms | 3.69 s | zword |  |
| macho-arm64-BootabilityBrain | find_by_address: CLI cold wall | 117.2 ms | 557.9 ms | 294.21 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| macho-arm64-BootabilityBrain | find_by_address: live wall per call | 0.2 ms | 0.5 ms | 0.7 ms | zword |  |
| macho-arm64-BootabilityBrain | decompile: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| macho-arm64-BootabilityBrain | decompile: CLI warm wall | 25.7 ms | 763.6 ms | 3.92 s | zword |  |
| macho-arm64-BootabilityBrain | decompile: CLI cold wall | 54.8 ms | 752.3 ms | 293.82 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| macho-arm64-BootabilityBrain | decompile: live wall per call | 0.2 ms | 0.6 ms | 21.6 ms | zword |  |
| macho-arm64-BootabilityBrain | xrefs_to: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| macho-arm64-BootabilityBrain | xrefs_to: CLI warm wall | 10.5 ms | 598.9 ms | 3.67 s | zword |  |
| macho-arm64-BootabilityBrain | xrefs_to: CLI cold wall | 144.2 ms | 601.2 ms | 294.21 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| macho-arm64-BootabilityBrain | xrefs_to: live wall per call | 0.1 ms | 0.5 ms | 0.3 ms | zword |  |
| macho-arm64-BootabilityBrain | callers: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| macho-arm64-BootabilityBrain | callers: CLI warm wall | 12.9 ms | 596.6 ms | 3.59 s | zword |  |
| macho-arm64-BootabilityBrain | callers: CLI cold wall | 184.3 ms | 623.9 ms | 294.21 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| macho-arm64-BootabilityBrain | callers: live wall per call | 0.1 ms | 0.7 ms | 0.2 ms | zword |  |
| pe-x64-shell32.dll | find_function_by_name: answered correctly in one call | yes | yes | no | tie (zword, Borer) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged False, live False) |
| pe-x64-shell32.dll | find_function_by_name: CLI warm wall | 7.4 ms | 1.88 s | 3.89 s | zword |  |
| pe-x64-shell32.dll | find_function_by_name: CLI cold wall | 249.4 ms | 1.91 s | 654.78 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| pe-x64-shell32.dll | find_function_by_name: live wall per call | 0.2 ms | 1.2 ms | 139.2 ms | zword |  |
| pe-x64-shell32.dll | find_by_string: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| pe-x64-shell32.dll | find_by_string: CLI warm wall | 20.3 ms | 1.96 s | 4.08 s | zword |  |
| pe-x64-shell32.dll | find_by_string: CLI cold wall | 422.3 ms | 1.92 s | 654.92 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| pe-x64-shell32.dll | find_by_string: live wall per call | 0.2 ms | 0.8 ms | 201.0 ms | zword |  |
| pe-x64-shell32.dll | find_by_address: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| pe-x64-shell32.dll | find_by_address: CLI warm wall | 41.0 ms | 1.90 s | 3.87 s | zword |  |
| pe-x64-shell32.dll | find_by_address: CLI cold wall | 270.1 ms | 1.87 s | 654.92 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| pe-x64-shell32.dll | find_by_address: live wall per call | 0.1 ms | 0.7 ms | 0.6 ms | zword |  |
| pe-x64-shell32.dll | decompile: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| pe-x64-shell32.dll | decompile: CLI warm wall | 7.1 ms | 2.00 s | 4.13 s | zword |  |
| pe-x64-shell32.dll | decompile: CLI cold wall | 127.6 ms | 1.95 s | 654.71 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| pe-x64-shell32.dll | decompile: live wall per call | 0.2 ms | 0.8 ms | 21.0 ms | zword |  |
| pe-x64-shell32.dll | xrefs_to: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| pe-x64-shell32.dll | xrefs_to: CLI warm wall | 11.7 ms | 1.99 s | 3.87 s | zword |  |
| pe-x64-shell32.dll | xrefs_to: CLI cold wall | 334.1 ms | 1.99 s | 654.93 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| pe-x64-shell32.dll | xrefs_to: live wall per call | 0.1 ms | 0.5 ms | 0.2 ms | zword |  |
| pe-x64-shell32.dll | callers: answered correctly in one call | yes | yes | yes | tie (zword, Borer, Ghidra) | zword/Borer: batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate verdict of the cold one-call answer for the same builds; Ghidra: same rules, its answer from the analysed project (CLI warm; the cold process runs the same analysis and query; its own answer judged True, live True) |
| pe-x64-shell32.dll | callers: CLI warm wall | 17.7 ms | 1.98 s | 3.77 s | zword |  |
| pe-x64-shell32.dll | callers: CLI cold wall | 352.9 ms | 1.93 s | 654.93 s | zword | Ghidra cold = import + default auto-analysis + the answer (metric 1 process, one run) |
| pe-x64-shell32.dll | callers: live wall per call | 0.1 ms | 0.8 ms | 0.2 ms | zword |  |

## zword and Borer replay: this run against the batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate

| seed | binary | zword passed (batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate) | Borer passed (batch 11 (metric 6 on macho gofmt rerun by the batch 12 losses track) gate) |
| --- | --- | ---: | ---: |
| 20261119 | pe-x64-notepad.exe | 88 (88) | 65 (65) |
| 20261119 | elf-x64-tar | 81 (81) | 56 (56) |
| 20261119 | macho-arm64-gofmt | 77 (77) | 66 (66) |
| 20261119 | elf-a64-gofmt | 73 (73) | 55 (55) |
| 20261119 | pe-x64-ntdll.dll | 72 (72) | 55 (55) |
| 20261119 | elf-x64-python3.12 | 55 (55) | 51 (51) |
| 20261119 | macho-arm64-BootabilityBrain | 75 (75) | 52 (52) |
| 20261119 | pe-x64-shell32.dll | 85 (85) | 65 (65) |
| 20261120 | pe-x64-notepad.exe | 87 (87) | 57 (57) |
| 20261120 | elf-x64-tar | 82 (82) | 63 (63) |
| 20261120 | macho-arm64-gofmt | 81 (81) | 64 (64) |
| 20261120 | elf-a64-gofmt | 75 (75) | 55 (55) |
| 20261120 | pe-x64-ntdll.dll | 60 (60) | 44 (44) |
| 20261120 | elf-x64-python3.12 | 57 (57) | 46 (46) |
| 20261120 | macho-arm64-BootabilityBrain | 73 (73) | 59 (59) |
| 20261120 | pe-x64-shell32.dll | 82 (82) | 65 (65) |

## Every row Ghidra wins (8)

- 1 whole binary, macho-arm64-gofmt, functions found: zword 3254, Borer 3252, Ghidra 3321
- 1 whole binary, macho-arm64-gofmt, functions decompiled: zword 3254, Borer 3252, Ghidra 3321
- 1 whole binary, macho-arm64-BootabilityBrain, functions found: zword 13905, Borer 13952, Ghidra 14228
- 1 whole binary, macho-arm64-BootabilityBrain, functions decompiled: zword 13905, Borer 13952, Ghidra 14228
- 4 quality, elf-x64-tar, share with named call targets: zword 84.4%, Borer 83.8%, Ghidra 86.3%
- 4 quality, elf-x64-python3.12, share with named call targets: zword 89.1%, Borer 88.4%, Ghidra 89.8%
- 5 native replay, pe-x64-ntdll.dll, seed 20261120: functions whose text ran to the end on an input: zword 62, Borer 53, Ghidra 63
- 6 agent task, elf-x64-tar, xrefs_to: live wall per call: zword 0.2 ms, Borer 0.4 ms, Ghidra 0.1 ms

Rows where Ghidra ties for best: 55

