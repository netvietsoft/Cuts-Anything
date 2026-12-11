# Mainstream comparison: zword vs Borer, radare2, rizin, GhidraMCP, angr, RetDec

Generated 2026-11-21 23:43 from `/root/zword-bench/b7-bench/ms-out-2` by `benchmarks/replay/mainstream-compare/summarize.py`.

## Conditions

- Host: AMD Ryzen 9 9950X3D 16-Core Processor, 6.18.58.1-microsoft-standard-WSL2; every measured process pinned to CPU 30 (`taskset`), one process at a time.
- Load average (1 min) when units started: median 5.5, max 22.6 (other agents were using other CPUs; CPU time and RSS are the robust figures).
- Repetitions: 3 with medians; a run longer than 300.0 s, or a failed one, is not repeated (same rule for every tool).
- Budgets: sweep 900 s per tool and binary after the analysis (RetDec: 3600 s for its whole-program run), per-function decompile limit 60 CPU s (a timeout is a failure), sample texts 1200.0 s, per call 900 s.
- Sandbox: every process of every tool in the peer-harness bubblewrap (read-only /usr, tool and corpus; one writable directory; no network; --unshare-all), GNU time inside the sandbox around the tool (GhidraMCP: plus a /proc sampler over the JVM's process tree).

## Versions, SHA-256 and configurations

| tool | version | configuration | SHA-256 |
| --- | --- | --- | --- |
| zword | zword 0.1.0 (commit bbf46c8, x86_64-unknown-linux-gnu) (/root/zword-bench/src-bbf46c8/target/release) | import + sweep-prepare + sweep-run --all --workers 1; tasks: one-call CLI commands on the persisted store | `zword` 841f4b4945312688e75480c8c1e93ce0fb4fbbf81d7357abe775553ae3110e37<br>`zword-mcp` 05f863f1a9a05340e5bd5a556a75e2f4c607b18814c33cdf3eb39b3eb12c3282 |
| borer | 0.3.0 (sha256 7c160f4d5dc067855576567774b328539315986dd8aab5950176d8974c20cf6a) | borer index; tasks: one CLI command on the indexed state | `borer` 7c160f4d5dc067855576567774b328539315986dd8aab5950176d8974c20cf6a |
| radare2 | radare2 6.2.6 + r2ghidra 6.2.6 (ghidra-native 0.7.2) + r2dec 6.2.0 + r2mcp 1.9.0 | -e bin.relocs.apply=true; analysis `aaa` (rows; `aa`/`aaaa` in levels), r2ghidra `pdg`; first answer `af; pdg`; tasks on the persisted project (`Po`); radare2-mcp: r2mcp analyze level 2 | `radare2` 491bb26582edffc443708052baf7c4adeed1e44433770c8c3d9854c8cbf9c0c5<br>`r2mcp` 3878860d2cf590e53383ab349509ae1f2a1e08345d3a1d86c51fb137a37e896b<br>`r2ghidra-6.2.6.tar.xz` 4fe9aeb4ab226b6b552b5d61a284f9b6b08b20579bbac1bcaa6785bfe957991f<br>`radare2-6.2.6.tar.xz` 1a0e09c0f781337ae8cd3f4a1d295ac64344d0b019031f75755dbc8e246b9f8a<br>`r2dec-6.2.0-src-with-deps.zip` 3bca1319f3cd4e60050c2bdc62061cae2739e8bc85f654eecb26f4e374837559<br>`r2ghidra_sleigh-6.2.6.zip` dc824a89a0cdb589407932875da1e3e5eb86f8f8fa37e01920489a73b73efc2c<br>`radare2-mcp-1.9.0.tar.gz` c8fa0684d9d83bd39fdbe1e199f8c272cf1c161315ec96a1203b09e034e22eff |
| rizin | rizin 0.9.1 (rizin-src-v0.9.1.tar.xz sha256 7ac1cd7d...) + rz-ghidra 0.9.0 (rz-ghidra-src-v0.9.0.tar.gz sha256 6e1027bb...) + rizin-mcp 4ee627c (untagged); meson 1.12.1 buildtype=release, gcc 13.3 | analysis `aaa` (rows; `aa` in levels), rz-ghidra `pdg`; first answer `af; pdg`; tasks on the .rzdb project; rizin-mcp: open_file analysis=full | `rizin` b03422732d52b180377dcda08a7ae85e5f8cb5888499e2ef43d113f5c311b1d8<br>`rizin-mcp` 521cfae58dfb036905707da33ef90f085a063ad106b3bceb7312e3725375414c<br>`core_ghidra.so` f9ea608b91a42821476c27c980709554a497a2f5f413dbe53b0319d73436a50c<br>`rizin-src-v0.9.1.tar.xz` 7ac1cd7daca7afdda742e15478b1f747fc1f813e496fee71839d1e109e543dca<br>`rizin-v0.9.1-static-x86_64.tar.xz` 9102249a9f0b6319c5334a2e5cf8d9cc3f2035e1d3def027c41f6a90f647e8cf<br>`rz-ghidra-src-v0.9.0.tar.gz` 6e1027bb4901d866280881592b03f070f61aead77e9fd9a9661be3082fdf80f3 |
| ghidra-mcp | GhidraMCP 2.0 (1e980252087b2479a21b9ca6d82d5829538651a7) on Ghidra 12.1.4 PUBLIC | GhidraMCP --headless, default Ghidra auto-analysis, --ready-timeout raised so the first call blocks | `GhidraMCP-release-2-0.zip` ebf904fd6782e429e95a60a24fe0724b20c0acb2dedb304135a5281f6b5f2e72<br>`ghidra_12.1.4_PUBLIC_20260921.zip` ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db<br>`GhidraMCP.jar` 1d41bd86c33879f0e42658cd5e06bb57c5f3a128e5500dd76ab37b2b9db481f1 |
| angr | 10.0.7 (PyPI wheels, Python 3.12.3 venv) | Project(auto_load_libs=False), CFGFast(normalize=True, data_references=True, cross_references=True), Decompiler default options; state = pickled Project | `angr-10.0.7-cp312-abi3-manylinux_2_28_x86_64.whl` d3c1903eb9c8481ed650aa7d9502e7baeba8bc880e7c9576d2776b4ec0fd5e08<br>`manifest.tsv` 4558ac76322c8153ddc814ea243d0f3b8d06fdc789fe84b1d63a9264a1288aff |
| retdec | v5.0 (53e55b4b26e9b843787f0e06d867441e32b1604e), release asset SHA-256 e5a7dd82987ff52b8c714892277d0b1d0190ab778c03036d01eb69c7658ab1a5 | retdec-decompiler default pipeline (-s); first answer --select-ranges | `retdec-decompiler` 9d49ffcf106f92819aef84450c03174f68bdf477b1949b167f421e063badc274<br>`RetDec-v5.0-Linux-Release.tar.xz` e5a7dd82987ff52b8c714892277d0b1d0190ab778c03036d01eb69c7658ab1a5 |

## Tally of rows won (ties count for every tied tool)

zword 267; borer 50; radare2-mcp 35; radare2 27; rizin 25; rizin-mcp 23; angr 15; ghidra-mcp 11; radare2-pdd 6; retdec 3;

## Agent tasks overall (every binary, every task with a target)

| tool | answered | correct | complete in one call | median bytes of a correct answer | total calls |
| --- | ---: | ---: | ---: | ---: | ---: |
| zword | 47 | 47 | 47 | 1,319 | 47 |
| borer | 47 | 46 | 41 | 286 | 52 |
| radare2 | 47 | 40 | 37 | 1,676 | 53 |
| radare2-mcp | 47 | 41 | 30 | 1,967 | 75 |
| rizin | 47 | 41 | 37 | 2,913 | 55 |
| rizin-mcp | 47 | 37 | 30 | 3,241 | 68 |
| ghidra-mcp | 47 | 44 | 38 | 939 | 72 |
| angr | 41 | 39 | 39 | 254 | 41 |
| retdec | 47 | 25 | 23 | 83 | 52 |

## 1. Whole-binary analysis and decompile-all

Analysis = discovery from an empty state, medians of up to 3 runs (one run when it took > 300 s). Decompile-all = analysis + one sweep over every function the tool listed, budget SWEEP_BUDGET_S, per-function limit 60 CPU s (a timeout is a failure). zword (`sweep-run --all`), Borer (`index`) and RetDec (whole-program pipeline) decompile everything in their analysis, so for them the two are the same run (zword's also includes `prepare --wait`, the task indexes). Functions found are each tool's own count under its own discovery rules (radare2/rizin include import stubs, which are not swept). `*`: decompile-all below 95 % of the tool's own list.

| binary | measure | zword | borer | radare2 | rizin | ghidra-mcp | angr | retdec | winner |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| notepad | functions found | **523** | **523** | 344 | 341 | 519 | 484 | 484 | zword, borer |
| notepad | functions decompiled | **523** | **523** | 343 | 341 | 518 | 484 | 470 | zword, borer |
| notepad | share of own list decompiled | **100.0%** | **100.0%** | 99.7% | **100.0%** | 99.8% | **100.0%** | 97.1% | zword, borer, rizin, angr |
| notepad | failed / timeouts / not reached (shown, no winner) | partial=17 | 0 | timeouts=1 | 0 | failed=1 | 0 | failed=14 | - |
| notepad | analysis CPU s (zword/Borer/RetDec: their analysis decompiles everything) | **0.54** | 6.86 | 0.66 | 0.99 | 198.7 | 16.0 | 160.4 | zword |
| notepad | analysis wall s | **0.69** | 6.24 | **0.68** | 1.03 | 199.6 | 15.6 | 159.7 | zword, radare2 |
| notepad | analysis peak RSS MiB | **38.4** | 108.5 | 72.0 | 58.1 | 939.9 | 400.9 | 1276.4 | zword |
| notepad | decompile-all CPU s (analysis + sweep) | **0.54** | 6.86 | 67.1 | 57.5 | 291.5 | 236.3 | 160.4 | zword |
| notepad | decompile-all wall s | **0.69** | 6.24 | 67.3 | 57.4 | 411.5 | 236.0 | 159.7 | zword |
| notepad | decompile-all peak RSS MiB | **38.4** | 108.5 | 1046.6 | 964.8 | 939.9 | 856.9 | 1276.4 | zword |
| notepad | CPU ms per decompiled function | **1.0** | 13.1 | 195.7 | 168.6 | 562.7 | 488.3 | 341.2 | zword |
| notepad | retained disk MB | **1.40** | 1.60 | 3.20 | 3.38 | 6.33 | 6.06 | 12.56 | zword |
| tar | functions found | 1034 | 820 | 624 | 620 | **1045** | 791 | 746 | ghidra-mcp |
| tar | functions decompiled | 1034 | 820 | 409 | 409 | **1045** | 791 | 746 | ghidra-mcp |
| tar | share of own list decompiled | **100.0%** | **100.0%** | 99.8% | **100.0%** | **100.0%** | **100.0%** | **100.0%** | zword, borer, rizin, ghidra-mcp, angr, retdec |
| tar | failed / timeouts / not reached (shown, no winner) | partial=104 | 0 | timeouts=1 | 0 | 0 | 0 | 0 | - |
| tar | analysis CPU s (zword/Borer/RetDec: their analysis decompiles everything) | 1.76 | 4.61 | **0.97** | 1.14 | 54.8 | 41.1 | 39.6 | radare2 |
| tar | analysis wall s | 2.27 | 4.76 | **1.04** | 1.23 | 54.7 | 41.8 | 39.9 | radare2 |
| tar | analysis peak RSS MiB | **29.0** | 76.6 | 67.6 | 68.3 | 710.1 | 340.9 | 685.6 | zword |
| tar | decompile-all CPU s (analysis + sweep) | **1.76** | 4.61 | 470.0 | 29.7 | 118.0 | 338.4 | 39.6 | zword |
| tar | decompile-all wall s | **2.27** | 4.76 | 470.2 | 29.7 | 360.4 | 338.8 | 39.9 | zword |
| tar | decompile-all peak RSS MiB | **29.0** | 76.6 | 302.9 | 171.1 | 710.1 | 777.0 | 685.6 | zword |
| tar | CPU ms per decompiled function | **1.7** | 5.6 | 1149.2 | 72.7 | 112.9 | 427.8 | 53.1 | zword |
| tar | retained disk MB | 2.60 | **2.48** | 2.59 | 3.99 | 9.09 | 16.47 | 21.50 | borer |
| macho-gofmt | functions found | 3254 | 3252 | 3298 | 3365 | 3321 | **3585** | fail | angr |
| macho-gofmt | functions decompiled | 3254 | 3252 | 3263 | **3328** | 3318 | 2448 | fail | rizin |
| macho-gofmt | share of own list decompiled | **100.0%** | **100.0%** | **100.0%** | 99.9% | 99.9% | 68.3% | fail | zword, borer, radare2 |
| macho-gofmt | failed / timeouts / not reached (shown, no winner) | partial=124 | 0 | 0 | failed=3 | failed=3 | not_reached=1137 | 0 | - |
| macho-gofmt | analysis CPU s (zword/Borer/RetDec: their analysis decompiles everything) | **5.62** | 19.1 | 7.61 | 9.71 | 96.6 | 124.2 | fail | zword |
| macho-gofmt | analysis wall s | **6.17** | 18.8 | 7.84 | 9.83 | 96.8 | 124.2 | fail | zword |
| macho-gofmt | analysis peak RSS MiB | **30.4** | 107.0 | 179.3 | 206.1 | 743.0 | 680.4 | fail | zword |
| macho-gofmt | decompile-all CPU s (analysis + sweep) | **5.62** | 19.1 | 51.3 | 62.1 | 195.8 | 1036.0* | fail | zword |
| macho-gofmt | decompile-all wall s | **6.17** | 18.8 | 51.0 | 62.2 | 970.5 | 1037.0* | fail | zword |
| macho-gofmt | decompile-all peak RSS MiB | **30.4** | 107.0 | 280.7 | 274.1 | 743.0 | 1187.9* | fail | zword |
| macho-gofmt | CPU ms per decompiled function | **1.7** | 5.9 | 15.7 | 18.7 | 59.0 | 423.2 | fail | zword |
| macho-gofmt | retained disk MB | **12.82** | 13.10 | 18.69 | 19.47 | 52.82 | 40.19 | fail | zword |
| a64-gofmt | functions found | 3181 | 3179 | 2935 | 3245 | 2192 | **3477** | fail | angr |
| a64-gofmt | functions decompiled | 3181 | 3179 | 2935 | **3241** | 2188 | 1233 | fail | rizin |
| a64-gofmt | share of own list decompiled | **100.0%** | **100.0%** | **100.0%** | 99.9% | 99.8% | 35.5% | fail | zword, borer, radare2 |
| a64-gofmt | failed / timeouts / not reached (shown, no winner) | partial=145 | 0 | 0 | failed=4 | failed=4 | not_reached=2244 | 0 | - |
| a64-gofmt | analysis CPU s (zword/Borer/RetDec: their analysis decompiles everything) | **4.48** | 17.8 | 8.36 | 14.1 | 78.0 | 214.0 | fail | zword |
| a64-gofmt | analysis wall s | **4.88** | 17.8 | 8.37 | 13.7 | 78.9 | 213.9 | fail | zword |
| a64-gofmt | analysis peak RSS MiB | **28.8** | 88.7 | 163.1 | 206.9 | 696.6 | 573.9 | fail | zword |
| a64-gofmt | decompile-all CPU s (analysis + sweep) | **4.48** | 17.8 | 51.9 | 92.7 | 192.3 | 1124.8* | fail | zword |
| a64-gofmt | decompile-all wall s | **4.88** | 17.8 | 51.6 | 92.8 | 698.6 | 1128.0* | fail | zword |
| a64-gofmt | decompile-all peak RSS MiB | **28.8** | 88.7 | 310.6 | 274.4 | 696.6 | 1014.7* | fail | zword |
| a64-gofmt | CPU ms per decompiled function | **1.4** | 5.6 | 17.7 | 28.6 | 87.9 | 912.2 | fail | zword |
| a64-gofmt | retained disk MB | **10.30** | 12.88 | 15.04 | 18.30 | 26.90 | 34.56 | fail | zword |
| ntdll | functions found | **6352** | 4690 | 4095 | 4095 | 4656 | 4931 | 4746 | zword |
| ntdll | functions decompiled | **6352** | 4690 | 4095 | 4095 | 3091 | 1444 | 4739 | zword |
| ntdll | share of own list decompiled | **100.0%** | **100.0%** | **100.0%** | **100.0%** | 66.4% | 29.3% | 99.9% | zword, borer, radare2, rizin |
| ntdll | failed / timeouts / not reached (shown, no winner) | partial=396 | 0 | 0 | 0 | not_reached=1565 | not_reached=3487 | failed=7 | - |
| ntdll | analysis CPU s (zword/Borer/RetDec: their analysis decompiles everything) | 8.14 | 26.2 | 8.66 | **5.97** | 92.4 | 168.8 | 217.9 | rizin |
| ntdll | analysis wall s | 9.09 | 26.1 | 9.16 | **6.40** | 93.1 | 169.3 | 218.1 | rizin |
| ntdll | analysis peak RSS MiB | **42.9** | 136.8 | 200.4 | 215.6 | 934.8 | 726.9 | 4565.7 | zword |
| ntdll | decompile-all CPU s (analysis + sweep) | **8.14** | 26.2 | 85.2 | 148.5 | 254.2* | 1078.2* | 217.9 | zword |
| ntdll | decompile-all wall s | **9.09** | 26.1 | 84.9 | 148.3 | 970.4* | 1079.3* | 218.1 | zword |
| ntdll | decompile-all peak RSS MiB | **42.9** | 136.8 | 410.6 | 336.7 | 934.8* | 1221.8* | 4565.7 | zword |
| ntdll | CPU ms per decompiled function | **1.3** | 5.6 | 20.8 | 36.3 | 82.2 | 746.6 | 46.0 | zword |
| ntdll | retained disk MB | **15.08** | **14.97** | 15.99 | 24.46 | 33.69 | 37.80 | 128.77 | zword, borer |
| python3.12 | functions found | 12221 | 11882 | 4319 | 4304 | **15161** | 8060 | fail | ghidra-mcp |
| python3.12 | functions decompiled | **12221** | 11880 | 3811 | 3797 | 3211 | 2921 | fail | zword |
| python3.12 | share of own list decompiled | **100.0%** | **100.0%** | 99.8% | 99.9% | 21.2% | 36.2% | fail | zword, borer |
| python3.12 | failed / timeouts / not reached (shown, no winner) | partial=1170 | failed=2 | failed=1, timeouts=5 | failed=5, timeouts=5 | not_reached=11950 | not_reached=5139 | 0 | - |
| python3.12 | analysis CPU s (zword/Borer/RetDec: their analysis decompiles everything) | 18.1 | 72.0 | 15.2 | **11.2** | 4917.4 | 538.3 | fail | rizin |
| python3.12 | analysis wall s | 19.2 | 72.3 | 14.3 | **11.9** | 4932.3 | 553.4 | fail | rizin |
| python3.12 | analysis peak RSS MiB | **43.1** | 277.4 | 322.6 | 404.4 | 2108.6 | 1136.9 | fail | zword |
| python3.12 | decompile-all CPU s (analysis + sweep) | **18.1** | 72.0 | 513.7 | 595.8 | 5047.9* | 1460.0* | fail | zword |
| python3.12 | decompile-all wall s | **19.2** | 72.3 | 513.4 | 596.4 | 5802.0* | 1475.8* | fail | zword |
| python3.12 | decompile-all peak RSS MiB | **43.1** | 277.4 | 2538.7 | 2552.7 | 2108.6* | 2156.1* | fail | zword |
| python3.12 | CPU ms per decompiled function | **1.5** | 6.1 | 134.8 | 156.9 | 1572.1 | 499.8 | fail | zword |
| python3.12 | retained disk MB | 36.52 | 37.49 | **26.70** | 41.75 | 94.72 | 95.99 | fail | radare2 |
| Bootability | functions found | 13957 | 13952 | 13942 | **14968** | 14228 | unsup | fail | rizin |
| Bootability | functions decompiled | 13957 | 13952 | 8987 | **14360** | 3352 | unsup | fail | rizin |
| Bootability | share of own list decompiled | **100.0%** | **100.0%** | 67.2% | 99.9% | 23.6% | unsup | fail | zword, borer |
| Bootability | failed / timeouts / not reached (shown, no winner) | partial=532 | 0 | failed=12, timeouts=2, not_reached=4375 | failed=8 | not_reached=10876 | - | 0 | - |
| Bootability | analysis CPU s (zword/Borer/RetDec: their analysis decompiles everything) | **13.9** | 52.8 | 27.7 | 28.7 | 323.7 | unsup | fail | zword |
| Bootability | analysis wall s | **15.5** | 54.0 | 27.6 | 28.7 | 326.4 | unsup | fail | zword |
| Bootability | analysis peak RSS MiB | **47.9** | 217.9 | 414.5 | 638.3 | 890.7 | unsup | fail | zword |
| Bootability | decompile-all CPU s (analysis + sweep) | **13.9** | 52.8 | 881.6* | 365.0 | 422.6* | unsup | fail | zword |
| Bootability | decompile-all wall s | **15.5** | 54.0 | 882.1* | 365.4 | 1191.2* | unsup | fail | zword |
| Bootability | decompile-all peak RSS MiB | **47.9** | 217.9 | 1239.8* | 701.1 | 890.7* | unsup | fail | zword |
| Bootability | CPU ms per decompiled function | **1.0** | 3.8 | 98.1 | 25.4 | 126.1 | unsup | fail | zword |
| Bootability | retained disk MB | **29.24** | 34.71 | 47.55 | 53.64 | 90.67 | unsup | fail | zword |
| shell32 | functions found | **34280** | 34261 | 17320 | 17323 | 32455 | 33945 | fail | zword |
| shell32 | functions decompiled | **34280** | 34261 | 17319 | 17323 | 3071 | 2872 | fail | zword |
| shell32 | share of own list decompiled | **100.0%** | **100.0%** | **100.0%** | **100.0%** | 9.5% | 8.5% | fail | zword, borer, radare2, rizin |
| shell32 | failed / timeouts / not reached (shown, no winner) | partial=736 | 0 | timeouts=1 | 0 | not_reached=29384 | not_reached=31073 | 0 | - |
| shell32 | analysis CPU s (zword/Borer/RetDec: their analysis decompiles everything) | 31.1 | 168.0 | **19.5** | 20.5 | 709.7 | 677.8 | fail | radare2 |
| shell32 | analysis wall s | 33.6 | 169.5 | **18.9** | 20.0 | 712.7 | 678.5 | fail | radare2 |
| shell32 | analysis peak RSS MiB | **60.9** | 385.9 | 511.6 | 679.4 | 1082.6 | 1845.2 | fail | zword |
| shell32 | decompile-all CPU s (analysis + sweep) | **31.1** | 168.0 | 799.8 | 803.8 | 872.9* | 1605.2* | fail | zword |
| shell32 | decompile-all wall s | **33.6** | 169.5 | 817.7 | 805.3 | 1574.7* | 1605.0* | fail | zword |
| shell32 | decompile-all peak RSS MiB | **60.9** | 385.9 | 1031.9 | 1100.8 | 1082.6* | 1899.5* | fail | zword |
| shell32 | CPU ms per decompiled function | **0.9** | 4.9 | 46.2 | 46.4 | 284.2 | 558.9 | fail | zword |
| shell32 | retained disk MB | 54.42 | 71.29 | **45.53** | 80.63 | 148.16 | 172.20 | fail | radare2 |

## 2. Time to first decompile of the gate's fixed function (empty state, fresh process)

The gate's m2 target per binary; each tool's fastest documented single-function route from nothing (radare2/rizin `af` + `pdg`, angr Project + CFGFast + Decompiler, GhidraMCP import + auto-analysis + decompile, RetDec `--select-ranges`, zword one-call `decompile`, Borer `decompile`). Counted only when pseudocode came back for that function. Medians of up to 3 runs.

| binary | measure | zword | borer | radare2 | rizin | ghidra-mcp | angr | retdec | winner |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| notepad | wall s | **0.03** | 0.06 | 0.23 | 0.30 | 186.1 | 15.1 | 3.42 | zword |
| notepad | CPU s | **0.01** | 0.05 | 0.22 | 0.28 | 185.1 | 14.8 | 3.32 | zword |
| notepad | peak RSS MiB | **17.7** | 55.2 | 75.2 | 67.3 | 940.0 | 400.8 | 362.9 | zword |
| tar | wall s | **0.04** | 0.10 | 0.09 | 0.12 | 53.9 | 39.2 | 4.76 | zword |
| tar | CPU s | **0.02** | 0.09 | 0.08 | 0.11 | 53.2 | 39.2 | 4.61 | zword |
| tar | peak RSS MiB | **17.0** | 52.3 | 70.4 | 62.2 | 727.6 | 315.6 | 467.8 | zword |
| macho-gofmt | wall s | 0.21 | 0.30 | **0.10** | 0.26 | 98.8 | 148.0 | 0.33* | radare2 |
| macho-gofmt | CPU s | **0.08** | 0.28 | **0.09** | 0.24 | 99.3 | 148.1 | 0.32* | zword, radare2 |
| macho-gofmt | peak RSS MiB | **20.5** | 66.6 | 66.4 | 66.0 | 738.0 | 671.9 | 76.3* | zword |
| a64-gofmt | wall s | **0.07** | 0.28 | **0.08** | 0.18 | 93.7 | 151.0 | 0.22* | zword, radare2 |
| a64-gofmt | CPU s | **0.05** | 0.26 | 0.07 | 0.17 | 93.0 | 151.0 | 0.21* | zword |
| a64-gofmt | peak RSS MiB | **18.2** | 57.7 | 64.3 | 62.3 | 726.9 | 578.9 | 73.8* | zword |
| ntdll | wall s | **0.11** | 0.44 | 0.25 | 0.36 | 125.2 | 159.8 | 28.7 | zword |
| ntdll | CPU s | **0.07** | 0.42 | 0.24 | 0.34 | 124.1 | 159.5 | 28.7 | zword |
| ntdll | peak RSS MiB | **23.7** | 68.3 | 82.8 | 84.9 | 927.1 | 726.8 | 2787.1 | zword |
| python3.12 | wall s | **0.16** | 1.27 | 0.21 | 0.76 | 4968.2 | 491.5 | 281.6 | zword |
| python3.12 | CPU s | **0.11** | 1.21 | 0.19 | 0.73 | 4980.4 | 491.0 | 281.3 | zword |
| python3.12 | peak RSS MiB | **25.6** | 131.1 | 92.8 | 121.1 | 2108.7 | 1255.0 | 4317.1 | zword |
| Bootability | wall s | **0.15** | 0.80 | 0.47 | 0.68 | 256.3 | unsup | 0.47* | zword |
| Bootability | CPU s | **0.12** | 0.76 | 0.44 | 0.64 | 254.0 | unsup | 0.44* | zword |
| Bootability | peak RSS MiB | **33.1** | 104.5 | 123.7 | 129.4 | 834.7 | unsup | 91.6* | zword |
| shell32 | wall s | **0.35** | 2.16 | 0.45 | 0.74 | 773.4 | 638.7 | 349.8 | zword |
| shell32 | CPU s | **0.29** | 2.05 | 0.42 | 0.70 | 769.1 | 638.5 | 350.0 | zword |
| shell32 | peak RSS MiB | **47.7** | 211.4 | 94.3 | 123.5 | 1057.0 | 1312.9 | 8294.8 | zword |

## 3. Warm read of the same function

CLI: a fresh process on the state the analysis persisted (tools that persist no pseudocode recompute it). Live: per-call latency of repeat reads in one running server or session (MCP for zword, Borer, GhidraMCP; one r2/rizin process for radare2/rizin; the adapter's Python session for angr, whose repeat reads of one function are answered from angr's own decompilation cache). `*`: no pseudocode; `<N ms~`: below the resolution of radare2/rizin's method (difference of whole-process runs with 1 and 1+N reads), not ranked.

| binary | measure | zword | borer | radare2 | rizin | ghidra-mcp | angr | retdec | winner |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| notepad | CLI fresh process wall s | **<0.01** | 0.06 | 0.74 | 0.40 | 9.07 | 1.98 | 0.40 | zword |
| notepad | CLI fresh process CPU s | **<0.01** | 0.05 | 0.72 | 0.38 | 7.39 | 1.92 | 0.37 | zword |
| notepad | CLI fresh process peak RSS MiB | **14.1** | 51.9 | 87.3 | 73.8 | 453.3 | 184.1 | 124.1 | zword |
| notepad | live session, wall per read | **0.08 ms** | 0.65 ms | 6.00 ms | 16.00 ms | 349.00 ms | **0.06 ms** | - | zword, angr |
| tar | CLI fresh process wall s | **<0.01** | 0.10 | 0.57 | 0.23 | 8.68 | 2.72 | 0.18 | zword |
| tar | CLI fresh process CPU s | **<0.01** | 0.09 | 0.54 | 0.22 | 7.29 | 2.54 | 0.16 | zword |
| tar | CLI fresh process peak RSS MiB | **13.9** | 52.2 | 91.6 | 84.5 | 459.3 | 290.4 | 63.7 | zword |
| tar | live session, wall per read | 0.13 ms | 1.26 ms | <2 ms~ | 14.00 ms | 336.73 ms | **0.05 ms** | - | angr |
| macho-gofmt | CLI fresh process wall s | **<0.01** | 0.27 | 1.69 | 0.64 | 8.44 | 3.66 | 0.31* | zword |
| macho-gofmt | CLI fresh process CPU s | **<0.01** | 0.26 | 1.63 | 0.62 | 6.86 | 3.55 | 0.29* | zword |
| macho-gofmt | CLI fresh process peak RSS MiB | **13.4** | 67.3 | 157.6 | 173.9 | 444.3 | 404.1 | 79.4* | zword |
| macho-gofmt | live session, wall per read | 0.11 ms | 1.05 ms | <2 ms~ | <2 ms~ | 338.39 ms | **0.05 ms** | - | angr |
| a64-gofmt | CLI fresh process wall s | **<0.01** | 0.32 | 1.60 | 0.77 | 9.98 | 3.25 | 0.21* | zword |
| a64-gofmt | CLI fresh process CPU s | **<0.01** | 0.31 | 1.54 | 0.74 | 8.66 | 3.11 | 0.19* | zword |
| a64-gofmt | CLI fresh process peak RSS MiB | **13.5** | 57.7 | 145.0 | 174.2 | 409.5 | 392.8 | 76.8* | zword |
| a64-gofmt | live session, wall per read | 0.11 ms | 0.91 ms | <2 ms~ | 8.00 ms | 283.90 ms | **0.03 ms** | - | angr |
| ntdll | CLI fresh process wall s | **<0.01** | 0.46 | 3.54 | 1.21 | 9.43 | 2.86 | 0.88 | zword |
| ntdll | CLI fresh process CPU s | **<0.01** | 0.43 | 3.41 | 1.13 | 8.48 | 2.91 | 0.82 | zword |
| ntdll | CLI fresh process peak RSS MiB | **13.5** | 73.5 | 206.3 | 190.9 | 498.8 | 430.4 | 137.3 | zword |
| ntdll | live session, wall per read | 0.07 ms | 1.03 ms | 18.00 ms | 48.00 ms | 320.37 ms | **0.04 ms** | - | angr |
| python3.12 | CLI fresh process wall s | **<0.01** | 1.30 | 7.57 | 3.23 | 12.0 | 6.85 | 2.36 | zword |
| python3.12 | CLI fresh process CPU s | **<0.01** | 1.24 | 8.40 | 3.10 | 10.3 | 6.53 | 2.22 | zword |
| python3.12 | CLI fresh process peak RSS MiB | **13.5** | 129.1 | 310.6 | 380.1 | 466.7 | 902.8 | 113.8 | zword |
| python3.12 | live session, wall per read | 0.07 ms | 0.76 ms | <2 ms~ | 94.00 ms | 327.62 ms | **0.03 ms** | - | angr |
| Bootability | CLI fresh process wall s | **<0.01** | 0.78 | 5.64 | 3.59 | 8.40 | unsup | 0.49* | zword |
| Bootability | CLI fresh process CPU s | **<0.01** | 0.73 | 5.33 | 3.37 | 7.02 | unsup | 0.46* | zword |
| Bootability | CLI fresh process peak RSS MiB | **13.1** | 105.0 | 371.9 | 584.3 | 462.5 | unsup | 94.9* | zword |
| Bootability | live session, wall per read | **0.07 ms** | 0.71 ms | <2 ms~ | 54.00 ms | 289.75 ms | unsup | - | zword |
| shell32 | CLI fresh process wall s | **<0.01** | 2.15 | 10.6 | 4.23 | 10.4 | 8.63 | 2.08 | zword |
| shell32 | CLI fresh process CPU s | **<0.01** | 2.03 | 10.0 | 3.99 | 9.03 | 8.34 | 1.94 | zword |
| shell32 | CLI fresh process peak RSS MiB | **14.2** | 207.7 | 513.0 | 630.8 | 474.5 | 1560.5 | 163.6 | zword |
| shell32 | live session, wall per read | 0.06 ms | 0.62 ms | <2 ms~ | 50.00 ms | 327.94 ms | **0.03 ms** | - | angr |

## 4. Agent tasks (gate m6) with the m6 oracle

Each cell: correct (ok / WRONG / none), calls needed, median CPU. Winner: correct first, then fewer calls, then lower CPU (`~` approximate never wins). Each tool in its default task mode on the state its analysis persisted (zword/Borer/radare2/rizin/angr/RetDec: fresh CLI process per call; GhidraMCP: a fresh MCP server per task, setup not counted); `-mcp` rows: one MCP session after open + analysis.

| binary | measure | zword | borer | radare2 | radare2-mcp | rizin | rizin-mcp | ghidra-mcp | angr | retdec | winner |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| notepad | find_by_name | **ok 1c <0.01s** | ok 1c 0.04s | WRONG 1c 0.64s | WRONG 1c 0.01s | WRONG 1c 0.25s | WRONG 1c <0.01s | ok 1c 6.73s | WRONG 1c 1.54s | ok 1c 0.02s | zword |
| notepad | find_by_string | **ok 1c <0.01s** | ok 1c 0.04s | WRONG 2c 1.05s | ok 4c 0.02s | WRONG 2c 0.60s | WRONG 3c 0.01s | ok 2c 7.50s | ok 1c 1.44s | WRONG 2c 0.10s | zword |
| notepad | find_by_address | **ok 1c <0.01s** | ok 1c 0.04s | ok 1c 0.53s | **ok 1c <0.01s** | ok 1c 0.31s | **ok 1c <0.01s** | ok 1c 6.79s | ok 1c 1.46s | ok 1c 0.02s | zword, radare2-mcp, rizin-mcp |
| notepad | decompile | **ok 1c <0.01s** | ok 1c 0.05s | ok 1c 0.59s | **ok 1c 0.01s** | ok 1c 0.41s | **ok 1c 0.01s** | ok 1c 6.98s | ok 1c 1.72s | **ok 1c -s** | zword, radare2-mcp, rizin-mcp, retdec |
| notepad | xrefs_to | **ok 1c <0.01s** | ok 1c 0.04s | ok 1c 0.46s | **ok 1c <0.01s** | ok 1c 0.30s | **ok 1c <0.01s** | ok 1c 6.57s | ok 1c 1.44s | ok 1c 0.07s | zword, radare2-mcp, rizin-mcp |
| notepad | callers | **ok 1c <0.01s** | ok 1c 0.04s | ok 1c 0.47s | ok 2c 0.01s | ok 1c 0.42s | **ok 1c <0.01s** | ok 1c 6.52s | ok 1c 1.45s | ok 1c 0.07s | zword, rizin-mcp |
| tar | find_by_name | **ok 1c <0.01s** | ok 1c 0.08s | ok 1c 0.54s | ok 1c 0.03s | ok 1c 0.14s | ok 2c <0.01s | ok 1c 6.50s | ok 1c 2.30s | ok 1c 0.02s | zword |
| tar | find_by_string | **ok 1c <0.01s** | ok 1c 0.08s | WRONG 2c 0.96s | WRONG 4c 0.04s | WRONG 2c 0.31s | WRONG 2c <0.01s | ok 2c 6.66s | ok 1c 2.21s | WRONG 2c 0.13s | zword |
| tar | find_by_address | **ok 1c <0.01s** | ok 1c 0.08s | ok 1c 0.50s | **ok 1c <0.01s** | ok 1c 0.15s | **ok 1c <0.01s** | ok 1c 6.41s | ok 1c 2.20s | ok 1c 0.02s | zword, radare2-mcp, rizin-mcp |
| tar | decompile | **ok 1c <0.01s** | ok 1c 0.09s | ok 1c 0.54s | **ok 1c 0.01s** | ok 1c 0.22s | ok 1c 0.02s | ok 1c 6.51s | ok 1c 2.46s | ok 1c -s | zword, radare2-mcp |
| tar | xrefs_to | **ok 1c <0.01s** | ok 1c 0.08s | ok 1c 0.49s | **ok 1c <0.01s** | ok 1c 0.15s | **ok 1c <0.01s** | ok 1c 6.55s | ok 1c 2.19s | ok 1c 0.12s | zword, radare2-mcp, rizin-mcp |
| tar | callers | **ok 1c <0.01s** | WRONG 1c 0.08s | WRONG 1c 0.49s | WRONG 2c 0.03s | WRONG 1c 0.14s | WRONG 1c <0.01s | ok 1c 6.42s | ok 1c 2.16s | WRONG 1c 0.13s | zword |
| macho-gofmt | find_by_name | **ok 1c <0.01s** | ok 1c 0.19s | ok 1c 1.91s | ok 1c 0.24s | ok 1c 0.59s | ok 3c <0.01s | ok 1c 6.29s | ok 1c 3.21s | WRONG 1c <0.01s | zword |
| macho-gofmt | find_by_string | **ok 1c <0.01s** | ok 1c 0.21s | WRONG 1c 1.60s | WRONG 3c 0.23s | ok 3c 1.82s | WRONG 2c <0.01s | WRONG 1c 6.83s | ok 1c 2.66s | WRONG 1c <0.01s | zword |
| macho-gofmt | find_by_address | **ok 1c <0.01s** | ok 1c 0.18s | ok 1c 1.60s | **ok 1c <0.01s** | ok 1c 0.61s | **ok 1c <0.01s** | ok 1c 6.26s | ok 1c 2.96s | WRONG 1c <0.01s | zword, radare2-mcp, rizin-mcp |
| macho-gofmt | decompile | **ok 1c <0.01s** | ok 1c 0.26s | ok 1c 1.65s | ok 1c 0.02s | ok 1c 0.63s | **ok 1c <0.01s** | ok 1c 6.51s | ok 1c 5.35s | WRONG 1c <0.01s | zword, rizin-mcp |
| macho-gofmt | xrefs_to | **ok 1c <0.01s** | ok 1c 0.21s | ok 1c 1.62s | **ok 1c <0.01s** | ok 1c 0.55s | **ok 1c <0.01s** | ok 1c 6.23s | ok 1c 2.81s | WRONG 1c <0.01s | zword, radare2-mcp, rizin-mcp |
| macho-gofmt | callers | **ok 1c <0.01s** | ok 2c 0.19s | ok 1c 1.59s | ok 2c 0.23s | ok 1c 0.57s | **ok 1c <0.01s** | ok 1c 6.17s | ok 1c 2.87s | WRONG 1c <0.01s | zword, rizin-mcp |
| a64-gofmt | find_by_name | **ok 1c <0.01s** | ok 1c 0.27s | WRONG 1c 1.89s | WRONG 1c 0.22s | ok 1c 0.63s | WRONG 3c <0.01s | WRONG 1c 13.2s | ok 1c 3.42s | WRONG 1c <0.01s | zword |
| a64-gofmt | find_by_string | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | - |
| a64-gofmt | find_by_address | **ok 1c <0.01s** | ok 1c 0.33s | ok 1c 2.98s | **ok 1c <0.01s** | ok 1c 0.65s | **ok 1c <0.01s** | ok 1c 8.81s | ok 1c 2.84s | WRONG 1c <0.01s | zword, radare2-mcp, rizin-mcp |
| a64-gofmt | decompile | **ok 1c <0.01s** | ok 1c 0.53s | ok 1c 1.70s | **ok 1c <0.01s** | ok 1c 0.67s | **ok 1c 0.01s** | ok 1c 6.84s | ok 1c 2.88s | WRONG 1c <0.01s | zword, radare2-mcp, rizin-mcp |
| a64-gofmt | xrefs_to | **ok 1c <0.01s** | ok 1c 0.43s | ok 1c 1.72s | **ok 1c <0.01s** | ok 1c 0.60s | **ok 1c <0.01s** | ok 1c 8.43s | ok 1c 2.74s | WRONG 1c <0.01s | zword, radare2-mcp, rizin-mcp |
| a64-gofmt | callers | **ok 1c <0.01s** | ok 2c 0.32s | ok 1c 2.19s | ok 2c 0.22s | ok 1c 0.61s | **ok 1c <0.01s** | ok 1c 6.54s | ok 1c 2.78s | WRONG 1c <0.01s | zword, rizin-mcp |
| ntdll | find_by_name | **ok 1c <0.01s** | ok 1c 0.39s | ok 1c 3.74s | ok 1c 0.14s | ok 1c 1.03s | WRONG 3c <0.01s | ok 1c 7.15s | ok 1c 2.48s | ok 1c 0.12s | zword |
| ntdll | find_by_string | **ok 1c <0.01s** | ok 1c 0.38s | ok 2c 6.10s | ok 4c 0.14s | ok 2c 2.31s | ok 2c <0.01s | ok 2c 7.79s | ok 1c 2.49s | ok 2c 0.63s | zword |
| ntdll | find_by_address | **ok 1c <0.01s** | ok 1c 0.39s | ok 1c 3.10s | **ok 1c <0.01s** | ok 1c 1.10s | **ok 1c <0.01s** | ok 1c 7.34s | ok 1c 2.39s | ok 1c 0.12s | zword, radare2-mcp, rizin-mcp |
| ntdll | decompile | **ok 1c <0.01s** | ok 1c 0.43s | ok 1c 3.06s | **ok 1c 0.01s** | ok 1c 1.20s | ok 1c 0.04s | ok 1c 7.14s | ok 1c 2.72s | ok 1c -s | zword, radare2-mcp |
| ntdll | xrefs_to | **ok 1c <0.01s** | ok 1c 0.39s | ok 1c 3.04s | **ok 1c <0.01s** | ok 1c 1.10s | **ok 1c <0.01s** | ok 1c 6.79s | ok 1c 2.37s | ok 1c 0.50s | zword, radare2-mcp, rizin-mcp |
| ntdll | callers | **ok 1c <0.01s** | ok 2c 0.40s | ok 1c 3.00s | ok 2c 0.12s | WRONG 1c 1.09s | WRONG 1c <0.01s | ok 1c 6.63s | ok 1c 2.34s | ok 1c 0.61s | zword |
| python3.12 | find_by_name | **ok 1c <0.01s** | ok 1c 1.15s | ok 1c 6.26s | ok 1c 0.34s | ok 1c 2.98s | ok 2c <0.01s | ok 1c 9.13s | ok 1c 6.56s | ok 1c 0.67s | zword |
| python3.12 | find_by_string | **ok 1c <0.01s** | ok 1c 1.15s | WRONG 2c 10.6s | ok 4c 0.36s | WRONG 2c 6.10s | WRONG 2c 0.02s | ok 2c 10.1s | ok 1c 6.68s | WRONG 2c 1.84s | zword |
| python3.12 | find_by_address | **ok 1c <0.01s** | ok 1c 1.15s | ok 1c 5.18s | **ok 1c <0.01s** | ok 1c 2.99s | **ok 1c <0.01s** | ok 1c 9.20s | ok 1c 6.35s | ok 1c 0.62s | zword, radare2-mcp, rizin-mcp |
| python3.12 | decompile | **ok 1c <0.01s** | ok 1c 1.20s | ok 1c 5.23s | **ok 1c <0.01s** | ok 1c 3.07s | ok 1c 0.04s | ok 1c 9.81s | ok 1c 8.29s | ok 1c 0.62s | zword, radare2-mcp |
| python3.12 | xrefs_to | **ok 1c <0.01s** | ok 1c 1.19s | ok 1c 5.11s | **ok 1c <0.01s** | ok 1c 3.00s | **ok 1c <0.01s** | ok 1c 9.76s | ok 1c 6.58s | ok 1c 1.29s | zword, radare2-mcp, rizin-mcp |
| python3.12 | callers | **ok 1c <0.01s** | ok 2c 1.18s | ok 1c 6.69s | ok 2c 0.32s | ok 1c 3.06s | **ok 1c <0.01s** | ok 1c 9.21s | ok 1c 6.38s | ok 1c 1.71s | zword, rizin-mcp |
| Bootability | find_by_name | **ok 1c <0.01s** | ok 1c 0.58s | ok 1c 6.35s | ok 1c 0.57s | ok 1c 3.33s | ok 3c <0.01s | ok 1c 6.62s | unsup | WRONG 1c <0.01s | zword |
| Bootability | find_by_string | **ok 1c <0.01s** | ok 1c 0.58s | ok 2c 10.7s | WRONG 4c 0.59s | ok 2c 6.69s | ok 2c 0.03s | ok 21c 7.86s | unsup | WRONG 1c <0.01s | zword |
| Bootability | find_by_address | **ok 1c <0.01s** | ok 1c 0.60s | ok 1c 5.20s | **ok 1c <0.01s** | ok 1c 3.32s | **ok 1c <0.01s** | ok 1c 6.32s | unsup | WRONG 1c <0.01s | zword, radare2-mcp, rizin-mcp |
| Bootability | decompile | **ok 1c <0.01s** | ok 1c 0.73s | ok 1c 5.23s | **ok 1c 0.01s** | ok 1c 3.38s | ok 1c 0.02s | ok 1c 7.03s | unsup | WRONG 1c <0.01s | zword, radare2-mcp |
| Bootability | xrefs_to | **ok 1c <0.01s** | ok 1c 0.60s | ok 1c 5.22s | **ok 1c <0.01s** | ok 1c 3.33s | **ok 1c <0.01s** | ok 1c 6.77s | unsup | WRONG 1c <0.01s | zword, radare2-mcp, rizin-mcp |
| Bootability | callers | **ok 1c <0.01s** | ok 2c 0.60s | ok 1c 5.21s | ok 2c 0.59s | ok 1c 3.28s | ok 1c 0.02s | ok 1c 6.87s | unsup | WRONG 1c <0.01s | zword |
| shell32 | find_by_name | **ok 1c <0.01s** | ok 1c 1.97s | ok 1c 11.6s | ok 1c 0.83s | ok 1c 3.92s | WRONG 3c <0.01s | WRONG 1c 7.98s | WRONG 1c 8.26s | WRONG 1c 0.91s | zword |
| shell32 | find_by_string | **ok 1c 0.01s** | ok 1c 2.37s | ok 2c 21.5s | ok 4c 0.84s | ok 2c 7.88s | ok 3c 0.08s | ok 2c 8.58s | ok 1c 8.08s | ok 2c 2.37s | zword |
| shell32 | find_by_address | **ok 1c <0.01s** | ok 1c 2.30s | ok 1c 11.0s | **ok 1c <0.01s** | ok 1c 4.03s | **ok 1c <0.01s** | ok 1c 7.74s | ok 1c 8.01s | ok 1c 0.88s | zword, radare2-mcp, rizin-mcp |
| shell32 | decompile | **ok 1c <0.01s** | ok 1c 2.49s | ok 1c 11.1s | **ok 1c 0.01s** | ok 1c 4.05s | ok 1c 0.03s | ok 1c 8.41s | ok 1c 8.15s | ok 1c 0.88s | zword, radare2-mcp |
| shell32 | xrefs_to | **ok 1c <0.01s** | ok 1c 2.42s | ok 1c 10.6s | **ok 1c <0.01s** | ok 1c 3.90s | **ok 1c <0.01s** | ok 1c 8.79s | ok 1c 7.98s | ok 1c 1.85s | zword, radare2-mcp, rizin-mcp |
| shell32 | callers | **ok 1c <0.01s** | ok 1c 2.44s | ok 1c 11.0s | ok 2c 0.80s | ok 1c 4.00s | ok 1c 0.02s | ok 1c 8.70s | ok 1c 7.88s | ok 1c 2.70s | zword |

## 5. Agent cost per task: bytes returned (approx. tokens = bytes/4), calls, complete in one call

Bytes are everything the counted calls printed (CLI stdout) or replied (MCP JSON-RPC reply lines), medians of 3; approximate tokens are bytes / 4 because no tokenizer is available offline. Cell: bytes / ~tokens / calls / `1+` when the first call already holds a complete, correct, untruncated answer. Winner: fewest bytes among correct answers. `*`: wrong or missing answer, or `s`: an answer printed by the adapter's own script over the tool's output files (RetDec) or Python API (angr); those tools have no query interface, so the bytes are the script's answer, not tool output, and they are shown but do not win (they would win most rows if counted).

| binary | measure | zword | borer | radare2 | radare2-mcp | rizin | rizin-mcp | ghidra-mcp | angr | retdec | winner |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| notepad | find_by_name | 1,022 / ~256 / 1c 1+ | **226 / ~56 / 1c 1+** | 181,101 / ~45,275 / 1c* | 112 / ~28 / 1c* | 104,230 / ~26,058 / 1c* | 249 / ~62 / 1c* | 398 / ~100 / 1c 1+ | 224 / ~56 / 1c s* | 13 / ~3 / 1c 1+ s* | borer |
| notepad | find_by_string | 2,165 / ~541 / 1c 1+ | **474 / ~118 / 1c 1+** | 302,577 / ~75,644 / 2c* | 17,226 / ~4,306 / 4c | 274,509 / ~68,627 / 2c* | 321,655 / ~80,414 / 3c* | 4,158 / ~1,040 / 2c | 409 / ~102 / 1c 1+ s* | 481 / ~120 / 2c s* | borer |
| notepad | find_by_address | 834 / ~208 / 1c 1+ | **120 / ~30 / 1c 1+** | 604 / ~151 / 1c 1+ | 5,432 / ~1,358 / 1c 1+ | 2,382 / ~596 / 1c 1+ | 5,432 / ~1,358 / 1c 1+ | 881 / ~220 / 1c 1+ | 253 / ~63 / 1c 1+ s* | 119 / ~30 / 1c 1+ s* | borer |
| notepad | decompile | 2,620 / ~655 / 1c 1+ | 3,075 / ~769 / 1c 1+ | 1,537 / ~384 / 1c 1+ | **1,465 / ~366 / 1c 1+** | 1,825 / ~456 / 1c 1+ | 2,028 / ~507 / 1c 1+ | 3,842 / ~960 / 1c 1+ | 2,199 / ~550 / 1c 1+ s* | 1,637 / ~409 / 1c 1+ s* | radare2-mcp |
| notepad | xrefs_to | 1,411 / ~353 / 1c 1+ | 280 / ~70 / 1c 1+ | 412 / ~103 / 1c 1+ | 189 / ~47 / 1c 1+ | **102 / ~26 / 1c 1+** | 464 / ~116 / 1c 1+ | 1,059 / ~265 / 1c 1+ | 251 / ~63 / 1c 1+ s* | 83 / ~21 / 1c 1+ s* | rizin |
| notepad | callers | 1,310 / ~328 / 1c 1+ | **345 / ~86 / 1c 1+** | 412 / ~103 / 1c 1+ | 16,436 / ~4,109 / 2c | 16,547 / ~4,137 / 1c 1+ | 16,982 / ~4,246 / 1c 1+ | 1,253 / ~313 / 1c 1+ | 231 / ~58 / 1c 1+ s* | 83 / ~21 / 1c 1+ s* | borer |
| tar | find_by_name | 918 / ~230 / 1c 1+ | 166 / ~42 / 1c 1+ | 301,736 / ~75,434 / 1c 1+ | **99 / ~25 / 1c 1+** | 72,868 / ~18,217 / 1c 1+ | 1,781 / ~445 / 2c | 400 / ~100 / 1c 1+ | 233 / ~58 / 1c 1+ s* | 9 / ~2 / 1c 1+ s* | radare2-mcp |
| tar | find_by_string | 1,738 / ~434 / 1c 1+ | **209 / ~52 / 1c 1+** | 151,517 / ~37,879 / 2c* | 23,802 / ~5,950 / 4c* | 189,936 / ~47,484 / 2c* | 28,715 / ~7,179 / 2c* | 2,735 / ~684 / 2c | 255 / ~64 / 1c 1+ s* | 207 / ~52 / 2c s* | borer |
| tar | find_by_address | 798 / ~200 / 1c 1+ | **118 / ~30 / 1c 1+** | 583 / ~146 / 1c 1+ | 4,409 / ~1,102 / 1c 1+ | 2,995 / ~749 / 1c 1+ | 6,796 / ~1,699 / 1c 1+ | 693 / ~173 / 1c 1+ | 253 / ~63 / 1c 1+ s* | 110 / ~28 / 1c 1+ s* | borer |
| tar | decompile | 3,083 / ~771 / 1c 1+ | 3,204 / ~801 / 1c 1+ | 2,313 / ~578 / 1c 1+ | **1,735 / ~434 / 1c 1+** | 2,913 / ~728 / 1c 1+ | 3,139 / ~785 / 1c 1+ | 4,989 / ~1,247 / 1c 1+ | 2,968 / ~742 / 1c 1+ s* | 1,574 / ~394 / 1c 1+ s* | radare2-mcp |
| tar | xrefs_to | 5,253 / ~1,313 / 1c 1+ | **775 / ~194 / 1c 1+** | 6,178 / ~1,544 / 1c 1+ | 2,595 / ~649 / 1c 1+ | 1,766 / ~442 / 1c 1+ | 4,116 / ~1,029 / 1c 1+ | 13,593 / ~3,398 / 1c 1+ | 684 / ~171 / 1c 1+ s* | 1,387 / ~347 / 1c 1+ s* | borer |
| tar | callers | **3,374 / ~844 / 1c 1+** | 1,246 / ~312 / 1c* | 6,178 / ~1,544 / 1c* | 25,602 / ~6,400 / 2c* | 29,367 / ~7,342 / 1c* | 30,121 / ~7,530 / 1c* | 15,889 / ~3,972 / 1c 1+ | 370 / ~92 / 1c 1+ s* | 1,387 / ~347 / 1c s* | zword |
| macho-gofmt | find_by_name | 945 / ~236 / 1c 1+ | 292 / ~73 / 1c 1+ | 1,956,581 / ~489,145 / 1c 1+ | **196 / ~49 / 1c 1+** | 1,200,455 / ~300,114 / 1c 1+ | 4,791 / ~1,198 / 3c | 728 / ~182 / 1c 1+ | 237 / ~59 / 1c 1+ s* | 0 / ~0 / 1c s* | radare2-mcp |
| macho-gofmt | find_by_string | 1,755 / ~439 / 1c 1+ | **1,053 / ~263 / 1c 1+** | 18 / ~4 / 1c* | 313,624 / ~78,406 / 3c* | 5,949,164 / ~1,487,291 / 3c | 212,849 / ~53,212 / 2c* | 274 / ~68 / 1c* | 259 / ~65 / 1c 1+ s* | 0 / ~0 / 1c s* | borer |
| macho-gofmt | find_by_address | 839 / ~210 / 1c 1+ | **152 / ~38 / 1c 1+** | 600 / ~150 / 1c 1+ | 5,940 / ~1,485 / 1c 1+ | 2,617 / ~654 / 1c 1+ | 5,900 / ~1,475 / 1c 1+ | 871 / ~218 / 1c 1+ | 275 / ~69 / 1c 1+ s* | 0 / ~0 / 1c s* | borer |
| macho-gofmt | decompile | 2,780 / ~695 / 1c 1+ | 2,803 / ~701 / 1c 1+ | 2,464 / ~616 / 1c 1+ | **1,967 / ~492 / 1c 1+** | 2,992 / ~748 / 1c 1+ | 3,241 / ~810 / 1c 1+ | 8,797 / ~2,199 / 1c 1+ | 2,271 / ~568 / 1c 1+ s* | 0 / ~0 / 1c s* | radare2-mcp |
| macho-gofmt | xrefs_to | 1,643 / ~411 / 1c 1+ | 329 / ~82 / 1c 1+ | 524 / ~131 / 1c 1+ | 283 / ~71 / 1c 1+ | **102 / ~26 / 1c 1+** | 464 / ~116 / 1c 1+ | 1,141 / ~285 / 1c 1+ | 251 / ~63 / 1c 1+ s* | 0 / ~0 / 1c s* | rizin |
| macho-gofmt | callers | 1,367 / ~342 / 1c 1+ | 854 / ~214 / 2c | **524 / ~131 / 1c 1+** | 313,718 / ~78,430 / 2c | 209,226 / ~52,306 / 1c 1+ | 212,685 / ~53,171 / 1c 1+ | 951 / ~238 / 1c 1+ | 245 / ~61 / 1c 1+ s* | 0 / ~0 / 1c s* | radare2 |
| a64-gofmt | find_by_name | 934 / ~234 / 1c 1+ | **123 / ~31 / 1c 1+** | 1,627,774 / ~406,944 / 1c* | 112 / ~28 / 1c* | 204,980 / ~51,245 / 1c 1+ | 801 / ~200 / 3c* | 274 / ~68 / 1c* | 233 / ~58 / 1c 1+ s* | 0 / ~0 / 1c s* | borer |
| a64-gofmt | find_by_string | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | - |
| a64-gofmt | find_by_address | 807 / ~202 / 1c 1+ | **127 / ~32 / 1c 1+** | 545 / ~136 / 1c 1+ | 1,821 / ~455 / 1c 1+ | 1,132 / ~283 / 1c 1+ | 2,708 / ~677 / 1c 1+ | 673 / ~168 / 1c 1+ | 258 / ~64 / 1c 1+ s* | 0 / ~0 / 1c s* | borer |
| a64-gofmt | decompile | 862 / ~216 / 1c 1+ | 1,423 / ~356 / 1c 1+ | **653 / ~163 / 1c 1+** | 726 / ~182 / 1c 1+ | 1,017 / ~254 / 1c 1+ | 1,194 / ~298 / 1c 1+ | 2,532 / ~633 / 1c 1+ | 1,452 / ~363 / 1c 1+ s* | 0 / ~0 / 1c s* | radare2 |
| a64-gofmt | xrefs_to | 1,460 / ~365 / 1c 1+ | 301 / ~75 / 1c 1+ | 322 / ~80 / 1c 1+ | 216 / ~54 / 1c 1+ | **90 / ~22 / 1c 1+** | 440 / ~110 / 1c 1+ | 886 / ~222 / 1c 1+ | 245 / ~61 / 1c 1+ s* | 0 / ~0 / 1c s* | rizin |
| a64-gofmt | callers | 1,310 / ~328 / 1c 1+ | 1,249 / ~312 / 2c | **322 / ~80 / 1c 1+** | 198,984 / ~49,746 / 2c | 205,132 / ~51,283 / 1c 1+ | 208,471 / ~52,118 / 1c 1+ | 871 / ~218 / 1c 1+ | 239 / ~60 / 1c 1+ s* | 0 / ~0 / 1c s* | radare2 |
| ntdll | find_by_name | 1,016 / ~254 / 1c 1+ | 189 / ~47 / 1c 1+ | 2,311,957 / ~577,989 / 1c 1+ | **122 / ~30 / 1c 1+** | 835,934 / ~208,984 / 1c 1+ | 855 / ~214 / 3c* | 426 / ~106 / 1c 1+ | 235 / ~59 / 1c 1+ s* | 13 / ~3 / 1c 1+ s* | radare2-mcp |
| ntdll | find_by_string | 1,665 / ~416 / 1c 1+ | **191 / ~48 / 1c 1+** | 1,393,318 / ~348,330 / 2c | 180,640 / ~45,160 / 4c | 1,480,173 / ~370,043 / 2c | 227,407 / ~56,852 / 2c | 1,055 / ~264 / 2c | 259 / ~65 / 1c 1+ s* | 63 / ~16 / 2c s* | borer |
| ntdll | find_by_address | 839 / ~210 / 1c 1+ | **122 / ~30 / 1c 1+** | 1,448 / ~362 / 1c 1+ | 3,516 / ~879 / 1c 1+ | 1,815 / ~454 / 1c 1+ | 4,186 / ~1,046 / 1c 1+ | 683 / ~171 / 1c 1+ | 253 / ~63 / 1c 1+ s* | 119 / ~30 / 1c 1+ s* | borer |
| ntdll | decompile | **1,532 / ~383 / 1c 1+** | 2,040 / ~510 / 1c 1+ | 7,398 / ~1,850 / 1c 1+ | 4,205 / ~1,051 / 1c 1+ | 9,187 / ~2,297 / 1c 1+ | 9,585 / ~2,396 / 1c 1+ | 2,941 / ~735 / 1c 1+ | 1,389 / ~347 / 1c 1+ s* | 1,746 / ~436 / 1c 1+ s* | zword |
| ntdll | xrefs_to | 1,894 / ~474 / 1c 1+ | **245 / ~61 / 1c 1+** | 1,814 / ~454 / 1c 1+ | 372 / ~93 / 1c 1+ | 252 / ~63 / 1c 1+ | 788 / ~197 / 1c 1+ | 1,988 / ~497 / 1c 1+ | 295 / ~74 / 1c 1+ s* | 206 / ~52 / 1c 1+ s* | borer |
| ntdll | callers | 2,326 / ~582 / 1c 1+ | **1,589 / ~397 / 2c** | 1,814 / ~454 / 1c 1+ | 180,673 / ~45,168 / 2c | 223,059 / ~55,765 / 1c* | 227,251 / ~56,813 / 1c* | 2,365 / ~591 / 1c 1+ | 289 / ~72 / 1c 1+ s* | 206 / ~52 / 1c 1+ s* | borer |
| python3.12 | find_by_name | 923 / ~231 / 1c 1+ | 168 / ~42 / 1c 1+ | 2,176,903 / ~544,226 / 1c 1+ | **99 / ~25 / 1c 1+** | 695,913 / ~173,978 / 1c 1+ | 1,833 / ~458 / 2c | 400 / ~100 / 1c 1+ | 234 / ~58 / 1c 1+ s* | 10 / ~2 / 1c 1+ s* | radare2-mcp |
| python3.12 | find_by_string | 2,266 / ~566 / 1c 1+ | **327 / ~82 / 1c 1+** | 5,208,756 / ~1,302,189 / 2c* | 223,736 / ~55,934 / 4c | 5,148,922 / ~1,287,230 / 2c* | 213,432 / ~53,358 / 2c* | 1,330 / ~332 / 2c | 267 / ~67 / 1c 1+ s* | 27 / ~7 / 2c s* | borer |
| python3.12 | find_by_address | 794 / ~198 / 1c 1+ | **114 / ~28 / 1c 1+** | 2,361 / ~590 / 1c 1+ | 3,569 / ~892 / 1c 1+ | 1,275 / ~319 / 1c 1+ | 3,020 / ~755 / 1c 1+ | 673 / ~168 / 1c 1+ | 248 / ~62 / 1c 1+ s* | 110 / ~28 / 1c 1+ s* | borer |
| python3.12 | decompile | 1,795 / ~449 / 1c 1+ | 2,196 / ~549 / 1c 1+ | 3,503 / ~876 / 1c 1+ | **1,332 / ~333 / 1c 1+** | 2,230 / ~558 / 1c 1+ | 2,440 / ~610 / 1c 1+ | 3,560 / ~890 / 1c 1+ | 2,568 / ~642 / 1c 1+ s* | 0 / ~0 / 1c 1+ s* | radare2-mcp |
| python3.12 | xrefs_to | 1,319 / ~330 / 1c 1+ | 265 / ~66 / 1c 1+ | 2,083 / ~521 / 1c 1+ | 138 / ~34 / 1c 1+ | **46 / ~12 / 1c 1+** | 344 / ~86 / 1c 1+ | 927 / ~232 / 1c 1+ | 233 / ~58 / 1c 1+ s* | 36 / ~9 / 1c 1+ s* | rizin |
| python3.12 | callers | 1,306 / ~326 / 1c 1+ | **498 / ~124 / 2c** | 2,083 / ~521 / 1c 1+ | 223,475 / ~55,869 / 2c | 208,618 / ~52,154 / 1c 1+ | 213,015 / ~53,254 / 1c 1+ | 885 / ~221 / 1c 1+ | 228 / ~57 / 1c 1+ s* | 36 / ~9 / 1c 1+ s* | borer |
| Bootability | find_by_name | 1,009 / ~252 / 1c 1+ | 207 / ~52 / 1c 1+ | 7,548,884 / ~1,887,221 / 1c 1+ | **140 / ~35 / 1c 1+** | 9,191,770 / ~2,297,942 / 1c 1+ | 2,295 / ~574 / 3c | 482 / ~120 / 1c 1+ | unsup | 0 / ~0 / 1c s* | radare2-mcp |
| Bootability | find_by_string | 9,080 / ~2,270 / 1c 1+ | **1,074 / ~268 / 1c 1+** | 3,247,991 / ~811,998 / 2c | 818,228 / ~204,557 / 4c* | 3,626,322 / ~906,580 / 2c | 1,114,373 / ~278,593 / 2c | 25,644 / ~6,411 / 21c | unsup | 0 / ~0 / 1c s* | borer |
| Bootability | find_by_address | 927 / ~232 / 1c 1+ | **141 / ~35 / 1c 1+** | 627 / ~157 / 1c 1+ | 3,527 / ~882 / 1c 1+ | 1,891 / ~473 / 1c 1+ | 4,348 / ~1,087 / 1c 1+ | 743 / ~186 / 1c 1+ | unsup | 0 / ~0 / 1c s* | borer |
| Bootability | decompile | 989 / ~247 / 1c 1+ | 1,458 / ~364 / 1c 1+ | 1,056 / ~264 / 1c 1+ | **962 / ~240 / 1c 1+** | 1,216 / ~304 / 1c 1+ | 1,400 / ~350 / 1c 1+ | 2,675 / ~669 / 1c 1+ | unsup | 0 / ~0 / 1c s* | radare2-mcp |
| Bootability | xrefs_to | 1,444 / ~361 / 1c 1+ | 266 / ~66 / 1c 1+ | 300 / ~75 / 1c 1+ | 251 / ~63 / 1c 1+ | **46 / ~12 / 1c 1+** | 344 / ~86 / 1c 1+ | 758 / ~190 / 1c 1+ | unsup | 0 / ~0 / 1c s* | rizin |
| Bootability | callers | 1,516 / ~379 / 1c 1+ | 1,034 / ~258 / 2c | **300 / ~75 / 1c 1+** | 815,065 / ~203,766 / 2c | 1,093,732 / ~273,433 / 1c 1+ | 1,108,793 / ~277,198 / 1c 1+ | 907 / ~227 / 1c 1+ | unsup | 0 / ~0 / 1c s* | radare2 |
| shell32 | find_by_name | 977 / ~244 / 1c 1+ | 230 / ~58 / 1c 1+ | 9,028,292 / ~2,257,073 / 1c 1+ | **113 / ~28 / 1c 1+** | 2,130,395 / ~532,599 / 1c 1+ | 756 / ~189 / 3c* | 274 / ~68 / 1c* | 223 / ~56 / 1c s* | 3 / ~1 / 1c s* | radare2-mcp |
| shell32 | find_by_string | 1,767 / ~442 / 1c 1+ | **250 / ~62 / 1c 1+** | 2,615,729 / ~653,932 / 2c | 882,270 / ~220,568 / 4c | 3,192,343 / ~798,086 / 2c | 3,618,161 / ~904,540 / 3c | 2,470 / ~618 / 2c | 289 / ~72 / 1c 1+ s* | 139 / ~35 / 2c s* | borer |
| shell32 | find_by_address | 840 / ~210 / 1c 1+ | **124 / ~31 / 1c 1+** | 1,344 / ~336 / 1c 1+ | 3,824 / ~956 / 1c 1+ | 2,162 / ~540 / 1c 1+ | 4,958 / ~1,240 / 1c 1+ | 683 / ~171 / 1c 1+ | 254 / ~64 / 1c 1+ s* | 119 / ~30 / 1c 1+ s* | borer |
| shell32 | decompile | 1,447 / ~362 / 1c 1+ | 1,894 / ~474 / 1c 1+ | 2,246 / ~562 / 1c 1+ | **1,220 / ~305 / 1c 1+** | 1,833 / ~458 / 1c 1+ | 2,423 / ~606 / 1c 1+ | 2,861 / ~715 / 1c 1+ | 1,220 / ~305 / 1c 1+ s* | 0 / ~0 / 1c 1+ s* | radare2-mcp |
| shell32 | xrefs_to | 1,307 / ~327 / 1c 1+ | 265 / ~66 / 1c 1+ | 996 / ~249 / 1c 1+ | 132 / ~33 / 1c 1+ | **52 / ~13 / 1c 1+** | 356 / ~89 / 1c 1+ | 748 / ~187 / 1c 1+ | 237 / ~59 / 1c 1+ s* | 42 / ~10 / 1c 1+ s* | rizin |
| shell32 | callers | 1,300 / ~325 / 1c 1+ | 970 / ~242 / 1c 1+ | 996 / ~249 / 1c 1+ | 881,948 / ~220,487 / 2c | 781,110 / ~195,278 / 1c 1+ | 798,526 / ~199,632 / 1c 1+ | **881 / ~220 / 1c 1+** | 231 / ~58 / 1c 1+ s* | 42 / ~10 / 1c 1+ s* | ghidra-mcp |

## 6. Pseudocode quality on the gate's m4 sample (200 functions per binary)

peer-compare quality.py (borer-compare m4 rules, one parser and one fallback list for every tool; lines per instruction over Borer's instruction count for every tool; address-derived callee names (FUN_/fcn./function_/func_/sub_<hex>) all count as unnamed). Shares are of the whole sample; a tool with output for fewer than half of the sample is shown with `*` and does not win.

| binary | measure | zword | borer | radare2 | radare2-pdd | rizin | ghidra-mcp | angr | retdec | winner |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| notepad | share with output | **100.0%** | **100.0%** | **100.0%** | **100.0%** | **100.0%** | **100.0%** | 99.0% | 88.5% | zword, borer, radare2, radare2-pdd, rizin, ghidra-mcp |
| notepad | share structured | **68.0%** | 67.5% | 54.5% | 22.5% | 55.5% | 57.5% | 59.0% | 50.5% | zword |
| notepad | share goto-free and fallback-free | **97.0%** | 95.5% | 80.5% | 40.5% | 81.0% | 84.0% | 85.0% | 71.5% | zword |
| notepad | lines per instruction (median) | **0.496** | 0.521 | 0.646 | 1.052 | 0.662 | 0.652 | 0.858 | 0.649 | zword |
| notepad | share with named call targets | 64.8% | 64.3% | 34.6% | 67.9% | 34.6% | **75.8%** | 66.7% | 71.6% | ghidra-mcp |
| notepad | share with call arguments | **96.2%** | 90.7% | 74.6% | 72.0% | 91.8% | 95.2% | 93.2% | 95.1% | zword |
| tar | share with output | **100.0%** | **100.0%** | **100.0%** | **100.0%** | **100.0%** | **100.0%** | 90.0% | 83.5% | zword, borer, radare2, radare2-pdd, rizin, ghidra-mcp |
| tar | share structured | **62.0%** | 51.0% | 36.5% | 13.0% | 41.5% | 45.5% | 51.0% | 25.5% | zword |
| tar | share goto-free and fallback-free | **82.0%** | 72.0% | 44.0% | 24.5% | 50.5% | 65.0% | 62.0% | 49.5% | zword |
| tar | lines per instruction (median) | 0.642 | **0.584** | 0.926 | 1.000 | 0.689 | 0.625 | 0.851 | 0.805 | borer |
| tar | share with named call targets | 84.2% | 84.3% | 90.1% | **90.2%** | 88.4% | 82.9% | 84.0% | 84.4% | radare2-pdd |
| tar | share with call arguments | 88.6% | 88.1% | 94.3% | 93.1% | 94.2% | 88.6% | **97.6%** | 85.7% | angr |
| macho-gofmt | share with output | **100.0%** | **100.0%** | **100.0%** | 99.5% | 99.5% | 99.5% | **100.0%** | 0.0%* | zword, borer, radare2, angr |
| macho-gofmt | share structured | **85.0%** | 74.0% | 64.5% | 37.0% | 64.5% | 69.0% | 66.5% | 0.0%* | zword |
| macho-gofmt | share goto-free and fallback-free | **96.0%** | 84.5% | 75.0% | 46.5% | 75.0% | 80.0% | 77.5% | 0.0%* | zword |
| macho-gofmt | lines per instruction (median) | **0.656** | 0.675 | 0.819 | 1.320 | 1.000 | 1.000 | 1.302 | -* | zword |
| macho-gofmt | share with named call targets | **100.0%** | **100.0%** | 98.3% | 99.4% | 92.5% | 95.7% | 98.0% | -* | zword, borer |
| macho-gofmt | share with call arguments | **100.0%** | 98.3% | 97.8% | 10.7% | 98.4% | 98.4% | 98.5% | -* | zword |
| a64-gofmt | share with output | **100.0%** | 99.5% | **100.0%** | 99.5% | **100.0%** | 63.0% | **100.0%** | 0.0%* | zword, radare2, rizin, angr |
| a64-gofmt | share structured | **87.0%** | 74.5% | 67.5% | 43.0% | 68.0% | 36.0% | 65.0% | 0.0%* | zword |
| a64-gofmt | share goto-free and fallback-free | **96.5%** | 83.5% | 76.0% | 51.5% | 76.5% | 40.0% | 74.0% | 0.0%* | zword |
| a64-gofmt | lines per instruction (median) | **0.637** | 0.702 | 0.870 | 1.239 | 1.018 | 0.978 | 1.250 | -* | zword |
| a64-gofmt | share with named call targets | **100.0%** | **100.0%** | 23.3% | 0.0% | 74.7% | 44.3% | **100.0%** | -* | zword, borer, angr |
| a64-gofmt | share with call arguments | **100.0%** | 98.9% | 97.4% | **100.0%** | 97.9% | 99.2% | 97.0% | -* | zword, radare2-pdd |
| ntdll | share with output | **100.0%** | **100.0%** | **100.0%** | 99.5% | **100.0%** | **100.0%** | 98.5% | 99.5% | zword, borer, radare2, rizin, ghidra-mcp |
| ntdll | share structured | **78.5%** | 72.5% | 64.5% | 27.0% | 64.0% | 67.0% | 50.0% | 58.0% | zword |
| ntdll | share goto-free and fallback-free | **94.0%** | 88.0% | 75.5% | 40.5% | 75.0% | 81.0% | 82.5% | 75.5% | zword |
| ntdll | lines per instruction (median) | 0.649 | **0.571** | 0.816 | 1.250 | 0.837 | 0.769 | 0.793 | 0.857 | borer |
| ntdll | share with named call targets | 74.4% | 74.6% | **86.2%** | 83.6% | 80.8% | 74.6% | 79.1% | 76.6% | radare2 |
| ntdll | share with call arguments | 96.8% | 95.2% | 95.8% | 83.6% | 96.0% | 95.2% | 82.8% | **99.2%** | retdec |
| python3.12 | share with output | **100.0%** | **100.0%** | **100.0%** | 99.5% | **100.0%** | **100.0%** | 71.0% | 2.0%* | zword, borer, radare2, rizin, ghidra-mcp |
| python3.12 | share structured | **68.0%** | 36.0% | 47.5% | 10.5% | 45.5% | 47.0% | 37.0% | 1.5%* | zword |
| python3.12 | share goto-free and fallback-free | **93.0%** | 60.5% | 58.0% | 24.0% | 56.0% | 72.0% | 47.0% | 2.0%* | zword |
| python3.12 | lines per instruction (median) | 0.600 | **0.563** | 0.916 | 1.227 | 0.877 | 0.684 | 0.958 | 0.490* | borer |
| python3.12 | share with named call targets | 83.1% | 79.8% | 77.5% | **85.3%** | 78.3% | 74.3% | 80.7% | 75.0%* | radare2-pdd |
| python3.12 | share with call arguments | **99.4%** | 95.5% | 92.5% | 69.9% | 95.2% | 88.0% | 85.9% | 100.0%* | zword |
| Bootability | share with output | **100.0%** | **100.0%** | **100.0%** | 99.5% | **100.0%** | **100.0%** | - | 0.0%* | zword, borer, radare2, rizin, ghidra-mcp |
| Bootability | share structured | **46.5%** | 35.5% | 41.5% | 10.0% | 46.0% | 41.0% | - | 0.0%* | zword |
| Bootability | share goto-free and fallback-free | **98.5%** | 78.5% | 76.0% | 56.0% | 80.0% | 85.0% | - | 0.0%* | zword |
| Bootability | lines per instruction (median) | **0.429** | 0.479 | 0.800 | 1.415 | 0.798 | 0.799 | - | -* | zword |
| Bootability | share with named call targets | **100.0%** | **100.0%** | 86.8% | **100.0%** | 82.2% | 87.9% | - | -* | zword, borer, radare2-pdd |
| Bootability | share with call arguments | **100.0%** | 87.6% | 94.3% | 42.1% | 95.3% | 96.8% | - | -* | zword |
| shell32 | share with output | **100.0%** | **100.0%** | **100.0%** | 99.5% | **100.0%** | 92.5% | 99.5% | 2.0%* | zword, borer, radare2, rizin |
| shell32 | share structured | **65.0%** | 63.5% | 59.5% | 31.5% | 60.0% | 53.5% | 59.0% | 1.5%* | zword |
| shell32 | share goto-free and fallback-free | **99.5%** | 97.5% | 81.5% | 51.0% | 81.5% | 81.0% | 92.0% | 1.5%* | zword |
| shell32 | lines per instruction (median) | **0.470** | 0.500 | 0.692 | 1.038 | 0.711 | 0.630 | 0.833 | 0.321* | zword |
| shell32 | share with named call targets | 46.6% | **53.4%** | 21.3% | 42.4% | 20.8% | 46.4% | 38.7% | 25.0%* | borer |
| shell32 | share with call arguments | **99.0%** | 95.8% | 90.2% | 92.4% | 93.8% | 90.7% | 89.5% | 100.0%* | zword |

## 7. Native behaviour replay (gate m5) on the gate's samples, both seeds

native-replay replay_texts: the same 100 sampled functions per binary and seed as the gate, the same vectors, patches and comparison for every tool. zword and Borer keep their dialect rules; every other tool's text goes through translate.generic_unit plus its own prelude (see the README).

| binary | measure | zword | borer | radare2 | radare2-pdd | rizin | ghidra-mcp | angr | retdec | winner |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| notepad | seed 20261119: functions passing replay (of 100, 88 replayable) | **85** | 64 | 20 | 3 | 17 | 59 | 36 | 33 | zword |
| notepad | seed 20261119: structured and passing (of 100, 88 replayable) | **54** | 46 | 10 | 0 | 11 | 36 | 19 | 17 | zword |
| notepad | seed 20261119: text compiles as C (of 100, 88 replayable) | **100** | 90 | 46 | 4 | 84 | 84 | 57 | 77 | zword |
| notepad | seed 20261119: text ran to the end on an input (of 100, 88 replayable) | **86** | 81 | 34 | 4 | 39 | 73 | 54 | 67 | zword |
| notepad | seed 20261120: functions passing replay (of 100, 91 replayable) | **90** | 65 | 19 | 2 | 26 | 60 | 32 | 37 | zword |
| notepad | seed 20261120: structured and passing (of 100, 91 replayable) | **58** | 39 | 7 | 0 | 14 | 31 | 13 | 18 | zword |
| notepad | seed 20261120: text compiles as C (of 100, 91 replayable) | **100** | 93 | 35 | 4 | 79 | 76 | 44 | 84 | zword |
| notepad | seed 20261120: text ran to the end on an input (of 100, 91 replayable) | **90** | 84 | 29 | 3 | 41 | 69 | 39 | 74 | zword |
| tar | seed 20261119: functions passing replay (of 100, 80 replayable) | **77** | 58 | 6 | 0 | 30 | 49 | 30 | 22 | zword |
| tar | seed 20261119: structured and passing (of 100, 80 replayable) | **52** | 32 | 5 | 0 | 20 | 29 | 20 | 8 | zword |
| tar | seed 20261119: text compiles as C (of 100, 80 replayable) | **100** | 94 | 7 | 1 | 46 | 72 | 51 | 55 | zword |
| tar | seed 20261119: text ran to the end on an input (of 100, 80 replayable) | **77** | 70 | 7 | 0 | 38 | 57 | 38 | 43 | zword |
| tar | seed 20261120: functions passing replay (of 100, 87 replayable) | **82** | 57 | 4 | 0 | 38 | 52 | 26 | 24 | zword |
| tar | seed 20261120: structured and passing (of 100, 87 replayable) | **57** | 34 | 3 | 0 | 23 | 28 | 18 | 14 | zword |
| tar | seed 20261120: text compiles as C (of 100, 87 replayable) | **100** | 87 | 6 | 0 | 58 | 68 | 51 | 56 | zword |
| tar | seed 20261120: text ran to the end on an input (of 100, 87 replayable) | **83** | 71 | 5 | 0 | 52 | 61 | 42 | 45 | zword |
| macho-gofmt | seed 20261119: functions passing replay (of 100, 79 replayable) | **71** | 50 | 1 | 0 | 5 | 5 | 6 | 0 | zword |
| macho-gofmt | seed 20261119: structured and passing (of 100, 79 replayable) | **60** | 35 | 0 | 0 | 2 | 1 | 0 | 0 | zword |
| macho-gofmt | seed 20261119: text compiles as C (of 100, 79 replayable) | **100** | 96 | 1 | 0 | 9 | 9 | 57 | 0 | zword |
| macho-gofmt | seed 20261119: text ran to the end on an input (of 100, 79 replayable) | **73** | **73** | 1 | 0 | 7 | 5 | 10 | 0 | zword, borer |
| macho-gofmt | seed 20261120: functions passing replay (of 100, 81 replayable) | **70** | 55 | 3 | 1 | 7 | 5 | 5 | 0 | zword |
| macho-gofmt | seed 20261120: structured and passing (of 100, 81 replayable) | **59** | 40 | 0 | 0 | 1 | 0 | 0 | 0 | zword |
| macho-gofmt | seed 20261120: text compiles as C (of 100, 81 replayable) | **100** | 97 | 4 | 1 | 13 | 10 | 64 | 0 | zword |
| macho-gofmt | seed 20261120: text ran to the end on an input (of 100, 81 replayable) | 72 | **77** | 4 | 1 | 11 | 6 | 11 | 0 | borer |
| a64-gofmt | seed 20261119: functions passing replay (of 100, 79 replayable) | **72** | 51 | 3 | 0 | 9 | 3 | 4 | 0 | zword |
| a64-gofmt | seed 20261119: structured and passing (of 100, 79 replayable) | **63** | 44 | 0 | 0 | 3 | 1 | 0 | 0 | zword |
| a64-gofmt | seed 20261119: text compiles as C (of 100, 79 replayable) | **100** | 96 | 5 | 1 | 13 | 31 | 67 | 0 | zword |
| a64-gofmt | seed 20261119: text ran to the end on an input (of 100, 79 replayable) | **72** | 70 | 3 | 1 | 9 | 4 | 11 | 0 | zword |
| a64-gofmt | seed 20261120: functions passing replay (of 100, 79 replayable) | **72** | 48 | 1 | 2 | 5 | 0 | 5 | 0 | zword |
| a64-gofmt | seed 20261120: structured and passing (of 100, 79 replayable) | **61** | 36 | 0 | 0 | 0 | 0 | 0 | 0 | zword |
| a64-gofmt | seed 20261120: text compiles as C (of 100, 79 replayable) | **100** | 94 | 2 | 2 | 10 | 29 | 61 | 0 | zword |
| a64-gofmt | seed 20261120: text ran to the end on an input (of 100, 79 replayable) | **72** | 68 | 2 | 2 | 5 | 1 | 8 | 0 | zword |
| ntdll | seed 20261119: functions passing replay (of 100, 73 replayable) | **68** | 40 | 4 | 1 | 26 | 37 | 30 | 31 | zword |
| ntdll | seed 20261119: structured and passing (of 100, 73 replayable) | **53** | 28 | 1 | 0 | 15 | 23 | 17 | 22 | zword |
| ntdll | seed 20261119: text compiles as C (of 100, 73 replayable) | **100** | 81 | 14 | 1 | 66 | 65 | 69 | 95 | zword |
| ntdll | seed 20261119: text ran to the end on an input (of 100, 73 replayable) | **73** | 53 | 12 | 1 | 42 | 46 | 45 | 69 | zword |
| ntdll | seed 20261120: functions passing replay (of 100, 75 replayable) | **72** | 45 | 3 | 0 | 22 | 50 | 25 | 27 | zword |
| ntdll | seed 20261120: structured and passing (of 100, 75 replayable) | **55** | 35 | 1 | 0 | 12 | 31 | 15 | 16 | zword |
| ntdll | seed 20261120: text compiles as C (of 100, 75 replayable) | **100** | 82 | 11 | 3 | 67 | 73 | 65 | 97 | zword |
| ntdll | seed 20261120: text ran to the end on an input (of 100, 75 replayable) | **73** | 59 | 9 | 1 | 41 | 53 | 42 | 71 | zword |
| python3.12 | seed 20261119: functions passing replay (of 100, 64 replayable) | **62** | 53 | 2 | 1 | 19 | 40 | 37 | 0 | zword |
| python3.12 | seed 20261119: structured and passing (of 100, 64 replayable) | **38** | 16 | 1 | 0 | 11 | 23 | 18 | 0 | zword |
| python3.12 | seed 20261119: text compiles as C (of 100, 64 replayable) | **100** | 93 | 7 | 2 | 55 | 78 | 49 | 0 | zword |
| python3.12 | seed 20261119: text ran to the end on an input (of 100, 64 replayable) | **63** | 61 | 4 | 1 | 29 | 48 | 43 | 0 | zword |
| python3.12 | seed 20261120: functions passing replay (of 100, 55 replayable) | **50** | 43 | 3 | 0 | 22 | 38 | 30 | 0 | zword |
| python3.12 | seed 20261120: structured and passing (of 100, 55 replayable) | **37** | 20 | 1 | 0 | 12 | 22 | 20 | 0 | zword |
| python3.12 | seed 20261120: text compiles as C (of 100, 55 replayable) | **100** | 95 | 8 | 0 | 60 | 77 | 53 | 0 | zword |
| python3.12 | seed 20261120: text ran to the end on an input (of 100, 55 replayable) | **52** | 51 | 5 | 0 | 33 | 44 | 38 | 0 | zword |
| Bootability | seed 20261119: functions passing replay (of 100, 88 replayable) | **75** | 66 | 8 | 3 | 27 | 42 | - | 0 | zword |
| Bootability | seed 20261119: structured and passing (of 100, 88 replayable) | **34** | 18 | 3 | 0 | 13 | 17 | - | 0 | zword |
| Bootability | seed 20261119: text compiles as C (of 100, 88 replayable) | **100** | 92 | 20 | 3 | 45 | 61 | - | 0 | zword |
| Bootability | seed 20261119: text ran to the end on an input (of 100, 88 replayable) | **88** | 77 | 19 | 3 | 41 | 52 | - | 0 | zword |
| Bootability | seed 20261120: functions passing replay (of 100, 91 replayable) | **74** | 59 | 8 | 1 | 22 | 28 | - | 0 | zword |
| Bootability | seed 20261120: structured and passing (of 100, 91 replayable) | **27** | 14 | 4 | 0 | 12 | 11 | - | 0 | zword |
| Bootability | seed 20261120: text compiles as C (of 100, 91 replayable) | **100** | 85 | 20 | 1 | 36 | 41 | - | 0 | zword |
| Bootability | seed 20261120: text ran to the end on an input (of 100, 91 replayable) | **90** | 72 | 17 | 1 | 31 | 34 | - | 0 | zword |
| shell32 | seed 20261119: functions passing replay (of 100, 86 replayable) | **82** | 68 | 13 | 1 | 24 | 65 | 55 | 0 | zword |
| shell32 | seed 20261119: structured and passing (of 100, 86 replayable) | **49** | 44 | 10 | 0 | 19 | 36 | 25 | 0 | zword |
| shell32 | seed 20261119: text compiles as C (of 100, 86 replayable) | **100** | 97 | 28 | 2 | 65 | 81 | 72 | 0 | zword |
| shell32 | seed 20261119: text ran to the end on an input (of 100, 86 replayable) | **86** | 84 | 20 | 1 | 54 | 68 | 64 | 0 | zword |
| shell32 | seed 20261120: functions passing replay (of 100, 93 replayable) | **85** | 64 | 8 | 0 | 16 | 66 | 54 | 0 | zword |
| shell32 | seed 20261120: structured and passing (of 100, 93 replayable) | **43** | 32 | 5 | 0 | 12 | 28 | 16 | 0 | zword |
| shell32 | seed 20261120: text compiles as C (of 100, 93 replayable) | **100** | 95 | 27 | 2 | 60 | 78 | 73 | 0 | zword |
| shell32 | seed 20261120: text ran to the end on an input (of 100, 93 replayable) | **91** | 87 | 18 | 1 | 44 | 75 | 69 | 0 | zword |

## Every row any tool beats zword (83)

- 1 / tar / functions found: zword 1034; best ghidra-mcp 1045
- 1 / tar / functions decompiled: zword 1034; best ghidra-mcp 1045
- 1 / tar / analysis CPU s (zword/Borer/RetDec: their analysis decompiles everything): zword 1.76; best radare2 0.97
- 1 / tar / analysis wall s: zword 2.27; best radare2 1.04
- 1 / tar / retained disk MB: zword 2.60; best borer 2.48
- 1 / macho-gofmt / functions found: zword 3254; best angr 3585
- 1 / macho-gofmt / functions decompiled: zword 3254; best rizin 3328
- 1 / a64-gofmt / functions found: zword 3181; best angr 3477
- 1 / a64-gofmt / functions decompiled: zword 3181; best rizin 3241
- 1 / ntdll / analysis CPU s (zword/Borer/RetDec: their analysis decompiles everything): zword 8.14; best rizin 5.97
- 1 / ntdll / analysis wall s: zword 9.09; best rizin 6.40
- 1 / python3.12 / functions found: zword 12221; best ghidra-mcp 15161
- 1 / python3.12 / analysis CPU s (zword/Borer/RetDec: their analysis decompiles everything): zword 18.1; best rizin 11.2
- 1 / python3.12 / analysis wall s: zword 19.2; best rizin 11.9
- 1 / python3.12 / retained disk MB: zword 36.52; best radare2 26.70
- 1 / Bootability / functions found: zword 13957; best rizin 14968
- 1 / Bootability / functions decompiled: zword 13957; best rizin 14360
- 1 / shell32 / analysis CPU s (zword/Borer/RetDec: their analysis decompiles everything): zword 31.1; best radare2 19.5
- 1 / shell32 / analysis wall s: zword 33.6; best radare2 18.9
- 1 / shell32 / retained disk MB: zword 54.42; best radare2 45.53
- 2 / macho-gofmt / wall s: zword 0.21; best radare2 0.10
- 3 / tar / live session, wall per read: zword 0.13 ms; best angr 0.05 ms
- 3 / macho-gofmt / live session, wall per read: zword 0.11 ms; best angr 0.05 ms
- 3 / a64-gofmt / live session, wall per read: zword 0.11 ms; best angr 0.03 ms
- 3 / ntdll / live session, wall per read: zword 0.07 ms; best angr 0.04 ms
- 3 / python3.12 / live session, wall per read: zword 0.07 ms; best angr 0.03 ms
- 3 / shell32 / live session, wall per read: zword 0.06 ms; best angr 0.03 ms
- 5 / notepad / find_by_name: zword 1,022 / ~256 / 1c 1+; best borer 226 / ~56 / 1c 1+
- 5 / notepad / find_by_string: zword 2,165 / ~541 / 1c 1+; best borer 474 / ~118 / 1c 1+
- 5 / notepad / find_by_address: zword 834 / ~208 / 1c 1+; best borer 120 / ~30 / 1c 1+
- 5 / notepad / decompile: zword 2,620 / ~655 / 1c 1+; best radare2-mcp 1,465 / ~366 / 1c 1+
- 5 / notepad / xrefs_to: zword 1,411 / ~353 / 1c 1+; best rizin 102 / ~26 / 1c 1+
- 5 / notepad / callers: zword 1,310 / ~328 / 1c 1+; best borer 345 / ~86 / 1c 1+
- 5 / tar / find_by_name: zword 918 / ~230 / 1c 1+; best radare2-mcp 99 / ~25 / 1c 1+
- 5 / tar / find_by_string: zword 1,738 / ~434 / 1c 1+; best borer 209 / ~52 / 1c 1+
- 5 / tar / find_by_address: zword 798 / ~200 / 1c 1+; best borer 118 / ~30 / 1c 1+
- 5 / tar / decompile: zword 3,083 / ~771 / 1c 1+; best radare2-mcp 1,735 / ~434 / 1c 1+
- 5 / tar / xrefs_to: zword 5,253 / ~1,313 / 1c 1+; best borer 775 / ~194 / 1c 1+
- 5 / macho-gofmt / find_by_name: zword 945 / ~236 / 1c 1+; best radare2-mcp 196 / ~49 / 1c 1+
- 5 / macho-gofmt / find_by_string: zword 1,755 / ~439 / 1c 1+; best borer 1,053 / ~263 / 1c 1+
- 5 / macho-gofmt / find_by_address: zword 839 / ~210 / 1c 1+; best borer 152 / ~38 / 1c 1+
- 5 / macho-gofmt / decompile: zword 2,780 / ~695 / 1c 1+; best radare2-mcp 1,967 / ~492 / 1c 1+
- 5 / macho-gofmt / xrefs_to: zword 1,643 / ~411 / 1c 1+; best rizin 102 / ~26 / 1c 1+
- 5 / macho-gofmt / callers: zword 1,367 / ~342 / 1c 1+; best radare2 524 / ~131 / 1c 1+
- 5 / a64-gofmt / find_by_name: zword 934 / ~234 / 1c 1+; best borer 123 / ~31 / 1c 1+
- 5 / a64-gofmt / find_by_address: zword 807 / ~202 / 1c 1+; best borer 127 / ~32 / 1c 1+
- 5 / a64-gofmt / decompile: zword 862 / ~216 / 1c 1+; best radare2 653 / ~163 / 1c 1+
- 5 / a64-gofmt / xrefs_to: zword 1,460 / ~365 / 1c 1+; best rizin 90 / ~22 / 1c 1+
- 5 / a64-gofmt / callers: zword 1,310 / ~328 / 1c 1+; best radare2 322 / ~80 / 1c 1+
- 5 / ntdll / find_by_name: zword 1,016 / ~254 / 1c 1+; best radare2-mcp 122 / ~30 / 1c 1+
- 5 / ntdll / find_by_string: zword 1,665 / ~416 / 1c 1+; best borer 191 / ~48 / 1c 1+
- 5 / ntdll / find_by_address: zword 839 / ~210 / 1c 1+; best borer 122 / ~30 / 1c 1+
- 5 / ntdll / xrefs_to: zword 1,894 / ~474 / 1c 1+; best borer 245 / ~61 / 1c 1+
- 5 / ntdll / callers: zword 2,326 / ~582 / 1c 1+; best borer 1,589 / ~397 / 2c
- 5 / python3.12 / find_by_name: zword 923 / ~231 / 1c 1+; best radare2-mcp 99 / ~25 / 1c 1+
- 5 / python3.12 / find_by_string: zword 2,266 / ~566 / 1c 1+; best borer 327 / ~82 / 1c 1+
- 5 / python3.12 / find_by_address: zword 794 / ~198 / 1c 1+; best borer 114 / ~28 / 1c 1+
- 5 / python3.12 / decompile: zword 1,795 / ~449 / 1c 1+; best radare2-mcp 1,332 / ~333 / 1c 1+
- 5 / python3.12 / xrefs_to: zword 1,319 / ~330 / 1c 1+; best rizin 46 / ~12 / 1c 1+
- 5 / python3.12 / callers: zword 1,306 / ~326 / 1c 1+; best borer 498 / ~124 / 2c
- 5 / Bootability / find_by_name: zword 1,009 / ~252 / 1c 1+; best radare2-mcp 140 / ~35 / 1c 1+
- 5 / Bootability / find_by_string: zword 9,080 / ~2,270 / 1c 1+; best borer 1,074 / ~268 / 1c 1+
- 5 / Bootability / find_by_address: zword 927 / ~232 / 1c 1+; best borer 141 / ~35 / 1c 1+
- 5 / Bootability / decompile: zword 989 / ~247 / 1c 1+; best radare2-mcp 962 / ~240 / 1c 1+
- 5 / Bootability / xrefs_to: zword 1,444 / ~361 / 1c 1+; best rizin 46 / ~12 / 1c 1+
- 5 / Bootability / callers: zword 1,516 / ~379 / 1c 1+; best radare2 300 / ~75 / 1c 1+
- 5 / shell32 / find_by_name: zword 977 / ~244 / 1c 1+; best radare2-mcp 113 / ~28 / 1c 1+
- 5 / shell32 / find_by_string: zword 1,767 / ~442 / 1c 1+; best borer 250 / ~62 / 1c 1+
- 5 / shell32 / find_by_address: zword 840 / ~210 / 1c 1+; best borer 124 / ~31 / 1c 1+
- 5 / shell32 / decompile: zword 1,447 / ~362 / 1c 1+; best radare2-mcp 1,220 / ~305 / 1c 1+
- 5 / shell32 / xrefs_to: zword 1,307 / ~327 / 1c 1+; best rizin 52 / ~13 / 1c 1+
- 5 / shell32 / callers: zword 1,300 / ~325 / 1c 1+; best ghidra-mcp 881 / ~220 / 1c 1+
- 6 / notepad / share with named call targets: zword 64.8%; best ghidra-mcp 75.8%
- 6 / tar / lines per instruction (median): zword 0.642; best borer 0.584
- 6 / tar / share with named call targets: zword 84.2%; best radare2-pdd 90.2%
- 6 / tar / share with call arguments: zword 88.6%; best angr 97.6%
- 6 / ntdll / lines per instruction (median): zword 0.649; best borer 0.571
- 6 / ntdll / share with named call targets: zword 74.4%; best radare2 86.2%
- 6 / ntdll / share with call arguments: zword 96.8%; best retdec 99.2%
- 6 / python3.12 / lines per instruction (median): zword 0.600; best borer 0.563
- 6 / python3.12 / share with named call targets: zword 83.1%; best radare2-pdd 85.3%
- 6 / shell32 / share with named call targets: zword 46.6%; best borer 53.4%
- 7 / macho-gofmt / seed 20261120: text ran to the end on an input (of 100, 81 replayable): zword 72; best borer 77

## Run notes (written by hand after the run)

**Batch 7 (mainstream-compare-2, 2026-11-21).** This directory is a zword-only rerun on `bbf46c8`. Every competitor unit is the first run's, restored byte for byte from the unit cache (`raw/competitor-cache/`), except RetDec's warm read, which was rerun as a RetDec process (mainstream-compare-1 ranked a `python3` cut of RetDec's C file). zword's units ran on CPU 30 and its fairness rows on CPU 31, 23:17 to 23:28, one job at a time, each started with the CPU and its SMT sibling idle. The live rows are measured again for every tool, back to back on CPU 30, with clients that time only the round trip (`raw/<binary>/live-retime.json`; mainstream-compare-1's client for zword and Borer started a timer inside every request). What changed against mainstream-compare-1, with before and after figures, is in `NOTES.md`. The notes below are the first run's and still describe the competitors' units.

**Correction (rerun 2026-11-21 19:21 to 20:06).** The first run below measured zword 9eb9aa2 (batch 4), through the harness's old default `ZWORD_SRC=/root/zword-bench/src-9eb9aa2`, and took targets, inventory and samples from the batch 4 gate. zword's side was rerun on the current build bbf46c8 (`zword --version`: `zword 0.1.0 (commit bbf46c8, x86_64-unknown-linux-gnu)`, SHA-256 `841f4b49...` / zword-mcp `05f863f1...`, as in `borer-compare-batch6/manifest.json`) against the batch 6 gate (same targets, samples and seeds as batch 4; only the gate's zword listing in the inventory and zword's result hashes in `targets.json` differ). Every zword unit (analysis, first answer, warm and live read, the six tasks with their bytes, sample texts) was rerun on CPU 30; the fairness-review rows for zword were redone on CPU 31 (below); judge, quality and replay were rerun for every tool. The other tools' units are the first run's (same binaries and hashes; not rerun), except radare2/rizin `aaa` on the four contested binaries and angr's live read, which were re-measured beside zword. The harness no longer has a zword default. See `NOTES.md` for the before/after tally and every remaining zword loss. The first run's zword fairness figures are kept in `fairness-review/9eb9aa2/`.

- Run: 2026-11-20 23:56 to 2026-11-21 17:47 on CPU 30. Replay, judge and quality were run afterwards, some on CPU 31; their timings are not part of any table. All replays used the final prelude rules.
- angr on tar was re-run after the main run (17:47 to 17:57, CPU 30). The adapter's driver let CLE map the PIE at 0x400000, so every angr address on tar was shifted and every tar row came out wrong. The driver now loads an ELF ET_DYN at base 0 (`adapters/angr_driver.py`). The other ELF files are ET_EXEC and were not affected.
- GhidraMCP on python3.12: the three analysis runs took 132 s, 4932 s and 4969 s of CPU. The first, fast run was not explained. The row shows the median (4932 s), and the first-answer run (4980 s) agrees with it. Because the first run was short, the rule "do not repeat a run over 300 s" did not stop the repetitions. Not re-run in the review (about 4.5 h); it does not decide any row (zword wins every python3.12 row GhidraMCP is in, except functions found, which does not depend on time).
- RetDec failed on shell32 (`std::bad_alloc` at 32 GB RSS after 650 s) and on all three AArch64 files (capstone2llvmir `Unknown VESS type`). python3.12 ran out of the 3600 s budget, so it has no whole-program C, and its sample texts are the few `--select-ranges` runs that fit in TEXT_BUDGET_S.
- shell32 `find_by_name` (`Ordinal_270`): 9eb9aa2 answered in one call but the oracle judged it wrong (the regression the batch-4 gate recorded). bbf46c8 answers it correctly in one call.

## Fairness review (2026-11-21, CPU 31)

Re-measurements by [`scripts/fairness_review.py`](../../replay/mainstream-compare/scripts/fairness_review.py), all through the same bwrap wrappers as the main run, pinned to CPU 31 with nothing else of the harness running there (load average 0.2 to 1). Raw figures: `fairness-review/*.json`. `summarize.py` uses them in place of the first figures for the rows named below and nowhere else.

Defects found and fixed:

1. **angr's live warm read was timed on the server side.** The driver's `serve` loop timed only its handler (14 to 20 microseconds), while zword's, Borer's and GhidraMCP's live figures are client round trips that include the reply's JSON encoding, the pipe and the client. `adapters/angr.py live()` now times the round trip at the client (the old figure is kept as `server_side_median`). Re-measured with zword's live read in the same session: first run (9eb9aa2) angr 0.09 to 0.13 ms, zword 0.38 to 0.43 ms; rerun (bbf46c8, CPU 31, 19:34, both again in one session) angr 0.025 to 0.045 ms, zword 0.22 to 0.28 ms. Both were faster in the quieter rerun session. angr still wins all 7 rows, by 6 to 9x.
2. **rizin-mcp's decompile answers were thrown away.** rizin-mcp returns the pseudocode as the reply's text content and only `{decompiler, skipped}` as structuredContent. The session's `call` preferred structuredContent, so all 8 rizin-mcp decompile answers were judged "no answer". `runner.py rizin_mcp_decompile` now reads the text content. rizin-mcp's ask unit was re-run on CPU 31 and every binary re-judged. rizin-mcp now answers decompile correctly on all 8 binaries. It wins no zword row.
3. **Borer's caller-name lookups were free.** Borer's `callgraph` prints caller names. A name that is not `sub_<hex>` was resolved to its entry through a function listing that the cost accounting excluded, so it was neither counted in bytes nor in calls. radare2-mcp's and rizin's equivalent lookup calls were counted. Now each named caller costs one counted `borer functions <bin> <name>` follow-up, the cheapest documented one. This affects ntdll, python3.12, Bootability, macho-gofmt and a64-gofmt (2 calls, +187 to +526 bytes). Borer keeps the ntdll and python3.12 callers bytes rows. It also no longer counts as "complete in one call" there.
4. **zword's decompile bytes used the JSON envelope.** Every other tool's decompile row is its plain pseudocode text (`pdg`, Borer's text, r2mcp's text reply). zword has a documented plain-text route, `zword decompile ... --text`. On all 8 targets it printed exactly the JSON reply's complete pseudocode (`text_equals_pseudocode`, `complete_text`, no `next_offset`), so nothing is truncated or paged. The decompile bytes row now uses it. bbf46c8 (rerun), JSON -> text: notepad 4426 -> 2620, tar 4863 -> 3083, ntdll 3327 -> 1532, shell32 3226 -> 1447, python3.12 3524 -> 1795, a64-gofmt 2602 -> 862, Bootability 2829 -> 989, macho-gofmt 4621 -> 2780 (9eb9aa2 had 3024, 3129, 1545, 1753, 1791, 876, 1091, 2814). zword wins ntdll decompile. It still loses the other 7 to radare2-mcp/radare2 (pdg text has fewer and shorter lines). The other zword task commands have no text mode and stay JSON (compact, not pretty-printed).
5. **The contested analysis rows were measured hours apart on CPU 30.** zword's ntdll analysis took 17.8 s wall for 7.3 s CPU on CPU 30 (about 10 s waiting, which is fsync time under other agents' I/O). shell32 CPU was 27.4 s there and 22.9 s in the review, which shows that CPU time on CPU 30 also moved with the load on its SMT sibling. For the four binaries where zword lost an analysis row (tar, ntdll, python3.12, shell32), zword's full pipeline and radare2's/rizin's `aaa` + project were re-measured back to back, 3 runs each with medians. Those figures replace the first ones in the analysis CPU/wall/RSS rows of those binaries (zword's also in decompile-all). The other tools' figures there are still from CPU 30. In the rerun both sides were measured again the same way on CPU 31 (zword-phases 19:26 to 19:30, then radare2/rizin 19:30 to 19:34, load 1.0 to 2.0). zword still loses all 8 of those rows, on both builds:

| binary | zword bbf46c8 CPU / wall s | radare2 aaa CPU / wall s | rizin aaa CPU / wall s | first run: zword 9eb9aa2, radare2, rizin CPU / wall s |
| --- | ---: | ---: | ---: | --- |
| tar | 1.64 / 1.97 | 0.97 / 1.04 | 1.14 / 1.23 | 1.36 / 1.94, 1.04 / 1.11, 1.26 / 1.35 |
| ntdll | 7.83 / 8.56 | 8.66 / 9.16 | 5.97 / 6.40 | 6.45 / 7.25, 9.57 / 10.14, 6.38 / 6.67 |
| python3.12 | 16.68 / 17.81 | 15.18 / 14.26 | 11.19 / 11.92 | 14.19 / 16.75, 17.03 / 16.42, 12.26 / 12.71 |
| shell32 | 26.48 / 28.73 | 19.51 / 18.90 | 20.53 / 20.02 | 22.91 / 26.25, 21.74 / 21.39, 21.93 / 21.89 |

   bbf46c8's full pipeline costs 15 to 21 % more CPU than 9eb9aa2's on these four (while radare2 and rizin ran 6 to 11 % faster in the quieter rerun session), so the gap widened. zword's figure includes decompiling every function. radare2's and rizin's is discovery only. zword's discovery alone (`import` + `sweep-prepare`) takes 0.00 to 0.24 s CPU on bbf46c8 (`fairness-review/zword-phases.json`). That covers the candidate list only, not cross-references, so the table does not rank it.

Checked and left as they were:

- **Affinity.** Measured with radare2 `aaa` (1 thread) and rizin `aaa` (3 threads) on python3.12: every thread kept the one-CPU mask. GNU time sometimes reports CPU slightly above wall for rizin and zword. WSL2 accounts on a single pinned CPU that way. No tool escaped the mask.
- **Analysis levels.** radare2 and rizin `aa` are 5 to 30 times faster than `aaa` but find 1/3 to 1/20 of the functions (`levels` in the raw files). `aaaa` costs the same as `aaa` and only finds more on tar and python3.12. The rows keep `aaa`, the documented full analysis.
- **Provenance.** The manifest SHA-256s match the install records. radare2 and meson were verified against published checksums. The other sources publish none and are recorded only. rizin-mcp is an untagged commit (4ee627c).
- **Oracles and replay.** Every tool's answers go through the same m6 judge (`peers.judge_binary`), the same quality parser and the same native-replay comparison. The preludes only define each tool's own helper conventions. They turn off clang's int-conversion error for the mainstream tools only, which can only help them.
- **Agent-cost accounting.** The same Popen/pipe counter is used for every CLI and MCP row. zword's cold copy and the MCP setup replies are excluded for every tool. zword is not paged or truncated (`--limit 256` was never reached, `complete_text` is true). radare2 CLI `find_by_name` (`aflj`, up to 9 MB) is a larger route than an agent would use. That inflates radare2's own cells but decides no zword row, because radare2-mcp's 1-call answer is smaller still.
- **Functions found.** Each tool counts by its own rules. radare2/rizin include `sym.imp` stubs. zword includes Mach-O symbol stubs but not ELF PLT stubs. GhidraMCP counts PLT thunks (tar: 218 external functions). These rows are not like for like. They are kept as zword losses because no common rule was applied.
- **angr configuration.** CFGFast(normalize=True, data_references=True, cross_references=True) is what angr's decompiler documentation uses, and the xref tasks need it. Not changed.

