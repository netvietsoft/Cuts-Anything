# Mainstream comparison: zword vs Borer, radare2, rizin, GhidraMCP, angr, RetDec

Generated 2026-11-26 05:43 from `/root/zword-bench/b12-losses-ms/out` by `benchmarks/replay/mainstream-compare/summarize.py`.

## Conditions

- Host: AMD Ryzen 9 9950X3D 16-Core Processor, 6.18.58.1-microsoft-standard-WSL2; every measured process pinned to CPU 30 (`taskset`), one process at a time.
- Load average (1 min) when units started: median 9.6, max 20.4 (other agents were using other CPUs; CPU time and RSS are the robust figures).
- Repetitions: 3 with medians; a run longer than 300.0 s, or a failed one, is not repeated (same rule for every tool).
- Budgets: sweep 900 s per tool and binary after the analysis (RetDec: 3600 s for its whole-program run), per-function decompile limit 60 CPU s (a timeout is a failure), sample texts 1200.0 s, per call 900 s.
- Sandbox: every process of every tool in the peer-harness bubblewrap (read-only /usr, tool and corpus; one writable directory; no network; --unshare-all), GNU time inside the sandbox around the tool (GhidraMCP: plus a /proc sampler over the JVM's process tree).

## Versions, SHA-256 and configurations

| tool | version | configuration | SHA-256 |
| --- | --- | --- | --- |
| zword | zword 0.1.0 (commit fb0e8f47, x86_64-unknown-linux-gnu) (/root/zword-bench/b12-rebase-fb0e8f47/target/dist) | import + sweep-prepare + sweep-run --all --workers 1; tasks: one-call CLI commands on the persisted store | `zword` 996137d2a9bf0f81ba341476351069ebb8a73f18943feba84308b2cf6052234b<br>`zword-mcp` 67ef9bd6831814b172a753c5c417b5caa45518ac141e5a0a87d230f0a3caedb2 |
| borer | 0.3.0 (sha256 7c160f4d5dc067855576567774b328539315986dd8aab5950176d8974c20cf6a) | borer index; tasks: one CLI command on the indexed state | `borer` 7c160f4d5dc067855576567774b328539315986dd8aab5950176d8974c20cf6a |
| radare2 | radare2 6.2.6 + r2ghidra 6.2.6 (ghidra-native 0.7.2) + r2dec 6.2.0 + r2mcp 1.9.0 | -e bin.relocs.apply=true; analysis `aaa` (rows; `aa`/`aaaa` in levels), r2ghidra `pdg`; first answer `af; pdg`; tasks on the persisted project (`Po`); radare2-mcp: r2mcp analyze level 2 | `radare2` 491bb26582edffc443708052baf7c4adeed1e44433770c8c3d9854c8cbf9c0c5<br>`r2mcp` 3878860d2cf590e53383ab349509ae1f2a1e08345d3a1d86c51fb137a37e896b<br>`r2ghidra-6.2.6.tar.xz` 4fe9aeb4ab226b6b552b5d61a284f9b6b08b20579bbac1bcaa6785bfe957991f<br>`radare2-6.2.6.tar.xz` 1a0e09c0f781337ae8cd3f4a1d295ac64344d0b019031f75755dbc8e246b9f8a<br>`r2dec-6.2.0-src-with-deps.zip` 3bca1319f3cd4e60050c2bdc62061cae2739e8bc85f654eecb26f4e374837559<br>`r2ghidra_sleigh-6.2.6.zip` dc824a89a0cdb589407932875da1e3e5eb86f8f8fa37e01920489a73b73efc2c<br>`radare2-mcp-1.9.0.tar.gz` c8fa0684d9d83bd39fdbe1e199f8c272cf1c161315ec96a1203b09e034e22eff |
| rizin | rizin 0.9.1 (rizin-src-v0.9.1.tar.xz sha256 7ac1cd7d...) + rz-ghidra 0.9.0 (rz-ghidra-src-v0.9.0.tar.gz sha256 6e1027bb...) + rizin-mcp 4ee627c (untagged); meson 1.12.1 buildtype=release, gcc 13.3 | analysis `aaa` (rows; `aa` in levels), rz-ghidra `pdg`; first answer `af; pdg`; tasks on the .rzdb project; rizin-mcp: open_file analysis=full | `rizin` b03422732d52b180377dcda08a7ae85e5f8cb5888499e2ef43d113f5c311b1d8<br>`rizin-mcp` 521cfae58dfb036905707da33ef90f085a063ad106b3bceb7312e3725375414c<br>`core_ghidra.so` f9ea608b91a42821476c27c980709554a497a2f5f413dbe53b0319d73436a50c<br>`rizin-src-v0.9.1.tar.xz` 7ac1cd7daca7afdda742e15478b1f747fc1f813e496fee71839d1e109e543dca<br>`rizin-v0.9.1-static-x86_64.tar.xz` 9102249a9f0b6319c5334a2e5cf8d9cc3f2035e1d3def027c41f6a90f647e8cf<br>`rz-ghidra-src-v0.9.0.tar.gz` 6e1027bb4901d866280881592b03f070f61aead77e9fd9a9661be3082fdf80f3 |
| ghidra-mcp | GhidraMCP 2.0 (1e980252087b2479a21b9ca6d82d5829538651a7) on Ghidra 12.1.4 PUBLIC | GhidraMCP --headless, default Ghidra auto-analysis, --ready-timeout raised so the first call blocks | `GhidraMCP-release-2-0.zip` ebf904fd6782e429e95a60a24fe0724b20c0acb2dedb304135a5281f6b5f2e72<br>`ghidra_12.1.4_PUBLIC_20260921.zip` ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db<br>`GhidraMCP.jar` 1d41bd86c33879f0e42658cd5e06bb57c5f3a128e5500dd76ab37b2b9db481f1 |
| angr | 10.0.7 (PyPI wheels, Python 3.12.3 venv) | Project(auto_load_libs=False), CFGFast(normalize=True, data_references=True, cross_references=True), Decompiler default options; state = pickled Project | `angr-10.0.7-cp312-abi3-manylinux_2_28_x86_64.whl` d3c1903eb9c8481ed650aa7d9502e7baeba8bc880e7c9576d2776b4ec0fd5e08<br>`manifest.tsv` 4558ac76322c8153ddc814ea243d0f3b8d06fdc789fe84b1d63a9264a1288aff |
| retdec | v5.0 (53e55b4b26e9b843787f0e06d867441e32b1604e), release asset SHA-256 e5a7dd82987ff52b8c714892277d0b1d0190ab778c03036d01eb69c7658ab1a5 | retdec-decompiler default pipeline (-s); first answer --select-ranges | `retdec-decompiler` 9d49ffcf106f92819aef84450c03174f68bdf477b1949b167f421e063badc274<br>`RetDec-v5.0-Linux-Release.tar.xz` e5a7dd82987ff52b8c714892277d0b1d0190ab778c03036d01eb69c7658ab1a5 |

## Tally of rows won (ties count for every tied tool)

zword 277; borer 47; radare2-mcp 34; rizin 29; rizin-mcp 22; radare2 21; angr 15; ghidra-mcp 11; radare2-pdd 8; retdec 4;

## Agent tasks overall (every binary, every task with a target)

| tool | answered | correct | complete in one call | median bytes of a correct answer | total calls |
| --- | ---: | ---: | ---: | ---: | ---: |
| zword | 47 | 47 | 47 | 280 | 47 |
| borer | 47 | 47 | 43 | 262 | 50 |
| radare2 | 47 | 40 | 35 | 1,195 | 53 |
| radare2-mcp | 47 | 41 | 29 | 1,595 | 75 |
| rizin | 47 | 40 | 34 | 3,572 | 55 |
| rizin-mcp | 47 | 36 | 27 | 4,295 | 66 |
| ghidra-mcp | 47 | 42 | 37 | 921 | 57 |
| angr | 41 | 36 | 36 | 253 | 41 |
| retdec | 47 | 25 | 21 | 63 | 52 |

## 1. Whole-binary analysis and decompile-all

Analysis = discovery from an empty state, medians of up to 3 runs (one run when it took > 300 s). Decompile-all = analysis + one sweep over every function the tool listed, budget SWEEP_BUDGET_S, per-function limit 60 CPU s (a timeout is a failure). zword (`sweep-run --all`), Borer (`index`) and RetDec (whole-program pipeline) decompile everything in their analysis, so for them the two are the same run (zword's also includes `prepare --wait`, the task indexes). Functions found are each tool's own count under its own discovery rules (radare2/rizin include import stubs, which are not swept). `*`: decompile-all below 95 % of the tool's own list.

| binary | measure | zword | borer | radare2 | rizin | ghidra-mcp | angr | retdec | winner |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| notepad | functions found | **523** | **523** | 344 | 341 | 519 | 484 | 484 | zword, borer |
| notepad | functions decompiled | **523** | **523** | 344 | 341 | 518 | 484 | 470 | zword, borer |
| notepad | share of own list decompiled | **100.0%** | **100.0%** | **100.0%** | **100.0%** | 99.8% | **100.0%** | 97.1% | zword, borer, radare2, rizin, angr |
| notepad | failed / timeouts / not reached (shown, no winner) | partial=19 | 0 | 0 | 0 | failed=1 | 0 | failed=14 | - |
| notepad | analysis CPU s (zword/Borer/RetDec: their analysis decompiles everything) | **0.44** | 2.96 | 0.61 | 0.78 | 187.0 | 15.8 | 170.4 | zword |
| notepad | analysis wall s | **0.51** | 3.06 | 0.65 | 0.82 | 187.9 | 15.7 | 170.7 | zword |
| notepad | analysis peak RSS MiB | **38.2** | 115.0 | 71.5 | 58.0 | 940.5 | 397.4 | 1276.6 | zword |
| notepad | decompile-all CPU s (analysis + sweep) | **0.44** | 2.96 | 58.7 | 54.7 | 276.1 | 233.7 | 170.4 | zword |
| notepad | decompile-all wall s | **0.51** | 3.06 | 58.6 | 54.5 | 396.2 | 234.6 | 170.7 | zword |
| notepad | decompile-all peak RSS MiB | **38.2** | 115.0 | 1046.7 | 964.8 | 940.5 | 856.5 | 1276.6 | zword |
| notepad | CPU ms per decompiled function | **0.8** | 5.7 | 170.7 | 160.5 | 533.1 | 482.8 | 362.5 | zword |
| notepad | retained disk MB | 1.63 | **1.60** | 3.20 | 3.38 | 6.29 | 6.06 | 12.56 | borer |
| tar | functions found | 1034 | 820 | 624 | 620 | **1045** | 791 | 746 | ghidra-mcp |
| tar | functions decompiled | 1034 | 820 | 409 | 409 | **1045** | 791 | 746 | ghidra-mcp |
| tar | share of own list decompiled | **100.0%** | **100.0%** | 99.8% | **100.0%** | **100.0%** | **100.0%** | **100.0%** | zword, borer, rizin, ghidra-mcp, angr, retdec |
| tar | failed / timeouts / not reached (shown, no winner) | partial=29 | 0 | timeouts=1 | 0 | 0 | 0 | 0 | - |
| tar | analysis CPU s (zword/Borer/RetDec: their analysis decompiles everything) | 1.14 | 5.20 | **1.05** | 1.21 | 53.5 | 43.1 | 43.6 | radare2 |
| tar | analysis wall s | 1.23 | 5.30 | **1.10** | 1.27 | 53.3 | 43.5 | 43.8 | radare2 |
| tar | analysis peak RSS MiB | **25.3** | 78.5 | 67.5 | 68.3 | 638.1 | 338.7 | 685.5 | zword |
| tar | decompile-all CPU s (analysis + sweep) | **1.14** | 5.20 | 474.2 | 34.3 | 116.4 | 371.5 | 43.6 | zword |
| tar | decompile-all wall s | **1.23** | 5.30 | 473.5 | 34.4 | 359.2 | 372.8 | 43.8 | zword |
| tar | decompile-all peak RSS MiB | **25.3** | 78.5 | 302.5 | 171.1 | 638.1 | 777.6 | 685.5 | zword |
| tar | CPU ms per decompiled function | **1.1** | 6.3 | 1159.5 | 83.9 | 111.4 | 469.6 | 58.4 | zword |
| tar | retained disk MB | **2.34** | 2.48 | 2.59 | 3.99 | 9.13 | 16.47 | 21.50 | zword |
| macho-gofmt | functions found | 3254 | 3252 | 3298 | 3365 | 3321 | **3585** | fail | angr |
| macho-gofmt | functions decompiled | 3254 | 3252 | 3263 | **3328** | 3318 | 2486 | fail | rizin |
| macho-gofmt | share of own list decompiled | **100.0%** | **100.0%** | **100.0%** | 99.9% | 99.9% | 69.3% | fail | zword, borer, radare2 |
| macho-gofmt | failed / timeouts / not reached (shown, no winner) | partial=157 | 0 | 0 | failed=3 | failed=3 | not_reached=1099 | 0 | - |
| macho-gofmt | analysis CPU s (zword/Borer/RetDec: their analysis decompiles everything) | **3.43** | 17.0 | 7.35 | 9.39 | 109.3 | 135.4 | fail | zword |
| macho-gofmt | analysis wall s | **3.65** | 17.5 | 7.58 | 9.80 | 109.2 | 135.4 | fail | zword |
| macho-gofmt | analysis peak RSS MiB | **27.0** | 108.1 | 179.4 | 206.1 | 683.4 | 666.9 | fail | zword |
| macho-gofmt | decompile-all CPU s (analysis + sweep) | **3.43** | 17.0 | 51.9 | 67.0 | 214.4 | 1045.3* | fail | zword |
| macho-gofmt | decompile-all wall s | **3.65** | 17.5 | 51.6 | 67.2 | 987.0 | 1045.9* | fail | zword |
| macho-gofmt | decompile-all peak RSS MiB | **27.0** | 108.1 | 280.6 | 273.9 | 683.4 | 1217.6* | fail | zword |
| macho-gofmt | CPU ms per decompiled function | **1.1** | 5.2 | 15.9 | 20.1 | 64.6 | 420.5 | fail | zword |
| macho-gofmt | retained disk MB | **13.20** | **13.10** | 18.69 | 19.47 | 52.90 | 40.19 | fail | zword, borer |
| a64-gofmt | functions found | 3181 | 3179 | 2935 | 3245 | 2192 | **3477** | fail | angr |
| a64-gofmt | functions decompiled | 3181 | 3179 | 2935 | **3241** | 2188 | 2540 | fail | rizin |
| a64-gofmt | share of own list decompiled | **100.0%** | **100.0%** | **100.0%** | 99.9% | 99.8% | 73.1% | fail | zword, borer, radare2 |
| a64-gofmt | failed / timeouts / not reached (shown, no winner) | partial=190 | 0 | 0 | failed=4 | failed=4 | not_reached=937 | 0 | - |
| a64-gofmt | analysis CPU s (zword/Borer/RetDec: their analysis decompiles everything) | **3.47** | 17.2 | 5.91 | 11.1 | 61.6 | 139.2 | fail | zword |
| a64-gofmt | analysis wall s | **3.65** | 17.2 | 6.17 | 11.3 | 62.5 | 138.7 | fail | zword |
| a64-gofmt | analysis peak RSS MiB | **25.8** | 91.9 | 162.8 | 206.9 | 654.9 | 583.9 | fail | zword |
| a64-gofmt | decompile-all CPU s (analysis + sweep) | **3.47** | 17.2 | 46.0 | 69.3 | 137.4 | 1051.7* | fail | zword |
| a64-gofmt | decompile-all wall s | **3.65** | 17.2 | 45.5 | 69.5 | 647.1 | 1051.0* | fail | zword |
| a64-gofmt | decompile-all peak RSS MiB | **25.8** | 91.9 | 310.4 | 274.5 | 654.9 | 1312.9* | fail | zword |
| a64-gofmt | CPU ms per decompiled function | **1.1** | 5.4 | 15.7 | 21.4 | 62.8 | 414.1 | fail | zword |
| a64-gofmt | retained disk MB | **10.64** | 12.88 | 15.04 | 18.30 | 26.85 | 34.56 | fail | zword |
| ntdll | functions found | **6352** | 4690 | 4095 | 4095 | 4656 | 4931 | 4746 | zword |
| ntdll | functions decompiled | **6352** | 4690 | 4095 | 4095 | 3160 | 1476 | 4739 | zword |
| ntdll | share of own list decompiled | **100.0%** | **100.0%** | **100.0%** | **100.0%** | 67.9% | 29.9% | 99.9% | zword, borer, radare2, rizin |
| ntdll | failed / timeouts / not reached (shown, no winner) | partial=468 | 0 | 0 | 0 | not_reached=1496 | not_reached=3455 | failed=7 | - |
| ntdll | analysis CPU s (zword/Borer/RetDec: their analysis decompiles everything) | 6.57 | 26.9 | 9.72 | **6.30** | 102.3 | 166.2 | 229.9 | rizin |
| ntdll | analysis wall s | 6.92 | 26.9 | 9.86 | **6.57** | 102.8 | 166.2 | 230.7 | rizin |
| ntdll | analysis peak RSS MiB | **36.0** | 141.2 | 200.4 | 215.6 | 894.6 | 724.4 | 4565.6 | zword |
| ntdll | decompile-all CPU s (analysis + sweep) | **6.57** | 26.9 | 94.4 | 152.9 | 251.2* | 1078.1* | 229.9 | zword |
| ntdll | decompile-all wall s | **6.92** | 26.9 | 94.5 | 152.6 | 995.0* | 1078.3* | 230.7 | zword |
| ntdll | decompile-all peak RSS MiB | **36.0** | 141.2 | 410.3 | 336.6 | 894.6* | 1222.1* | 4565.6 | zword |
| ntdll | CPU ms per decompiled function | **1.0** | 5.7 | 23.1 | 37.3 | 79.5 | 730.4 | 48.5 | zword |
| ntdll | retained disk MB | 16.54 | **14.97** | 15.99 | 24.46 | 33.72 | 37.80 | 128.77 | borer |
| python3.12 | functions found | 12221 | 11882 | 4319 | 4304 | **15161** | 8060 | fail | ghidra-mcp |
| python3.12 | functions decompiled | **12221** | 11880 | 3811 | 3797 | 3230 | 3155 | fail | zword |
| python3.12 | share of own list decompiled | **100.0%** | **100.0%** | 99.8% | 99.9% | 21.3% | 39.1% | fail | zword, borer |
| python3.12 | failed / timeouts / not reached (shown, no winner) | partial=769 | failed=2 | failed=1, timeouts=5 | failed=5, timeouts=5 | not_reached=11931 | not_reached=4905 | 0 | - |
| python3.12 | analysis CPU s (zword/Borer/RetDec: their analysis decompiles everything) | 13.4 | 81.5 | 17.2 | **12.1** | 4917.0 | 388.8 | fail | rizin |
| python3.12 | analysis wall s | 12.8 | 81.4 | 16.8 | **12.5** | 4933.5 | 390.0 | fail | rizin |
| python3.12 | analysis peak RSS MiB | **34.0** | 280.4 | 322.8 | 404.4 | 2108.6 | 1274.2 | fail | zword |
| python3.12 | decompile-all CPU s (analysis + sweep) | **13.4** | 81.5 | 564.6 | 641.1 | 5045.9* | 1303.8* | fail | zword |
| python3.12 | decompile-all wall s | **12.8** | 81.4 | 564.8 | 640.8 | 5811.2* | 1305.7* | fail | zword |
| python3.12 | decompile-all peak RSS MiB | **34.0** | 280.4 | 2538.2 | 2552.8 | 2108.6* | 2473.8* | fail | zword |
| python3.12 | CPU ms per decompiled function | **1.1** | 6.9 | 148.1 | 168.8 | 1562.2 | 413.2 | fail | zword |
| python3.12 | retained disk MB | 35.91 | 37.49 | **26.70** | 41.75 | 94.78 | 95.96 | fail | radare2 |
| Bootability | functions found | 13905 | 13952 | 13942 | **14968** | 14228 | unsup | fail | rizin |
| Bootability | functions decompiled | 13905 | 13952 | 9789 | **14360** | 3356 | unsup | fail | rizin |
| Bootability | share of own list decompiled | **100.0%** | **100.0%** | 73.2% | 99.9% | 23.6% | unsup | fail | zword, borer |
| Bootability | failed / timeouts / not reached (shown, no winner) | partial=449 | 0 | failed=43, timeouts=2, not_reached=3542 | failed=8 | not_reached=10872 | - | 0 | - |
| Bootability | analysis CPU s (zword/Borer/RetDec: their analysis decompiles everything) | **9.55** | 52.8 | 24.9 | 28.0 | 325.4 | unsup | fail | zword |
| Bootability | analysis wall s | **10.0** | 52.6 | 24.8 | 27.9 | 328.1 | unsup | fail | zword |
| Bootability | analysis peak RSS MiB | **44.4** | 221.2 | 414.6 | 638.4 | 786.5 | unsup | fail | zword |
| Bootability | decompile-all CPU s (analysis + sweep) | **9.55** | 52.8 | 911.5* | 377.5 | 427.5* | unsup | fail | zword |
| Bootability | decompile-all wall s | **10.0** | 52.6 | 912.6* | 377.2 | 1221.2* | unsup | fail | zword |
| Bootability | decompile-all peak RSS MiB | **44.4** | 221.2 | 1239.7* | 681.0 | 786.5* | unsup | fail | zword |
| Bootability | CPU ms per decompiled function | **0.7** | 3.8 | 93.1 | 26.3 | 127.4 | unsup | fail | zword |
| Bootability | retained disk MB | **29.41** | 34.71 | 47.55 | 53.64 | 90.72 | unsup | fail | zword |
| shell32 | functions found | **34280** | 34261 | 17320 | 17323 | 32455 | 33945 | fail | zword |
| shell32 | functions decompiled | **34280** | 34261 | 17319 | 17323 | 3103 | 3137 | fail | zword |
| shell32 | share of own list decompiled | **100.0%** | **100.0%** | **100.0%** | **100.0%** | 9.6% | 9.2% | fail | zword, borer, radare2, rizin |
| shell32 | failed / timeouts / not reached (shown, no winner) | partial=692 | 0 | timeouts=1 | 0 | not_reached=29352 | not_reached=30808 | 0 | - |
| shell32 | analysis CPU s (zword/Borer/RetDec: their analysis decompiles everything) | **20.1** | 155.8 | 22.1 | 22.1 | 716.9 | 585.4 | fail | zword |
| shell32 | analysis wall s | **20.1** | 156.1 | 21.9 | 21.9 | 717.8 | 585.3 | fail | zword |
| shell32 | analysis peak RSS MiB | **60.7** | 384.3 | 511.5 | 679.3 | 1165.9 | 1844.9 | fail | zword |
| shell32 | decompile-all CPU s (analysis + sweep) | **20.1** | 155.8 | 684.6 | 755.9 | 877.8* | 1498.8* | fail | zword |
| shell32 | decompile-all wall s | **20.1** | 156.1 | 684.8 | 756.0 | 1600.3* | 1499.6* | fail | zword |
| shell32 | decompile-all peak RSS MiB | **60.7** | 384.3 | 1049.4 | 1101.1 | 1165.9* | 2049.7* | fail | zword |
| shell32 | CPU ms per decompiled function | **0.6** | 4.5 | 39.5 | 43.6 | 282.9 | 477.8 | fail | zword |
| shell32 | retained disk MB | 64.15 | 71.29 | **45.53** | 80.63 | 148.15 | 172.17 | fail | radare2 |

## 2. Time to first decompile of the gate's fixed function (empty state, fresh process)

The gate's m2 target per binary; each tool's fastest documented single-function route from nothing (radare2/rizin `af` + `pdg`, angr Project + CFGFast + Decompiler, GhidraMCP import + auto-analysis + decompile, RetDec `--select-ranges`, zword one-call `decompile`, Borer `decompile`). Counted only when pseudocode came back for that function. Medians of up to 3 runs.

| binary | measure | zword | borer | radare2 | rizin | ghidra-mcp | angr | retdec | winner |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| notepad | wall s | **0.04** | 0.06 | 0.16 | 0.20 | 184.6 | 16.1 | 3.30 | zword |
| notepad | CPU s | **0.01** | 0.05 | 0.14 | 0.19 | 183.7 | 16.6 | 3.24 | zword |
| notepad | peak RSS MiB | **22.8** | 60.3 | 74.8 | 67.3 | 940.5 | 397.3 | 363.3 | zword |
| tar | wall s | **0.04** | 0.10 | 0.10 | 0.16 | 55.9 | 43.8 | 5.13 | zword |
| tar | CPU s | **0.02** | 0.09 | 0.09 | 0.15 | 55.8 | 44.1 | 5.02 | zword |
| tar | peak RSS MiB | **20.0** | 52.3 | 70.3 | 62.1 | 639.1 | 315.5 | 468.2 | zword |
| macho-gofmt | wall s | **0.10** | 0.27 | **0.10** | 0.25 | 112.2 | 148.1 | 0.29* | zword, radare2 |
| macho-gofmt | CPU s | **0.07** | 0.25 | 0.10 | 0.23 | 111.8 | 147.9 | 0.29* | zword |
| macho-gofmt | peak RSS MiB | **23.6** | 69.1 | 66.0 | 66.3 | 676.4 | 675.0 | 76.4* | zword |
| a64-gofmt | wall s | **0.07** | 0.24 | **0.08** | 0.19 | 65.3 | 134.3 | 0.27* | zword, radare2 |
| a64-gofmt | CPU s | **0.04** | 0.22 | 0.07 | 0.18 | 64.1 | 134.6 | 0.27* | zword |
| a64-gofmt | peak RSS MiB | **23.6** | 64.6 | 64.1 | 62.7 | 640.2 | 571.6 | 74.2* | zword |
| ntdll | wall s | **0.10** | 0.41 | 0.21 | 0.34 | 131.0 | 154.7 | 31.1 | zword |
| ntdll | CPU s | **0.08** | 0.38 | 0.20 | 0.33 | 130.8 | 153.5 | 31.1 | zword |
| ntdll | peak RSS MiB | **27.3** | 75.6 | 82.3 | 84.9 | 828.5 | 724.5 | 2787.9 | zword |
| python3.12 | wall s | **0.15** | 1.26 | 0.22 | 0.84 | 4944.3 | 376.2* | 152.4 | zword |
| python3.12 | CPU s | **0.12** | 1.20 | 0.21 | 0.81 | 4927.0 | 375.6* | 152.4 | zword |
| python3.12 | peak RSS MiB | **34.2** | 135.6 | 92.7 | 121.1 | 2108.6 | 1256.1* | 4317.5 | zword |
| Bootability | wall s | **0.05** | 0.76 | 0.62 | 0.71 | 314.6 | unsup | 0.49* | zword |
| Bootability | CPU s | **0.03** | 0.72 | 0.61 | 0.70 | 311.8 | unsup | 0.45* | zword |
| Bootability | peak RSS MiB | **27.2** | 107.7 | 123.7 | 129.5 | 795.5 | unsup | 91.9* | zword |
| shell32 | wall s | **0.12** | 1.92 | 0.31 | 0.72 | 677.7 | 585.2 | 345.4 | zword |
| shell32 | CPU s | **0.09** | 1.84 | 0.29 | 0.70 | 676.7 | 584.1 | 344.9 | zword |
| shell32 | peak RSS MiB | **29.3** | 215.9 | 94.6 | 123.4 | 1083.8 | 1304.3 | 8294.6 | zword |

## 3. Warm read of the same function

CLI: a fresh process on the state the analysis persisted (tools that persist no pseudocode recompute it). Live: per-call latency of repeat reads in one running server or session (MCP for zword, Borer, GhidraMCP; one r2/rizin process for radare2/rizin; the adapter's Python session for angr, whose repeat reads of one function are answered from angr's own decompilation cache). `*`: no pseudocode; `<N ms~`: below the resolution of radare2/rizin's method (difference of whole-process runs with 1 and 1+N reads), not ranked.

| binary | measure | zword | borer | radare2 | rizin | ghidra-mcp | angr | retdec | winner |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| notepad | CLI fresh process wall s | **<0.01** | 0.05 | 0.49 | 0.37 | 9.23 | 1.73 | 0.41 | zword |
| notepad | CLI fresh process CPU s | **<0.01** | 0.04 | 0.47 | 0.35 | 7.67 | 1.72 | 0.40 | zword |
| notepad | CLI fresh process peak RSS MiB | **15.8** | 59.8 | 87.3 | 73.8 | 423.0 | 179.9 | 120.6 | zword |
| notepad | live session, wall per read | **0.12 ms** | 0.82 ms | 12.00 ms | 13.94 ms | 331.82 ms | **0.13 ms** | - | zword, angr |
| tar | CLI fresh process wall s | **<0.01** | 0.10 | 0.63 | 0.30 | 9.63 | 2.71 | 0.18 | zword |
| tar | CLI fresh process CPU s | **<0.01** | 0.09 | 0.61 | 0.29 | 7.93 | 2.68 | 0.18 | zword |
| tar | CLI fresh process peak RSS MiB | **15.6** | 51.0 | 91.6 | 84.7 | 440.0 | 290.3 | 62.6 | zword |
| tar | live session, wall per read | **0.12 ms** | 1.10 ms | 2.00 ms | 20.00 ms | 319.54 ms | **0.12 ms** | - | zword, angr |
| macho-gofmt | CLI fresh process wall s | **0.01** | 0.28 | 1.69 | 0.70 | 9.49 | 3.13 | 0.32* | zword |
| macho-gofmt | CLI fresh process CPU s | **0.01** | 0.26 | 1.63 | 0.67 | 7.84 | 3.13 | 0.31* | zword |
| macho-gofmt | CLI fresh process peak RSS MiB | **18.6** | 70.7 | 157.3 | 173.9 | 420.7 | 402.3 | 76.5* | zword |
| macho-gofmt | live session, wall per read | 0.16 ms | 0.63 ms | 2.00 ms | 12.00 ms | 324.00 ms | **0.13 ms** | - | angr |
| a64-gofmt | CLI fresh process wall s | **<0.01** | 0.27 | 1.58 | 0.76 | 8.71 | 3.10 | 0.29* | zword |
| a64-gofmt | CLI fresh process CPU s | **<0.01** | 0.25 | 1.53 | 0.73 | 7.02 | 2.96 | 0.28* | zword |
| a64-gofmt | CLI fresh process peak RSS MiB | **14.8** | 63.2 | 144.6 | 174.2 | 456.6 | 391.6 | 73.9* | zword |
| a64-gofmt | live session, wall per read | **0.12 ms** | 0.62 ms | <2 ms~ | 2.00 ms | 283.90 ms | **0.12 ms** | - | zword, angr |
| ntdll | CLI fresh process wall s | **<0.01** | 0.43 | 3.28 | 1.18 | 9.46 | 2.93 | 0.84 | zword |
| ntdll | CLI fresh process CPU s | **<0.01** | 0.38 | 3.23 | 1.13 | 8.06 | 2.82 | 0.85 | zword |
| ntdll | CLI fresh process peak RSS MiB | **15.9** | 76.4 | 206.1 | 190.8 | 466.5 | 429.2 | 133.7 | zword |
| ntdll | live session, wall per read | 0.12 ms | 0.75 ms | 12.00 ms | 18.00 ms | 295.88 ms | **0.10 ms** | - | angr |
| python3.12 | CLI fresh process wall s | **<0.01** | 1.29 | 5.85* | 3.65* | 9.25 | 4.99* | 2.16 | zword |
| python3.12 | CLI fresh process CPU s | **<0.01** | 1.22 | 5.72* | 3.57* | 7.93 | 4.81* | 2.07 | zword |
| python3.12 | CLI fresh process peak RSS MiB | **16.1** | 133.7 | 309.6* | 380.1* | 493.2 | 902.5* | 111.8 | zword |
| python3.12 | live session, wall per read | **0.13 ms** | 0.61 ms | 4.00 ms* | 2.00 ms* | 319.91 ms | 0.28 ms* | - | zword |
| Bootability | CLI fresh process wall s | **0.02** | 0.73 | 6.99 | 3.41 | 9.20 | unsup | 0.46* | zword |
| Bootability | CLI fresh process CPU s | **0.02** | 0.69 | 6.97 | 3.35 | 7.80 | unsup | 0.43* | zword |
| Bootability | CLI fresh process peak RSS MiB | **25.0** | 109.3 | 371.9 | 573.7 | 443.9 | unsup | 91.9* | zword |
| Bootability | live session, wall per read | **0.14 ms** | 0.77 ms | <2 ms~ | 26.00 ms | 295.94 ms | unsup | - | zword |
| shell32 | CLI fresh process wall s | **<0.01** | 1.87 | 9.39 | 4.18 | 9.37 | 7.20 | 1.93 | zword |
| shell32 | CLI fresh process CPU s | **<0.01** | 1.83 | 9.30 | 4.07 | 7.85 | 7.97 | 1.84 | zword |
| shell32 | CLI fresh process peak RSS MiB | **16.5** | 213.1 | 513.0 | 630.9 | 491.9 | 1560.4 | 160.1 | zword |
| shell32 | live session, wall per read | **0.14 ms** | 0.63 ms | <2 ms~ | 20.00 ms | 322.68 ms | **0.13 ms** | - | zword, angr |

## 4. Agent tasks (gate m6) with the m6 oracle

Each cell: correct (ok / WRONG / none), calls needed, median CPU. Winner: correct first, then fewer calls, then lower CPU (`~` approximate never wins). Each tool in its default task mode on the state its analysis persisted (zword/Borer/radare2/rizin/angr/RetDec: fresh CLI process per call; GhidraMCP: a fresh MCP server per task, setup not counted); `-mcp` rows: one MCP session after open + analysis.

| binary | measure | zword | borer | radare2 | radare2-mcp | rizin | rizin-mcp | ghidra-mcp | angr | retdec | winner |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| notepad | find_by_name | **ok 1c <0.01s** | ok 1c 0.03s | WRONG 1c 0.44s | WRONG 1c 0.02s | WRONG 1c 0.24s | WRONG 1c <0.01s | ok 1c 6.73s | WRONG 1c 1.46s | **ok 1c 0.01s** | zword, retdec |
| notepad | find_by_string | **ok 1c <0.01s** | ok 1c 0.03s | ok 2c 0.85s | ok 4c 0.02s | ok 2c 0.59s | ok 2c <0.01s | ok 2c 7.06s | ok 1c 1.56s | ok 2c 0.09s | zword |
| notepad | find_by_address | **ok 1c <0.01s** | ok 1c 0.03s | ok 1c 0.40s | **ok 1c <0.01s** | ok 1c 0.32s | **ok 1c <0.01s** | ok 1c 7.07s | ok 1c 1.53s | ok 1c 0.02s | zword, radare2-mcp, rizin-mcp |
| notepad | decompile | **ok 1c <0.01s** | ok 1c 0.04s | ok 1c 0.47s | **ok 1c 0.01s** | ok 1c 0.35s | **ok 1c 0.01s** | ok 1c 7.21s | ok 1c 1.72s | **ok 1c -s** | zword, radare2-mcp, rizin-mcp, retdec |
| notepad | xrefs_to | **ok 1c <0.01s** | ok 1c 0.03s | ok 1c 0.42s | **ok 1c <0.01s** | ok 1c 0.28s | **ok 1c <0.01s** | ok 1c 6.94s | ok 1c 1.50s | ok 1c 0.06s | zword, radare2-mcp, rizin-mcp |
| notepad | callers | **ok 1c <0.01s** | ok 1c 0.03s | ok 1c 0.42s | ok 2c 0.01s | ok 1c 0.26s | **ok 1c <0.01s** | ok 1c 6.95s | ok 1c 1.49s | ok 1c 0.07s | zword, rizin-mcp |
| tar | find_by_name | **ok 1c <0.01s** | ok 1c 0.08s | ok 1c 0.63s | ok 1c 0.03s | ok 1c 0.16s | ok 2c <0.01s | ok 1c 7.17s | ok 1c 2.47s | ok 1c 0.02s | zword |
| tar | find_by_string | **ok 1c <0.01s** | ok 1c 0.08s | ok 2c 1.06s | ok 4c 0.03s | ok 2c 0.32s | ok 2c 0.01s | ok 2c 7.58s | ok 1c 2.35s | ok 2c 0.13s | zword |
| tar | find_by_address | **ok 1c <0.01s** | ok 1c 0.08s | ok 1c 0.53s | **ok 1c <0.01s** | ok 1c 0.15s | **ok 1c <0.01s** | ok 1c 7.06s | ok 1c 2.39s | WRONG 1c 0.02s | zword, radare2-mcp, rizin-mcp |
| tar | decompile | **ok 1c <0.01s** | ok 1c 0.09s | ok 1c 0.58s | **ok 1c 0.01s** | ok 1c 0.25s | ok 1c 0.02s | ok 1c 7.24s | ok 1c 2.57s | ok 1c -s | zword, radare2-mcp |
| tar | xrefs_to | **ok 1c <0.01s** | ok 1c 0.08s | ok 1c 0.53s | **ok 1c <0.01s** | ok 1c 0.16s | **ok 1c <0.01s** | ok 1c 7.47s | ok 1c 2.45s | ok 1c 0.13s | zword, radare2-mcp, rizin-mcp |
| tar | callers | **ok 1c <0.01s** | ok 1c 0.08s | ok 1c 0.54s | ok 2c 0.03s | WRONG 1c 0.15s | WRONG 1c <0.01s | ok 1c 7.46s | ok 1c 2.45s | ok 1c 0.12s | zword |
| macho-gofmt | find_by_name | **ok 1c <0.01s** | ok 1c 0.17s | ok 1c 1.95s | ok 1c 0.23s | ok 1c 0.63s | ok 3c <0.01s | ok 1c 7.11s | ok 1c 2.51s | WRONG 1c <0.01s | zword |
| macho-gofmt | find_by_string | **ok 1c <0.01s** | ok 1c 0.19s | WRONG 1c 1.60s | WRONG 3c 0.22s | ok 3c 2.00s | ok 2c <0.01s | WRONG 1c 7.34s | ok 1c 2.54s | WRONG 1c <0.01s | zword |
| macho-gofmt | find_by_address | **ok 1c <0.01s** | ok 1c 0.17s | ok 1c 1.65s | **ok 1c <0.01s** | ok 1c 0.66s | **ok 1c <0.01s** | ok 1c 6.75s | ok 1c 2.58s | WRONG 1c <0.01s | zword, radare2-mcp, rizin-mcp |
| macho-gofmt | decompile | **ok 1c 0.01s** | ok 1c 0.25s | ok 1c 1.68s | **ok 1c <0.01s** | ok 1c 0.66s | **ok 1c 0.02s** | ok 1c 7.25s | ok 1c 3.08s | WRONG 1c <0.01s | zword, radare2-mcp, rizin-mcp |
| macho-gofmt | xrefs_to | **ok 1c <0.01s** | ok 1c 0.18s | ok 1c 1.66s | **ok 1c <0.01s** | ok 1c 0.63s | **ok 1c <0.01s** | ok 1c 6.81s | ok 1c 2.57s | WRONG 1c <0.01s | zword, radare2-mcp, rizin-mcp |
| macho-gofmt | callers | **ok 1c <0.01s** | ok 2c 0.19s | ok 1c 1.64s | ok 2c 0.24s | ok 1c 0.64s | **ok 1c <0.01s** | ok 1c 7.00s | ok 1c 2.59s | WRONG 1c <0.01s | zword, rizin-mcp |
| a64-gofmt | find_by_name | **ok 1c <0.01s** | ok 1c 0.17s | WRONG 1c 1.86s | WRONG 1c 0.27s | ok 1c 0.62s | WRONG 3c <0.01s | WRONG 1c 6.59s | ok 1c 2.82s | WRONG 1c <0.01s | zword |
| a64-gofmt | find_by_string | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | - |
| a64-gofmt | find_by_address | **ok 1c <0.01s** | ok 1c 0.16s | ok 1c 1.47s | **ok 1c <0.01s** | ok 1c 0.64s | **ok 1c <0.01s** | ok 1c 6.75s | ok 1c 2.90s | WRONG 1c <0.01s | zword, radare2-mcp, rizin-mcp |
| a64-gofmt | decompile | **ok 1c <0.01s** | ok 1c 0.24s | ok 1c 1.49s | **ok 1c <0.01s** | ok 1c 0.69s | **ok 1c <0.01s** | ok 1c 6.66s | ok 1c 3.02s | WRONG 1c <0.01s | zword, radare2-mcp, rizin-mcp |
| a64-gofmt | xrefs_to | **ok 1c <0.01s** | ok 1c 0.17s | ok 1c 1.47s | **ok 1c <0.01s** | ok 1c 0.64s | **ok 1c <0.01s** | ok 1c 6.60s | ok 1c 3.23s | WRONG 1c <0.01s | zword, radare2-mcp, rizin-mcp |
| a64-gofmt | callers | **ok 1c <0.01s** | ok 2c 0.17s | ok 1c 1.48s | ok 2c 0.29s | ok 1c 0.64s | **ok 1c <0.01s** | ok 1c 6.64s | ok 1c 3.61s | WRONG 1c <0.01s | zword, rizin-mcp |
| ntdll | find_by_name | **ok 1c <0.01s** | ok 1c 0.37s | ok 1c 3.80s | ok 1c 0.14s | ok 1c 1.11s | WRONG 3c <0.01s | ok 1c 8.88s | ok 1c 2.50s | ok 1c 0.14s | zword |
| ntdll | find_by_string | **ok 1c <0.01s** | ok 1c 0.37s | ok 2c 6.72s | ok 4c 0.14s | ok 2c 2.25s | ok 2c <0.01s | ok 4c 8.92s | ok 1c 2.47s | ok 2c 0.72s | zword |
| ntdll | find_by_address | **ok 1c <0.01s** | ok 1c 0.36s | ok 1c 3.53s | **ok 1c <0.01s** | ok 1c 1.09s | **ok 1c <0.01s** | ok 1c 8.25s | ok 1c 2.52s | ok 1c 0.14s | zword, radare2-mcp, rizin-mcp |
| ntdll | decompile | **ok 1c <0.01s** | ok 1c 0.38s | ok 1c 3.34s | **ok 1c <0.01s** | ok 1c 1.16s | ok 1c 0.02s | ok 1c 8.51s | ok 1c 2.83s | ok 1c -s | zword, radare2-mcp |
| ntdll | xrefs_to | **ok 1c <0.01s** | ok 1c 0.37s | ok 1c 3.49s | **ok 1c <0.01s** | ok 1c 1.11s | **ok 1c <0.01s** | ok 1c 7.96s | ok 1c 2.45s | ok 1c 0.58s | zword, radare2-mcp, rizin-mcp |
| ntdll | callers | **ok 1c <0.01s** | ok 1c 0.36s | ok 1c 3.30s | ok 2c 0.15s | ok 1c 1.11s | **ok 1c <0.01s** | ok 1c 7.30s | ok 1c 2.41s | ok 1c 0.67s | zword, rizin-mcp |
| python3.12 | find_by_name | **ok 1c <0.01s** | ok 1c 1.14s | ok 1c 6.49s | ok 1c 0.27s | ok 1c 3.41s | ok 2c <0.01s | ok 1c 6.94s | ok 1c 4.69s | ok 1c 0.38s | zword |
| python3.12 | find_by_string | **ok 1c <0.01s** | ok 1c 1.17s | WRONG 2c 11.6s | WRONG 4c 0.30s | WRONG 2c 7.05s | WRONG 2c 0.03s | ok 2c 7.67s | ok 1c 4.69s | WRONG 2c 1.39s | zword |
| python3.12 | find_by_address | **ok 1c <0.01s** | ok 1c 1.15s | WRONG 1c 5.68s | WRONG 1c <0.01s | WRONG 1c 3.43s | WRONG 1c <0.01s | ok 1c 6.74s | WRONG 1c 4.76s | ok 1c 0.37s | zword |
| python3.12 | decompile | **ok 1c <0.01s** | ok 1c 1.19s | WRONG 1c 5.77s | **ok 1c 0.01s** | WRONG 1c 3.53s | WRONG 1c <0.01s | ok 1c 7.00s | WRONG 1c 4.72s | ok 1c 0.36s | zword, radare2-mcp |
| python3.12 | xrefs_to | **ok 1c <0.01s** | ok 1c 1.17s | ok 1c 5.85s | **ok 1c <0.01s** | WRONG 1c 3.52s | WRONG 1c <0.01s | ok 1c 6.71s | ok 1c 4.82s | WRONG 1c 1.11s | zword, radare2-mcp |
| python3.12 | callers | **ok 1c <0.01s** | ok 1c 1.17s | WRONG 1c 5.82s | WRONG 2c 0.29s | WRONG 1c 3.22s | WRONG 1c <0.01s | WRONG 1c 6.83s | WRONG 1c 4.77s | WRONG 1c 1.44s | zword |
| Bootability | find_by_name | **ok 1c <0.01s** | ok 1c 0.53s | ok 1c 8.36s | ok 1c 0.54s | ok 1c 3.44s | ok 3c <0.01s | ok 1c 7.63s | unsup | WRONG 1c <0.01s | zword |
| Bootability | find_by_string | **ok 1c <0.01s** | ok 1c 0.53s | ok 2c 14.3s | ok 4c 0.54s | ok 2c 6.59s | ok 2c 0.03s | WRONG 3c 8.73s | unsup | WRONG 1c <0.01s | zword |
| Bootability | find_by_address | **ok 1c <0.01s** | ok 1c 0.52s | ok 1c 5.90s | **ok 1c <0.01s** | ok 1c 3.24s | **ok 1c <0.01s** | ok 1c 7.55s | unsup | WRONG 1c <0.01s | zword, radare2-mcp, rizin-mcp |
| Bootability | decompile | **ok 1c 0.01s** | ok 1c 0.69s | ok 1c 5.70s | **ok 1c 0.01s** | ok 1c 3.30s | **ok 1c 0.02s** | ok 1c 7.46s | unsup | WRONG 1c <0.01s | zword, radare2-mcp, rizin-mcp |
| Bootability | xrefs_to | **ok 1c <0.01s** | ok 1c 0.56s | ok 1c 5.74s | **ok 1c <0.01s** | ok 1c 3.24s | **ok 1c <0.01s** | ok 1c 7.28s | unsup | WRONG 1c <0.01s | zword, radare2-mcp, rizin-mcp |
| Bootability | callers | **ok 1c <0.01s** | ok 2c 0.56s | ok 1c 5.50s | ok 2c 0.57s | ok 1c 3.26s | ok 1c 0.02s | ok 1c 7.47s | unsup | WRONG 1c <0.01s | zword |
| shell32 | find_by_name | **ok 1c <0.01s** | ok 1c 1.79s | ok 1c 10.6s | ok 1c 0.76s | ok 1c 4.01s | WRONG 3c <0.01s | WRONG 1c 7.32s | WRONG 1c 7.67s | WRONG 1c 0.86s | zword |
| shell32 | find_by_string | **ok 1c 0.01s** | ok 1c 1.77s | ok 2c 18.6s | ok 4c 0.75s | ok 2c 8.02s | WRONG 2c 0.03s | ok 3c 7.70s | ok 1c 7.60s | ok 2c 2.30s | zword |
| shell32 | find_by_address | **ok 1c <0.01s** | ok 1c 1.75s | ok 1c 10.2s | **ok 1c <0.01s** | ok 1c 4.00s | **ok 1c <0.01s** | ok 1c 7.39s | ok 1c 7.59s | ok 1c 0.84s | zword, radare2-mcp, rizin-mcp |
| shell32 | decompile | **ok 1c <0.01s** | ok 1c 1.81s | ok 1c 9.41s | ok 1c 0.02s | ok 1c 4.01s | ok 1c 0.05s | ok 1c 7.31s | ok 1c 7.76s | ok 1c 0.85s | zword |
| shell32 | xrefs_to | **ok 1c <0.01s** | ok 1c 1.83s | ok 1c 9.29s | **ok 1c <0.01s** | ok 1c 3.77s | **ok 1c <0.01s** | ok 1c 6.94s | ok 1c 7.60s | ok 1c 1.96s | zword, radare2-mcp, rizin-mcp |
| shell32 | callers | **ok 1c <0.01s** | ok 1c 1.84s | ok 1c 9.30s | ok 2c 0.74s | ok 1c 4.04s | ok 1c 0.02s | ok 1c 7.34s | ok 1c 7.60s | ok 1c 2.75s | zword |

## 5. Agent cost per task: bytes returned (approx. tokens = bytes/4), calls, complete in one call

Bytes are everything the counted calls printed (CLI stdout) or replied (MCP JSON-RPC reply lines), medians of 3; approximate tokens are bytes / 4 because no tokenizer is available offline. Cell: bytes / ~tokens / calls / `1+` when the first call already holds a complete, correct, untruncated answer. Winner: fewest bytes among correct answers. `*`: wrong or missing answer, or `s`: an answer printed by the adapter's own script over the tool's output files (RetDec) or Python API (angr); those tools have no query interface, so the bytes are the script's answer, not tool output, and they are shown but do not win (they would win most rows if counted).

| binary | measure | zword | borer | radare2 | radare2-mcp | rizin | rizin-mcp | ghidra-mcp | angr | retdec | winner |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| notepad | find_by_name | **220 / ~55 / 1c 1+** | 226 / ~56 / 1c 1+ | 181,101 / ~45,275 / 1c* | 112 / ~28 / 1c* | 104,230 / ~26,058 / 1c* | 249 / ~62 / 1c* | 398 / ~100 / 1c 1+ | 224 / ~56 / 1c s* | 13 / ~3 / 1c 1+ s* | zword |
| notepad | find_by_string | 249 / ~62 / 1c 1+ | **217 / ~54 / 1c 1+** | 300,777 / ~75,194 / 2c | 16,595 / ~4,149 / 4c | 273,872 / ~68,468 / 2c | 17,321 / ~4,330 / 2c | 1,081 / ~270 / 2c | 259 / ~65 / 1c 1+ s* | 63 / ~16 / 2c s* | borer |
| notepad | find_by_address | 211 / ~53 / 1c 1+ | **122 / ~30 / 1c 1+** | 606 / ~152 / 1c 1+ | 6,329 / ~1,582 / 1c 1+ | 1,867 / ~467 / 1c 1+ | 4,298 / ~1,074 / 1c 1+ | 737 / ~184 / 1c 1+ | 253 / ~63 / 1c 1+ s* | 119 / ~30 / 1c 1+ s* | borer |
| notepad | decompile | **1,463 / ~366 / 1c 1+** | 2,709 / ~677 / 1c 1+ | 1,709 / ~427 / 1c 1+ | 1,595 / ~399 / 1c 1+ | 1,981 / ~495 / 1c 1+ | 2,195 / ~549 / 1c 1+ | 4,062 / ~1,016 / 1c 1+ | 2,564 / ~641 / 1c 1+ s* | 2,721 / ~680 / 1c 1+ s* | zword |
| notepad | xrefs_to | 265 / ~66 / 1c 1+ | 262 / ~66 / 1c 1+ | 232 / ~58 / 1c 1+ | 132 / ~33 / 1c 1+ | **52 / ~13 / 1c 1+** | 356 / ~89 / 1c 1+ | 748 / ~187 / 1c 1+ | 237 / ~59 / 1c 1+ s* | 42 / ~10 / 1c 1+ s* | rizin |
| notepad | callers | **230 / ~58 / 1c 1+** | 345 / ~86 / 1c 1+ | **232 / ~58 / 1c 1+** | 16,379 / ~4,095 / 2c | 16,495 / ~4,124 / 1c 1+ | 16,929 / ~4,232 / 1c 1+ | 881 / ~220 / 1c 1+ | 231 / ~58 / 1c 1+ s* | 42 / ~10 / 1c 1+ s* | zword, radare2 |
| tar | find_by_name | 199 / ~50 / 1c 1+ | 173 / ~43 / 1c 1+ | 301,736 / ~75,434 / 1c 1+ | **99 / ~25 / 1c 1+** | 72,868 / ~18,217 / 1c 1+ | 27,441 / ~6,860 / 2c | 400 / ~100 / 1c 1+ | 232 / ~58 / 1c 1+ s* | 9 / ~2 / 1c 1+ s* | radare2-mcp |
| tar | find_by_string | 257 / ~64 / 1c 1+ | **220 / ~55 / 1c 1+** | 150,877 / ~37,719 / 2c | 23,404 / ~5,851 / 4c | 189,567 / ~47,392 / 2c | 28,341 / ~7,085 / 2c | 1,338 / ~334 / 2c | 265 / ~66 / 1c 1+ s* | 75 / ~19 / 2c s* | borer |
| tar | find_by_address | 204 / ~51 / 1c 1+ | **110 / ~28 / 1c 1+** | 548 / ~137 / 1c 1+ | 3,957 / ~989 / 1c 1+ | 1,851 / ~463 / 1c 1+ | 4,292 / ~1,073 / 1c 1+ | 673 / ~168 / 1c 1+ | 245 / ~61 / 1c 1+ s* | 107 / ~27 / 1c s* | borer |
| tar | decompile | 1,555 / ~389 / 1c 1+ | 2,129 / ~532 / 1c 1+ | 1,393 / ~348 / 1c 1+ | **1,052 / ~263 / 1c 1+** | 1,544 / ~386 / 1c 1+ | 1,737 / ~434 / 1c 1+ | 2,718 / ~680 / 1c 1+ | 2,069 / ~517 / 1c 1+ s* | 8,668 / ~2,167 / 1c 1+ s* | radare2-mcp |
| tar | xrefs_to | 583 / ~146 / 1c 1+ | 286 / ~72 / 1c 1+ | 518 / ~130 / 1c 1+ | 210 / ~52 / 1c 1+ | **126 / ~32 / 1c 1+** | 520 / ~130 / 1c 1+ | 1,523 / ~381 / 1c 1+ | 253 / ~63 / 1c 1+ s* | 96 / ~24 / 1c 1+ s* | rizin |
| tar | callers | 384 / ~96 / 1c 1+ | **344 / ~86 / 1c 1+** | 518 / ~130 / 1c 1+ | 23,217 / ~5,804 / 2c | 27,249 / ~6,812 / 1c* | 27,964 / ~6,991 / 1c* | 1,603 / ~401 / 1c 1+ | 269 / ~67 / 1c 1+ s* | 96 / ~24 / 1c 1+ s* | borer |
| macho-gofmt | find_by_name | 240 / ~60 / 1c 1+ | 185 / ~46 / 1c 1+ | 1,956,581 / ~489,145 / 1c 1+ | **114 / ~28 / 1c 1+** | 1,200,533 / ~300,133 / 1c 1+ | 4,347 / ~1,087 / 3c | 428 / ~107 / 1c 1+ | 237 / ~59 / 1c 1+ s* | 0 / ~0 / 1c s* | radare2-mcp |
| macho-gofmt | find_by_string | **426 / ~106 / 1c 1+** | 1,858 / ~464 / 1c 1+ | 18 / ~4 / 1c* | 313,624 / ~78,406 / 3c* | 5,949,229 / ~1,487,307 / 3c | 212,950 / ~53,238 / 2c | 274 / ~68 / 1c* | 304 / ~76 / 1c 1+ s* | 0 / ~0 / 1c s* | zword |
| macho-gofmt | find_by_address | 283 / ~71 / 1c 1+ | **134 / ~34 / 1c 1+** | 548 / ~137 / 1c 1+ | 4,965 / ~1,241 / 1c 1+ | 2,196 / ~549 / 1c 1+ | 4,832 / ~1,208 / 1c 1+ | 777 / ~194 / 1c 1+ | 257 / ~64 / 1c 1+ s* | 0 / ~0 / 1c s* | borer |
| macho-gofmt | decompile | 3,445 / ~861 / 1c 1+ | **2,157 / ~539 / 1c 1+** | 3,686 / ~922 / 1c 1+ | 3,970 / ~992 / 1c 1+ | 4,572 / ~1,143 / 1c 1+ | 4,786 / ~1,196 / 1c 1+ | 8,728 / ~2,182 / 1c 1+ | 7,271 / ~1,818 / 1c 1+ s* | 0 / ~0 / 1c s* | borer |
| macho-gofmt | xrefs_to | 611 / ~153 / 1c 1+ | 320 / ~80 / 1c 1+ | 478 / ~120 / 1c 1+ | 237 / ~59 / 1c 1+ | **180 / ~45 / 1c 1+** | 464 / ~116 / 1c 1+ | 1,123 / ~281 / 1c 1+ | 252 / ~63 / 1c 1+ s* | 0 / ~0 / 1c s* | rizin |
| macho-gofmt | callers | **377 / ~94 / 1c 1+** | 538 / ~134 / 2c | 478 / ~120 / 1c 1+ | 313,672 / ~78,418 / 2c | 209,259 / ~52,315 / 1c 1+ | 212,640 / ~53,160 / 1c 1+ | 933 / ~233 / 1c 1+ | 246 / ~62 / 1c 1+ s* | 0 / ~0 / 1c s* | zword |
| a64-gofmt | find_by_name | 217 / ~54 / 1c 1+ | **120 / ~30 / 1c 1+** | 1,627,774 / ~406,944 / 1c* | 112 / ~28 / 1c* | 204,980 / ~51,245 / 1c 1+ | 783 / ~196 / 3c* | 274 / ~68 / 1c* | 233 / ~58 / 1c 1+ s* | 0 / ~0 / 1c s* | borer |
| a64-gofmt | find_by_string | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | - |
| a64-gofmt | find_by_address | 263 / ~66 / 1c 1+ | **116 / ~29 / 1c 1+** | 591 / ~148 / 1c 1+ | 2,579 / ~645 / 1c 1+ | 1,342 / ~336 / 1c 1+ | 3,174 / ~794 / 1c 1+ | 673 / ~168 / 1c 1+ | 251 / ~63 / 1c 1+ s* | 0 / ~0 / 1c s* | borer |
| a64-gofmt | decompile | 1,111 / ~278 / 1c 1+ | 1,786 / ~446 / 1c 1+ | **910 / ~228 / 1c 1+** | 984 / ~246 / 1c 1+ | 953 / ~238 / 1c 1+ | 1,128 / ~282 / 1c 1+ | 3,163 / ~791 / 1c 1+ | 1,619 / ~405 / 1c 1+ s* | 0 / ~0 / 1c s* | radare2 |
| a64-gofmt | xrefs_to | 512 / ~128 / 1c 1+ | 302 / ~76 / 1c 1+ | 462 / ~116 / 1c 1+ | 262 / ~66 / 1c 1+ | **128 / ~32 / 1c 1+** | 524 / ~131 / 1c 1+ | 1,191 / ~298 / 1c 1+ | 255 / ~64 / 1c 1+ s* | 0 / ~0 / 1c s* | rizin |
| a64-gofmt | callers | **280 / ~70 / 1c 1+** | 534 / ~134 / 2c | 462 / ~116 / 1c 1+ | 199,030 / ~49,758 / 2c | 205,172 / ~51,293 / 1c 1+ | 208,512 / ~52,128 / 1c 1+ | 1,237 / ~309 / 1c 1+ | 236 / ~59 / 1c 1+ s* | 0 / ~0 / 1c s* | zword |
| ntdll | find_by_name | 219 / ~55 / 1c 1+ | 190 / ~48 / 1c 1+ | 2,311,957 / ~577,989 / 1c 1+ | **123 / ~31 / 1c 1+** | 835,934 / ~208,984 / 1c 1+ | 864 / ~216 / 3c* | 428 / ~107 / 1c 1+ | 237 / ~59 / 1c 1+ s* | 13 / ~3 / 1c 1+ s* | radare2-mcp |
| ntdll | find_by_string | 659 / ~165 / 1c 1+ | **374 / ~94 / 1c 1+** | 1,394,352 / ~348,588 / 2c | 180,801 / ~45,200 / 4c | 1,480,656 / ~370,164 / 2c | 227,804 / ~56,951 / 2c | 3,577 / ~894 / 4c | 259 / ~65 / 1c 1+ s* | 215 / ~54 / 2c s* | borer |
| ntdll | find_by_address | 208 / ~52 / 1c 1+ | **122 / ~30 / 1c 1+** | 1,361 / ~340 / 1c 1+ | 2,101 / ~525 / 1c 1+ | 661 / ~165 / 1c 1+ | 1,676 / ~419 / 1c 1+ | 683 / ~171 / 1c 1+ | 253 / ~63 / 1c 1+ s* | 119 / ~30 / 1c 1+ s* | borer |
| ntdll | decompile | 1,222 / ~306 / 1c 1+ | 1,672 / ~418 / 1c 1+ | 2,232 / ~558 / 1c 1+ | **1,029 / ~257 / 1c 1+** | 2,572 / ~643 / 1c 1+ | 2,782 / ~696 / 1c 1+ | 3,120 / ~780 / 1c 1+ | 2,065 / ~516 / 1c 1+ s* | 1,149 / ~287 / 1c 1+ s* | radare2-mcp |
| ntdll | xrefs_to | 265 / ~66 / 1c 1+ | 262 / ~66 / 1c 1+ | 1,074 / ~268 / 1c 1+ | 170 / ~42 / 1c 1+ | **52 / ~13 / 1c 1+** | 356 / ~89 / 1c 1+ | 587 / ~147 / 1c 1+ | 236 / ~59 / 1c 1+ s* | 42 / ~10 / 1c 1+ s* | rizin |
| ntdll | callers | **230 / ~58 / 1c 1+** | 1,501 / ~375 / 1c | 1,074 / ~268 / 1c 1+ | 180,471 / ~45,118 / 2c | 222,839 / ~55,710 / 1c 1+ | 227,027 / ~56,757 / 1c 1+ | 881 / ~220 / 1c 1+ | 231 / ~58 / 1c 1+ s* | 42 / ~10 / 1c 1+ s* | zword |
| python3.12 | find_by_name | 209 / ~52 / 1c 1+ | 242 / ~60 / 1c 1+ | 2,176,903 / ~544,226 / 1c 1+ | **159 / ~40 / 1c 1+** | 695,913 / ~173,978 / 1c 1+ | 4,956 / ~1,239 / 2c | 590 / ~148 / 1c 1+ | 233 / ~58 / 1c 1+ s* | 10 / ~2 / 1c 1+ s* | radare2-mcp |
| python3.12 | find_by_string | 395 / ~99 / 1c 1+ | **250 / ~62 / 1c 1+** | 5,208,743 / ~1,302,186 / 2c* | 223,770 / ~55,942 / 4c* | 5,148,956 / ~1,287,239 / 2c* | 213,466 / ~53,366 / 2c* | 1,368 / ~342 / 2c | 267 / ~67 / 1c 1+ s* | 27 / ~7 / 2c s* | borer |
| python3.12 | find_by_address | 206 / ~52 / 1c 1+ | **115 / ~29 / 1c 1+** | 1,875 / ~469 / 1c* | 169 / ~42 / 1c* | 3 / ~1 / 1c* | 250 / ~62 / 1c* | 671 / ~168 / 1c 1+ | 248 / ~62 / 1c s* | 110 / ~28 / 1c 1+ s* | borer |
| python3.12 | decompile | 1,503 / ~376 / 1c 1+ | 2,230 / ~558 / 1c 1+ | 1,873 / ~468 / 1c* | **1,112 / ~278 / 1c 1+** | 0 / ~0 / 1c* | 336 / ~84 / 1c* | 2,602 / ~650 / 1c 1+ | 290 / ~72 / 1c s* | 0 / ~0 / 1c 1+ s* | radare2-mcp |
| python3.12 | xrefs_to | 284 / ~71 / 1c 1+ | 255 / ~64 / 1c 1+ | 2,049 / ~512 / 1c 1+ | **122 / ~30 / 1c 1+** | 3 / ~1 / 1c* | 250 / ~62 / 1c* | 909 / ~227 / 1c 1+ | 234 / ~58 / 1c 1+ s* | 3 / ~1 / 1c s* | radare2-mcp |
| python3.12 | callers | **308 / ~77 / 1c 1+** | **308 / ~77 / 1c 1+** | 2,049 / ~512 / 1c* | 223,459 / ~55,865 / 2c* | 208,560 / ~52,140 / 1c* | 212,956 / ~53,239 / 1c* | 501 / ~125 / 1c* | 218 / ~54 / 1c s* | 3 / ~1 / 1c s* | zword, borer |
| Bootability | find_by_name | 210 / ~52 / 1c 1+ | 175 / ~44 / 1c 1+ | 7,548,884 / ~1,887,221 / 1c 1+ | **109 / ~27 / 1c 1+** | 9,191,770 / ~2,297,942 / 1c 1+ | 2,435 / ~609 / 3c | 420 / ~105 / 1c 1+ | unsup | 0 / ~0 / 1c s* | radare2-mcp |
| Bootability | find_by_string | 360 / ~90 / 1c 1+ | **208 / ~52 / 1c 1+** | 3,241,634 / ~810,408 / 2c | 815,172 / ~203,793 / 4c | 3,623,174 / ~905,794 / 2c | 1,109,191 / ~277,298 / 2c | 1,473 / ~368 / 3c* | unsup | 0 / ~0 / 1c s* | borer |
| Bootability | find_by_address | 269 / ~67 / 1c 1+ | **142 / ~36 / 1c 1+** | 574 / ~144 / 1c 1+ | 4,039 / ~1,010 / 1c 1+ | 2,256 / ~564 / 1c 1+ | 5,172 / ~1,293 / 1c 1+ | 745 / ~186 / 1c 1+ | unsup | 0 / ~0 / 1c s* | borer |
| Bootability | decompile | 1,824 / ~456 / 1c 1+ | 2,410 / ~602 / 1c 1+ | 1,588 / ~397 / 1c 1+ | **1,182 / ~296 / 1c 1+** | 1,822 / ~456 / 1c 1+ | 2,028 / ~507 / 1c 1+ | 3,163 / ~791 / 1c 1+ | unsup | 0 / ~0 / 1c s* | radare2-mcp |
| Bootability | xrefs_to | 456 / ~114 / 1c 1+ | 294 / ~74 / 1c 1+ | 423 / ~106 / 1c 1+ | 273 / ~68 / 1c 1+ | **90 / ~22 / 1c 1+** | 440 / ~110 / 1c 1+ | 1,310 / ~328 / 1c 1+ | unsup | 0 / ~0 / 1c s* | rizin |
| Bootability | callers | **317 / ~79 / 1c 1+** | 740 / ~185 / 2c | 423 / ~106 / 1c 1+ | 815,087 / ~203,772 / 2c | 1,093,760 / ~273,440 / 1c 1+ | 1,108,822 / ~277,206 / 1c 1+ | 1,365 / ~341 / 1c 1+ | unsup | 0 / ~0 / 1c s* | zword |
| shell32 | find_by_name | 225 / ~56 / 1c 1+ | 234 / ~58 / 1c 1+ | 9,028,292 / ~2,257,073 / 1c 1+ | **113 / ~28 / 1c 1+** | 2,130,395 / ~532,599 / 1c 1+ | 756 / ~189 / 3c* | 274 / ~68 / 1c* | 223 / ~56 / 1c s* | 3 / ~1 / 1c s* | radare2-mcp |
| shell32 | find_by_string | 368 / ~92 / 1c 1+ | **217 / ~54 / 1c 1+** | 2,615,559 / ~653,890 / 2c | 882,218 / ~220,554 / 4c | 3,192,271 / ~798,068 / 2c | 798,837 / ~199,709 / 2c* | 1,850 / ~462 / 3c | 273 / ~68 / 1c 1+ s* | 101 / ~25 / 2c s* | borer |
| shell32 | find_by_address | 211 / ~53 / 1c 1+ | **124 / ~31 / 1c 1+** | 1,316 / ~329 / 1c 1+ | 2,068 / ~517 / 1c 1+ | 1,697 / ~424 / 1c 1+ | 3,952 / ~988 / 1c 1+ | 683 / ~171 / 1c 1+ | 254 / ~64 / 1c 1+ s* | 119 / ~30 / 1c 1+ s* | borer |
| shell32 | decompile | 968 / ~242 / 1c 1+ | 1,347 / ~337 / 1c 1+ | 1,597 / ~399 / 1c 1+ | **768 / ~192 / 1c 1+** | 1,458 / ~364 / 1c 1+ | 1,903 / ~476 / 1c 1+ | 2,217 / ~554 / 1c 1+ | 919 / ~230 / 1c 1+ s* | 0 / ~0 / 1c 1+ s* | radare2-mcp |
| shell32 | xrefs_to | 265 / ~66 / 1c 1+ | 265 / ~66 / 1c 1+ | 996 / ~249 / 1c 1+ | 170 / ~42 / 1c 1+ | **52 / ~13 / 1c 1+** | 356 / ~89 / 1c 1+ | 748 / ~187 / 1c 1+ | 237 / ~59 / 1c 1+ s* | 42 / ~10 / 1c 1+ s* | rizin |
| shell32 | callers | **230 / ~58 / 1c 1+** | 416 / ~104 / 1c 1+ | 996 / ~249 / 1c 1+ | 881,986 / ~220,496 / 2c | 781,110 / ~195,278 / 1c 1+ | 798,526 / ~199,632 / 1c 1+ | 881 / ~220 / 1c 1+ | 231 / ~58 / 1c 1+ s* | 42 / ~10 / 1c 1+ s* | zword |

## 6. Pseudocode quality on the gate's m4 sample (200 functions per binary)

peer-compare quality.py (borer-compare m4 rules, one parser and one fallback list for every tool; lines per instruction over Borer's instruction count for every tool; address-derived callee names (FUN_/fcn./function_/func_/sub_<hex>) all count as unnamed). Shares are of the whole sample; a tool with output for fewer than half of the sample is shown with `*` and does not win.

| binary | measure | zword | borer | radare2 | radare2-pdd | rizin | ghidra-mcp | angr | retdec | winner |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| notepad | share with output | **100.0%** | **100.0%** | **100.0%** | **100.0%** | 99.0% | 99.5% | 98.5% | 84.5% | zword, borer, radare2, radare2-pdd |
| notepad | share structured | **62.5%** | 59.5% | 52.0% | 14.5% | 52.5% | 52.0% | 53.0% | 44.0% | zword |
| notepad | share goto-free and fallback-free | **97.5%** | 94.0% | 85.0% | 38.5% | 85.0% | 86.0% | 86.0% | 68.0% | zword |
| notepad | lines per instruction (median) | **0.522** | 0.525 | 0.693 | 1.091 | 0.728 | 0.689 | 0.941 | 0.702 | zword |
| notepad | share with named call targets | **76.3%** | 62.5% | 36.0% | 66.9% | 34.1% | 66.8% | 62.3% | 67.8% | zword |
| notepad | share with call arguments | 94.9% | 93.2% | 77.5% | 72.7% | 92.2% | **96.2%** | 90.6% | 94.5% | ghidra-mcp |
| tar | share with output | **100.0%** | **100.0%** | 99.5% | **100.0%** | **100.0%** | **100.0%** | 93.5% | 82.5% | zword, borer, radare2-pdd, rizin, ghidra-mcp |
| tar | share structured | **67.5%** | 53.0% | 33.0% | 15.5% | 38.5% | 45.5% | 52.0% | 27.0% | zword |
| tar | share goto-free and fallback-free | **84.0%** | 70.0% | 38.5% | 24.0% | 45.0% | 60.5% | 62.0% | 48.0% | zword |
| tar | lines per instruction (median) | 0.580 | **0.562** | 0.947 | 1.000 | 0.693 | 0.627 | 0.778 | 0.804 | borer |
| tar | share with named call targets | 84.4% | 83.8% | **88.9%** | 88.3% | 88.6% | 86.2% | 85.0% | 87.4% | radare2 |
| tar | share with call arguments | 91.6% | 90.5% | 95.2% | 91.2% | 96.2% | 90.4% | **96.4%** | 88.8% | angr |
| macho-gofmt | share with output | **100.0%** | **100.0%** | **100.0%** | 99.5% | **100.0%** | **100.0%** | **100.0%** | 0.0%* | zword, borer, radare2, rizin, ghidra-mcp, angr |
| macho-gofmt | share structured | **78.5%** | 64.5% | 61.0% | 27.0% | 61.0% | 65.0% | 58.5% | 0.0%* | zword |
| macho-gofmt | share goto-free and fallback-free | **94.5%** | 80.0% | 76.5% | 41.0% | 76.5% | 81.0% | 74.0% | 0.0%* | zword |
| macho-gofmt | lines per instruction (median) | 0.674 | **0.656** | 0.882 | 1.347 | 1.047 | 1.000 | 1.333 | -* | borer |
| macho-gofmt | share with named call targets | **100.0%** | **100.0%** | 99.4% | **100.0%** | 95.7% | 96.7% | 98.5% | -* | zword, borer, radare2-pdd |
| macho-gofmt | share with call arguments | 98.8% | 96.5% | 98.3% | 13.6% | 98.9% | **99.4%** | 95.0% | -* | ghidra-mcp |
| a64-gofmt | share with output | **100.0%** | **100.0%** | **100.0%** | 98.5% | **100.0%** | 72.5% | **100.0%** | 0.0%* | zword, borer, radare2, rizin, angr |
| a64-gofmt | share structured | **87.0%** | 75.5% | 67.5% | 39.5% | 67.0% | 47.5% | 60.5% | 0.0%* | zword |
| a64-gofmt | share goto-free and fallback-free | **96.5%** | 84.5% | 76.0% | 46.5% | 75.5% | 49.5% | 70.0% | 0.0%* | zword |
| a64-gofmt | lines per instruction (median) | **0.656** | 0.682 | 0.839 | 1.281 | 1.000 | 0.977 | 1.296 | -* | zword |
| a64-gofmt | share with named call targets | 99.4% | 99.5% | 26.3% | 0.6% | 78.7% | 39.3% | **100.0%** | -* | angr |
| a64-gofmt | share with call arguments | 98.9% | 97.3% | 97.4% | **99.4%** | 97.9% | 99.3% | 98.0% | -* | radare2-pdd |
| ntdll | share with output | **100.0%** | **100.0%** | **100.0%** | **100.0%** | **100.0%** | **100.0%** | 99.5% | 99.5% | zword, borer, radare2, radare2-pdd, rizin, ghidra-mcp |
| ntdll | share structured | **76.5%** | 71.0% | 59.5% | 17.0% | 59.0% | 60.0% | 54.5% | 56.5% | zword |
| ntdll | share goto-free and fallback-free | **92.0%** | 87.0% | 70.5% | 31.0% | 69.5% | 74.0% | 81.0% | 74.5% | zword |
| ntdll | lines per instruction (median) | 0.590 | **0.570** | 0.741 | 1.198 | 0.784 | 0.730 | 0.873 | 0.750 | borer |
| ntdll | share with named call targets | 76.6% | 75.2% | 82.5% | 78.3% | **84.0%** | 75.9% | 83.3% | 74.1% | rizin |
| ntdll | share with call arguments | 98.6% | 97.9% | 97.7% | 81.5% | **98.9%** | 97.9% | 86.5% | 98.6% | rizin |
| python3.12 | share with output | **100.0%** | **100.0%** | **100.0%** | **100.0%** | **100.0%** | **100.0%** | 71.5% | 3.0%* | zword, borer, radare2, radare2-pdd, rizin, ghidra-mcp |
| python3.12 | share structured | **67.0%** | 37.0% | 50.0% | 6.0% | 47.5% | 48.0% | 35.0% | 1.5%* | zword |
| python3.12 | share goto-free and fallback-free | **93.5%** | 62.5% | 62.5% | 24.0% | 60.0% | 73.5% | 50.0% | 3.0%* | zword |
| python3.12 | lines per instruction (median) | 0.539 | **0.535** | 0.903 | 1.212 | 0.884 | 0.677 | 0.945 | 0.367* | borer |
| python3.12 | share with named call targets | 89.1% | 88.4% | 78.9% | **90.1%** | 88.4% | 81.4% | 83.0% | 80.0%* | radare2-pdd |
| python3.12 | share with call arguments | **99.4%** | 97.1% | 96.2% | 76.4% | 96.7% | 87.2% | 91.9% | 100.0%* | zword |
| Bootability | share with output | **100.0%** | **100.0%** | **100.0%** | 99.0% | **100.0%** | **100.0%** | - | 0.0%* | zword, borer, radare2, rizin, ghidra-mcp |
| Bootability | share structured | **44.0%** | 35.0% | 39.5% | 7.0% | 42.0% | 37.5% | - | 0.0%* | zword |
| Bootability | share goto-free and fallback-free | **98.5%** | 78.0% | 74.0% | 56.0% | 77.0% | 85.5% | - | 0.0%* | zword |
| Bootability | lines per instruction (median) | **0.500** | 0.517 | 0.800 | 1.456 | 0.786 | 0.766 | - | -* | zword |
| Bootability | share with named call targets | 96.5% | **100.0%** | 86.1% | **100.0%** | 82.6% | 84.0% | - | -* | borer, radare2-pdd |
| Bootability | share with call arguments | **98.2%** | 91.0% | 95.2% | 32.7% | 97.7% | 94.7% | - | -* | zword |
| shell32 | share with output | **100.0%** | **100.0%** | **100.0%** | 99.5% | **100.0%** | 94.0% | **100.0%** | 2.0%* | zword, borer, radare2, rizin, angr |
| shell32 | share structured | 60.5% | 57.0% | 64.0% | 25.5% | **66.5%** | 52.5% | 55.0% | 2.0%* | rizin |
| shell32 | share goto-free and fallback-free | **100.0%** | 96.0% | 87.5% | 49.0% | 88.0% | 85.0% | 94.0% | 2.0%* | zword |
| shell32 | lines per instruction (median) | **0.500** | **0.500** | 0.721 | 1.088 | 0.761 | 0.667 | 0.950 | 0.488* | zword, borer |
| shell32 | share with named call targets | **62.8%** | 50.0% | 26.5% | 51.4% | 26.8% | 49.5% | 42.4% | 75.0%* | zword |
| shell32 | share with call arguments | **98.9%** | 97.3% | 85.6% | 92.4% | 91.6% | 89.7% | 87.4% | 100.0%* | zword |

## 7. Native behaviour replay (gate m5) on the gate's samples, both seeds

native-replay replay_texts: the same 100 sampled functions per binary and seed as the gate, the same vectors, patches and comparison for every tool. zword and Borer keep their dialect rules; every other tool's text goes through translate.generic_unit plus its own prelude (see the README).

| binary | measure | zword | borer | radare2 | radare2-pdd | rizin | ghidra-mcp | angr | retdec | winner |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| notepad | seed 20261119: functions passing replay (of 100, 88 replayable) | **88** | 65 | 19 | 1 | 22 | 57 | 39 | 37 | zword |
| notepad | seed 20261119: structured and passing (of 100, 88 replayable) | **56** | 42 | 9 | 0 | 13 | 30 | 20 | 20 | zword |
| notepad | seed 20261119: text compiles as C (of 100, 88 replayable) | **100** | 95 | 38 | 1 | 78 | 78 | 59 | 83 | zword |
| notepad | seed 20261119: text ran to the end on an input (of 100, 88 replayable) | **88** | 84 | 28 | 1 | 45 | 66 | 53 | 73 | zword |
| notepad | seed 20261120: functions passing replay (of 100, 88 replayable) | **87** | 57 | 10 | 2 | 16 | 50 | 36 | 37 | zword |
| notepad | seed 20261120: structured and passing (of 100, 88 replayable) | **54** | 34 | 7 | 0 | 11 | 28 | 16 | 18 | zword |
| notepad | seed 20261120: text compiles as C (of 100, 88 replayable) | **100** | 88 | 33 | 2 | 80 | 76 | 53 | 79 | zword |
| notepad | seed 20261120: text ran to the end on an input (of 100, 88 replayable) | **87** | 77 | 27 | 2 | 42 | 66 | 51 | 66 | zword |
| tar | seed 20261119: functions passing replay (of 100, 84 replayable) | **81** | 56 | 5 | 0 | 29 | 43 | 19 | 25 | zword |
| tar | seed 20261119: structured and passing (of 100, 84 replayable) | **62** | 30 | 3 | 0 | 15 | 19 | 14 | 13 | zword |
| tar | seed 20261119: text compiles as C (of 100, 84 replayable) | **100** | 89 | 8 | 1 | 39 | 59 | 40 | 57 | zword |
| tar | seed 20261119: text ran to the end on an input (of 100, 84 replayable) | **81** | 72 | 8 | 0 | 34 | 49 | 30 | 45 | zword |
| tar | seed 20261120: functions passing replay (of 100, 83 replayable) | **82** | 63 | 5 | 1 | 36 | 61 | 31 | 22 | zword |
| tar | seed 20261120: structured and passing (of 100, 83 replayable) | **64** | 38 | 3 | 0 | 18 | 36 | 22 | 6 | zword |
| tar | seed 20261120: text compiles as C (of 100, 83 replayable) | **100** | 92 | 7 | 1 | 51 | 79 | 42 | 57 | zword |
| tar | seed 20261120: text ran to the end on an input (of 100, 83 replayable) | **82** | 76 | 7 | 1 | 46 | 69 | 38 | 44 | zword |
| macho-gofmt | seed 20261119: functions passing replay (of 100, 84 replayable) | **77** | 66 | 1 | 0 | 6 | 5 | 4 | 0 | zword |
| macho-gofmt | seed 20261119: structured and passing (of 100, 84 replayable) | **61** | 44 | 0 | 0 | 1 | 0 | 1 | 0 | zword |
| macho-gofmt | seed 20261119: text compiles as C (of 100, 84 replayable) | **100** | 96 | 2 | 1 | 12 | 14 | 64 | 0 | zword |
| macho-gofmt | seed 20261119: text ran to the end on an input (of 100, 84 replayable) | **78** | 77 | 2 | 1 | 12 | 7 | 16 | 0 | zword |
| macho-gofmt | seed 20261120: functions passing replay (of 100, 85 replayable) | **81** | 63 | 1 | 0 | 13 | 7 | 6 | 0 | zword |
| macho-gofmt | seed 20261120: structured and passing (of 100, 85 replayable) | **64** | 43 | 0 | 0 | 3 | 0 | 3 | 0 | zword |
| macho-gofmt | seed 20261120: text compiles as C (of 100, 85 replayable) | **100** | 93 | 3 | 0 | 16 | 17 | 62 | 0 | zword |
| macho-gofmt | seed 20261120: text ran to the end on an input (of 100, 85 replayable) | **81** | 76 | 3 | 0 | 16 | 11 | 15 | 0 | zword |
| a64-gofmt | seed 20261119: functions passing replay (of 100, 84 replayable) | **73** | 55 | 3 | 0 | 9 | 1 | 9 | 0 | zword |
| a64-gofmt | seed 20261119: structured and passing (of 100, 84 replayable) | **61** | 41 | 1 | 0 | 1 | 1 | 3 | 0 | zword |
| a64-gofmt | seed 20261119: text compiles as C (of 100, 84 replayable) | **100** | 96 | 5 | 1 | 13 | 28 | 67 | 0 | zword |
| a64-gofmt | seed 20261119: text ran to the end on an input (of 100, 84 replayable) | **77** | 73 | 4 | 1 | 10 | 3 | 13 | 0 | zword |
| a64-gofmt | seed 20261120: functions passing replay (of 100, 81 replayable) | **75** | 55 | 4 | 1 | 10 | 0 | 9 | 0 | zword |
| a64-gofmt | seed 20261120: structured and passing (of 100, 81 replayable) | **57** | 34 | 0 | 0 | 1 | 0 | 0 | 0 | zword |
| a64-gofmt | seed 20261120: text compiles as C (of 100, 81 replayable) | **100** | **100** | 9 | 2 | 17 | 26 | 66 | 0 | zword, borer |
| a64-gofmt | seed 20261120: text ran to the end on an input (of 100, 81 replayable) | **77** | 74 | 6 | 1 | 12 | 2 | 15 | 0 | zword |
| ntdll | seed 20261119: functions passing replay (of 100, 74 replayable) | **72** | 55 | 3 | 2 | 27 | 42 | 30 | 28 | zword |
| ntdll | seed 20261119: structured and passing (of 100, 74 replayable) | **53** | 36 | 2 | 0 | 17 | 24 | 20 | 20 | zword |
| ntdll | seed 20261119: text compiles as C (of 100, 74 replayable) | **100** | 88 | 14 | 2 | 70 | 69 | 71 | 94 | zword |
| ntdll | seed 20261119: text ran to the end on an input (of 100, 74 replayable) | **72** | 65 | 12 | 2 | 46 | 50 | 46 | 68 | zword |
| ntdll | seed 20261120: functions passing replay (of 100, 65 replayable) | **60** | 44 | 4 | 0 | 22 | 39 | 20 | 29 | zword |
| ntdll | seed 20261120: structured and passing (of 100, 65 replayable) | **45** | 29 | 0 | 0 | 11 | 20 | 10 | 16 | zword |
| ntdll | seed 20261120: text compiles as C (of 100, 65 replayable) | **100** | 82 | 9 | 0 | 68 | 69 | 63 | 96 | zword |
| ntdll | seed 20261120: text ran to the end on an input (of 100, 65 replayable) | **62** | 53 | 9 | 0 | 44 | 44 | 38 | **62** | zword, retdec |
| python3.12 | seed 20261119: functions passing replay (of 100, 54 replayable) | **53** | 49 | 2 | 1 | 24 | 36 | 30 | 0 | zword |
| python3.12 | seed 20261119: structured and passing (of 100, 54 replayable) | **41** | 18 | 1 | 0 | 17 | 18 | 14 | 0 | zword |
| python3.12 | seed 20261119: text compiles as C (of 100, 54 replayable) | **100** | 98 | 12 | 1 | 73 | 80 | 48 | 0 | zword |
| python3.12 | seed 20261119: text ran to the end on an input (of 100, 54 replayable) | **54** | 51 | 5 | 1 | 35 | 41 | 36 | 0 | zword |
| python3.12 | seed 20261120: functions passing replay (of 100, 58 replayable) | **57** | 46 | 2 | 0 | 17 | 40 | 32 | 0 | zword |
| python3.12 | seed 20261120: structured and passing (of 100, 58 replayable) | **39** | 15 | 1 | 0 | 7 | 16 | 14 | 0 | zword |
| python3.12 | seed 20261120: text compiles as C (of 100, 58 replayable) | **100** | 96 | 7 | 0 | 68 | 85 | 47 | 0 | zword |
| python3.12 | seed 20261120: text ran to the end on an input (of 100, 58 replayable) | **58** | 55 | 3 | 0 | 35 | 44 | 37 | 0 | zword |
| Bootability | seed 20261119: functions passing replay (of 100, 92 replayable) | **75** | 52 | 10 | 6 | 31 | 36 | - | 0 | zword |
| Bootability | seed 20261119: structured and passing (of 100, 92 replayable) | **30** | 17 | 0 | 0 | 11 | 14 | - | 0 | zword |
| Bootability | seed 20261119: text compiles as C (of 100, 92 replayable) | **100** | 82 | 18 | 6 | 47 | 52 | - | 0 | zword |
| Bootability | seed 20261119: text ran to the end on an input (of 100, 92 replayable) | **88** | 71 | 16 | 6 | 42 | 46 | - | 0 | zword |
| Bootability | seed 20261120: functions passing replay (of 100, 89 replayable) | **73** | 59 | 10 | 3 | 22 | 30 | - | 0 | zword |
| Bootability | seed 20261120: structured and passing (of 100, 89 replayable) | **26** | 16 | 1 | 0 | 7 | 8 | - | 0 | zword |
| Bootability | seed 20261120: text compiles as C (of 100, 89 replayable) | **100** | 92 | 19 | 3 | 39 | 46 | - | 0 | zword |
| Bootability | seed 20261120: text ran to the end on an input (of 100, 89 replayable) | **85** | 79 | 18 | 3 | 36 | 39 | - | 0 | zword |
| shell32 | seed 20261119: functions passing replay (of 100, 95 replayable) | **85** | 65 | 11 | 2 | 26 | 72 | 61 | 0 | zword |
| shell32 | seed 20261119: structured and passing (of 100, 95 replayable) | **50** | 36 | 8 | 0 | 20 | 41 | 27 | 0 | zword |
| shell32 | seed 20261119: text compiles as C (of 100, 95 replayable) | **100** | 95 | 27 | 5 | 72 | 79 | 73 | 0 | zword |
| shell32 | seed 20261119: text ran to the end on an input (of 100, 95 replayable) | **95** | 90 | 19 | 4 | 53 | 77 | 70 | 0 | zword |
| shell32 | seed 20261120: functions passing replay (of 100, 90 replayable) | **82** | 65 | 3 | 0 | 18 | 55 | 49 | 0 | zword |
| shell32 | seed 20261120: structured and passing (of 100, 90 replayable) | **46** | 36 | 3 | 0 | 13 | 28 | 14 | 0 | zword |
| shell32 | seed 20261120: text compiles as C (of 100, 90 replayable) | **100** | 97 | 19 | 1 | 57 | 72 | 69 | 0 | zword |
| shell32 | seed 20261120: text ran to the end on an input (of 100, 90 replayable) | **90** | 88 | 13 | 0 | 42 | 66 | 64 | 0 | zword |

## Every row any tool beats zword (73)

- 1 / notepad / retained disk MB: zword 1.63; best borer 1.60
- 1 / tar / functions found: zword 1034; best ghidra-mcp 1045
- 1 / tar / functions decompiled: zword 1034; best ghidra-mcp 1045
- 1 / tar / analysis CPU s (zword/Borer/RetDec: their analysis decompiles everything): zword 1.14; best radare2 1.05
- 1 / tar / analysis wall s: zword 1.23; best radare2 1.10
- 1 / macho-gofmt / functions found: zword 3254; best angr 3585
- 1 / macho-gofmt / functions decompiled: zword 3254; best rizin 3328
- 1 / a64-gofmt / functions found: zword 3181; best angr 3477
- 1 / a64-gofmt / functions decompiled: zword 3181; best rizin 3241
- 1 / ntdll / analysis CPU s (zword/Borer/RetDec: their analysis decompiles everything): zword 6.57; best rizin 6.30
- 1 / ntdll / analysis wall s: zword 6.92; best rizin 6.57
- 1 / ntdll / retained disk MB: zword 16.54; best borer 14.97
- 1 / python3.12 / functions found: zword 12221; best ghidra-mcp 15161
- 1 / python3.12 / analysis CPU s (zword/Borer/RetDec: their analysis decompiles everything): zword 13.4; best rizin 12.1
- 1 / python3.12 / analysis wall s: zword 12.8; best rizin 12.5
- 1 / python3.12 / retained disk MB: zword 35.91; best radare2 26.70
- 1 / Bootability / functions found: zword 13905; best rizin 14968
- 1 / Bootability / functions decompiled: zword 13905; best rizin 14360
- 1 / shell32 / retained disk MB: zword 64.15; best radare2 45.53
- 3 / macho-gofmt / live session, wall per read: zword 0.16 ms; best angr 0.13 ms
- 3 / ntdll / live session, wall per read: zword 0.12 ms; best angr 0.10 ms
- 5 / notepad / find_by_string: zword 249 / ~62 / 1c 1+; best borer 217 / ~54 / 1c 1+
- 5 / notepad / find_by_address: zword 211 / ~53 / 1c 1+; best borer 122 / ~30 / 1c 1+
- 5 / notepad / xrefs_to: zword 265 / ~66 / 1c 1+; best rizin 52 / ~13 / 1c 1+
- 5 / tar / find_by_name: zword 199 / ~50 / 1c 1+; best radare2-mcp 99 / ~25 / 1c 1+
- 5 / tar / find_by_string: zword 257 / ~64 / 1c 1+; best borer 220 / ~55 / 1c 1+
- 5 / tar / find_by_address: zword 204 / ~51 / 1c 1+; best borer 110 / ~28 / 1c 1+
- 5 / tar / decompile: zword 1,555 / ~389 / 1c 1+; best radare2-mcp 1,052 / ~263 / 1c 1+
- 5 / tar / xrefs_to: zword 583 / ~146 / 1c 1+; best rizin 126 / ~32 / 1c 1+
- 5 / tar / callers: zword 384 / ~96 / 1c 1+; best borer 344 / ~86 / 1c 1+
- 5 / macho-gofmt / find_by_name: zword 240 / ~60 / 1c 1+; best radare2-mcp 114 / ~28 / 1c 1+
- 5 / macho-gofmt / find_by_address: zword 283 / ~71 / 1c 1+; best borer 134 / ~34 / 1c 1+
- 5 / macho-gofmt / decompile: zword 3,445 / ~861 / 1c 1+; best borer 2,157 / ~539 / 1c 1+
- 5 / macho-gofmt / xrefs_to: zword 611 / ~153 / 1c 1+; best rizin 180 / ~45 / 1c 1+
- 5 / a64-gofmt / find_by_name: zword 217 / ~54 / 1c 1+; best borer 120 / ~30 / 1c 1+
- 5 / a64-gofmt / find_by_address: zword 263 / ~66 / 1c 1+; best borer 116 / ~29 / 1c 1+
- 5 / a64-gofmt / decompile: zword 1,111 / ~278 / 1c 1+; best radare2 910 / ~228 / 1c 1+
- 5 / a64-gofmt / xrefs_to: zword 512 / ~128 / 1c 1+; best rizin 128 / ~32 / 1c 1+
- 5 / ntdll / find_by_name: zword 219 / ~55 / 1c 1+; best radare2-mcp 123 / ~31 / 1c 1+
- 5 / ntdll / find_by_string: zword 659 / ~165 / 1c 1+; best borer 374 / ~94 / 1c 1+
- 5 / ntdll / find_by_address: zword 208 / ~52 / 1c 1+; best borer 122 / ~30 / 1c 1+
- 5 / ntdll / decompile: zword 1,222 / ~306 / 1c 1+; best radare2-mcp 1,029 / ~257 / 1c 1+
- 5 / ntdll / xrefs_to: zword 265 / ~66 / 1c 1+; best rizin 52 / ~13 / 1c 1+
- 5 / python3.12 / find_by_name: zword 209 / ~52 / 1c 1+; best radare2-mcp 159 / ~40 / 1c 1+
- 5 / python3.12 / find_by_string: zword 395 / ~99 / 1c 1+; best borer 250 / ~62 / 1c 1+
- 5 / python3.12 / find_by_address: zword 206 / ~52 / 1c 1+; best borer 115 / ~29 / 1c 1+
- 5 / python3.12 / decompile: zword 1,503 / ~376 / 1c 1+; best radare2-mcp 1,112 / ~278 / 1c 1+
- 5 / python3.12 / xrefs_to: zword 284 / ~71 / 1c 1+; best radare2-mcp 122 / ~30 / 1c 1+
- 5 / Bootability / find_by_name: zword 210 / ~52 / 1c 1+; best radare2-mcp 109 / ~27 / 1c 1+
- 5 / Bootability / find_by_string: zword 360 / ~90 / 1c 1+; best borer 208 / ~52 / 1c 1+
- 5 / Bootability / find_by_address: zword 269 / ~67 / 1c 1+; best borer 142 / ~36 / 1c 1+
- 5 / Bootability / decompile: zword 1,824 / ~456 / 1c 1+; best radare2-mcp 1,182 / ~296 / 1c 1+
- 5 / Bootability / xrefs_to: zword 456 / ~114 / 1c 1+; best rizin 90 / ~22 / 1c 1+
- 5 / shell32 / find_by_name: zword 225 / ~56 / 1c 1+; best radare2-mcp 113 / ~28 / 1c 1+
- 5 / shell32 / find_by_string: zword 368 / ~92 / 1c 1+; best borer 217 / ~54 / 1c 1+
- 5 / shell32 / find_by_address: zword 211 / ~53 / 1c 1+; best borer 124 / ~31 / 1c 1+
- 5 / shell32 / decompile: zword 968 / ~242 / 1c 1+; best radare2-mcp 768 / ~192 / 1c 1+
- 5 / shell32 / xrefs_to: zword 265 / ~66 / 1c 1+; best rizin 52 / ~13 / 1c 1+
- 6 / notepad / share with call arguments: zword 94.9%; best ghidra-mcp 96.2%
- 6 / tar / lines per instruction (median): zword 0.580; best borer 0.562
- 6 / tar / share with named call targets: zword 84.4%; best radare2 88.9%
- 6 / tar / share with call arguments: zword 91.6%; best angr 96.4%
- 6 / macho-gofmt / lines per instruction (median): zword 0.674; best borer 0.656
- 6 / macho-gofmt / share with call arguments: zword 98.8%; best ghidra-mcp 99.4%
- 6 / a64-gofmt / share with named call targets: zword 99.4%; best angr 100.0%
- 6 / a64-gofmt / share with call arguments: zword 98.9%; best radare2-pdd 99.4%
- 6 / ntdll / lines per instruction (median): zword 0.590; best borer 0.570
- 6 / ntdll / share with named call targets: zword 76.6%; best rizin 84.0%
- 6 / ntdll / share with call arguments: zword 98.6%; best rizin 98.9%
- 6 / python3.12 / lines per instruction (median): zword 0.539; best borer 0.535
- 6 / python3.12 / share with named call targets: zword 89.1%; best radare2-pdd 90.1%
- 6 / Bootability / share with named call targets: zword 96.5%; best borer 100.0%; radare2-pdd 100.0%
- 6 / shell32 / share structured: zword 60.5%; best rizin 66.5%

