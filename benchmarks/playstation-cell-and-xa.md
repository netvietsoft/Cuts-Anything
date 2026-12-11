# PlayStation Cell analysis and XA audio decoding

The verified source build is `7a09ec028081`. This report covers three public RPCS3 test executables and the original Fromage 0.93e CD-XA member. Each saved function and WAV has a content identifier. The tests reopen those artifacts with the original sources offline. Native Windows reproduced the Linux TSV hashes for all 161 new results and the stock WAV hashes for all three channels. The final Linux release suite passed 1,589 tests, with 20 ignored. Eight existing PS1, Xbox, PS5, iOS, macOS, and Windows fixtures retained 11,314 exact export rows and their sealed manifests. [RPCS3 test corpus](https://github.com/RPCS3/ps3autotests/commit/b5cff063354cbfaa8027621f39561e4a2a1543dc) · [Fromage](https://chenthread.asie.pl/fromage/)

## PS3 executable coverage

| Input | Original executable function starts found | Saved functions | Verified saved instruction rows | Median durable sweep |
| --- | ---: | ---: | ---: | ---: |
| PPU `basic.ppu.elf` | 138 / 138 | 138 | 7,146 | 108.57 ms |
| SPU ALU `spu_alu.spu.elf` | 8 / 8 | 10 | 23,459 | 288.64 ms |
| SPU FPU `spu_fpu.spu.elf` | 11 / 11 | 13 | 4,286 | 111.22 ms |

All 161 functions have saved partial decompilations. The PPU witness set includes 133 starts with a nonzero symbol size. PPU links 126 original `.opd` records to their code. The official entry descriptor at `0x20058` resolves to `0x1022c`, and its nine-instruction graph ends at `0x1024c`. Its observed call to `0x10350` and possible edge to the next symbol remain visible. The integration audit initially found 6,301 instruction occurrences beyond verified symbol ends in 20 graphs. The final build found zero. The final PPU replay verifies 244 direct call occurrences and 5,262 original pseudocode source spans. Standalone decoder qualification checked all 8,618 scoped words against LLVM 18.1.3, including 1,419 direct targets.

SPU graphs cover the entire 23,275-word ALU `main` and 4,002-word FPU `main`. Both ELF maps exclude `.SpuGUID` and `.rodata` from the verified code scope. The 27,745 saved graph rows match original instruction bytes and stock cross-binutils decodes. The independent IR replay exercised 53,128 numeric cases for exact lifted effects and checked direct transfer and link writes. Memory, system ABI, unwitnessed indirect targets, SPU channels and floating-point behavior remain partial. [IBM SPU ISA](https://arcb.csc.ncsu.edu/~mueller/cluster/ps3/SDK3.0/docs/arch/SPU_ISA_v1.2_27Jan2007_pub.pdf)

Each wall median is from five fresh offline stores using one worker and warm source pages on a Ryzen 9 9950X3D under WSL2. The PPU trials use the final build on logical CPU 26. The SPU trials use `22ddc41ef27e` on CPU 28, and the final build reproduced the same TSV hashes and offline graph and pseudocode pins. The timed boundary runs from import through durable `sweep-export`.

### PPU inventory against stock peers

The common scope comprises the 138 executable symbol-table starts in the original PPU ELF. Each qualifying tool found every start in all five runs. All trials used fresh offline processes on logical CPU 26. Ghidra used the stock ELF import with `-noanalysis` because that route already returns the original symbol inventory. RE Argo listed one additional address in the descriptor table outside the common code scope. Borer did not qualify on this PowerPC64 artifact.

| Tool and route | Median cold complete inventory | Wall range |
| --- | ---: | ---: |
| RE Argo stock `functions` | 10.50 ms | 10.24–11.12 ms |
| Cuts Anything `sweep-prepare` and two `sweep-page` calls | 51.47 ms | 44.09–66.91 ms |
| Ghidra 12.2 PUBLIC stock `-noanalysis` | 4.604 s | 4.467–5.107 s |

RE Argo returned an explicit unsupported message for targeted PowerPC64 pseudocode. Ghidra produced entry pseudocode. The inventory race scores starts, and there is no matched peer ranking for the saved whole-binary decompilation. On the two SPU inputs stock Ghidra could not import, and stock Borer and RE Argo provided entry bytes without a qualifying native decode.

In a separate five-run cohort, the single MCP `list_functions` call returned all 138 scoped starts in 15.71 ms median from cold process launch through receipt. The RPC after initialization took 11.48 ms median. The CLI name filter `find-function PATH . --contains --limit 256 --detail full` returned the 138 function rows plus 51 non-function names in 15.41 ms median on this fixture. The MCP call provides the unfiltered inventory.

## PS1 XA audio to PCM WAV

CLI `inspect-xa-audio` and MCP `inspect_xa_audio` list file and channel numbers for a supported 2,336-byte XA sector-body stream. CLI `decode-xa-audio` and MCP `decode_xa_audio` write a digest-pinned WAV for one selected channel. The supported profile is native-rate 37,800-Hz 4-bit stereo XA ADPCM without emphasis. The tested release reproduced all three canonical vgmstream r2168 WAVs, including headers, for 16,498,944 PCM frames and 65,995,776 PCM bytes. Each channel carries a separate diagnostic with the original predictor-header mirror difference. [Stock decoder](https://github.com/vgmstream/vgmstream/releases/tag/r2168) · [Original extraction](playstation-media-and-plt.md#ps1-cd-xa-extraction)

Five one-worker trials per channel on logical CPU 30 under WSL2 used `22ddc41ef27e`. Cuts Anything published the exact WAV and digest in median times of 74.69, 68.10, and 70.21 ms. Stock vgmstream wrote the same WAVs from original 2,352-byte sectors in 53.58, 45.08, and 49.14 ms. The input layouts and output publication work differ. The final build reproduced all canonical WAV digests on CLI and MCP, concurrent child origin IDs, and offline reads of the saved WAV and provenance. A byte cap below the planned output refused publication.

## PS4 query latency recheck

On the previously qualified 11-byte `getArch()` function, 12 randomized cohorts on CPU 24 used fresh MCP servers and a common warmed ELF. All 576 answers preserved the same five-instruction coverage, return value, and original byte spans. The snapshot route uses the already imported digest as the query input. Import is a separate request and cost 9.52 ms median on the final build. [Original PS4 query and peer timings](playstation-media-and-plt.md#cold-first-answer-on-the-same-ps4-elf)

| Cuts Anything build | Cold path query | Repeated path query | Repeated imported ID query |
| --- | ---: | ---: | ---: |
| `9243ee0261bb` | 10.35 ms | 3.74 ms | 2.05 ms |
| `f481827faaa4` | 10.29 ms | 3.73 ms | 2.01 ms |
| `7a09ec028081` | 11.25 ms | 3.69 ms | 2.03 ms |

The final build's cold query median was 0.96 ms slower than the preceding build in this cohort. Initialization rose from 3.59 to 4.09 ms. The warm request medians stayed close. Reusing an imported ID reduced median repeated query latency on the final build by 45% compared with sending the path each time.
