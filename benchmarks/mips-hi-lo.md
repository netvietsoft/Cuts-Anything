# MIPS-I HI and LO in the two PlayStation game sweeps

The v70 native sweep can lift `MULT`, `MULTU`, `DIV`, and `DIVU` in the existing little-endian MIPS-I ELF and PS-X EXE profiles. The decoder keeps the original instruction bytes and operands. Multiplication records two 32-bit writes from the 64-bit product. Division records the truncated quotient in LO and signed or unsigned remainder in HI, while preserving other GPRs. The division lift remains partial. A zero divisor and signed `INT_MIN / -1` give unmodeled results. Pseudocode guards those cases when possible at runtime and simplifies the guards when a constant proves the normal domain. The effects describe completed arithmetic during normal execution. Interrupted multiplier sequencing, exception restart hazards, and cycle timing remain open. [IDT R30xx reference, sections 2.3 and 8.3](https://cgi.cse.unsw.edu.au/~cs3231/doc/R3000.pdf)

## Behavior on original instructions

The Tetrade caller at `0x800101cc` receives a random value from its first call and passes the signed remainder by seven plus one to `sub_8001011c`. The prior output left that result unresolved. The candidate uses the first call's return, emits signed `% 7`, and passes both arguments to the second call. The original machine-code caller prefix ran in Unicorn 2.1.4 with an injected first-call result and a stop at the second call boundary. The archived Cuts Anything C compiled under Clang 18.1.3 with the same constant and observed two-call boundaries. It matched both arguments on all 1,043 vectors, including negative values. This check uses instrumented callee stubs and stops at the second call. [Tetrade source](https://github.com/Logan-Campbell/Tetrade/blob/5155664152162a0dc04dc1f0d4f3c807c1e15388/src/main.c#L307)

Eight small PS-X EXE controls returned the HI and LO halves of the four instructions. The emitted C matched 5,577 qualified Unicorn input vectors and passed nine checks for explicit unsupported results with UBSan enabled. Separate original Fromage machine-code slices matched 1,385 multiply and 1,366 unsigned division vectors, with GPR and HI/LO checks. The emulator runs validate the represented arithmetic and call boundaries. R3000 timing and whole-game behavior remain unverified. [Input identities and original disc offsets](optical-disc.md)

## Matched exports

| Input | Prior wall | Candidate wall | Prior complete / partial | Candidate complete / partial |
| --- | ---: | ---: | ---: | ---: |
| Tetrade boot EXE | 121.09 ms | 118.84 ms | 70 / 51 | 78 / 43 |
| Fromage boot EXE | 325.11 ms | 334.21 ms | 49 / 50 | 50 / 49 |
| iOS arm64e | 48.90 ms | 49.70 ms | 35 / 1 | 35 / 1 |
| PS5 Brotli ELF | 147.95 ms | 156.29 ms | 53 / 14 | 53 / 14 |
| macOS `gofmt` | 4.641 s | 4.715 s | 3,044 / 210 | 3,044 / 210 |
| private game DLL | 5.546 s | 5.598 s | 4,009 / 890 | 4,009 / 890 |

These are median inner wall times through `sweep-export` exit for paired builds `91e5bf0` and `07ab5f4`. Each process used one worker on logical CPU 28 of an AMD Ryzen 9 9950X3D under WSL2, warmed input pages, an offline sandbox, and fresh private ext4 state. Build order was shuffled within each pair. There were five pairs per game, seven for iOS and three each for PS5, macOS and the private game DLL. For Tetrade, median CPU was 89.51 to 90.05 ms and peak RSS 21.57 to 20.23 MiB. For Fromage, median CPU was 275.57 to 293.92 ms and peak RSS 35.01 to 33.73 MiB. The raw manifests include the same resource metrics on the other workloads. Tetrade's median fell and the other five rose.

All 220 game candidates and their graph IDs matched the previous build. Pseudocode changes were confined to 16 Tetrade and 14 Fromage rows. Opaque rendered instructions in those rows fell from 48 to 16 and 228 to 76 respectively. Both discoveries remain partial. All result archives for the four other inputs matched byte for byte. The stock competitor recognition results over these game discs come from the earlier [disc benchmark](optical-disc.md).

## Old stores and direct reads

Each old release prepared a v69 store and published 24 game rows. The new release resumed those same plans and reproduced the prior 121 and 99 text rows byte for byte. Offline MCP replay checked the original manifests, inventories, preexisting result batches, and the original decompilation pin. On the same Tetrade graph, the new targeted read picked a distinct schema-38 semantic pin. A fresh server selected that pin again. The paged offline IR at `0x800101e8` contains the observed four-byte DIV encoding and the LO quotient and HI remainder effects.

## Agent discovery from a clean package

The follow-up build `040fc72` exposes `read_artifact_bytes`, a physical-offset page of up to 4,096 original bytes from a verified imported snapshot. Its MCP initialization instructions link catalog inspection to member materialization and configuration-byte reads. The Linux candidate package includes the agent quickstart and install guide. Two separate packaging runs produced byte-identical ZIPs. The outer digest, every member digest, and the extracted tool versions verified. Both packaged CLI game exports reproduced the timed candidate archives.

A clean stdio client followed the advertised schema from the raw Tetrade disc. It paged the catalog, materialized `SYSTEM.CNF`, and recovered all 56 original bytes in three MCP reads. From the declared `BOOT` line it selected the boot EXE, obtained the entry from its observed header, and paged 33 lines of pinned partial pseudocode. The previous server's native address reader rejected the configuration member. The new tool passed checks for byte limits, offsets, missing IDs and path input. Native Windows on NTFS repeated the MCP byte and boot selection checks and matched the 121-row Linux export. [Packaged quickstart](../docs/quickstart.md#start-with-an-unfamiliar-file)

The packaged setup command printed a local client configuration with the requested restricted tool list in an empty project. The project remained empty. The final Linux release suite passed 1,543 tests with 20 ignored. Both Linux executables retained the same SHA-256 digests as the verified package after the test run.
