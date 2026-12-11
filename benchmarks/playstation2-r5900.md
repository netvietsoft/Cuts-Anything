# PlayStation 2 R5900 analysis

Cuts Anything `9243ee0261bb` supports discovery and durable analysis of the tested little-endian ELF32 R5900 EABI64 executables. The independent reader checked the published inputs, loader mappings, instruction encodings, and declared function starts. [Published PlayStation 2 fixtures](https://raw.githubusercontent.com/glampert/ps2-homebrew/602441a6877a3136709d6320664340d52e3027a1/README.md)

## Coverage by original executable

| Original ELF | Saved results | Complete | Partial | Distinct original instruction positions reached in saved graphs |
| --- | ---: | ---: | ---: | ---: |
| `console_demo.elf` | 216 | 6 | 210 | 12,486 of 37,354 |
| `cubes_demo.elf` | 240 | 9 | 231 | 16,184 of 39,526 |
| `dungeon_game.elf` | 786 | 47 | 739 | 52,405 of 55,160 |
| `play_adpcm_demo.elf` | 199 | 6 | 193 | 10,292 of 36,046 |
| Total | 1,441 | 68 | 1,373 | 91,367 of 168,086 |

Every saved result reached a terminal status with zero failed or unsupported pages. The analyzer's complete and partial labels describe modeled effects. The independent symbol table supplied 781 distinct sized, file-backed function starts in Dungeon Game, and the sweep included all 781. Other starts retain inferred boundaries. The three stripped inputs lack authoritative function inventories. Each sweep reports remaining gaps.

The ELF header flags at file offset `0x24` are `0x20924001` on these inputs. Executable sections narrow discovery to the mapped instruction ranges inside a larger read/write/execute segment. The independent R5900 decoder checked all 168,086 aligned words and 22,087 static transfer operands. Ten `sqrt.s` words required checking Sony's instruction encoding because cross-binutils emitted a generic coprocessor label. The source-free graph replay independently checked each actual decoded instruction and the scoped delay-slot successors. [Sony Emotion Engine instructions](https://docs.alexrp.com/mips/ee_insns.pdf)

## Startup and semantics

The original word at VA `0x1000f4` and file offset `0x10f4` stores a zero quadword through the address in `v0`. Native PS2 discovery also records ordinary and annulled delay slots. A likely branch executes its slot only on the taken path. An unsupported slot or runtime target leaves the affected edge unresolved.

The offline check verified 101,931 instruction occurrences and 64,002 source spans across 75,184 pseudocode lines. It also checked 4,370 direct-call occurrences and 1,100 likely branches with both taken and annulled paths. All 126 withheld likely-slot occurrences lead to an original divide-by-zero `break 7` instruction. The four withheld ordinary branches each jump directly into a delay slot that also has another execution context. In Dungeon Game, the branch at `0x13188c` in `SifWriteBackDCache` jumps back to `0x131844`, the slot of the branch at `0x131840`.

The PS2SDK startup routines show that code may resume after the SetupThread, SetupHeap and FlushCache instructions. Cuts Anything follows that potential next instruction when the matching literal syscall setup reaches the syscall sequentially. The graph records the original word and marks the continuation partial. On all four inputs the guarded path reaches independently confirmed startup call targets. Exit syscalls have no inferred continuation. [Pinned PS2SDK startup](https://github.com/ps2dev/ps2sdk/blob/9638f4fe415cccadf0ca1fa22d4d6e8085be713d/ee/startup/src/crt0.s#L60)

Scalar arithmetic distinguishes sign-extending 32-bit operations from 64-bit operations and preserves the high part of the 128-bit registers. The decoder recognizes quadword loads and stores, SIMD, and coprocessor forms. Pseudocode leaves unmodeled effects, including the quadword access semantics and platform call conventions, explicit.

## Stock qualification

Every tested stock Ghidra configuration selected its MIPS64 Release 6 decoder on these exact files. At the anchored PS2 witness it reported a bit-field extract. Borer recognized ELF without a qualified code result, and RE Argo recognized the header but returned no instruction at the witness. These cases establish a decoder mismatch or a missing result. A matched peer whole-sweep speed comparison requires the correct R5900 entry instruction first. [Baseline and exact hashes](playstation2-r5900-baseline.md)

## Absolute runtime

Five fresh runs per original measured direct CLI import, sweep, and durable TSV export. Trials used a randomized order, an offline sandbox, warm input pages, fresh stores, one sweep worker, and logical CPU 28 on an AMD Ryzen 9 9950X3D under WSL2. All 20 timed TSVs matched the independently verified exports byte-for-byte.

| Original ELF | Median wall | Wall range | Median CPU time | Median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| `console_demo.elf` | 185.1 ms | 173.9–240.7 ms | 147.2 ms | 21,920 KiB |
| `cubes_demo.elf` | 238.0 ms | 204.8–258.0 ms | 170.3 ms | 23,136 KiB |
| `dungeon_game.elf` | 631.3 ms | 618.0–662.5 ms | 572.4 ms | 26,544 KiB |
| `play_adpcm_demo.elf` | 158.1 ms | 156.2–193.8 ms | 127.4 ms | 21,688 KiB |

Native Windows and Linux produced byte-identical full TSVs and compatible offline pins on the exact Console Demo and Dungeon Game inputs. Eight existing PS1, Xbox, PS5, iOS, macOS and Windows cases retained 11,314 byte-identical outputs and sealed manifests. The final suite passed 1,577 tests with 20 ignored.
