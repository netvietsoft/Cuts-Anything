# PlayStation 2 R5900 baseline

Two exact homebrew ELFs test the instruction-set selection that a PlayStation 2 sweep needs. The publisher includes the prebuilt originals alongside their source. [Publisher fixture and source](https://raw.githubusercontent.com/glampert/ps2-homebrew/602441a6877a3136709d6320664340d52e3027a1/README.md)

| File | SHA-256 | Verified entry | R5900 witness |
| --- | --- | --- | --- |
| `dungeon_game.elf` | `25faee2f98483f7f86d0dd7043e7b506c998728989347c8a38ae8af49c0a1af4` | `0x1000d8`, file `0x10d8` | `0x1000f4`, file `0x10f4` |
| `cubes_demo.elf` | `5af35384a6ed7ea880a0370a6490bd178a7e53a9b1a6179c75638c406613a8e8` | `0x1000d8`, file `0x10d8` | `0x1000f4`, file `0x10f4` |

Little-endian ELF32 flags `0x20924001` identify the R5900 layout. GNU cross-binutils 2.42 with `-m mips:5900` identifies a zero-register quadword store through the address in `v0` at both witnesses. Dungeon Game also supplies 781 distinct sized, file-backed function symbol addresses for recall validation beyond the single instruction witness.

| Stock configuration | Observed on both inputs |
| --- | --- |
| Cuts Anything `ec9034c` | Mapped ELF and entry. Native sweep reported unsupported. |
| Ghidra 12.2 PUBLIC | Mapped ELF and exact bytes. The selected `MIPS:LE:64:64-32R6addr` decoder reported a bit-field extract at the witness. |
| Borer 0.3.0-dev | Read the ELF metadata and entry. Code architecture remained unknown and disassembly was unavailable. |
| RE Argo 0.1.0 `b020f2a` | Read little-endian MIPS ELF32 and the entry. The disassembly request produced no instruction at the witness. |

The baseline uses shipped defaults with no forced mappings or plugins, and the gate requires the original ELF mapping and specific opcode interpretation. None of these runs qualified, so timing and whole-image quality rankings remain open. The evidence archive contains the byte receipts, exact commands and stock outputs.
