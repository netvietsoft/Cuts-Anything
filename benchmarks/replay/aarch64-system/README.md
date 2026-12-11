# Replay A64 system, integer and SIMD lifts (IR schema 47)

Run on Linux or WSL2 with Python 3.11 or newer, clang and ld.lld (LLVM 18), llvm-mc, llvm-nm, llvm-readelf and AArch64 QEMU user mode. `CUTS` is a Linux release build of the commit under test.

```sh
WORK="$(mktemp -d)"
python3 benchmarks/replay/aarch64-system/verify.py "$WORK" --cuts "$CUTS" \
  --qemu qemu-aarch64 --source .
```

Each case of `CASES` (one or more instruction words) becomes a static AArch64 ELF with one function per input vector: the function loads x0-x27 and q0-q31 from a data block, runs the words, and stores x0-x27 and q0-q31 to an output block. The same ELF runs natively under `qemu-aarch64 -cpu max` and through `cuts emulate-until` (cuts's lifted IR, evaluated by the emulator), and the output blocks are compared byte for byte. Inputs are fixed edge values for the first vector and seeded pseudorandom lane values (seed 20261125) for the others. Every word is disassembled by llvm-mc beside its result, and the names cuts gives the system registers of its table (`src/aarch64_system_ir.rs`) are compared with llvm-mc's names for `mrs x0, <register>`.

Not executable at EL0, so checked by decoding only (unit tests and the name comparison): reads and writes of EL1/EL2 registers, PSTATE writes other than through EL0-accessible state, SYS maintenance operations, `svc`/`hvc`/`smc` (the emulator stops at a system call by design). `wfi` is left out (it may wait).

`WORK/summary.json` lists every case with its words, llvm-mc text, agreeing vectors and any register differences.
