# Replay AArch64 integer arithmetic

Run on Linux or WSL2 with Python 3.11 or newer, LLVM 18 and AArch64 QEMU user mode. Set `CUTS_CLI` to a release that writes IR schema 30. Optionally set `LIBM_CAPTURE` to the paired replay's `current-artifacts.json` from the same release. Use the quick fixture-only invocation by omitting `--capture "$LIBM_CAPTURE"`.

```sh
export PYTHONDONTWRITEBYTECODE=1
WORK="$(mktemp -d /tmp/cuts-aarch64-arithmetic.XXXXXX)"
python3 benchmarks/replay/aarch64-arithmetic/verify.py "$WORK" \
  --engine "$CUTS_CLI" --qemu qemu-aarch64 --capture "$LIBM_CAPTURE"
```

The verifier checks the SHA-256 hash and length of each paged fixture IR and SSA document. LLVM disassembles the observed words and reassembles the selected instructions, and the verifier checks the re-encoded words during execution. The verifier also matches the source addresses and words in the graph and lifted IR and checks every selected instruction's SSA effect bindings, including pre-instruction definitions for flags and overlapping operands.

The verifier interprets the parsed IR effects with Python integers and compares all operand-register values and NZCV with QEMU user mode at `-cpu max`. Inputs include signed and unsigned edge cases, both incoming carry values, full SIMD registers, and fixed-seed pseudorandom values. The whole-function fixtures run 192-bit addition, 192-bit subtraction, and 64-by-64-bit multiplication with a 64-bit addend using direct calls and regular A64 returns. For these fixtures the verifier also computes the expected multi-limb result using unbounded integer arithmetic.

The W/X indexed LDR fixtures use a controlled memory range and compare the IR's effective addresses against the operands decoded by LLVM. They cover scaled and unscaled UXTW, SXTW, SXTX and LSL indices, destination overlap, an SP base, and reads that discard the result through WZR or XZR. QEMU checks the successful load's register and flag state.

The report in `$WORK/summary.json` records observations, distinct addresses and instruction words, SSA effect checks, and execution counts. The selected Libm functions supply individual arithmetic and W/X register-offset LDR cases. The replay scope is successful execution of those instructions and of the three synthetic functions.

## Reproduce the paired Libm run

Set `APPLE_FILESET` to the independently expanded Mach-O matching the published input hash. Set `V42_MCP` and `V43_MCP` to the two release servers and `CUTS_CLI` to the v43 CLI. Run from the repository root. Use a fresh local ext4 output directory and adapt the CPU numbers to the host.

```sh
export PYTHONDONTWRITEBYTECODE=1
ROOT="$(mktemp -d /tmp/cuts-libm-arithmetic.XXXXXX)"
FP=benchmarks/replay/aarch64-fp
ARITH=benchmarks/replay/aarch64-arithmetic
python3 "$FP/libm_pair.py" "$ROOT/pair" --image "$APPLE_FILESET" \
  --baseline "$V42_MCP" --current "$V43_MCP" --cpu 20,22,24,26 --rounds 8
python3 "$ARITH/coverage_delta.py" "$ROOT/pair" "$ROOT/coverage-delta.json"
taskset -c 12 python3 "$ARITH/verify.py" "$ROOT/behavior" \
  --engine "$CUTS_CLI" --capture "$ROOT/pair/current-artifacts.json" \
  --coverage-delta "$ROOT/coverage-delta.json"
python3 "$FP/resume_libm.py" "$ROOT/resume" --pair "$ROOT/pair" --image "$APPLE_FILESET" \
  --baseline "$V42_MCP" --current "$V43_MCP" --cpu 20,22,24,26
python3 "$FP/warm_libm.py" "$ROOT/warm" --pair "$ROOT/pair" \
  --baseline "$V42_MCP" --current "$V43_MCP" --cpu 20,22,24,26
```

The coverage-delta check binds each changed row to the function, address, original file offset, and four source bytes. The execution report checks that its LLVM and QEMU cases cover every upgraded function-address-byte tuple. The historical result page is withheld; [evidence status](../../evidence-status.md) states the qualification needed for a public comparison.
