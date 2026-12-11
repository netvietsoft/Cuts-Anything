# AArch64 DIT recovery on real binaries

Cuts Anything lifts successful AArch64 Data Independent Timing register accesses from original instruction words. Reads expose the processor-state value in bit 24. Register writes take bit 24 of the source, and immediate writes use the low immediate bit for all 16 encodings. The DIT write is observable in emitted pseudocode even when a function exits without reading it back. The check covers architectural state and emitted behavior. Hardware timing effects are outside the replay. [Arm DIT register](https://developer.arm.com/documentation/ddi0601/2022-12/AArch64-Registers/DIT--Data-Independent-Timing)

## Original functions and emitted behavior

An independent Linux AArch64 QEMU wrapper executed the exact six helper bodies from the pinned original Linux and Darwin `gofmt` binaries. LLVM verified the copied instructions against both originals. The wrapper checked both initial DIT values, architectural reads of bit 24, saved previous state at entry `SP+8`, neighboring stack canaries, SP, NZCV, register and XZR writes, and all 16 immediate operands. The Darwin enable helper exercised both its barrier paths through separately initialized feature bytes.

The output replay compiled Cuts Anything's emitted C-like text for `DITEnabled` and `DisableDIT` on both artifacts and for `EnableDIT` on Linux. The emitted effects agreed for both initial states. Darwin `EnableDIT` now recovers the state read, stack result, and conditional immediate write. It reports the remaining speculation and synchronization barriers as opaque. A synthetic Windows ARM64 PE also recovered the read and writes correctly through the normal preview route. The PE check is static.

The Darwin comparison used pinned archived stock Ghidra 12.2 output and fresh Borer and RE Argo direct queries. Ghidra represents the clear with a numeric system-register tuple, and its enable helper includes the bit test, state write and barriers. Its two read helpers omit the ABI0 stack result. Borer reports incomplete instruction effects. RE Argo leaves the DIT instructions unmodeled. The three-function inspection provides no speed ranking.

The underlying disassembly text may mislabel MSR source registers X16 through X31. The lift takes all five source bits directly from the verified instruction. For example, `bf421bd5` clears DIT from XZR.

## Whole-binary saved results

Fresh one-worker v64 and v65 sweeps ran on logical CPU 28, WSL2 on an AMD Ryzen 9 9950X3D. Candidate sets and graph pins matched for all 20,392 results. The v65 semantic profile uses IR schema 37 for graphs with recognized DIT encodings. Two BootabilityBrain owners have DIT instructions in graph blocks pruned as tail-call targets before their ordinary IR is saved. Their semantic pins record the new profile even though their ordinary instruction effects match v64.

| Original input | Saved results | Original DIT sites newly lifted | Semantic pins upgraded | Complete results, v64 → v65 |
| --- | ---: | ---: | ---: | ---: |
| macOS `gofmt` | 3,254 | 4 | 3 | 3,042 → 3,044 |
| Linux AArch64 `gofmt` | 3,181 | 4 | 3 | 2,929 → 2,932 |
| BootabilityBrain | 13,957 | 9 | 8 | 13,410 → 13,415 |

The v65 result packs authenticated with both original copies and captured input snapshots offline. Each upgraded ordinary IR was checked against the pinned v64 IR and original instruction locations. Old and new pages open by their respective immutable semantic pins. A v64 Mac `gofmt` sweep started under the older binary and resumed under the v65-capable binary. Direct MCP preview, targeted creation and cache reuse also returned the two complete Darwin helper bodies. The preview and persisted pages use different symbol spelling for the ABI0 suffix.

Four alternating Mac `gofmt` pairs used fresh ext4 stores and one worker on CPU 28. Median preparation plus sweep wall time was 4.12 s for v64 and 4.06 s for v65. Publication peak RSS was 33,244 and 33,462 KiB. Both builds published all 3,254 results. The paired wall times overlapped.

## Replaying the emitted helpers

The replay takes the binaries listed in `CASES` in `replay_go_helpers.py`, a candidate CLI, a host C compiler, and a new output directory. The tool captures each preview and validates its observed bytes against the exact pinned original. In the C wrapper, `dit` holds the entry register image, and the effect writes a separate processor-state slot.

```bash
python3 -B replay_go_helpers.py --tool /path/to/cuts \
  --corpus /path/to/corpus --output /new/dit-replay
```
