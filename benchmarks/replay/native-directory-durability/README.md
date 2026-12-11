# Replay native sweep directory-sync failures

Use Linux or WSL2 with local ext4, a C compiler, `findmnt`, and Python 3.11 or newer. Build the independently linked AArch64 `SPECIMEN` using the [whole-image fixture recipe](../aarch64-whole/README.md). Use dynamically linked Linux `BASELINE` and `CANDIDATE` MCP releases with the same native sweep profile. This replay uses the v44 profile and its 97-function whole-image fixture.

Generate an uninterrupted baseline export and keep its store, or supply an existing matched pair. The example uses CPU 12 for the reference capture. Set `CPU` to an available logical CPU on your host.

```sh
export PYTHONDONTWRITEBYTECODE=1
WORK="$(mktemp -d /tmp/cuts-native-directory.XXXXXX)"
CPU=12
CUTS_BENCH_WORK="$WORK" CUTS_BENCH_INPUT="$SPECIMEN" CUTS_MCP="$BASELINE" \
  python3 benchmarks/replay/aarch64-whole/capture.py cold reference "$CPU"
python3 benchmarks/replay/native-directory-durability/replay.py "$WORK/injected" \
  --input "$SPECIMEN" --candidate "$CANDIDATE" \
  --reference-export "$WORK/reference/export.json" --reference-store "$WORK/reference/store"
```

The driver compiles a test interposer and preloads it into the scratch MCP server processes. It resolves each sync descriptor through `/proc/self/fd`, records store-relative paths, and returns `EIO` once per injected process at the selected directory. All other calls use the Linux `fsync` syscall. Run this separately from timed workloads.

- Prepare links the manifest, then fails at `store/sweeps`. A fresh server syncs the directory and acknowledges the same manifest inode and bytes.
- A slice links the first graph and semantic packs, then fails at the `functions` directory before a batch exists. Two copies of that store test payload authentication independently by flipping a byte in each orphan pack. For the intact store, an injected address-directory failure blocks the cached retry. A clean retry syncs the address and its parent before staging the batch, and both orphan pack inodes and bytes stay the same.
- The last slice links its result batch, then fails at the `results` directory. Another server hits the same injected error with zero work left. A clean retry syncs that directory, acknowledges zero processed, and preserves the four linked batches and their 97 unique rows.
- The driver moves both inputs outside the server's import and store paths, then reopens all 97 rows, graph blocks, pseudocode, IR, and SSA. It compares all 194 pack files to the uninterrupted baseline and verifies 1,008 source bytes against the original ELF and recorded evidence.

The output includes `report.json` and per-process `*.fsync.tsv` logs. Each log row contains the descriptor kind (`d` for directory or `f` for file), errno or zero, the injection flag, and the store-relative path. These checks cover acknowledged failures and retries on a live ext4 filesystem.

## Timing and qualification

Use the [native overlap replay](../native-graph-overlap/README.md) for the ELF, Libm, BusyBox, and PS5 parity steps with the baseline and candidate binaries from the checked-sync configuration. Give BusyBox the labels `overlap` and `checked-dirs` when reproducing the recorded run. The three-route first-answer crossover uses the same gate for both candidate paths and the pinned Borer release.

```sh
python3 benchmarks/replay/aarch64-whole/entry_preview_crossover.py "$WORK/peer" \
  --input "$SPECIMEN" --oracle "$ORACLE" --cuts "$CANDIDATE" \
  --borer "$BORER_BIN" --bench "$CUTS_BENCH" --cpu 12 --rounds 24
```

[Results and fault-injection evidence](../../native-directory-durability.md)
