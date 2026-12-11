# Replay the slice-scoped graph sync experiment

The original inputs, oracle, and Rust gate runner come from a private native-overlap replay. The baseline is the retained v44 per-candidate overlap build. Build the candidate from the same source with [worker-reuse.patch](worker-reuse.patch) applied in an isolated source directory. Set `BASELINE` and `CANDIDATE` to the two release MCP servers. Their SHA-256 digests for the recorded runs are in the configuration.

Run from the repository root on local ext4 with Linux or WSL and Python 3.11 or newer. Adapt the CPU numbers to the host.

```sh
export PYTHONDONTWRITEBYTECODE=1
WORK="$(mktemp -d /tmp/cuts-slice-sync.XXXXXX)"
ELF=benchmarks/replay/aarch64-whole
FP=benchmarks/replay/aarch64-fp
DURABLE=benchmarks/replay/durable-sweep

python3 "$ELF/paired_crossover.py" "$WORK/elf" --input "$SPECIMEN" \
  --baseline "$BASELINE" --candidate "$CANDIDATE" --cpu 12 --first-rounds 24 --whole-rounds 12
python3 "$ELF/verify_crossover.py" "$WORK/elf" --oracle "$ORACLE" --reopen-cpu 12
python3 benchmarks/replay/native-graph-overlap/verify_elf.py "$WORK/elf" \
  --input "$SPECIMEN" --oracle "$ORACLE" --bench "$CUTS_BENCH" \
  --gates benchmarks/results/aarch64-whole-v1

python3 "$FP/libm_pair.py" "$WORK/libm" --image "$LIBM_COLLECTION" \
  --baseline "$BASELINE" --current "$CANDIDATE" --slice-limit 20 --rounds 8 --identical-output
python3 "$FP/warm_libm.py" "$WORK/warm" --pair "$WORK/libm" \
  --baseline "$BASELINE" --current "$CANDIDATE"

python3 "$DURABLE/busybox_pair.py" "$WORK/busybox" --original "$BUSYBOX_ORIGINAL" \
  --symbol-restored "$BUSYBOX_SYMBOL_RESTORED" --baseline "$BASELINE" \
  --candidate "$CANDIDATE" --baseline-label per-candidate --candidate-label per-slice --rounds 4
```

Set `REFERENCE_EXPORT` to a baseline whole ELF export and `STRACE` to strace 6.8 or a compatible version. The clean trace checks that exactly one graph sync helper services all 32 candidates. The independent fault replay delays both pack syncs and verifies that the slice holds its claims before killing the scratch server.

```sh
python3 benchmarks/replay/native-slice-sync/verify_worker.py "$WORK/trace" \
  "$CANDIDATE" "$SPECIMEN" --strace "$STRACE" --cpus 24,26
python3 "$DURABLE/recover_before_publication.py" "$WORK/interrupted" \
  --input "$SPECIMEN" --candidate "$CANDIDATE" --reference-export "$REFERENCE_EXPORT" \
  --strace "$STRACE" --overlap --interrupt-candidates 32 --first-cpus 20,22 --second-cpus 24,26
```

[Results and retained engine decision](../../native-slice-sync.md)
