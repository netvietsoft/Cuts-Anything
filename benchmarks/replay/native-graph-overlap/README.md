# Replay native graph pack overlap

Use Linux or WSL2 with local ext4, Python 3.11 or newer, and the two releases pinned in the results. Use the [AArch64 fixture recipe](../aarch64-whole/README.md) to set `SPECIMEN` and `ORACLE`. Set `BASELINE` and `CANDIDATE` to the two MCP binaries and `CUTS_BENCH` to the Rust gate runner. Adapt the CPU numbers to the host.

```sh
export PYTHONDONTWRITEBYTECODE=1
ROOT="$(mktemp -d /tmp/cuts-graph-overlap.XXXXXX)"
ELF=benchmarks/replay/aarch64-whole
FP=benchmarks/replay/aarch64-fp
DURABLE=benchmarks/replay/durable-sweep

python3 "$ELF/paired_crossover.py" "$ROOT/elf" --input "$SPECIMEN" \
  --baseline "$BASELINE" --candidate "$CANDIDATE" --cpu 12 --first-rounds 24 --whole-rounds 8
python3 "$ELF/verify_crossover.py" "$ROOT/elf" --oracle "$ORACLE" --reopen-cpu 12
python3 benchmarks/replay/native-graph-overlap/verify_elf.py "$ROOT/elf" \
  --input "$SPECIMEN" --oracle "$ORACLE" --bench "$CUTS_BENCH" \
  --gates benchmarks/results/aarch64-whole-v1

python3 "$FP/libm_pair.py" "$ROOT/libm" --image "$LIBM_COLLECTION" \
  --baseline "$BASELINE" --current "$CANDIDATE" --slice-limit 20 --rounds 8 --identical-output
python3 "$FP/warm_libm.py" "$ROOT/warm" --pair "$ROOT/libm" \
  --baseline "$BASELINE" --current "$CANDIDATE"

python3 "$DURABLE/busybox_pair.py" "$ROOT/busybox" --original "$BUSYBOX_ORIGINAL" \
  --symbol-restored "$BUSYBOX_SYMBOL_RESTORED" --baseline "$BASELINE" \
  --candidate "$CANDIDATE" --baseline-label v44 --candidate-label overlap --rounds 3
python3 benchmarks/replay/ps5-preview/durable_parity.py "$ROOT/ps5" \
  --input "$PS5_CODEC_ELF" --baseline "$BASELINE" --current "$CANDIDATE"

python3 "$ELF/peer_first_crossover.py" "$ROOT/borer" --input "$SPECIMEN" \
  --oracle "$ORACLE" --cuts "$CANDIDATE" --borer "$BORER_BIN" \
  --bench "$CUTS_BENCH" --cpu 12 --rounds 24
```

The report pins the original Libm, BusyBox, PS5 ELF, and Borer digests. Set `REFERENCE_EXPORT` to the `export.json` of an uninterrupted baseline whole ELF trial. Use strace with injection support, such as 6.8, for the interrupted sync proof.

```sh
python3 "$DURABLE/recover_before_publication.py" "$ROOT/interrupted" \
  --input "$SPECIMEN" --candidate "$CANDIDATE" --reference-export "$REFERENCE_EXPORT" \
  --strace "$STRACE" --overlap
```

The ELF qualifier checks all first answers and four offline whole exports. It directly compares paired store trees, including file contents and link targets. The Libm and PS5 replays check pinned graph, pseudocode, IR, and SSA after restart. The BusyBox replay checks first graph and pseudocode pages for all discovered entries after restart. [Results](../../native-graph-overlap.md)
