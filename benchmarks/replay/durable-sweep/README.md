# Replay native sweep publication

These are benchmark drivers for Linux or WSL. Use the two release MCP binaries identified in the recorded configuration, or provide two builds for a new comparison. Use a fresh output path on local ext4. Choose available CPU numbers that match the hardware under test.

The whole-image oracle build instructions are retained privately. The commands below expect `SPECIMEN` and `ORACLE` to point to that input and oracle JSON. Set `BASELINE` and `CANDIDATE` to the absolute paths of the two MCP binaries.

```sh
export PYTHONDONTWRITEBYTECODE=1
export DURABLE_REPLAY="$PWD/benchmarks/replay/durable-sweep"
export AARCH64_REPLAY="$PWD/benchmarks/replay/aarch64-whole"
export DURABLE_TRIALS="$(mktemp -d /tmp/cuts-publication.XXXXXX)"

python3 "$AARCH64_REPLAY/paired_crossover.py" "$DURABLE_TRIALS/aarch64" \
  --input "$SPECIMEN" --baseline "$BASELINE" --candidate "$CANDIDATE" \
  --cpu 12 --first-rounds 24 --whole-rounds 8 > "$DURABLE_TRIALS/aarch64.log"
python3 "$AARCH64_REPLAY/verify_crossover.py" "$DURABLE_TRIALS/aarch64" \
  --oracle "$ORACLE" --reopen-cpu 24
```

The crossover rotates both binaries and both transports in each round. The verifier moves the selected trial's imported input and its store snapshot aside, then reopens and scores the persisted content.

## Saved native entry

Use `first_durable_answer.py` to compare whole-image sweep startup, preview followed by exact-address decompilation, and the saved native entry selector. Pass the same release binary for both Cuts Anything options to isolate the effect of the route. The optional pinned Borer reference supplies a transient first answer.

```sh
python3 "$DURABLE_REPLAY/first_durable_answer.py" "$DURABLE_TRIALS/saved-entry" \
  --input "$SPECIMEN" --oracle "$ORACLE" --bench "$CUTS_BENCH" \
  --cuts "$ENTRY_BUILD" --entry-cuts "$ENTRY_BUILD" --cpu 12 --rounds 24
```

Set `ENTRY_BUILD` to the release with `decompile`'s `entry` argument. Append `--borer "$BORER_BIN"` to include the transient reference in the same rotation. Each timed answer has a fresh process and store with warm OS caches. The shared first-answer gate checks the header entry, symbol, loop, and original bytes. Every saved result is also reopened in a fresh process by its graph and pseudocode IDs, with both input copies moved aside. The replay checks the saved graph, pseudocode, IR, and SSA. This fixture compares one entry answer per route. The sweep additionally inventories 97 candidates. [Measured results and receipts](saved-native-entry.md)

## Interrupted publication

For the interrupted-publication replay, use strace 6.8 and the AArch64 export from an uninterrupted trial. The driver uses strace to delay the rename performed by its own scratch server, then sends SIGKILL to that server at the verified publication checkpoint. It resumes on two fresh servers in the same store.

```sh
reference_export="$(find "$DURABLE_TRIALS/aarch64" -path '*/whole-001-*-baseline-http/export.json' -print -quit)"
python3 "$DURABLE_REPLAY/recover_pair.py" "$DURABLE_TRIALS/recovered" \
  --input "$SPECIMEN" --candidate "$CANDIDATE" --reference-export "$reference_export"
```

For BusyBox, provide independently obtained original and symbol-restored ELF inputs and set `BUSYBOX_ORIGINAL` and `BUSYBOX_SYMBOL_RESTORED` to their absolute paths. The historical acquisition recipe is withheld; [corpus policy](../../corpus-policy.md) describes the source, digest, and redistribution evidence a public replay needs. The benchmark verifies both digests before opening three sweep sessions. After each timed run it opens four new client sessions and checks the first graph and pseudocode pages of all 4,221 results offline.

```sh
python3 "$DURABLE_REPLAY/busybox_pair.py" "$DURABLE_TRIALS/busybox" \
  --original "$BUSYBOX_ORIGINAL" --symbol-restored "$BUSYBOX_SYMBOL_RESTORED" \
  --baseline "$BASELINE" --candidate "$CANDIDATE" --rounds 3 --cpu 20,22,24,26
```

## Write-path follow-up

Use the release hashes in the [follow-up report](../../native-sweep-storage.md) to select the v42 control, the deferred sync experiment, or the retained buffered serializer. The Libm driver verifies an identical complete capture across the two selected builds. Acquire the reference Mach-O with the [firmware driver](../aarch64-fp/README.md).

```sh
python3 "$PWD/benchmarks/replay/aarch64-fp/libm_pair.py" "$DURABLE_TRIALS/libm" \
  --image "$LIBM_COLLECTION" --baseline "$BASELINE" --current "$CANDIDATE" \
  --identical-output --rounds 8 --cpu 20,22,24,26
```

The prepublication fault replay applies to the combined experimental binary and checks the original staged hashes against the replacement packs. Set `DEFERRED_SYNC_EXPERIMENT` to that build. Use the same uninterrupted ELF reference export as for the rename interruption test.

```sh
python3 "$DURABLE_REPLAY/recover_before_publication.py" "$DURABLE_TRIALS/prepublication" \
  --input "$SPECIMEN" --candidate "$DEFERRED_SYNC_EXPERIMENT" \
  --reference-export "$reference_export"
```

To replay the qualified first answer, set `CANDIDATE` to the buffered serializer release and `BORER_BIN` to the pinned Borer executable. Use a locally built `CUTS_BENCH` to apply the shared gate.

```sh
python3 "$AARCH64_REPLAY/peer_first_crossover.py" "$DURABLE_TRIALS/borer-first" \
  --input "$SPECIMEN" --oracle "$ORACLE" --cuts "$CANDIDATE" \
  --borer "$BORER_BIN" --bench "$CUTS_BENCH" --cpu 12 --rounds 24
```
