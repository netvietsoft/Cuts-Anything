# Replay selected-image previews

Use Linux or WSL2 with local ext4, Python 3.11 or newer, and the pinned binaries. The [firmware replay](../real-firmware/README.md) describes acquiring and expanding the exact parent. Set `LIBM_COLLECTION` to the expanded Mach-O. The [measured runs](../../libm-selected-preview.md) record the input and executable hashes. Set `CUTS_MCP`, `PREVIOUS_CUTS_MCP`, `CUTS_BENCH`, and `KUNA_BIN` to the corresponding release or runner paths.

```sh
export PYTHONDONTWRITEBYTECODE=1
REPLAY="$PWD/benchmarks/replay/libm-preview"
WORK="$(mktemp -d /tmp/cuts-libm-selected.XXXXXX)"

unshare -n python3 "$REPLAY/compare.py" "$WORK/first" \
  --input "$LIBM_COLLECTION" --cuts "$CUTS_MCP" --kuna "$KUNA_BIN" \
  --bench "$CUTS_BENCH" --cpu 12 --rounds 24

python3 "$REPLAY/http_replay.py" "$WORK/http" \
  --input "$LIBM_COLLECTION" --engine "$CUTS_MCP" --cpu 20,22,24,26

python3 "$PWD/benchmarks/replay/aarch64-fp/libm_pair.py" "$WORK/parity" \
  --image "$LIBM_COLLECTION" --baseline "$PREVIOUS_CUTS_MCP" \
  --current "$CUTS_MCP" --identical-output --rounds 1 --cpu 20,22,24,26
```

The standalone Ghidra acceptance replay uses a fresh scratch project and the pinned Ghidra 12.2 release with its supported JDK. Set `JAVA_HOME` and `GHIDRA_HEADLESS` for this launch.

```sh
mkdir "$WORK/ghidra"
unshare -n taskset -c 14 "$GHIDRA_HEADLESS" "$WORK/ghidra" libm \
  -import "$LIBM_COLLECTION" -noanalysis -scriptPath "$REPLAY" \
  -postScript SelectedLibm.java
```

The separate provenance replay takes the split dyld and fat Mach-O fixture directories as inputs. Set `DYLD_FIXTURE` and `FAT_FIXTURE` to copies of those fixtures. The replay modifies its own dyld fixture copy to exercise sparse slots and leaves the original inputs intact. [Loader fixtures](../../loader-metadata.md)

```sh
python3 "$REPLAY/view_provenance.py" --cuts-mcp "$CUTS_MCP" \
  --dyld-fixture "$DYLD_FIXTURE" --fat-fixture "$FAT_FIXTURE" --cpu 5
```
