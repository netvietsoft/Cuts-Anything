# Replay real firmware verification

Use Linux or WSL with Python 3, GNU time, taskset, curl, and the Rust release CLI and MCP binaries. Use a fresh area on local ext4 with room for immutable snapshots. The firmware inputs stay outside the repository. The [whole-file pins](acquisition-pins.json) and the [macOS range pins](mac-range-pins.json) record the vendor URLs and hashes for the exact inputs.

```sh
cargo build --locked --release --bin cuts --bin cuts-mcp
export FIRMWARE_REPLAY="$PWD/benchmarks/replay/real-firmware"
export FIRMWARE_WORK="$(mktemp -d /tmp/cuts-real-firmware.XXXXXX)"
export CUTS_CLI="$PWD/target/release/cuts"
export CUTS_MCP="$PWD/target/release/cuts-mcp"
export PYTHONDONTWRITEBYTECODE=1
```

Download the three inputs using the `url` fields in the [whole-file pins](acquisition-pins.json). Save them outside the repository, then set `APPLE_TV_IPSW`, `SONY_UPDATE_PUP`, and `SONY_REINSTALL_PUP` to their absolute paths. Check each download against the listed size and SHA-256. The verifier independently checks the pinned digests before analysis.

Fetch just the pinned members of the macOS restore. This driver validates the server's range response, ETag, ZIP64 offsets, CRC, and extracted SHA-256 for each member.

```sh
python3 "$FIRMWARE_REPLAY/fetch_mac_members.py" "$FIRMWARE_REPLAY/mac-range-pins.json" \
  "$FIRMWARE_WORK/mac"
export MAC_IM4P="$FIRMWARE_WORK/mac/mac-kernelcache.release.vma2"
"$CUTS_CLI" materialize-img4-payload "$MAC_IM4P" --output-dir "$FIRMWARE_WORK/raw"
```

The previous command writes the raw compressed payload under SHA-256 `8497f44fe86c28bd537a236861d08fb1a3fc1956bd23aff63bd1b6e086853175`. Set `APPLE_LZFSE` to the standalone tool built from [Apple's reference implementation](https://github.com/lzfse/lzfse), then expand that raw file independently. The verifier recomputes its DER span and compares the expanded digest to the known independently decoded result.

```sh
"$APPLE_LZFSE" -decode \
  -i "$FIRMWARE_WORK/raw/8497f44fe86c28bd537a236861d08fb1a3fc1956bd23aff63bd1b6e086853175" \
  -o "$FIRMWARE_WORK/apple-reference.macho"
python3 "$FIRMWARE_REPLAY/verify.py" "$FIRMWARE_WORK/captures" \
  --apple-tv "$APPLE_TV_IPSW" \
  --mac-im4p "$MAC_IM4P" --apple-lzfse-reference "$FIRMWARE_WORK/apple-reference.macho" \
  --sony-update "$SONY_UPDATE_PUP" --sony-reinstall "$SONY_REINSTALL_PUP" \
  --engine "$CUTS_MCP" --cpu 20,22,24,26
```

Choose four logical CPUs available on the host. The verifier uses independent ZIP, DER, SLB2, and Mach-O readers over the pinned inputs. It also checks restart reads and creates the four adversarial derivatives inside its new output directory.
