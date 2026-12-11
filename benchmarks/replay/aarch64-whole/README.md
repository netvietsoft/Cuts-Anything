# Replay the AArch64 whole-image benchmark

These drivers are benchmark-only adapters. The Cuts Anything engine and qualification runner are Rust binaries. The compiler fixture, QEMU drivers, and Ghidra adapter use the languages their toolchains expect.

From the repository root on Linux or WSL, use Clang/LLD and LLVM objdump 18.1.3, GNU readelf and time, Python 3.12, and QEMU AArch64 user mode 8.2.2. Put `qemu-aarch64` on `PATH` or set `QEMU_AARCH64` to its absolute path. Choose a fresh working directory on local ext4. The CPU numbers below match the published host and can be changed to available logical CPUs.

```sh
cargo build --locked --release --bin cuts-mcp --bin cuts-bench
export REPLAY="$PWD/benchmarks/replay/aarch64-whole"
export RESULTS="$PWD/benchmarks/results/aarch64-whole-v1"
export CUTS_MCP="$PWD/target/release/cuts-mcp"
export CUTS_BENCH="$PWD/target/release/cuts-bench"
export CUTS_BENCH_WORK="$(mktemp -d /tmp/cuts-aarch64-whole.XXXXXX)"
export PYTHONDONTWRITEBYTECODE=1
python3 "$REPLAY/oracle.py"
export SPECIMEN="$CUTS_BENCH_WORK/corpus-aarch64.elf"
export ORACLE="$CUTS_BENCH_WORK/oracle.json"
```

The ELF should hash to `d8242f045ffd937600f036c6f61808019e481e4fa55a29065c2d7b8662e927fc`. The oracle also verifies the original linked routine bytes before executing them in QEMU. Apply the two shared gates to every recorded observation with the Rust runner.

```sh
python3 "$REPLAY/replay_gates.py" "$CUTS_BENCH" "$SPECIMEN" "$RESULTS"
```

## Native entry preview

The preview crossover rotates all six orders of the two Cuts Anything routes and Borer. Set `BORER_BIN` to the release recorded in the [measured results](../../native-entry-preview.md). Use a preview-enabled `CUTS_MCP` build and choose the CPU numbers for the local host.

```sh
python3 "$REPLAY/entry_preview_crossover.py" "$CUTS_BENCH_WORK/preview-crossover" \
  --input "$SPECIMEN" --oracle "$ORACLE" --cuts "$CUTS_MCP" \
  --borer "$BORER_BIN" --bench "$CUTS_BENCH" --cpu 12 --rounds 24

python3 "$REPLAY/entry_preview_http.py" "$CUTS_BENCH_WORK/preview-http" \
  --input "$SPECIMEN" --oracle "$ORACLE" --engine "$CUTS_MCP" --cpu 20,22,24,26
```

The six-format replay accepts input paths explicitly. The format report pins the exact artifacts used in the recorded run. Use `--x86` for the ELF, `--busybox` for ARMHF, `--pe` and `--macho` for the thin executable fixtures, and `--ps5` and `--apple` for the two unsupported cases.

```sh
python3 "$REPLAY/entry_preview_formats.py" "$CUTS_BENCH_WORK/preview-formats.json" \
  --engine "$CUTS_MCP" --cpus 20,22,24,26 \
  --x86 "$X86_ELF" --busybox "$BUSYBOX_ARMHF" --pe "$ARM64_PE" --macho "$ARM64_MACHO" \
  --ps5 "$PS5_BROTLI_ELF" --apple "$APPLE_FILESET"
```

## Capture Cuts Anything and verify the restart

```sh
for i in 1 2 3; do
  /usr/bin/time -v -o "$CUTS_BENCH_WORK/cuts-$i.time" \
    taskset -c 12 python3 "$REPLAY/capture.py" cold "cuts-$i" 12
done
for i in 1 2 3; do
  trial="$CUTS_BENCH_WORK/cuts-$i"
  taskset -c 20,22,24,26 python3 "$REPLAY/capture.py" reopen "cuts-$i" 20,22,24,26 4
  python3 "$REPLAY/score.py" "$trial/export.json" "$ORACLE" "$trial/restart.json" \
    "$trial/observation.json"
done
```

## Capture Ghidra 12.2

Set `GHIDRA_INSTALL_DIR` to a scratch copy of the release and `JAVA_HOME` to JDK 25. Compile the adapter before starting the timing runs. Its `WholeExport` class also works as a stock Ghidra script for checking output equivalence.

```sh
mkdir "$CUTS_BENCH_WORK/ghidra-classes"
java_cp="$(find "$GHIDRA_INSTALL_DIR/Ghidra" -name '*.jar' | paste -s -d:)"
"$JAVA_HOME/bin/javac" -cp "$java_cp" -d "$CUTS_BENCH_WORK/ghidra-classes" \
  "$REPLAY/WholeMain.java" "$REPLAY/WholeExport.java"
"$JAVA_HOME/bin/jar" cf "$GHIDRA_INSTALL_DIR/Ghidra/Features/Base/lib/cuts-benchmark.jar" \
  -C "$CUTS_BENCH_WORK/ghidra-classes" .
for i in 1 2 3; do
  python3 "$REPLAY/capture_ghidra.py" "$SPECIMEN" "$CUTS_BENCH_WORK/ghidra-$i" --cpu 12
done
trial="$CUTS_BENCH_WORK/ghidra-1"
mv "$trial/corpus-aarch64.elf" "$trial/input-aside.elf"
python3 "$REPLAY/capture_ghidra.py" "$trial/corpus-aarch64.elf" \
  "$CUTS_BENCH_WORK/ghidra-reopen" --reopen "$trial/project" --cpu 12
diff -r "$trial/export" "$CUTS_BENCH_WORK/ghidra-reopen/export"
python3 "$REPLAY/adapt_ghidra.py" "$trial/export" "$trial/normalized"
python3 "$REPLAY/score_c.py" "$trial/normalized/normalized.json" "$trial/behavior.json" \
  --return-omitted "$trial/normalized/return-omitted.json"
```

## Capture REA, Kuna, and Borer

Use the versions and hashes in the measurement report. Set `KUNA_BIN` and `BORER_BIN` to the absolute executable paths. For REA, set `REA_PACKAGE` to the installed `rea-agents` package, `REA_NODE` to Node 24.22.1, `GHIDRA_INSTALL_DIR` to Ghidra 12.1.4, and `JAVA_HOME` to JDK 21. Ghidra 12.2 standalone and the REA provider have separate installations.

```sh
cd "$CUTS_BENCH_WORK"
mkdir rea kuna borer
for engine in rea kuna borer; do
  for i in 1 2 3; do
    /usr/bin/time -v -o "$engine/trial-$i.time" taskset -c 12 \
      python3 "$REPLAY/capture_competitor.py" "$engine" "$engine/trial-$i" \
      > "$engine/trial-$i.timing"
  done
done
for i in 1 2 3; do
  python3 "$REPLAY/validate_competitors.py" "trial-$i" > "trial-$i-validation.json"
done
python3 "$REPLAY/adapt_competitors.py" trial-1
python3 "$REPLAY/adapt_ghidra.py" rea/stripped-native rea
for engine in rea kuna borer; do
  python3 "$REPLAY/score_c.py" "$engine/normalized.json" "$engine/behavior.json" \
    --return-omitted "$engine/return-omitted.json"
done
```

The normalizers expect the pinned releases' rendered forms. They retain hashes and notes for parameter bindings, arithmetic widths, and void returns. Treat a changed output as a new capture requiring review. The compressed JSON bundles in the report contain the actual evidence and rendered output for all timed runs.
