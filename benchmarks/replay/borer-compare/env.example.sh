# Source this, then run run_gate.sh. Adjust the tool paths for the build under test.
export CUTS_BIN="$HOME/cuts-bench/src-e2c7ac3/target/release/cuts"
export CUTS_MCP_BIN="$HOME/cuts-bench/src-e2c7ac3/target/release/cuts-mcp"
export CUTS_SRC="$HOME/cuts-bench/src-e2c7ac3"       # optional: records the commit in the manifest
export BORER_BIN="$HOME/cuts-bench/peers/borer-v0.3.0/borer"
export BENCH_CORPUS="$HOME/cuts-bench/corpus"
export BENCH_WORK="$HOME/cuts-bench/work/baseline"     # local ext4; stores and caches live here
export BENCH_OUT="$HOME/cuts-bench/results/baseline"   # result JSON; copy into benchmarks/results/<label>
export PYTHONDONTWRITEBYTECODE=1
export QEMU_AARCH64="$HOME/cuts-bench/tools/qemu-aarch64"   # only needed when qemu-aarch64 is not on PATH (metric 5)
