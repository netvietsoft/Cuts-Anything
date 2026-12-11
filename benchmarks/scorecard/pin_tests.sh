#!/usr/bin/env bash
# Scorecard gate (c): the two in-crate byte-identity pin tests, built in the shared Linux target.
# Usage: pin_tests.sh <cuts source checkout> <log file>
set -u
export PATH="$HOME/.cargo/bin:$PATH"
src="$1"; log="$2"
# The shared target lives in the main checkout (the one that owns a linked worktree),
# as in common.cuts_root(); CUTS_ROOT overrides it.
root="${CUTS_ROOT:-$(dirname "$(git -C "$src" rev-parse --path-format=absolute --git-common-dir)")}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$root/.tmp/shared-target/linux}"
cd "$src" || exit 2
cargo test --release --lib -j "${SCORECARD_JOBS:-8}" -- --exact \
  decompile::tests::pipeline_reproduces_every_legacy_profile_byte_for_byte \
  decomp_store::tests::profile_36_pins_the_artifact_of_every_fixture >"$log" 2>&1
code=$?
echo "EXIT=$code" >>"$log"
exit $code
