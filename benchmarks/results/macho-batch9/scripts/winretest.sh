#!/bin/bash
# Rerun the three tests that failed in the full Windows suite, one at a time, twice.
export PATH=${WIN_HOME:-$HOME}/winlibs/mingw64/bin:$PATH
cd /c/zb9-macho/win/tree || exit 1
for round in 1 2; do
  for t in "--lib capsule::draft::tests::bootstrap_policy_is_visible_only_inside_the_live_private_draft" \
           "--lib sweep::complete::tests::damaged_pending_spool_falls_back_to_checked_export" \
           "--bin zword-mcp tests::artifact_byte_pages_read_only_verified_snapshots"; do
    out=$(ZWORD_BUILD_COMMIT=fb50fac cargo +stable-x86_64-pc-windows-gnu test --release --locked --offline -j 10 $t 2>&1 | grep -E "^test result" | grep -v " 0 passed; 0 failed" | head -1)
    echo "round $round: $t -> $out"
  done
done
