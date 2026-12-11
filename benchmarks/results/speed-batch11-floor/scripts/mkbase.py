"""usage: mkbase.py <baseline from speed_guard.py baseline> <out> <commit> : the guard's baseline for the repo.
Keeps the 3d3c83b peak RSS reference of a PE binary whose measured median still exceeds it (recorded as
peak_rss_kib_measured / peak_rss_kib_held_from); every other reference is the new build's median."""
import json, sys
src, out, commit = sys.argv[1:4]
b = json.load(open(src))
HELD = {"pe-x64-notepad.exe": 39460, "pe-x64-ntdll.dll": 43812, "pe-x64-shell32.dll": 60308}
held = []
for name, ref in HELD.items():
    row = b["binaries"][name]
    if row["peak_rss_kib"] > ref:
        row["peak_rss_kib_measured"] = row["peak_rss_kib"]
        row["peak_rss_kib"] = ref
        row["peak_rss_kib_held_from"] = "3d3c83b"
        held.append(f"{name} {ref} (measured {row['peak_rss_kib_measured']})")
b["commit"] = commit
b["note"] = (f"zword {commit} (batch 11, floor track), `cargo build --profile dist --locked --offline` "
             "(fat LTO, one codegen unit, system allocator, no PGO), rustc 1.100.0, built with -j 8 on CPUs 0-7. "
             "Three speed_guard.py runs of all eight binaries, one job per CPU 0-7, WSL2 6.18.58.1, AMD Ryzen 9 "
             "9950X3D, perf 6.8.12, ZWORD_PREPARE_ARGS unset. Replaces the c780dec baseline of the plain release "
             "profile; against the release build of the same int8 the dist build retires 3.0 to 3.4% fewer "
             "instructions and peaks 5.1 to 6.2 MiB lower (one run each) (benchmarks/results/speed-batch11-floor). Includes int8 cb27ec82 and the round-2 simplifier, discovery and PE metadata changes. Sweep counts "
             "are those of int8 since the v92 handler reader. Result rows byte-identical to the int8 release build. "
             + ("Peak RSS references kept at 3d3c83b because the new build still exceeds them: " + "; ".join(held)
                if held else "Every 3d3c83b peak RSS reference is now met and the references are the new build's."))
json.dump(b, open(out, "w"), indent=1)
open(out, "a").write("\n")
print("held:", held or "none")
