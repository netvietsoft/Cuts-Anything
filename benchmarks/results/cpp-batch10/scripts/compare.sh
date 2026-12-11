# Compare zword classes with the independent checker on fixtures and real binaries (Git Bash).
cd /c/zb10-cpp
W=${ZWORD_ROOT:-$PWD}
Z=$W/target/release/zword.exe
CHK=$W/benchmarks/results/cpp-batch10/rtti_check/rtti_check.py
CMP=$W/benchmarks/results/cpp-batch10/compare_rtti.py
mkdir -p cmp
for f in ${@:-bin/hier-gcc-O0 bin/hier-gcc-O2 bin/hier-gcc-O2-stripped bin/hier-clang-O0 bin/hier-clang-O2 bin/hier-msvc-O0.exe bin/hier-msvc-O2.exe bin/hier-mingw-O0.exe bin/hier-mingw-O2.exe bin/hier-macho-O0.dylib bin/hier-macho-O2.dylib real/pe-x64-shell32.dll real/msvcp140.dll real/mfc140u.dll real/libstdc++.so.6.0.33 real/cmake real/macho-arm64-BootabilityBrain}; do
  n=$(basename $f)
  python $CHK $f --json cmp/$n.ref.json > /dev/null
  python $CMP $Z cmpstore $f cmp/$n.ref.json > cmp/$n.cmp.json
  python -c "
import json; d=json.load(open('cmp/$n.cmp.json'))
print('$n', 'classes', d['classes'], 'only_z', d['only_zword_count'], 'only_ref', d['only_checker_count'], 'bases_diff', d['base_links_differ_count'], 'vt', d['vtables_common_classes'], 'vt_diff', d['vtable_sets_differ_count'], 'slots', d['slots_common_classes'], 'slot_diff', d['slot_counts_differ_count'], 'z_vt', d['zword_vtables'], 'ref_vt', d['checker_vtables'], d['status'])
"
done
