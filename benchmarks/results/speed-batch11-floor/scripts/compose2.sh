#!/bin/bash
# usage: compose2.sh <label>... ; symbolizes the heapprof dumps of the three PE binaries again and prints the live
# heap at the peak by owner, one column per build label. The owner of an allocation is the rule (below) of the
# innermost frame of its stack whose source file a rule matches; a stack that passes through the graph analysis
# belongs to the graph being analyzed unless that owner is one of the long-lived tables (heapsym.py, FILE_OWNERS).
# Dumps: res/heap/<label>-<binary>.dump (prof.sh); executables: b9-bigfn-bin/zword-<label>.
export FILE_OWNERS="instruction formatter tables=fmt_tbl|iced_x86::formatter;\
PE exception scope index=^src/image/pe_eh;\
callee names and summaries=^src/(callee_effects|decompile/callees|decompile/callee_reads);\
packs being staged=^src/(batch_pack|decomp_store|line_codec|graph_codec|store|semantic_pack|sweep/complete|sweep/export)[./];\
other image tables and snapshot pages=^src/(image|pe_metadata|go_pclntab|macho_fixups|sweep/inventory|pe_import_calls|jump_table)[./];\
the function: origin table=^src/decompile/origin\.rs;\
the function: provenance document=^src/decompile/provenance\.rs;\
the function: printed lines, tokens and text=^src/decompile/emit_text\.rs;\
the function: statement tree and call table=^src/decompile/(emit|condense|calls|structure|switch|summary|stmt)[._a-z]*\.rs;\
the function: simplification state=^src/decompile/(simplify|sccp|dce|rules|pac|atomic|conditions|liveness|dom)\.rs;\
the function: value arena and SSA construction=^src/decompile/(ssa_build|hir|call_results|narrow_args|tailcall|stack)\.rs;\
the function: lifted form (IR)=^src/(ir|ir/[a-z_]+|x86_[a-z0-9_]+|aarch64_[a-z_]+|arm32[a-z_]*|mips_ir|r5900_ir|cell_[a-z]+/ir)\.rs;\
the function: graph being analyzed=^src/(analysis|analysis/[a-z_]+|discovery|references[a-z_/]*)\.rs|iced_x86"
export OWNER_CONTEXT="the function: graph being analyzed=^src/(analysis|analysis/[a-z_]+|callee_effects)\.rs"
export OWNER_CONTEXT_KEEP="PE exception scope index;callee names and summaries;other image tables and snapshot pages;instruction formatter tables;packs being staged"
export DEPTH=40
R=/mnt/c/zb9-bigfn/res/heap
for L in "$@"; do
  for n in pe-x64-notepad.exe pe-x64-ntdll.dll pe-x64-shell32.dll; do
    python3 /mnt/c/zb9-bigfn/scripts/heapsym.py $R/$L-$n.dump ~/zword-bench/b9-bigfn-bin/zword-$L 60 > $R/$L-$n.owners.txt 2>&1
  done
done
python3 /mnt/c/zb9-bigfn/scripts/compose2.py "$@"
