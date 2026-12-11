#!/bin/bash
# Full GhidraMCP smoke + corpus coverage run on CPU 30 (run as root in WSL):
#   bash -l ghidra_mcp_run.sh
# 1. smoke (REPEAT=3): pe-x64-notepad.exe, elf-x64-tar
# 2. smoke (REPEAT=1, size): macho-arm64-BootabilityBrain
# 3. coverage (analyse REPEAT=1 + supports): the other five corpus files
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
RES="$HERE/../../../results/mainstream-compare-1"
mkdir -p "$RES"
export PEER_CPU=30
PEER_REPEAT=3 python3 -I "$HERE/ghidra_mcp_smoke.py" "$RES/ghidra-mcp-smoke.json" pe-x64-notepad.exe elf-x64-tar 2>&1 | tee "$RES/ghidra-mcp-smoke.log"
PEER_REPEAT=1 python3 -I "$HERE/ghidra_mcp_smoke.py" "$RES/ghidra-mcp-smoke-bootabilitybrain.json" macho-arm64-BootabilityBrain 2>&1 | tee "$RES/ghidra-mcp-smoke-bootabilitybrain.log"
PEER_REPEAT=1 python3 -I "$HERE/ghidra_mcp_supports.py" "$RES/ghidra-mcp-supports.json" elf-a64-gofmt macho-arm64-gofmt pe-x64-ntdll.dll elf-x64-python3.12 pe-x64-shell32.dll 2>&1 | tee "$RES/ghidra-mcp-supports.log"
echo ALLDONE
