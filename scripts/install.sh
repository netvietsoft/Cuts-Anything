#!/usr/bin/env bash
set -euo pipefail

# One-command local installer for Cuts Anything (cuts & cuts-mcp) on Linux and macOS.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

INSTALL_DIR=""
BUILD_FROM_SOURCE=0
SKIP_MCP_SETUP=0
FORCE_MCP=0
MCP_TOOLS="compact"

usage() {
  cat <<'EOF'
Usage: scripts/install.sh [OPTIONS]

Options:
  --install-dir DIR    Destination folder for cuts and cuts-mcp
                       (default: $HOME/.cargo/bin if it exists, else $HOME/.local/bin)
  --build-from-source  Force `cargo build --locked --release --bin cuts --bin cuts-mcp`
  --skip-mcp-setup     Do not run `cuts-mcp setup`
  --force-mcp          Pass `--force` to `cuts-mcp setup`
  --mcp-tools LIST     Tool catalog passed to `cuts-mcp setup` (default: compact)
  -h, --help           Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --install-dir)
      INSTALL_DIR="${2:?missing value for --install-dir}"
      shift 2
      ;;
    --build-from-source)
      BUILD_FROM_SOURCE=1
      shift
      ;;
    --skip-mcp-setup)
      SKIP_MCP_SETUP=1
      shift
      ;;
    --force-mcp)
      FORCE_MCP=1
      shift
      ;;
    --mcp-tools)
      MCP_TOOLS="${2:?missing value for --mcp-tools}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf 'Unknown option: %s\n' "$1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -z "$INSTALL_DIR" ]]; then
  if [[ -d "$HOME/.cargo/bin" ]]; then
    INSTALL_DIR="$HOME/.cargo/bin"
  else
    INSTALL_DIR="$HOME/.local/bin"
  fi
fi

mkdir -p "$INSTALL_DIR"

SRC_DIR=""
if [[ "$BUILD_FROM_SOURCE" -eq 0 ]]; then
  for candidate in "$REPO_ROOT/target/dist" "$REPO_ROOT/target/release"; do
    if [[ -x "$candidate/cuts" && -x "$candidate/cuts-mcp" ]]; then
      SRC_DIR="$candidate"
      break
    fi
  done
fi

if [[ -z "$SRC_DIR" ]]; then
  if ! command -v cargo >/dev/null 2>&1; then
    printf '%s\n' \
      "Rust/Cargo not found. Install Rust 1.98+ via https://rustup.rs and a C linker (build-essential on Debian/Ubuntu, gcc on Fedora, or \`xcode-select --install\` on macOS), then retry." >&2
    exit 1
  fi
  printf '[cuts-install] Building cuts & cuts-mcp from source (release profile)...\n'
  (cd "$REPO_ROOT" && cargo build --locked --release --bin cuts --bin cuts-mcp)
  SRC_DIR="$REPO_ROOT/target/release"
else
  printf '[cuts-install] Using binaries from: %s\n' "$SRC_DIR"
fi

cp -f "$SRC_DIR/cuts" "$INSTALL_DIR/cuts"
cp -f "$SRC_DIR/cuts-mcp" "$INSTALL_DIR/cuts-mcp"
chmod 0755 "$INSTALL_DIR/cuts" "$INSTALL_DIR/cuts-mcp"

if [[ "$(uname -s)" == "Darwin" ]] && command -v xattr >/dev/null 2>&1; then
  xattr -d com.apple.quarantine "$INSTALL_DIR/cuts" "$INSTALL_DIR/cuts-mcp" 2>/dev/null || true
fi

printf '[cuts-install] Installed: %s/cuts\n' "$INSTALL_DIR"
printf '[cuts-install] Installed: %s/cuts-mcp\n' "$INSTALL_DIR"

case ":$PATH:" in
  *":$INSTALL_DIR:"*)
    printf '[cuts-install] Already on PATH: %s\n' "$INSTALL_DIR"
    ;;
  *)
    printf '\n[cuts-install] %s is not in your current PATH. Add it to ~/.bashrc or ~/.zshrc:\n' "$INSTALL_DIR"
    printf '  export PATH="%s:$PATH"\n\n' "$INSTALL_DIR"
    ;;
esac

if [[ "$SKIP_MCP_SETUP" -eq 0 ]]; then
  MCP_HOME="$HOME/cuts"
  mkdir -p "$MCP_HOME"
  SETUP_ARGS=(setup --project-dir "$MCP_HOME" --tools "$MCP_TOOLS")
  if [[ "$FORCE_MCP" -eq 1 ]]; then
    SETUP_ARGS+=(--force)
  fi
  printf '[cuts-install] Running cuts-mcp setup...\n'
  if ! "$INSTALL_DIR/cuts-mcp" "${SETUP_ARGS[@]}"; then
    printf '[cuts-install] Warning: cuts-mcp setup reported an issue (re-run with --force-mcp to overwrite existing client entries).\n' >&2
  fi
fi

"$INSTALL_DIR/cuts" --version
"$INSTALL_DIR/cuts-mcp" --version
printf '[cuts-install] Done.\n'
