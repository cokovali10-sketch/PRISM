#!/usr/bin/env sh
set -eu

REPO="cokovali10-sketch/PRISM"
INSTALL_DIR="${PRISM_INSTALL_DIR:-$HOME/.local/bin}"
mkdir -p "$INSTALL_DIR"

OS="$(uname -s)"
case "$OS" in
  Linux)  CLI_ASSET="prism-linux-x86_64"; DESK_ASSET="prism-desktop-linux-x86_64" ;;
  Darwin) CLI_ASSET="prism-macos-arm64";  DESK_ASSET="prism-desktop-macos-arm64" ;;
  *) echo "Unsupported OS: $OS"; exit 1 ;;
esac

BASE="https://github.com/$REPO/releases/latest/download"
echo "Installing PRISM into $INSTALL_DIR ..."
curl -fsSL "$BASE/$CLI_ASSET" -o "$INSTALL_DIR/prism"
chmod +x "$INSTALL_DIR/prism"
curl -fsSL "$BASE/$DESK_ASSET" -o "$INSTALL_DIR/prism-desktop" || true
chmod +x "$INSTALL_DIR/prism-desktop" 2>/dev/null || true

echo "Done! Ensure $INSTALL_DIR is on your PATH and run: prism version"
