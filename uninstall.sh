#!/usr/bin/env bash
# Removes the wpinspect venv and the launcher symlink created by install.sh.
set -euo pipefail

INSTALL_DIR="${WPINSPECT_HOME:-$HOME/.local/share/wpinspect}"
BIN_DIR="${WPINSPECT_BIN_DIR:-$HOME/.local/bin}"

if [ -L "$BIN_DIR/wpinspect" ]; then
    rm -f "$BIN_DIR/wpinspect"
    printf 'removed %s/wpinspect\n' "$BIN_DIR"
fi
if [ -d "$INSTALL_DIR/venv" ]; then
    rm -rf "$INSTALL_DIR/venv"
    printf 'removed %s\n' "$INSTALL_DIR/venv"
fi
printf 'wpinspect uninstalled. Cache stays in ~/.local/share/wpaudit/cache.db\n'
