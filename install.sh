#!/usr/bin/env bash
# wpinspect installer: creates an isolated venv, installs the package, links `wpinspect`.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="${WPINSPECT_HOME:-$HOME/.local/share/wpinspect}"
VENV="$INSTALL_DIR/venv"
BIN_DIR="${WPINSPECT_BIN_DIR:-$HOME/.local/bin}"
PYTHON_BIN="${PYTHON:-python3}"

say() { printf '  %s\n' "$*"; }
fail() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }

command -v "$PYTHON_BIN" >/dev/null 2>&1 || fail "python3 not found. Install Python >= 3.11 first."
"$PYTHON_BIN" - <<'PY' || fail "Python >= 3.11 is required (python3 --version)"
import sys
raise SystemExit(0 if sys.version_info >= (3, 11) else 1)
PY

printf 'Installing wpinspect into %s\n' "$INSTALL_DIR"
mkdir -p "$INSTALL_DIR" "$BIN_DIR"

if [ ! -x "$VENV/bin/python" ]; then
    say "creating virtualenv"
    "$PYTHON_BIN" -m venv "$VENV" || fail "could not create virtualenv (install python3-venv)"
fi

WHEEL="$(ls "$SCRIPT_DIR"/wheel/*.whl 2>/dev/null | head -1 || true)"
TARGET="$SCRIPT_DIR"
[ -n "$WHEEL" ] && TARGET="$WHEEL"
say "installing package (dependencies come from PyPI)"
if ! "$VENV/bin/python" -m pip install --quiet --timeout 30 --retries 3 "$TARGET"; then
    fail "pip install failed. Check internet access to PyPI and re-run."
fi

ln -sf "$VENV/bin/wpinspect" "$BIN_DIR/wpinspect"
say "linked $BIN_DIR/wpinspect"

printf '\nInstalled: '
"$BIN_DIR/wpinspect" --version

case ":$PATH:" in
    *":$BIN_DIR:"*) ;;
    *)
        printf '\nNote: %s is not in your PATH yet. Add it to your shell profile:\n' "$BIN_DIR"
        printf '  export PATH="%s:$PATH"\n' "$BIN_DIR"
        ;;
esac
printf '\nRun: wpinspect https://example.com --no-banner\n'
