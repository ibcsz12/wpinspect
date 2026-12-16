#!/usr/bin/env bash
# Builds the distributable archive: dist/wpinspect-<version>.tar.gz and .zip.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/pyproject.toml" | head -1)"
NAME="wpinspect-$VERSION"
BUILD="$ROOT/.build/$NAME"
DIST="$ROOT/dist"

rm -rf "$BUILD"
mkdir -p "$BUILD" "$DIST"

cp "$ROOT/pyproject.toml" "$ROOT/README.md" "$ROOT/LICENSE" "$ROOT/install.sh" "$ROOT/uninstall.sh" "$ROOT/install.ps1" "$ROOT/package.sh" "$BUILD/"
cp -r "$ROOT/src" "$ROOT/tests" "$ROOT/scripts" "$BUILD/"
find "$BUILD" -type d \( -name "__pycache__" -o -name ".pytest_cache" -o -name ".mypy_cache" -o -name ".ruff_cache" \) -prune -exec rm -rf {} +
find "$BUILD" -type f -name "*.pyc" -delete
chmod +x "$BUILD/install.sh" "$BUILD/uninstall.sh" "$BUILD/package.sh"

# Pre-built wheel so the installer does not need a build backend round-trip.
mkdir -p "$BUILD/wheel"
if ! "$ROOT/.venv/bin/python" -m pip wheel --quiet --no-deps -w "$BUILD/wheel" "$ROOT"; then
    rmdir "$BUILD/wheel" 2>/dev/null || rm -rf "$BUILD/wheel"
fi

cd "$ROOT/.build"
rm -f "$DIST/$NAME.tar.gz" "$DIST/$NAME.zip"
tar czf "$DIST/$NAME.tar.gz" "$NAME"
"$ROOT/.venv/bin/python" - "$NAME" "$DIST/$NAME.zip" <<'PY'
import sys, zipfile
from pathlib import Path
name, out = sys.argv[1], Path(sys.argv[2])
base = Path(name)
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
    for path in sorted(base.rglob("*")):
        if path.is_file():
            zf.write(path, path.as_posix())
PY
rm -rf "$ROOT/.build"

printf 'built:\n'
ls -lh "$DIST/$NAME.tar.gz" "$DIST/$NAME.zip"
