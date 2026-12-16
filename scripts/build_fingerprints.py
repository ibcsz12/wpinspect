#!/usr/bin/env python3
"""Build src/wpaudit/data/fingerprints.json from core.svn.wordpress.org static files.

Usage:
    python scripts/build_fingerprints.py [--versions 6.4.2 6.4.3 ...] [--out PATH]

For every WordPress tag and every watched file, the MD5 of the raw bytes is stored:
    {"wp-includes/js/jquery/jquery.min.js": {"<md5>": ["6.4.2", ...]}, ...}

The lookup in finders/wp_version/fingerprints.py is exact-hash, so a file that is
minified or concatenated by a caching plugin simply will not match (no false positives).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

WATCHED_FILES = [
    "wp-includes/js/jquery/jquery.min.js",
    "wp-admin/js/common.min.js",
    "wp-admin/css/common.min.css",
    "wp-includes/js/wp-embed.min.js",
    "wp-includes/css/dashicons.min.css",
]

DEFAULT_VERSIONS = [
    "6.4.2", "6.4.3", "6.4.4", "6.5.0", "6.5.2", "6.5.3",
    "6.6.0", "6.6.1", "6.6.2", "6.7.0", "6.7.1", "6.7.2",
]

BASE_TAG = "https://core.svn.wordpress.org/tags/{version}/{path}"


def fetch(url: str, timeout: float = 20.0) -> bytes | None:
    req = urllib.request.Request(url, headers={"User-Agent": "wpaudit-fingerprints/0.1"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status != 200:
                return None
            return resp.read()
    except Exception as exc:  # noqa: BLE001
        print(f"  skip {url}: {exc}", file=sys.stderr)
        return None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--versions", nargs="*", default=DEFAULT_VERSIONS)
    parser.add_argument("--out", default=str(Path(__file__).resolve().parent.parent / "src/wpaudit/data/fingerprints.json"))
    args = parser.parse_args()

    result: dict[str, dict[str, list[str]]] = {path: {} for path in WATCHED_FILES}
    for version in args.versions:
        for path in WATCHED_FILES:
            data = fetch(BASE_TAG.format(version=version, path=path))
            if not data:
                continue
            digest = hashlib.md5(data).hexdigest()
            result[path].setdefault(digest, [])
            if version not in result[path][digest]:
                result[path][digest].append(version)
            print(f"ok {version} {path} {digest}")

    for path, mapping in result.items():
        for digest, versions in mapping.items():
            versions.sort(key=lambda v: tuple(int(x) for x in v.split(".")), reverse=True)

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    total = sum(len(v) for v in result.values())
    print(f"wrote {out} ({total} hashes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
