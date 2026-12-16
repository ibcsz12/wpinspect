"""Exact-MD5 fingerprinting of core static files against the bundled hash bank."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

from ...context import ScanContext
from ...models.common import Evidence
from ...utils import md5_hex
from ...versioning import Version

_DATA_FILE = Path(__file__).resolve().parent.parent.parent / "data" / "fingerprints.json"


@lru_cache(maxsize=1)
def load_fingerprint_bank(path: str | None = None) -> dict[str, dict[str, list[str]]]:
    target = Path(path) if path else _DATA_FILE
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return data


def lookup_fingerprint(rel_path: str, digest: str, ctx: ScanContext | None = None) -> Version | None:
    bank = load_fingerprint_bank()
    versions = bank.get(rel_path, {}).get(digest)
    if not versions:
        return None
    parsed = [Version.parse(v) for v in versions]
    parsed = [v for v in parsed if not v.unknown]
    if not parsed:
        return None
    return max(parsed)


async def find(ctx: ScanContext, stage: str = "wp_version", max_files: int = 3) -> tuple[Version, str, Evidence] | None:
    bank = load_fingerprint_bank()
    if not bank:
        return None
    checked = 0
    for rel_path, mapping in bank.items():
        if not mapping:
            continue
        if checked >= max_files:
            break
        checked += 1
        resp = await ctx.get(rel_path, stage=stage, max_body_bytes=5_000_000)
        if resp is None or resp.status != 200 or resp.truncated:
            continue
        digest = md5_hex(resp.body)
        if digest in mapping:
            versions = mapping[digest]
            parsed = [Version.parse(v) for v in versions if not Version.parse(v).unknown]
            if not parsed:
                continue
            best = max(parsed)
            return (
                best,
                f"fingerprint:{rel_path}",
                Evidence(
                    url=resp.url,
                    method="fingerprint",
                    pattern=digest,
                    snippet=f"md5 {digest} matches WordPress {', '.join(versions[:3])}",
                ),
            )
    return None
