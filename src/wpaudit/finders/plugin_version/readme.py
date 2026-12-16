"""Plugin name and version from wp-content/plugins/<slug>/readme.txt."""

from __future__ import annotations

import re
from dataclasses import dataclass

from ...context import ScanContext
from ...models.common import Evidence
from ...versioning import Version

_NAME_RE = re.compile(r"===\s*(.+?)\s*===")
_STABLE_RE = re.compile(r"(?im)^\s*Stable tag:\s*([^\s<]+)")


@dataclass
class PluginMetadata:
    slug: str
    display_name: str | None = None
    version: Version | None = None
    raw_version: str | None = None
    source: str | None = None
    evidence: Evidence | None = None
    present: bool = False


def parse_readme(text: str) -> tuple[str | None, str | None]:
    head = text[:32768]
    name_m = _NAME_RE.search(head)
    name = name_m.group(1).strip() if name_m else None
    stable_m = _STABLE_RE.search(head)
    raw = stable_m.group(1).strip() if stable_m else None
    return name, raw


async def detect(ctx: ScanContext, slug: str, stage: str = "plugins") -> PluginMetadata:
    meta = PluginMetadata(slug=slug)
    resp = await ctx.get(f"wp-content/plugins/{slug}/readme.txt", stage=stage)
    if resp is None or resp.status != 200:
        return meta
    text = resp.text[:32768]
    if not ("Plugin Name:" in text or "Stable tag:" in text or "=== " in text):
        return meta
    meta.present = True
    name, raw = parse_readme(text)
    meta.display_name = name
    meta.raw_version = raw
    if raw and raw.lower() != "trunk":
        version = Version.parse(raw)
        if not version.unknown:
            meta.version = version
            meta.source = "readme:Stable tag"
            meta.evidence = Evidence(
                url=resp.url,
                method="readme",
                pattern=raw,
                snippet=f"Stable tag: {raw}",
            )
    return meta
