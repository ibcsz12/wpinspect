"""Theme name and version from wp-content/themes/<slug>/style.css headers."""

from __future__ import annotations

import re
from dataclasses import dataclass

from ...context import ScanContext
from ...models.common import Evidence
from ...versioning import Version

_THEME_NAME_RE = re.compile(r"Theme Name:\s*(.+)", re.IGNORECASE)
_THEME_VERSION_RE = re.compile(r"Version:\s*([^\s*]+)", re.IGNORECASE)


@dataclass
class ThemeMetadata:
    slug: str
    display_name: str | None = None
    version: Version | None = None
    raw_version: str | None = None
    source: str | None = None
    evidence: Evidence | None = None
    present: bool = False


async def detect(ctx: ScanContext, slug: str, stage: str = "themes") -> ThemeMetadata:
    meta = ThemeMetadata(slug=slug)
    resp = await ctx.get(f"wp-content/themes/{slug}/style.css", stage=stage, max_body_bytes=131072)
    if resp is None or resp.status != 200:
        return meta
    text = resp.text[:16384]
    if "Theme Name:" not in text:
        return meta
    meta.present = True
    name_m = _THEME_NAME_RE.search(text)
    if name_m:
        meta.display_name = name_m.group(1).strip()
    ver_m = _THEME_VERSION_RE.search(text)
    if ver_m:
        raw = ver_m.group(1).strip()
        meta.raw_version = raw
        version = Version.parse(raw)
        if not version.unknown:
            meta.version = version
            meta.source = "style.css:Version"
            meta.evidence = Evidence(
                url=resp.url,
                method="style_css",
                pattern=raw,
                snippet=f"Version: {raw}",
            )
    return meta
