"""WordPress core version from a <meta name="generator"> tag on the homepage."""

from __future__ import annotations

import re

from ...context import ScanContext
from ...models.common import Evidence
from ...versioning import Version

_META_TAG_RE = re.compile(r"<meta\b[^>]*>", re.IGNORECASE)
_GENERATOR_CONTENT_RE = re.compile(
    r"content=[\"']\s*WordPress\s+([0-9][0-9A-Za-z.\-]*)\s*[\"']", re.IGNORECASE
)


async def find(ctx: ScanContext) -> tuple[Version, str, Evidence] | None:
    if ctx.homepage is None or ctx.homepage.status != 200:
        return None
    text = ctx.homepage.text[:200_000]
    for tag in _META_TAG_RE.findall(text):
        low = tag.lower()
        if "name=" not in low or "generator" not in low:
            continue
        m = _GENERATOR_CONTENT_RE.search(tag)
        if not m:
            continue
        version = Version.parse(m.group(1))
        if version.unknown:
            continue
        return (
            version,
            "meta_generator",
            Evidence(
                url=ctx.homepage.url,
                method="meta_generator",
                pattern=m.group(0),
                snippet=tag[:200],
            ),
        )
    return None
