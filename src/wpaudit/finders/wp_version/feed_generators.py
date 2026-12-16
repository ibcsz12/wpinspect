"""WordPress core version from feed generators (RSS 2.0, Atom, RDF)."""

from __future__ import annotations

import re

from ...context import ScanContext
from ...models.common import Evidence
from ...versioning import Version

FEED_PATHS = ["feed/", "comments/feed/", "feed/atom/", "feed/rdf/", "feed/rss2/"]

_WP_GENERATOR_RE = re.compile(
    r"<generator[^>]*>\s*https?://wordpress\.org/\?v=([0-9][0-9A-Za-z.\-]*)\s*</generator>",
    re.IGNORECASE,
)
_ATOM_GENERATOR_RE = re.compile(
    r"<generator[^>]*uri=[\"']https?://wordpress\.org/?[\"'][^>]*version=[\"']([^\"']+)[\"']",
    re.IGNORECASE,
)
_ATOM_GENERATOR_RE2 = re.compile(
    r"<generator[^>]*version=[\"']([^\"']+)[\"'][^>]*uri=[\"']https?://wordpress\.org/?[\"']",
    re.IGNORECASE,
)


def _extract_generator_version(text: str) -> str | None:
    for pattern in (_WP_GENERATOR_RE, _ATOM_GENERATOR_RE, _ATOM_GENERATOR_RE2):
        m = pattern.search(text)
        if m:
            return m.group(1).strip()
    return None


async def find(ctx: ScanContext, stage: str = "wp_version") -> tuple[Version, str, Evidence] | None:
    for path in FEED_PATHS:
        resp = await ctx.get(path, stage=stage)
        if resp is None or resp.status != 200:
            continue
        raw = _extract_generator_version(resp.text[:65536])
        if not raw:
            continue
        version = Version.parse(raw)
        if version.unknown:
            continue
        kind = "atom" if "atom" in path else ("rdf" if "rdf" in path else "rss")
        return (
            version,
            f"{kind}_generator",
            Evidence(
                url=resp.url,
                method="feed_generator",
                pattern=f"wordpress.org/?v={raw}",
                snippet=f"generator {raw}",
            ),
        )
    return None
