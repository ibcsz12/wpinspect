"""WordPress core version candidate from ?ver= on wp-includes assets."""

from __future__ import annotations

import re
from collections import Counter

from ...context import ScanContext
from ...models.common import Evidence
from ...versioning import Version

_ASSET_VER_RE = re.compile(
    r"wp-includes/(?:js|css)/[^\"'\s<>?]+?\?ver=([0-9]+(?:\.[0-9]+)+)", re.IGNORECASE
)


async def find(ctx: ScanContext) -> tuple[Version, str, Evidence] | None:
    if ctx.homepage is None or ctx.homepage.status != 200:
        return None
    text = ctx.homepage.text[:400_000]
    counts = Counter(m.group(1) for m in _ASSET_VER_RE.finditer(text))
    for raw, _count in counts.most_common(5):
        version = Version.parse(raw)
        if version.unknown or not version.release or version.release[0] < 3:
            continue
        return (
            version,
            "asset_ver",
            Evidence(
                url=ctx.homepage.url,
                method="asset",
                pattern=f"?ver={raw}",
                snippet=f"wp-includes asset ?ver={raw}",
            ),
        )
    return None
