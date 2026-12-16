"""WordPress core version from HTML comments."""

from __future__ import annotations

import re

from ...context import ScanContext
from ...models.common import Evidence
from ...versioning import Version

_COMMENT_RE = re.compile(r"<!--\s*WordPress\s+([0-9]+(?:\.[0-9]+)*)", re.IGNORECASE)


async def find(ctx: ScanContext) -> tuple[Version, str, Evidence] | None:
    if ctx.homepage is None or ctx.homepage.status != 200:
        return None
    m = _COMMENT_RE.search(ctx.homepage.text[:200_000])
    if not m:
        return None
    version = Version.parse(m.group(1))
    if version.unknown:
        return None
    return (
        version,
        "html_comment",
        Evidence(url=ctx.homepage.url, method="comment", pattern=m.group(0), snippet=m.group(0)),
    )
