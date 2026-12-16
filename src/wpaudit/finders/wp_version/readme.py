"""WordPress core version from readme.html."""

from __future__ import annotations

import re

from ...context import ScanContext
from ...models.common import Evidence
from ...utils import md5_hex
from ...versioning import Version
from .fingerprints import lookup_fingerprint

_README_VERSION_RE = re.compile(r"Version\s+([0-9]+(?:\.[0-9]+)+)", re.IGNORECASE)


async def find(ctx: ScanContext, stage: str = "wp_version") -> tuple[Version, str, Evidence] | None:
    resp = await ctx.get("readme.html", stage=stage)
    if resp is None or resp.status != 200:
        return None
    text = resp.text[:65536]
    if "wordpress" not in text.lower():
        return None

    m = _README_VERSION_RE.search(text)
    if m:
        version = Version.parse(m.group(1))
        if not version.unknown:
            return (
                version,
                "readme:version",
                Evidence(url=resp.url, method="regex", pattern=m.group(0), snippet=m.group(0)),
            )

    fp_version = lookup_fingerprint("readme.html", md5_hex(resp.body), ctx)
    if fp_version is not None:
        return (
            fp_version,
            "readme:fingerprint",
            Evidence(
                url=resp.url,
                method="fingerprint",
                pattern=md5_hex(resp.body),
                snippet="md5 match on readme.html",
            ),
        )
    return None
