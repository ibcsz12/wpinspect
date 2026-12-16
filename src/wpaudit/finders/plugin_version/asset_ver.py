"""Plugin/theme version from ?ver= query strings on asset URLs found in HTML."""

from __future__ import annotations

import re
from collections import Counter

from ...models.common import Evidence
from ...versioning import Version


def extract_asset_version(
    text: str,
    kind: str,
    slug: str,
    page_url: str,
) -> tuple[Version, str, Evidence] | None:
    """kind is 'plugin' or 'theme'; looks at wp-content/<kind>s/<slug>/...?ver=X."""
    folder = "plugins" if kind == "plugin" else "themes"
    pattern = re.compile(
        rf"wp-content/{folder}/{re.escape(slug)}/[^\"'\s<>?]+?\?ver=([^\"'&\s<>]+)",
        re.IGNORECASE,
    )
    counts: Counter[str] = Counter(m.group(1) for m in pattern.finditer(text))
    for raw, _count in counts.most_common(5):
        version = Version.parse(raw)
        if version.unknown:
            continue
        return (
            version,
            "asset:?ver=",
            Evidence(
                url=page_url,
                method="asset",
                pattern=f"wp-content/{folder}/{slug}/...?ver={raw}",
                snippet=f"?ver={raw}",
            ),
        )
    return None
