"""WordPress core version from the REST API index, when exposed."""

from __future__ import annotations

import json
import re

from ...context import HttpResponse, ScanContext
from ...models.common import Evidence
from ...versioning import Version

_VERSION_KEYS = ("wp_version", "version", "generator")
_VER_RE = re.compile(r"WordPress[/\s]+([0-9]+(?:\.[0-9]+)*)", re.IGNORECASE)


async def find(ctx: ScanContext, stage: str = "wp_version") -> tuple[Version, str, Evidence] | None:
    resp: HttpResponse | None = await ctx.get("wp-json/", stage=stage)
    if resp is None or resp.status != 200:
        return None
    try:
        data = json.loads(resp.text)
    except (ValueError, TypeError):
        return None
    if not isinstance(data, dict):
        return None
    for key in _VERSION_KEYS:
        value = data.get(key)
        if isinstance(value, str):
            m = _VER_RE.search(value) or re.search(r"([0-9]+\.[0-9]+(?:\.[0-9]+)*)", value)
            if m:
                version = Version.parse(m.group(1) if m.groups() else value)
                if not version.unknown:
                    return (
                        version,
                        f"rest_api:{key}",
                        Evidence(url=resp.url, method="rest_api", pattern=f"{key}={value}"),
                    )
    return None


def is_wordpress_rest_index(resp: HttpResponse | None) -> bool:
    if resp is None or resp.status != 200:
        return False
    if "wp/v2" in resp.text[:65536]:
        return True
    return "api.w.org" in resp.header("link")
