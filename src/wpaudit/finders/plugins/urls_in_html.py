"""Passive plugin discovery from /wp-content/plugins/<slug>/ references."""

from __future__ import annotations

import re

from ...context import ScanContext
from ...models.common import Evidence
from ...utils import join_url

PLUGIN_REF_RE = re.compile(r"/wp-content/plugins/([a-zA-Z0-9][a-zA-Z0-9_.-]*)/", re.IGNORECASE)


def extract_slugs(text: str, base_url: str) -> dict[str, list[Evidence]]:
    out: dict[str, list[Evidence]] = {}
    for m in PLUGIN_REF_RE.finditer(text):
        slug = m.group(1).lower()
        if slug.endswith((".php", ".js", ".css")):
            continue
        url = join_url(base_url, f"wp-content/plugins/{slug}/")
        out.setdefault(slug, []).append(
            Evidence(url=url, method="html", pattern="wp-content/plugins/<slug>/", snippet=m.group(0))
        )
    return out


async def find(ctx: ScanContext, stage: str = "plugins") -> dict[str, list[Evidence]]:
    found: dict[str, list[Evidence]] = {}
    sources = [ctx.homepage, ctx.not_found]
    for resp in sources:
        if resp is None or not resp.text:
            continue
        for slug, evs in extract_slugs(resp.text, ctx.base_url).items():
            found.setdefault(slug, [])
            for ev in evs:
                ev.url = resp.url
                if not any(e.url == ev.url and e.method == ev.method for e in found[slug]):
                    found[slug].append(ev)
    if ctx.homepage is not None and ctx.homepage.status == 200:
        for evs in found.values():
            pass
    return found
