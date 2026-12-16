"""Passive theme discovery from /wp-content/themes/<slug>/ references."""

from __future__ import annotations

import re

from ...context import ScanContext
from ...models.common import Evidence
from ...utils import join_url

THEME_REF_RE = re.compile(r"/wp-content/themes/([a-zA-Z0-9][a-zA-Z0-9_.-]*)/", re.IGNORECASE)


def extract_slugs(text: str, base_url: str) -> dict[str, list[Evidence]]:
    out: dict[str, list[Evidence]] = {}
    for m in THEME_REF_RE.finditer(text):
        slug = m.group(1).lower()
        if slug.endswith((".php", ".js", ".css")):
            continue
        url = join_url(base_url, f"wp-content/themes/{slug}/")
        out.setdefault(slug, []).append(
            Evidence(url=url, method="html", pattern="wp-content/themes/<slug>/", snippet=m.group(0))
        )
    return out


async def find(ctx: ScanContext, stage: str = "themes") -> dict[str, list[Evidence]]:
    found: dict[str, list[Evidence]] = {}
    for resp in (ctx.homepage, ctx.not_found):
        if resp is None or not resp.text:
            continue
        for slug, evs in extract_slugs(resp.text, ctx.base_url).items():
            found.setdefault(slug, [])
            for ev in evs:
                ev.url = resp.url
                if not any(e.url == ev.url and e.method == ev.method for e in found[slug]):
                    found[slug].append(ev)
    return found
