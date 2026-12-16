"""Passive user discovery from RSS/Atom author tags and post author data."""

from __future__ import annotations

import re

from ...context import ScanContext
from ...models.user import User

_DC_CREATOR_RE = re.compile(r"<dc:creator[^>]*>\s*(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?\s*</dc:creator>", re.IGNORECASE | re.DOTALL)
_ATOM_AUTHOR_RE = re.compile(r"<author>\s*<name[^>]*>(.*?)</name>", re.IGNORECASE | re.DOTALL)


async def find(ctx: ScanContext, stage: str = "users") -> list[User]:
    out: dict[str, User] = {}
    for path in ("feed/", "comments/feed/"):
        resp = await ctx.get(path, stage=stage, max_body_bytes=262144)
        if resp is None or resp.status != 200:
            continue
        text = resp.text
        for m in _DC_CREATOR_RE.finditer(text):
            name = m.group(1).strip()
            if name:
                out.setdefault(name.lower(), User(slug=name, display_name=name, source=path))
        for m in _ATOM_AUTHOR_RE.finditer(text):
            name = m.group(1).strip()
            if name:
                out.setdefault(name.lower(), User(slug=name, display_name=name, source=path))
    return list(out.values())
