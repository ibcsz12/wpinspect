"""Passive user discovery via /wp-json/wp/v2/users."""

from __future__ import annotations

import json

from ...context import ScanContext
from ...models.user import User


async def find(ctx: ScanContext, stage: str = "users") -> list[User]:
    resp = await ctx.get("wp-json/wp/v2/users?per_page=100&context=view", stage=stage)
    if resp is None or resp.status != 200:
        return []
    try:
        data = json.loads(resp.text)
    except (ValueError, TypeError):
        return []
    if not isinstance(data, list):
        return []
    out: list[User] = []
    for item in data[:500]:
        if not isinstance(item, dict):
            continue
        slug = item.get("slug") or item.get("name")
        if not isinstance(slug, str) or not slug:
            continue
        uid = item.get("id") if isinstance(item.get("id"), int) else None
        name = item.get("name") if isinstance(item.get("name"), str) else None
        out.append(User(id=uid, slug=slug, display_name=name, source="rest_api"))
    return out
