"""Mixed-mode user discovery via /?author=N redirects and author archive titles."""

from __future__ import annotations

import asyncio
import re
from urllib.parse import urlparse

from ...context import ScanContext
from ...models.user import User

_AUTHOR_PATH_RE = re.compile(r"/author/([^/]+)/?")
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def _slug_from_response(url: str, body: str, final_url: str | None = None) -> str | None:
    for candidate in (final_url or "", url):
        m = _AUTHOR_PATH_RE.search(urlparse(candidate).path)
        if m:
            return m.group(1)
    m = _TITLE_RE.search(body or "")
    if not m:
        return None
    tag = m.group(1)
    # WordPress archive title: "Author Name, Author at Site Name" or "... - Site Name"
    if " at " in tag:
        name = tag.split(",", 1)[0].strip()
        return name or None
    return None


async def _probe(ctx: ScanContext, author_id: int, stage: str) -> User | None:
    path = f"?author={author_id}"
    # follow_redirects=False so we can read Location -> /author/<slug>/
    resp = await ctx.get(path, stage=stage, follow_redirects=False)
    if resp is None:
        return None
    if resp.status in (301, 302, 307, 308):
        location = resp.header("location")
        if not location:
            return None
        slug = _slug_from_response(location, "")
        if not slug:
            return None
        return User(id=author_id, slug=slug, source=f"?author={author_id} redirect")
    if resp.status == 200:
        slug = _slug_from_response(resp.url, resp.text)
        if not slug:
            return None
        return User(id=author_id, slug=slug, source=f"?author={author_id} archive")
    return None


async def find(ctx: ScanContext, stage: str = "users", max_ids: int = 10) -> list[User]:
    ids = list(range(1, max_ids + 1))
    tasks = [asyncio.create_task(_probe(ctx, i, stage)) for i in ids]
    found: dict[str, User] = {}
    for task in tasks:
        try:
            user = await task
        except Exception as exc:  # noqa: BLE001
            ctx.logger.debug("author probe failed: %s", exc)
            continue
        if user is not None and user.slug not in found:
            found[user.slug] = user
    return list(found.values())


async def find_oembed(ctx: ScanContext, stage: str = "users", max_ids: int = 5) -> list[User]:
    """oEmbed endpoint leaks author_name / author_url for posts by id."""
    out: dict[str, User] = {}
    for post_id in range(1, max_ids + 1):
        resp = await ctx.get(f"wp-json/oembed/1.0/embed?url={ctx.base_url}/?p={post_id}", stage=stage)
        if resp is None or resp.status != 200:
            continue
        try:
            import json

            data = json.loads(resp.text)
        except (ValueError, TypeError):
            continue
        if not isinstance(data, dict):
            continue
        name = data.get("author_name")
        url = data.get("author_url")
        if isinstance(name, str) and name:
            slug = ""
            if isinstance(url, str):
                m = _AUTHOR_PATH_RE.search(urlparse(url).path)
                if m:
                    slug = m.group(1)
            out.setdefault(slug or name, User(slug=slug or name, display_name=name, source="oembed"))
    return list(out.values())
