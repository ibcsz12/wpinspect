"""User enumeration stage: REST, author archives, oEmbed and feeds."""

from __future__ import annotations

import asyncio

from ..context import ScanContext
from ..finders.users import author_archives, feeds, rest_users
from ..logging_setup import get_logger
from ..models.common import DetectionMode
from ..models.user import User

_log = get_logger("stage.users")


def _merge(into: dict[str, User], items: list[User]) -> None:
    for u in items:
        key = u.slug.lower()
        if key not in into:
            into[key] = u
            continue
        existing = into[key]
        if existing.id is None and u.id is not None:
            existing.id = u.id
        if not existing.display_name and u.display_name:
            existing.display_name = u.display_name
        if u.source not in existing.source:
            existing.source = f"{existing.source}; {u.source}".strip("; ")


async def run(ctx: ScanContext) -> list[User]:
    stage = "users"
    mode = ctx.config.detection_mode
    progress = ctx.progress
    merged: dict[str, User] = {}

    finders = [rest_users.find, feeds.find]
    if mode.rank >= DetectionMode.mixed.rank:
        finders.append(author_archives.find_oembed)
    if mode.rank >= DetectionMode.aggressive.rank:
        finders.append(author_archives.find)
    progress.stage_start(stage, total=len(finders), detail="user finders")

    async def run_finder(finder):
        try:
            if finder is author_archives.find:
                items = await finder(ctx, stage=stage, max_ids=ctx.config.max_author_ids)
            elif finder is author_archives.find_oembed:
                items = await finder(ctx, stage=stage)
            else:
                items = await finder(ctx, stage=stage)
            return items
        except Exception as exc:  # noqa: BLE001
            ctx.add_error(stage, exc.__class__.__name__, str(exc))
            _log.debug("user finder %s failed: %s", getattr(finder, "__name__", finder), exc)
            return []
        finally:
            progress.stage_advance(stage, detail=getattr(finder, "__name__", "finder").split(".")[-1])

    results = await asyncio.gather(*(run_finder(f) for f in finders))
    for items in results:
        _merge(merged, items)

    progress.stage_done(stage, detail=f"{len(merged)} users")
    return sorted(merged.values(), key=lambda u: (u.id if u.id is not None else 10**9, u.slug))
