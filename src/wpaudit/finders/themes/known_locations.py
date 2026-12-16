"""Active theme probing by slug: style.css presence."""

from __future__ import annotations

import asyncio

from ...context import ScanContext
from ...models.common import Evidence


async def _probe_one(ctx: ScanContext, slug: str, stage: str) -> Evidence | None:
    resp = await ctx.get(f"wp-content/themes/{slug}/style.css", stage=stage, max_body_bytes=131072)
    if resp is not None and resp.status == 200 and "Theme Name:" in resp.text[:16384]:
        return Evidence(url=resp.url, method="known_location", pattern="style.css", snippet="Theme Name header")
    dir_resp = await ctx.get(f"wp-content/themes/{slug}/", stage=stage)
    if dir_resp is not None and dir_resp.status == 200 and "Index of" in dir_resp.text[:16384]:
        return Evidence(url=dir_resp.url, method="known_location", pattern="directory listing", snippet="Index of")
    return None


_PROBE_BATCH = 500


async def probe_slugs(ctx: ScanContext, slugs: list[str], stage: str = "themes") -> dict[str, Evidence]:
    results: dict[str, Evidence] = {}
    if not slugs:
        return results
    for start in range(0, len(slugs), _PROBE_BATCH):
        batch = slugs[start : start + _PROBE_BATCH]
        tasks = [asyncio.create_task(_probe_one(ctx, slug, stage)) for slug in batch]
        try:
            for slug, task in zip(batch, tasks):
                try:
                    ev = await task
                except Exception as exc:  # noqa: BLE001
                    ctx.logger.debug("theme probe %s failed: %s", slug, exc)
                    ev = None
                if ev is not None:
                    results[slug] = ev
                ctx.progress.stage_advance(stage, detail=slug)
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
    return results


def load_wordlist(ctx: ScanContext, kind: str = "theme") -> list[str]:
    """Theme slugs come from the shared wordlist loader (same file format)."""
    from ..plugins.known_locations import load_wordlist as _load

    return _load(ctx, kind)
