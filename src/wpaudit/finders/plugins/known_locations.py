"""Active plugin probing by slug (wordlist): readme.txt or directory listing."""

from __future__ import annotations

import asyncio

from ...context import ScanContext
from ...models.common import Evidence


def _looks_like_plugin_readme(text: str) -> bool:
    head = text[:8192]
    return "Plugin Name:" in head or "=== " in head or "Stable tag:" in head


async def _probe_one(ctx: ScanContext, slug: str, stage: str) -> Evidence | None:
    resp = await ctx.get(f"wp-content/plugins/{slug}/readme.txt", stage=stage)
    if resp is not None and resp.status == 200 and _looks_like_plugin_readme(resp.text):
        return Evidence(url=resp.url, method="known_location", pattern="readme.txt", snippet="plugin readme.txt")
    dir_resp = await ctx.get(f"wp-content/plugins/{slug}/", stage=stage)
    if (
        dir_resp is not None
        and dir_resp.status == 200
        and "Index of" in dir_resp.text[:16384]
    ):
        return Evidence(url=dir_resp.url, method="known_location", pattern="directory listing", snippet="Index of")
    return None


_PROBE_BATCH = 500


async def probe_slugs(ctx: ScanContext, slugs: list[str], stage: str = "plugins") -> dict[str, Evidence]:
    results: dict[str, Evidence] = {}
    if not slugs:
        return results
    # The bundled wordlist is large; create tasks in bounded batches so aggressive
    # scans do not park tens of thousands of pending tasks in memory at once.
    for start in range(0, len(slugs), _PROBE_BATCH):
        batch = slugs[start : start + _PROBE_BATCH]
        tasks = [asyncio.create_task(_probe_one(ctx, slug, stage)) for slug in batch]
        try:
            for slug, task in zip(batch, tasks):
                try:
                    ev = await task
                except Exception as exc:  # noqa: BLE001 - a single probe must not abort the stage
                    ctx.logger.debug("plugin probe %s failed: %s", slug, exc)
                    ev = None
                if ev is not None:
                    results[slug] = ev
                ctx.progress.stage_advance(stage, detail=slug)
        finally:
            # Cancellation (Ctrl+C) must drain the in-flight probes before the loop closes.
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
    return results


def load_wordlist(ctx: ScanContext, kind: str) -> list[str]:
    from ...templates.loader import builtin_data_dir

    custom = ctx.config.wordlist_plugins if kind == "plugin" else ctx.config.wordlist_themes
    if custom:
        from pathlib import Path

        paths = [Path(custom)]
    else:
        # Aggressive mode defaults to the bounded popular list; full lists are huge
        # (139k plugins / 33k themes) and are only used through an explicit custom path.
        name = (
            "wordlists/plugins-popular.txt" if kind == "plugin" else "wordlists/themes-popular.txt"
        )
        paths = [builtin_data_dir() / name]
    slugs: list[str] = []
    seen: set[str] = set()
    for p in paths:
        try:
            for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if line and not line.startswith("#") and line not in seen:
                    seen.add(line)
                    slugs.append(line)
        except OSError:
            ctx.logger.warning("wordlist not readable: %s", p)
    limit = ctx.config.wordlist_limit
    if limit > 0:
        slugs = slugs[:limit]
    return slugs
