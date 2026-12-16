"""Plugin enumeration stage: passive, mixed and aggressive detection with versions."""

from __future__ import annotations

import asyncio

from ..context import ScanContext
from ..finders.plugin_version.asset_ver import extract_asset_version
from ..finders.plugin_version.readme import detect as detect_readme
from ..finders.plugins import known_locations, urls_in_html
from ..logging_setup import get_logger
from ..models.common import ComponentKind, DetectionMode, Evidence
from ..models.component import Component

_log = get_logger("stage.plugins")


async def run(ctx: ScanContext) -> list[Component]:
    stage = "plugins"
    mode = ctx.config.detection_mode
    progress = ctx.progress
    progress.stage_start(stage, detail="passive HTML references")
    found: dict[str, Component] = {}

    def ensure(slug: str) -> Component:
        if slug not in found:
            found[slug] = Component(
                kind=ComponentKind.plugin,
                slug=slug,
                detection=mode,
                locations=[ctx.url(f"wp-content/plugins/{slug}/")],
            )
        return found[slug]

    # 1. Passive: references in HTML.
    html_refs: dict[str, list[Evidence]] = {}
    if mode.rank >= DetectionMode.passive.rank:
        html_refs = await urls_in_html.find(ctx, stage=stage)
        page_texts: list[tuple[str, str]] = []
        for resp in (ctx.homepage, ctx.not_found):
            if resp is not None and resp.text:
                page_texts.append((resp.url, resp.text))
        for slug, evs in html_refs.items():
            comp = ensure(slug)
            for ev in evs:
                comp.add_evidence(ev)
            comp.confidence = max(comp.confidence, 0.6)
            for page_url, text in page_texts:
                asset = extract_asset_version(text, "plugin", slug, page_url)
                if asset is not None and comp.version is None:
                    comp.version, comp.version_source, ev = asset
                    comp.add_evidence(ev)
                    comp.confidence = max(comp.confidence, 0.55)

    progress.stage_advance(stage, detail=f"{len(found)} from HTML")

    # 2. Mixed + aggressive: probe wordlist slugs for readme.txt / directory listing.
    if mode.rank >= DetectionMode.mixed.rank:
        slugs = known_locations.load_wordlist(ctx, "plugin")
        if mode == DetectionMode.mixed:
            # Mixed only probes slugs already hinted by HTML (no blind wordlist).
            slugs = [s for s in slugs if s in html_refs]
        progress.stage_set_total(stage, 1 + len(slugs))
        probed = await known_locations.probe_slugs(ctx, slugs, stage=stage)
        for slug, ev in probed.items():
            comp = ensure(slug)
            if not comp.evidence:
                comp.add_evidence(ev)
                comp.confidence = max(comp.confidence, 0.7)

    # 3. Version extraction for every discovered plugin (concurrently; HTTP semaphore bounds load).
    progress.stage_set_total(stage, (progress.stages[stage].current or 1) + len(found))

    async def _readme(slug: str):
        try:
            return slug, await detect_readme(ctx, slug, stage=stage)
        except Exception as exc:  # noqa: BLE001
            ctx.logger.debug("plugin %s readme detection failed: %s", slug, exc)
            return slug, None
        finally:
            progress.stage_advance(stage, detail=slug)

    metas = dict(await asyncio.gather(*(_readme(slug) for slug in found)))
    for slug, comp in found.items():
        meta = metas.get(slug)
        if meta is not None and meta.present:
            if meta.evidence is not None:
                comp.add_evidence(meta.evidence)
            comp.confidence = max(comp.confidence, 0.75)
            if meta.display_name:
                comp.display_name = meta.display_name
            if meta.version is not None and comp.version is None:
                comp.version = meta.version
                comp.version_source = meta.source
            elif meta.version is not None and comp.version is not None:
                # readme Stable tag is authoritative over ?ver=.
                comp.version = meta.version
                comp.version_source = meta.source

    progress.stage_done(stage, detail=f"{len(found)} plugins")
    return sorted(found.values(), key=lambda c: c.slug)
