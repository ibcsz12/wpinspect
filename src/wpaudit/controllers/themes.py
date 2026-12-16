"""Theme enumeration stage: passive, mixed and aggressive detection with versions."""

from __future__ import annotations

import asyncio

from ..context import ScanContext
from ..finders.plugin_version.asset_ver import extract_asset_version
from ..finders.theme_version.style import detect as detect_style
from ..finders.themes import known_locations, urls_in_html
from ..logging_setup import get_logger
from ..models.common import ComponentKind, DetectionMode, Evidence
from ..models.component import Component

_log = get_logger("stage.themes")


async def run(ctx: ScanContext) -> list[Component]:
    stage = "themes"
    mode = ctx.config.detection_mode
    progress = ctx.progress
    progress.stage_start(stage, detail="passive HTML references")
    found: dict[str, Component] = {}

    def ensure(slug: str) -> Component:
        if slug not in found:
            found[slug] = Component(
                kind=ComponentKind.theme,
                slug=slug,
                detection=mode,
                locations=[ctx.url(f"wp-content/themes/{slug}/")],
            )
        return found[slug]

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
                asset = extract_asset_version(text, "theme", slug, page_url)
                if asset is not None and comp.version is None:
                    comp.version, comp.version_source, ev = asset
                    comp.add_evidence(ev)
                    comp.confidence = max(comp.confidence, 0.55)

    progress.stage_advance(stage, detail=f"{len(found)} from HTML")

    if mode.rank >= DetectionMode.mixed.rank:
        if mode == DetectionMode.mixed:
            # Mixed only probes slugs already hinted by HTML (no blind wordlist).
            slugs = sorted(html_refs)
        else:
            slugs = known_locations.load_wordlist(ctx, "theme")
        progress.stage_set_total(stage, 1 + len(slugs))
        probed = await known_locations.probe_slugs(ctx, slugs, stage=stage)
        for slug, ev in probed.items():
            comp = ensure(slug)
            if not comp.evidence:
                comp.add_evidence(ev)
                comp.confidence = max(comp.confidence, 0.7)

    progress.stage_set_total(stage, (progress.stages[stage].current or 1) + len(found))

    async def _style(slug: str):
        try:
            return slug, await detect_style(ctx, slug, stage=stage)
        except Exception as exc:  # noqa: BLE001
            ctx.logger.debug("theme %s style detection failed: %s", slug, exc)
            return slug, None
        finally:
            progress.stage_advance(stage, detail=slug)

    metas = dict(await asyncio.gather(*(_style(slug) for slug in found)))
    for slug, comp in found.items():
        meta = metas.get(slug)
        if meta is not None and meta.present:
            if meta.evidence is not None:
                comp.add_evidence(meta.evidence)
            comp.confidence = max(comp.confidence, 0.75)
            if meta.display_name:
                comp.display_name = meta.display_name
            if meta.version is not None:
                comp.version = meta.version
                comp.version_source = meta.source

    progress.stage_done(stage, detail=f"{len(found)} themes")
    return sorted(found.values(), key=lambda c: c.slug)
