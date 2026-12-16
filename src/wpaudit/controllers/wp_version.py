"""WordPress core version stage: runs every core version finder and merges candidates."""

from __future__ import annotations

from ..context import ScanContext
from ..finders.wp_version import (
    asset_ver,
    feed_generators,
    fingerprints,
    html_comments,
    meta_generator,
    readme,
    rest_api,
)
from ..logging_setup import get_logger
from ..models.common import ComponentKind, DetectionMode, Evidence
from ..models.component import Component
from ..versioning import Version

_log = get_logger("stage.wp_version")

# Confidence per source. Fingerprints and explicit generator tags are strongest.
_SOURCE_CONFIDENCE: dict[str, float] = {
    "feed_generator": 0.85,
    "atom_generator": 0.85,
    "rdf_generator": 0.85,
    "readme:version": 0.8,
    "readme:fingerprint": 0.9,
    "meta_generator": 0.75,
    "html_comment": 0.7,
    "rest_api:wp_version": 0.8,
    "rest_api:version": 0.7,
    "asset_ver": 0.45,
    "fingerprint": 0.9,
}


def _confidence_for(source: str) -> float:
    if source.startswith("fingerprint:"):
        return 0.9
    if source.startswith("rest_api:"):
        return _SOURCE_CONFIDENCE.get(source, 0.7)
    return _SOURCE_CONFIDENCE.get(source, 0.5)


async def run(ctx: ScanContext) -> Component | None:
    import asyncio

    stage = "wp_version"
    progress = ctx.progress
    finders = (
        (feed_generators, True),
        (readme, True),
        (rest_api, True),
        (fingerprints, True),
        (meta_generator, False),
        (html_comments, False),
        (asset_ver, False),
    )
    progress.stage_start(stage, total=len(finders), detail="version finders")

    async def run_finder(finder, takes_stage: bool):
        try:
            if takes_stage:
                return await finder.find(ctx, stage=stage)
            return await finder.find(ctx)
        except Exception as exc:  # noqa: BLE001 - one broken finder must not kill the stage
            ctx.add_error(stage, exc.__class__.__name__, str(exc))
            _log.debug("wp_version finder %s failed: %s", finder.__name__, exc)
            return None
        finally:
            progress.stage_advance(stage, detail=getattr(finder, "__name__", "finder").split(".")[-1])

    results = await asyncio.gather(*(run_finder(f, takes_stage) for f, takes_stage in finders))
    candidates: list[tuple[Version, str, Evidence]] = [res for res in results if res is not None]

    if not candidates:
        progress.stage_done(stage, detail="not determined")
        return None

    # Majority vote on version string; ties broken by highest source confidence.
    weights: dict[Version, float] = {}
    best_by_version: dict[Version, tuple[float, str, Evidence]] = {}
    for version, source, evidence in candidates:
        conf = _confidence_for(source)
        weights[version] = weights.get(version, 0.0) + conf
        if version not in best_by_version or conf > best_by_version[version][0]:
            best_by_version[version] = (conf, source, evidence)

    winner, total_weight = max(weights.items(), key=lambda kv: (kv[1], kv[0].release))
    conf, source, evidence = best_by_version[winner]
    # Confidence reflects agreement: single source capped at its own weight, multiple sources boost.
    sources_count = sum(1 for v, _s, _e in candidates if v == winner)
    final_conf = min(0.99, conf + 0.05 * (sources_count - 1))

    comp = Component(
        kind=ComponentKind.core,
        slug="wordpress",
        display_name="WordPress",
        version=winner,
        version_source=source,
        confidence=round(final_conf, 2),
        evidence=[evidence],
        detection=DetectionMode.passive,
        locations=[ctx.base_url],
    )
    for v, s, e in candidates:
        if v == winner:
            comp.add_evidence(e)
    progress.stage_done(stage, detail=f"WordPress {winner} ({source}, {final_conf:.2f})")
    return comp
