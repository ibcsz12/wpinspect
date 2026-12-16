"""WAF confirmation stage: folds observed signals into a final WAF verdict."""

from __future__ import annotations

from ..context import ScanContext
from ..http.waf import detect_waf, summarize_waf
from ..logging_setup import get_logger
from ..models.common import WafInfo

_log = get_logger("stage.waf")


async def run(ctx: ScanContext) -> WafInfo | None:
    stage = "waf"
    progress = ctx.progress
    progress.stage_start(stage, total=1, detail="WAF signals")
    signals = list(ctx.waf_signals)
    # Reuse the homepage already fetched by core; only fetch if it is missing.
    resp = ctx.homepage
    if resp is None:
        resp = await ctx.get("", stage=stage, follow_redirects=True)
    if resp is not None:
        signals.extend(detect_waf(resp.status, resp.headers, resp.body))
    progress.stage_advance(stage, detail="WAF verdict")
    info = summarize_waf(signals, blocked_urls=ctx.http.blocked_urls)
    if info is not None:
        blocked = getattr(ctx.http, "blocked_urls", [])
        if blocked:
            info.blocked_urls = list(dict.fromkeys(blocked))
    _log.debug("WAF verdict: %s", info)
    progress.stage_done(stage, detail=info.name if info and info.name else "not detected")
    return info
