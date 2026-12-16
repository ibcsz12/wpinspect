"""Core stage: baseline requests, WAF signals, WordPress presence confirmation."""

from __future__ import annotations

import asyncio
import hashlib

from ..context import ScanContext
from ..finders.wp_version.rest_api import is_wordpress_rest_index
from ..http.waf import detect_waf
from ..logging_setup import get_logger
from ..models.common import Severity
from ..models.finding import Finding

_log = get_logger("stage.core")


async def run(ctx: ScanContext) -> None:
    stage = "core"
    progress = ctx.progress
    progress.stage_start(stage, total=5, detail="baseline requests")

    token = hashlib.sha256(ctx.base_url.encode()).hexdigest()[:16]
    not_found_path = f"wpaudit-nonexistent-{token}/"

    async def fetch(path: str, *, follow_redirects: bool = False):
        if follow_redirects:
            resp = await ctx.get(path, stage=stage, follow_redirects=True)
        else:
            resp = await ctx.get(path, stage=stage)
        progress.stage_advance(stage, detail=path or "/")
        return resp

    home, robots, rest, login, nf = await asyncio.gather(
        fetch("", follow_redirects=True),
        fetch("robots.txt"),
        fetch("wp-json/"),
        fetch("wp-login.php"),
        fetch(not_found_path),
    )

    if home is not None:
        ctx.homepage = home
        ctx.waf_signals.extend(detect_waf(home.status, home.headers, home.body))
    if robots is not None and robots.status == 200:
        ctx.robots = robots
    if rest is not None and rest.status == 200:
        ctx.rest_index = rest
    if login is not None and login.status == 200:
        ctx.wp_login = login
    if nf is not None:
        ctx.not_found = nf
        ctx.waf_signals.extend(detect_waf(nf.status, nf.headers, nf.body))

    ctx.core_present = _confirm_wordpress(ctx)

    if not ctx.core_present:
        ctx.add_finding(
            Finding(
                id="core-not-wordpress",
                title="WordPress not conclusively detected",
                severity=Severity.info,
                kind="info",
                url=ctx.base_url,
                evidence="No WordPress markers found in homepage, REST index, or login page",
            )
        )
    else:
        ctx.add_finding(
            Finding(
                id="core-wordpress-detected",
                title="WordPress detected",
                severity=Severity.info,
                kind="info",
                url=ctx.base_url,
                evidence="WordPress markers found",
            )
        )
    progress.stage_done(stage, detail="WordPress detected" if ctx.core_present else "no WordPress markers")


def _confirm_wordpress(ctx: ScanContext) -> bool:
    if is_wordpress_rest_index(ctx.rest_index):
        return True
    if ctx.wp_login is not None and ctx.wp_login.status == 200:
        low = ctx.wp_login.text[:32768].lower()
        if "wp-login" in low or "wordpress" in low or "user_login" in low:
            return True
    markers = 0
    for resp in (ctx.homepage, ctx.not_found):
        if resp is None:
            continue
        low = resp.text[:400_000].lower()
        if "/wp-content/" in low or "/wp-includes/" in low:
            markers += 1
        if 'name="generator" content="wordpress' in low or "wp-json" in low:
            markers += 1
    return markers >= 1
