"""ScanController: orchestrates all stages and produces a ScanReport."""

from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone
from typing import Any, Coroutine

from .. import __version__
from ..cache.db import CacheDB
from ..config import AppConfig
from ..context import ScanContext
from ..http.cache import HttpCache
from ..http.client import AsyncHttpClient
from ..logging_setup import get_logger
from ..models.component import Component, ComponentInventory
from ..models.report import ScanReport, ScanStats, Target
from ..models.user import User
from ..progress import ScanProgress
from ..templates.engine import TemplateEngine
from ..templates.loader import load_templates
from ..utils import build_target
from ..vuln.cache import VulnCache
from . import core, findings, plugins, themes, users, wp_version
from . import vuln as vuln_stage
from . import waf as waf_stage

_log = get_logger("scan")

_STAGE_LABELS: tuple[tuple[str, str], ...] = (
    ("templates", "Templates"),
    ("core", "Core baseline"),
    ("wp_version", "WP version"),
    ("plugins", "Plugins"),
    ("themes", "Themes"),
    ("users", "Users"),
    ("findings", "Sensitive paths"),
    ("waf", "WAF check"),
    ("vuln", "Vulnerabilities"),
)


class ScanController:
    def __init__(self, config: AppConfig, progress: ScanProgress | None = None) -> None:
        self.config = config
        self.progress = progress or ScanProgress()
        self.report: ScanReport | None = None

    async def run(self) -> ScanReport:
        started = datetime.now(timezone.utc)
        t0 = time.monotonic()
        target: Target = build_target(self.config.target or "")
        stats = ScanStats()
        progress = self.progress
        progress.configure(
            target=target.url,
            mode=self.config.detection_mode.value,
            threads=self.config.threads,
        )
        for name, label in _STAGE_LABELS:
            progress.register_stage(name, label)

        db = CacheDB(self.config.db_path)
        http_cache = HttpCache(db, enabled=not self.config.no_cache)
        http = AsyncHttpClient(
            self.config.to_scan_options(), cache=http_cache, stats=stats, progress=progress
        )

        progress.stage_start("templates", total=1, detail="loading YAML templates")
        templates, template_errors = load_templates(
            [self.config.templates_dir] if self.config.templates_dir else None
        )
        progress.stage_advance("templates", detail=f"{len(templates)} templates")
        progress.stage_done("templates", detail=f"{len(templates)} templates, {len(template_errors)} errors")

        engine = TemplateEngine(templates)
        log = get_logger("scan")
        ctx = ScanContext(
            target=target,
            config=self.config,
            http=http,
            engine=engine,
            logger=log,
            stats=stats,
            progress=progress,
        )
        for te in template_errors:
            ctx.add_error("templates", "TemplateError", f"{te.source}: {te.message}")

        wp_component = None
        plugin_list: list[Component] = []
        theme_list: list[Component] = []
        user_list: list[User] = []
        waf_info = None
        assessment = None
        interrupted = False

        async def safe_stage(name: str, coro: Coroutine[Any, Any, Any], default: Any = None) -> Any:
            try:
                return await coro
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - one failed stage must not abort the scan
                ctx.add_error(name, exc.__class__.__name__, str(exc))
                progress.stage_error(name, detail=exc.__class__.__name__)
                log.exception("stage %s failed", name)
                return default

        try:
            await safe_stage("core", core.run(ctx))

            jobs: list[tuple[str, Coroutine[Any, Any, Any], Any]] = []
            if ctx.enabled("core") or ctx.enabled("plugins") or ctx.enabled("themes"):
                jobs.append(("wp_version", wp_version.run(ctx), None))
            else:
                progress.stage_skip("wp_version")
            if ctx.enabled("plugins"):
                jobs.append(("plugins", plugins.run(ctx), []))
            else:
                progress.stage_skip("plugins")
            if ctx.enabled("themes"):
                jobs.append(("themes", themes.run(ctx), []))
            else:
                progress.stage_skip("themes")
            if ctx.enabled("users"):
                jobs.append(("users", users.run(ctx), []))
            else:
                progress.stage_skip("users")
            if ctx.enabled("findings"):
                jobs.append(("findings", findings.run(ctx), []))
            else:
                progress.stage_skip("findings")
            jobs.append(("waf", waf_stage.run(ctx), None))

            # After the baseline, the remaining HTTP stages are independent and run
            # concurrently; the shared HTTP semaphore still bounds total concurrency.
            stage_tasks = [
                asyncio.create_task(safe_stage(name, coro, default))
                for name, coro, default in jobs
            ]
            try:
                stage_results = await asyncio.gather(*stage_tasks)
            except asyncio.CancelledError:
                # gather() raises before children finish; cancel and drain them so no
                # task wakes up against a closed event loop.
                for task in stage_tasks:
                    if not task.done():
                        task.cancel()
                await asyncio.gather(*stage_tasks, return_exceptions=True)
                raise
            by_name = {name: result for (name, _coro, _default), result in zip(jobs, stage_results)}
            wp_component = by_name.get("wp_version")
            plugin_list = by_name.get("plugins") or []
            theme_list = by_name.get("themes") or []
            user_list = by_name.get("users") or []
            waf_info = by_name.get("waf")

            inventory = ComponentInventory(
                core=wp_component, plugins=list(plugin_list), themes=list(theme_list)
            )
            if ctx.enabled("vulns"):
                stage = vuln_stage.VulnStage(
                    self.config, cache=VulnCache(db, enabled=not self.config.no_cache)
                )
                assessment = await stage.run(inventory, progress=progress)
                for err in assessment.errors:
                    ctx.add_error("vuln", "VulnError", err)
            else:
                progress.stage_skip("vuln")
        except asyncio.CancelledError:
            interrupted = True
            ctx.add_error("scan", "Cancelled", "scan interrupted by user")
            raise
        except Exception as exc:  # noqa: BLE001
            ctx.add_error("scan", exc.__class__.__name__, str(exc))
            log.exception("scan failed")
        finally:
            progress.finish()
            await http.close()
            db.close()

        duration_ms = int((time.monotonic() - t0) * 1000)
        stats.duration_ms = duration_ms
        now = time.monotonic()
        stats.stage_ms = {
            name: int(stage.elapsed_s(now) * 1000)
            for name, stage in progress.stages.items()
            if stage.started_at is not None
        }

        if waf_info is not None:
            waf_info.blocked_urls = list(dict.fromkeys(ctx.http.blocked_urls))

        report = ScanReport(
            tool_version=__version__,
            started_at=started,
            finished_at=datetime.now(timezone.utc),
            target=target,
            options=self.config.to_scan_options(),
            detection_mode=self.config.detection_mode,
            interrupted=interrupted,
            wp_version=wp_component,
            plugins=list(plugin_list),
            themes=list(theme_list),
            users=list(user_list),
            findings=list(ctx.findings),
            waf=waf_info,
            vulnerabilities=list(assessment.findings) if assessment is not None else [],
            vuln_verdict="assessed" if (assessment is not None and assessment.assessed) else "not_assessed",
            vuln_providers=list(assessment.providers_used) if assessment is not None else [],
            errors=list(ctx.errors),
            stats=stats,
        )
        self.report = report
        return report
