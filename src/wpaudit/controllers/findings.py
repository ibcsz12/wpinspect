"""Sensitive-file and configuration findings stage (runs YAML path templates)."""

from __future__ import annotations

import asyncio

from ..context import ScanContext
from ..logging_setup import get_logger
from ..models.finding import Finding
from ..templates.engine import TemplateResult, template_probe_count
from ..templates.schema import Template

_log = get_logger("stage.findings")


async def run(ctx: ScanContext) -> list[Finding]:
    stage = "findings"
    engine = ctx.engine
    progress = ctx.progress
    templates = engine.select(target="path", mode_rank=ctx.config.detection_mode.rank)
    total_probes = sum(template_probe_count(t) for t in templates)
    progress.stage_start(stage, total=total_probes, detail=f"{len(templates)} templates")
    out: list[Finding] = []

    async def _run_one(template: Template) -> tuple[Template, TemplateResult | None]:
        def on_probe() -> None:
            progress.stage_advance(stage, detail=template.id)

        try:
            return template, await engine.run_template(
                ctx.http, template, ctx.base_url, on_probe=on_probe
            )
        except Exception as exc:  # noqa: BLE001 - broken template never kills the scan
            ctx.add_error(stage, template.id, str(exc))
            _log.debug("template %s failed: %s", template.id, exc)
            return template, None

    # Probe paths concurrently; HTTP client's semaphore enforces --threads.
    results = await asyncio.gather(*(_run_one(t) for t in templates))
    for template, result in results:
        if result is None or not result.matched:
            continue
        snippet = ""
        if result.response is not None:
            snippet = result.response.text[:240].replace("\n", " ")[:240]
        finding = Finding(
            id=template.id,
            title=template.info.name,
            severity=template.info.severity,
            kind="sensitive_file",
            url=result.url or ctx.base_url,
            method="GET",
            evidence=snippet,
            references=list(template.info.references),
            description=template.info.description,
            template_id=template.id,
        )
        ctx.add_finding(finding)
        out.append(finding)
    progress.stage_done(stage, detail=f"{len(out)} findings / {total_probes} probes")
    return out
