"""Progress state, ETA maths, HTTP timing metrics and TUI setup form."""

from __future__ import annotations

import asyncio
import time

import httpx
from rich.console import Console

from wpaudit.config import AppConfig
from wpaudit.http.client import AsyncHttpClient
from wpaudit.models.report import ScanOptions, ScanStats
from wpaudit.progress import ScanProgress, format_duration, format_eta
from wpaudit.reporting.progress_ui import ConsoleProgress, format_clock, stats_summary_lines


def test_stage_eta_and_percent():
    p = ScanProgress()
    p.configure(target="https://example.test", mode="passive", threads=8)
    p.register_stage("findings", "Sensitive paths")
    p.stage_start("findings", total=100)
    stage = p.stages["findings"]
    stage.started_at = time.monotonic() - 2.0
    p.stage_advance("findings", 20)
    assert stage.percent() == 20.0
    eta = stage.eta_s(time.monotonic())
    assert eta is not None
    assert 6.0 < eta < 10.0
    p.stage_done("findings", detail="20 findings")
    assert stage.status == "done"
    assert stage.current == 100


def test_progress_snapshot_and_events():
    p = ScanProgress()
    p.configure(target="https://example.test", mode="mixed", threads=8)
    p.register_stage("core", "Core baseline")
    p.stage_start("core", total=5)
    for _ in range(5):
        p.stage_advance("core", detail="baseline")
    p.stage_done("core")
    p.request_finished("GET", "https://example.test/", status=200, elapsed_ms=12.5)
    p.request_finished("GET", "https://example.test/x", error="ReadTimeout", elapsed_ms=5000.0)
    p.retry_scheduled("https://example.test/x", 1, 0.5)
    p.finding_added("f1", "high", "Test finding", "https://example.test/a")
    p.vuln_added("CVE-2024-1", "critical", "plugin/x@1.0", "Bad thing")
    p.error_added("core", "Error", "boom")
    snap = p.snapshot()
    assert snap["requests"] == 2
    assert snap["timeouts"] == 1
    assert snap["retries"] == 1
    assert snap["findings"] == 1
    assert snap["vulns"] == 1
    assert snap["errors"] == 1
    assert len(snap["events"]) == 6
    assert any(e.kind == "finding" for e in snap["events"])


def test_overall_eta_is_max_of_running_stages():
    p = ScanProgress()
    p.configure(target="https://example.test", mode="passive", threads=8)
    p.register_stage("a", "A")
    p.register_stage("b", "B")
    p.stage_start("a", total=10)
    p.stage_start("b", total=10)
    now = time.monotonic()
    p.stages["a"].started_at = now - 1.0
    p.stages["b"].started_at = now - 1.0
    p.stage_advance("a", 5)
    p.stage_advance("b", 2)
    snap = p.snapshot()
    assert snap["overall_eta_s"] is not None
    assert snap["overall_eta_s"] > 1.5


def test_format_helpers():
    assert format_eta(None) == "…"
    assert format_eta(0.0) == "0s"
    assert format_eta(42.4) == "42s"
    assert format_eta(125) == "2m05s"
    assert format_eta(3720) == "1h02m"
    assert format_duration(1.25) == "1.2s"
    assert format_duration(125.0) == "2m05.0s"


def test_stats_summary_lines_contains_distribution():
    stats = ScanStats(
        requests=10,
        cached=2,
        retries=1,
        timeouts=1,
        transport_errors=0,
        blocked=0,
        request_wall_ms=2500.0,
        limiter_wait_ms=400.0,
        retry_sleep_ms=500.0,
        max_concurrency=8,
        duration_ms=4000,
        stage_ms={"core": 120, "findings": 3200},
    )
    lines = stats_summary_lines(stats)
    assert len(lines) == 2
    assert "http wall 2.5s" in lines[0]
    assert "limiter wait 0.4s" in lines[0]
    assert "max concurrency 8" in lines[0]
    assert "findings 3.2s" in lines[1]


def test_console_progress_prints_lines():

    p = ScanProgress()
    p.configure(target="https://example.test", mode="passive", threads=8)
    p.register_stage("core", "Core baseline")
    console = Console(stderr=True, record=True, width=160, no_color=True)
    viewer = ConsoleProgress(p, console, heartbeat_s=0)
    p.stage_start("core", total=2, detail="baseline")
    p.stage_advance("core", 1, detail="robots.txt")
    p.stage_done("core", detail="detected")
    p.finding_added("f1", "info", "WordPress detected", "https://example.test")
    viewer.stop()
    p.finish()
    text = console.export_text()
    assert "Core baseline started" in text
    assert "Core baseline done" in text
    assert "finding [info] WordPress detected" in text
    assert format_clock(3725) == "[1:02:05]"


def test_client_records_timing_metrics():
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(503, text="busy")
        return httpx.Response(200, text="ok")

    transport = httpx.MockTransport(handler)
    options = ScanOptions(
        timeout_s=5.0,
        retries=1,
        threads=4,
        throttle_ms=0,
        jitter_ms=0,
    )
    stats = ScanStats()
    progress = ScanProgress()
    progress.configure(target="https://example.test", mode="passive", threads=4)

    async def _run() -> httpx.Response:
        client = AsyncHttpClient(options, stats=stats, transport=transport, progress=progress)
        try:
            return await client.request("GET", "https://example.test/")
        finally:
            await client.close()

    resp = asyncio.run(_run())
    assert resp.status == 200
    assert stats.requests == 2
    assert stats.retries == 1
    assert stats.retry_sleep_ms > 0
    assert stats.request_wall_ms >= 0
    assert stats.max_concurrency == 1
    assert progress.requests_seen == 2
    assert progress.retries_seen == 1


def test_config_no_progress_flag_and_defaults():
    cfg = AppConfig(target="https://example.test")
    assert cfg.no_progress is False
    assert cfg.threads == 8
    cfg2 = AppConfig(target="https://example.test", no_progress=True)
    assert cfg2.no_progress is True
