"""Exporters, diff and webhook payload tests."""

from __future__ import annotations

import json

import httpx
import pytest

from wpaudit.models.common import ComponentKind, DetectionMode, Severity
from wpaudit.models.component import Component
from wpaudit.models.finding import Finding
from wpaudit.models.report import ScanReport, Target
from wpaudit.models.vulnerability import Vulnerability, VulnFinding
from wpaudit.reporting import csv_report, diff, json_report, markdown, sarif, webhook
from wpaudit.versioning import Version


def _report(**overrides) -> ScanReport:
    comp = Component(kind=ComponentKind.plugin, slug="contact-form-7", version=Version.parse("5.3.1"), confidence=0.8, detection=DetectionMode.passive)
    vf = VulnFinding(component=comp, vulnerability=Vulnerability(id="CVE-2020-35489", title="CF7 upload", severity=Severity.critical, fixed_in=Version.parse("5.3.2")), installed_version=comp.version)
    data = dict(
        tool_version="0.1.0",
        started_at="2026-01-01T00:00:00Z",
        finished_at="2026-01-01T00:00:05Z",
        target=Target(url="https://example.test", scheme="https", host="example.test"),
        options={},
        detection_mode=DetectionMode.passive,
        findings=[Finding(id="sensitive-dot-env", title="Exposed .env", severity=Severity.high, kind="sensitive_file", url="https://example.test/.env")],
        vulnerabilities=[vf],
        vuln_verdict="assessed",
    )
    data.update(overrides)
    return ScanReport(**data)


def test_json_roundtrip(tmp_path):
    r = _report()
    raw = json_report.render_json(r)
    p = tmp_path / "r.json"
    p.write_text(raw, encoding="utf-8")
    loaded = json_report.load_report(p)
    assert loaded.target.url == "https://example.test"
    assert loaded.vulnerabilities[0].vulnerability.id == "CVE-2020-35489"
    assert loaded.vuln_verdict == "assessed"


def test_sarif_shape():
    doc = json.loads(sarif.render_sarif(_report()))
    assert doc["version"] == "2.1.0"
    results = doc["runs"][0]["results"]
    assert len(results) == 2
    assert all("partialFingerprints" in r for r in results)
    assert {r["level"] for r in results} == {"error"}


def test_csv_and_markdown():
    r = _report()
    csv_text = csv_report.render_csv(r)
    assert "CVE-2020-35489" in csv_text and "sensitive-dot-env" in csv_text
    md = markdown.render_markdown(r)
    assert "WordPress audit" in md and "CVE-2020-35489" in md


def test_diff_new_and_resolved():
    from wpaudit.models.component import Component as C

    old_comp = C(kind=ComponentKind.plugin, slug="contact-form-7", version=Version.parse("5.3.0"), confidence=0.8)
    new_comp = C(kind=ComponentKind.plugin, slug="contact-form-7", version=Version.parse("5.3.1"), confidence=0.8)
    old = _report(findings=[], vulnerabilities=[], plugins=[old_comp])
    new = _report(plugins=[new_comp])
    d = diff.compute_diff(old, new)
    assert len(d.new_findings) == 1
    assert len(d.new_vulns) == 1
    d2 = diff.compute_diff(new, old)
    assert len(d2.resolved_findings) == 1
    assert len(d2.resolved_vulns) == 1
    assert d2.version_changes


@pytest.mark.asyncio
async def test_webhook_slack_and_skip():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["body"] = json.loads(request.content)
        return httpx.Response(200, text="ok")

    transport = httpx.MockTransport(handler)
    cfg = webhook.WebhookConfig(url="https://hooks.slack.com/services/T/X/Y", min_severity=Severity.high)
    ok = await webhook.send_webhook(cfg, _report(), transport=transport)
    assert ok
    assert "text" in captured["body"]
    assert "CVE-2020-35489" in captured["body"]["text"]

    # No new high/critical items when diff keys exclude everything.
    ok2 = await webhook.send_webhook(cfg, _report(), new_keys=set(), transport=transport)
    assert ok2 is False


@pytest.mark.asyncio
async def test_webhook_telegram():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["body"] = json.loads(request.content)
        return httpx.Response(200, json={"ok": True})

    cfg = webhook.WebhookConfig(
        url="https://api.telegram.org/botsend",
        min_severity=Severity.high,
        telegram_token="123:abc",
        telegram_chat_id="42",
    )
    ok = await webhook.send_webhook(cfg, _report(), transport=httpx.MockTransport(handler))
    assert ok
    assert captured["body"]["chat_id"] == "42"
    assert captured["url"].startswith("https://api.telegram.org/bot")
