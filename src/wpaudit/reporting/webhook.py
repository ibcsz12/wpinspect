"""Webhook notifications (Slack, Discord, Telegram) on new high/critical items."""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlparse

import httpx

from ..logging_setup import get_logger, mask_url
from ..models.common import Severity
from ..models.report import ScanReport

_log = get_logger("reporting.webhook")


@dataclass
class WebhookConfig:
    url: str
    min_severity: Severity = Severity.high
    telegram_token: str | None = None
    telegram_chat_id: str | None = None


def detect_kind(url: str) -> str:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if "hooks.slack.com" in host:
        return "slack"
    if "discord.com" in host or "discordapp.com" in host:
        return "discord"
    if "api.telegram.org" in host or host == "telegram":
        return "telegram"
    return "generic"


def _new_items(report: ScanReport, min_severity: Severity, diff_keys: set[str] | None) -> list[tuple[str, str]]:
    items: list[tuple[str, str]] = []
    for vf in report.vulnerabilities:
        if vf.vulnerability.severity.rank < min_severity.rank:
            continue
        key = f"vuln|{vf.component.kind.value}|{vf.component.slug}|{vf.vulnerability.id}"
        if diff_keys is not None and key not in diff_keys:
            continue
        items.append(
            (
                vf.vulnerability.severity.value.upper(),
                f"[{vf.component.kind.value}/{vf.component.slug} {vf.installed_version}] "
                f"{vf.vulnerability.id}: {vf.vulnerability.title}",
            )
        )
    for f in report.findings:
        if f.severity.rank < min_severity.rank:
            continue
        key = f"finding|{f.id}|{f.url}"
        if diff_keys is not None and key not in diff_keys:
            continue
        items.append((f.severity.value.upper(), f"{f.title} — {f.url}"))
    return items


def build_payload(kind: str, report: ScanReport, items: list[tuple[str, str]], cfg: WebhookConfig) -> dict:
    header = f"wpaudit: {len(items)} new high/critical item(s) on {report.target.url}"
    lines = [f"**{sev}** {text}" for sev, text in items]
    text = header + "\n" + "\n".join(lines)
    if kind == "slack":
        return {"text": text}
    if kind == "discord":
        return {"content": text[:1900]}
    if kind == "telegram":
        return {"chat_id": cfg.telegram_chat_id, "text": text[:4000], "parse_mode": "Markdown"}
    return {"text": text, "target": report.target.url, "items": [{"severity": s, "text": t} for s, t in items]}


async def send_webhook(
    cfg: WebhookConfig,
    report: ScanReport,
    new_keys: set[str] | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> bool:
    items = _new_items(report, cfg.min_severity, new_keys)
    if not items:
        _log.debug("webhook skipped: no new high/critical items")
        return False
    kind = detect_kind(cfg.url)
    url = cfg.url
    payload = build_payload(kind, report, items, cfg)
    headers = {"Content-Type": "application/json"}
    if kind == "telegram":
        # The URL may be either https://api.telegram.org/bot<token>/sendMessage
        # or a bare token, in which case build the standard sendMessage URL.
        if "api.telegram.org" not in url:
            if not cfg.telegram_token:
                _log.warning("telegram webhook needs a bot token; skipping")
                return False
            url = f"https://api.telegram.org/bot{cfg.telegram_token}/sendMessage"
        payload.pop("parse_mode", None)
    try:
        async with httpx.AsyncClient(timeout=15.0, transport=transport) as client:
            resp = await client.post(url, json=payload, headers=headers)
        if resp.status_code >= 400:
            _log.warning("webhook %s returned HTTP %d", mask_url(url), resp.status_code)
            return False
        return True
    except httpx.HTTPError as exc:
        _log.warning("webhook %s failed: %s", mask_url(url), exc.__class__.__name__)
        return False


def diff_keys_for_webhook(report: ScanReport, diff_keys: set[str] | None) -> set[str] | None:
    return diff_keys
