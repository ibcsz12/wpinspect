"""OSV.dev provider (free, no key).

Queries ``POST https://api.osv.dev/v1/query`` with the ecosystem-appropriate package
name. WordPress components are not always present in OSV, so results are best-effort
and any version ranges supplied by OSV are evaluated with the local VersionMatcher.
"""

from __future__ import annotations

from typing import Any

from ...logging_setup import get_logger
from ...models.common import Severity, severity_from_cvss
from ...models.component import Component
from ...models.vulnerability import Vulnerability
from ...versioning import Version
from ..feeds import FeedClient

_log = get_logger("vuln.osv")

_OSV_QUERY_URL = "https://api.osv.dev/v1/query"


def _severity_from_osv(entry: dict[str, Any]) -> tuple[Severity, float | None]:
    # OSV severity entries: {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/..."}
    cvss: float | None = None
    for sev in entry.get("severity") or []:
        if not isinstance(sev, dict):
            continue
        score = sev.get("score")
        if isinstance(score, str) and score.startswith("CVSS:"):
            # Parse base score from vector is non-trivial; look in database_specific too.
            continue
    db_specific = entry.get("database_specific") or {}
    if isinstance(db_specific, dict):
        raw_sev = db_specific.get("severity")
        if isinstance(raw_sev, str):
            mapped = {
                "CRITICAL": Severity.critical,
                "HIGH": Severity.high,
                "MODERATE": Severity.medium,
                "MEDIUM": Severity.medium,
                "LOW": Severity.low,
            }.get(raw_sev.upper())
            if mapped:
                return mapped, cvss
    return severity_from_cvss(cvss), cvss


def _package_name(component: Component) -> str | None:
    if component.kind.value == "plugin":
        return f"wordpress-plugin:{component.slug}"
    if component.kind.value == "theme":
        return f"wordpress-theme:{component.slug}"
    if component.kind.value == "core":
        return "wordpress"
    return None


def _extract_fixed(entry: dict[str, Any]) -> Version | None:
    best: Version | None = None
    for affected in entry.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        for rng in affected.get("ranges") or []:
            if not isinstance(rng, dict):
                continue
            for event in rng.get("events") or []:
                if not isinstance(event, dict):
                    continue
                raw = event.get("fixed")
                if isinstance(raw, str) and raw:
                    v = Version.parse(raw)
                    if not v.unknown and (best is None or v > best):
                        best = v
    return best


def _extract_introduced(entry: dict[str, Any]) -> Version | None:
    for affected in entry.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        for rng in affected.get("ranges") or []:
            if not isinstance(rng, dict):
                continue
            for event in rng.get("events") or []:
                if not isinstance(event, dict):
                    continue
                raw = event.get("introduced")
                if isinstance(raw, str) and raw and raw != "0":
                    v = Version.parse(raw)
                    if not v.unknown:
                        return v
    return None


def parse_osv_entry(entry: dict[str, Any], component: Component) -> Vulnerability | None:
    vuln_id = entry.get("id") or entry.get("aliases", [None])[0]
    if not isinstance(vuln_id, str):
        return None
    aliases = [a for a in (entry.get("aliases") or []) if isinstance(a, str)]
    cve = next((a for a in aliases if a.startswith("CVE-")), None)
    summary = entry.get("summary") or entry.get("details") or ""
    severity, cvss = _severity_from_osv(entry)
    fixed = _extract_fixed(entry)
    introduced = _extract_introduced(entry)
    return Vulnerability(
        id=cve or vuln_id,
        title=str(summary)[:200],
        severity=severity,
        cvss=cvss,
        fixed_in=fixed,
        introduced_in=introduced,
        references=[r for r in (entry.get("references") or []) if isinstance(r, str)][:10],
        source="osv",
        kind=component.kind.value,
        slug=component.slug,
        description=str(entry.get("details") or "")[:2000],
    )


class OsvProvider:
    name = "osv"

    def __init__(self, feed: FeedClient | None = None) -> None:
        self.feed = feed or FeedClient()

    async def fetch(self, component: Component) -> list[Vulnerability]:
        pkg = _package_name(component)
        if pkg is None:
            return []
        payload: dict[str, Any] = {"package": {"name": pkg, "ecosystem": "WordPress"}}
        if component.version is not None and not component.version.unknown:
            payload["version"] = component.version.raw
        try:
            data = await self.feed.post_json(_OSV_QUERY_URL, payload)
        except Exception as exc:  # noqa: BLE001 - provider failure is non-fatal
            _log.debug("osv query failed for %s: %s", component.slug, exc)
            return []
        vulns = data.get("vulns") if isinstance(data, dict) else None
        if not isinstance(vulns, list):
            return []
        out: list[Vulnerability] = []
        for entry in vulns[:100]:
            if isinstance(entry, dict):
                parsed = parse_osv_entry(entry, component)
                if parsed is not None:
                    out.append(parsed)
        return out

    async def close(self) -> None:
        await self.feed.close()
