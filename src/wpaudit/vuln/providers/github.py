"""GitHub Security Advisories provider (free REST API; optional token raises limits)."""

from __future__ import annotations

from typing import Any

from ...logging_setup import get_logger
from ...models.common import Severity
from ...models.component import Component
from ...models.vulnerability import Vulnerability
from ...versioning import Version
from ..feeds import FeedClient

_log = get_logger("vuln.github")
_GH_URL = "https://api.github.com/advisories"


def _severity_of(entry: dict[str, Any]) -> Severity:
    raw = entry.get("severity")
    if isinstance(raw, str):
        mapped = {
            "critical": Severity.critical,
            "high": Severity.high,
            "medium": Severity.medium,
            "moderate": Severity.medium,
            "low": Severity.low,
        }.get(raw.lower())
        if mapped:
            return mapped
    cvss = entry.get("cvss")
    if isinstance(cvss, dict) and isinstance(cvss.get("score"), (int, float)):
        from ...models.common import severity_from_cvss

        return severity_from_cvss(float(cvss["score"]))
    return Severity.medium


def _fixed_in(entry: dict[str, Any]) -> Version | None:
    best: Version | None = None
    for vuln in entry.get("vulnerabilities") or []:
        if not isinstance(vuln, dict):
            continue
        pkg = vuln.get("package") or {}
        if isinstance(pkg, dict) and pkg.get("ecosystem") not in (None, "composer", "npm"):
            continue
        for rng in vuln.get("vulnerable_version_range") and [vuln.get("vulnerable_version_range")] or []:
            if not isinstance(rng, str):
                continue
            # formats: ">= 1.0, < 1.2.3" or "< 1.2.3"
            for part in rng.split(","):
                part = part.strip()
                if part.startswith("< "):
                    raw = part[2:].strip()
                    v = Version.parse(raw)
                    if not v.unknown and (best is None or v > best):
                        best = v
    return best


class GitHubAdvisoriesProvider:
    name = "github"

    def __init__(self, feed: FeedClient | None = None, token: str | None = None) -> None:
        headers: dict[str, str] = {"Accept": "application/vnd.github+json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        self.feed = feed or FeedClient(headers=headers)

    async def fetch(self, component: Component) -> list[Vulnerability]:
        if component.kind.value not in ("plugin", "theme", "core"):
            return []
        query = f"wordpress {component.slug}"
        try:
            data = await self.feed.get_json(
                _GH_URL,
                params={"affects": query, "per_page": "50"},
            )
        except Exception as exc:  # noqa: BLE001
            _log.debug("github advisories query failed for %s: %s", component.slug, exc)
            return []
        if not isinstance(data, list):
            return []
        out: list[Vulnerability] = []
        for entry in data[:50]:
            if not isinstance(entry, dict):
                continue
            ghid = entry.get("ghsa_id")
            if not isinstance(ghid, str):
                continue
            cves = [c for c in (entry.get("cve_id"),) if isinstance(c, str) and c]
            aliases = entry.get("identifiers") or []
            for alias in aliases:
                if isinstance(alias, dict) and alias.get("type") == "CVE" and isinstance(alias.get("value"), str):
                    if alias["value"] not in cves:
                        cves.append(alias["value"])
            cvss = entry.get("cvss")
            score = float(cvss["score"]) if isinstance(cvss, dict) and isinstance(cvss.get("score"), (int, float)) else None
            refs = []
            for ref in entry.get("references") or []:
                if isinstance(ref, str):
                    refs.append(ref)
            out.append(
                Vulnerability(
                    id=cves[0] if cves else ghid,
                    title=str(entry.get("summary") or "")[:200],
                    severity=_severity_of(entry),
                    cvss=score,
                    fixed_in=_fixed_in(entry),
                    references=refs[:10],
                    source="github",
                    kind=component.kind.value,
                    slug=component.slug,
                    description=str(entry.get("description") or "")[:2000],
                )
            )
        return out

    async def close(self) -> None:
        await self.feed.close()
