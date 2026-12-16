"""WPScan API and Wordfence Intelligence providers (require an API token / key)."""

from __future__ import annotations

from typing import Any

from ...logging_setup import get_logger
from ...models.common import Severity, severity_from_cvss
from ...models.component import Component
from ...models.vulnerability import Vulnerability
from ...versioning import Version
from ..feeds import FeedClient

_log = get_logger("vuln.wpscan")

_WPSCAN_URL = "https://wpscan.com/api/v3/{kind}s/{slug}"
_WORDFENCE_URL = "https://www.wordfence.com/api/intelligence/v2/vulnerabilities/scanner/{slug}"


def _wp_entries(component: Component, source: str = "wpscan") -> list[Vulnerability]:
    return []


class WpscanProvider:
    """WPScan API v3: returns vulnerabilities with documented ``fixed_in`` versions."""

    name = "wpscan"

    def __init__(self, token: str, feed: FeedClient | None = None) -> None:
        self.token = token
        self.feed = feed or FeedClient(headers={"Authorization": f"Token token={token}"})

    async def fetch(self, component: Component) -> list[Vulnerability]:
        kind = component.kind.value
        if kind not in ("plugin", "theme", "core"):
            return []
        if kind == "core":
            url = "https://wpscan.com/api/v3/wordpresses/{ver}".format(ver=component.version.raw if component.version else "1.0")
            params = None
        else:
            url = _WPSCAN_URL.format(kind=kind, slug=component.slug)
            params = {"version": component.version.raw} if component.version else None
        try:
            data = await self.feed.get_json(
                url, params=params, headers={"Authorization": f"Token token={self.token}"}
            )
        except Exception as exc:  # noqa: BLE001
            _log.debug("wpscan query failed for %s: %s", component.slug, exc)
            return []
        if not isinstance(data, dict):
            return []
        return _parse_wpscan(data, component)

    async def close(self) -> None:
        await self.feed.close()


def _parse_wpscan(data: dict[str, Any], component: Component) -> list[Vulnerability]:
    out: list[Vulnerability] = []
    # Response shape: {"<slug>": {"vulnerabilities": [...]}} or {"<slug>": {"<version>": {...}}}
    container = data.get(component.slug) or data.get("wordpress")
    if not isinstance(container, dict):
        # core shape is {"<version>": {"vulnerabilities": ...}}
        for value in data.values():
            if isinstance(value, dict) and isinstance(value.get("vulnerabilities"), list):
                container = value
                break
    if not isinstance(container, dict):
        return []
    raw_vulns = container.get("vulnerabilities")
    if not isinstance(raw_vulns, list):
        return []
    for item in raw_vulns[:200]:
        if not isinstance(item, dict):
            continue
        vid = item.get("id")
        if vid is None:
            continue
        cves = [c for c in (item.get("cve") or []) if isinstance(c, str)] if isinstance(item.get("cve"), list) else []
        if isinstance(item.get("cve"), str):
            cves = [item["cve"]]
        cvss_obj = item.get("cvss")
        cvss: float | None = None
        if isinstance(cvss_obj, dict) and isinstance(cvss_obj.get("score"), (int, float)):
            cvss = float(cvss_obj["score"])
        fixed = item.get("fixed_in")
        fixed_v = Version.parse(fixed) if isinstance(fixed, str) and fixed else None
        if fixed_v is not None and fixed_v.unknown:
            fixed_v = None
        introduced = item.get("introduced_in")
        intro_v = Version.parse(introduced) if isinstance(introduced, str) and introduced else None
        if intro_v is not None and intro_v.unknown:
            intro_v = None
        severity_raw = item.get("severity")
        severity = None
        if isinstance(severity_raw, str):
            severity = {
                "critical": Severity.critical,
                "high": Severity.high,
                "medium": Severity.medium,
                "low": Severity.low,
                "none": Severity.info,
            }.get(severity_raw.lower())
        if severity is None:
            severity = severity_from_cvss(cvss)
        title = item.get("title")
        out.append(
            Vulnerability(
                id=cves[0] if cves else f"WPS-{vid}",
                title=str(title)[:200] if isinstance(title, str) else "",
                severity=severity,
                cvss=cvss,
                fixed_in=fixed_v,
                introduced_in=intro_v,
                references=[r for r in (item.get("references") or []) if isinstance(r, str)][:10]
                if isinstance(item.get("references"), list)
                else [],
                source="wpscan",
                kind=component.kind.value,
                slug=component.slug,
                description=str(title)[:2000] if isinstance(title, str) else "",
            )
        )
    out2 = list(out)
    for v in out2:
        v.fixed_in = v.fixed_in
    return out2


class WordfenceProvider:
    """Wordfence Intelligence feed (free with a free API key)."""

    name = "wordfence"

    def __init__(self, token: str, feed: FeedClient | None = None) -> None:
        self.token = token
        self.feed = feed or FeedClient(headers={"Authorization": f"Bearer {token}"})

    async def fetch(self, component: Component) -> list[Vulnerability]:
        if component.kind.value not in ("plugin", "theme", "core"):
            return []
        slug = component.slug if component.kind.value != "core" else "wordpress"
        url = _WORDFENCE_URL.format(slug=slug)
        try:
            data = await self.feed.get_json(url, headers={"Authorization": f"Bearer {self.token}"})
        except Exception as exc:  # noqa: BLE001
            _log.debug("wordfence query failed for %s: %s", component.slug, exc)
            return []
        if not isinstance(data, dict):
            return []
        raw = data.get("vulnerabilities")
        out: list[Vulnerability] = []
        items: list[Any] = []
        if isinstance(raw, dict):
            items = list(raw.values())
        elif isinstance(raw, list):
            items = raw
        for item in items[:200]:
            if not isinstance(item, dict):
                continue
            vuln_id = item.get("id")
            cve = item.get("cve")
            if not cve and item.get("cves") and isinstance(item.get("cves"), list):
                cve = item["cves"][0]
            title = item.get("title") or ""
            cvss_obj = item.get("cvss") or {}
            score = None
            severity = Severity.medium
            if isinstance(cvss_obj, dict):
                raw_score = cvss_obj.get("score")
                if isinstance(raw_score, (int, float)):
                    score = float(raw_score)
                    severity = severity_from_cvss(score)
                raw_rating = cvss_obj.get("rating")
                if isinstance(raw_rating, str):
                    severity = {
                        "critical": Severity.critical,
                        "high": Severity.high,
                        "medium": Severity.medium,
                        "low": Severity.low,
                    }.get(raw_rating.lower(), severity)
            fixed = item.get("fixed_in")
            fixed_v = Version.parse(fixed) if isinstance(fixed, str) and fixed else None
            if fixed_v is not None and fixed_v.unknown:
                fixed_v = None
            out.append(
                Vulnerability(
                    id=str(cve or f"WF-{vuln_id}"),
                    title=str(title)[:200],
                    severity=severity,
                    cvss=score,
                    fixed_in=fixed_v,
                    references=[],
                    source="wordfence",
                    kind=component.kind.value,
                    slug=component.slug,
                    description=str(item.get("description") or "")[:2000],
                )
            )
        return out

    async def close(self) -> None:
        await self.feed.close()
