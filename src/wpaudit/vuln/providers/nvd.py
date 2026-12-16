"""NVD provider (free; optional API key raises rate limits).

Queries ``GET https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=<slug>``
and keeps only CVEs whose description mentions a WordPress plugin/theme of the
component's slug. NVD does not provide clean WordPress version ranges, so matching
is done on the presence of the slug and the ``fixed_in`` hint when present; results
from NVD are therefore marked with ``matched_by="keyword"`` in VulnFinding.
"""

from __future__ import annotations

from typing import Any

from ...logging_setup import get_logger
from ...models.common import Severity, severity_from_cvss
from ...models.component import Component
from ...models.vulnerability import Vulnerability
from ..feeds import FeedClient

_log = get_logger("vuln.nvd")
_NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def _cvss_of(cve: dict[str, Any]) -> tuple[float | None, Severity]:
    metrics = cve.get("metrics") or {}
    if not isinstance(metrics, dict):
        return None, Severity.medium
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if isinstance(entries, list) and entries:
            entry = entries[0]
            if not isinstance(entry, dict):
                continue
            data = entry.get("cvssData") or {}
            if not isinstance(data, dict):
                continue
            score = data.get("baseScore")
            if isinstance(score, (int, float)):
                return float(score), severity_from_cvss(float(score))
    return None, Severity.medium


def _description_of(cve: dict[str, Any]) -> str:
    for desc in cve.get("descriptions") or []:
        if isinstance(desc, dict) and desc.get("lang") == "en" and isinstance(desc.get("value"), str):
            return desc["value"]
    return ""


def parse_nvd_entry(entry: dict[str, Any]) -> Vulnerability | None:
    cve = entry.get("cve")
    if not isinstance(cve, dict):
        return None
    vuln_id = cve.get("id")
    if not isinstance(vuln_id, str):
        return None
    cvss, severity = _cvss_of(cve)
    desc = _description_of(cve)
    title = desc[:180]
    refs: list[str] = []
    for ref in cve.get("references") or []:
        if isinstance(ref, dict) and isinstance(ref.get("url"), str):
            refs.append(ref["url"])
    return Vulnerability(
        id=vuln_id,
        title=title,
        severity=severity,
        cvss=cvss,
        references=refs[:10],
        source="nvd",
        description=desc[:2000],
    )


class NvdProvider:
    name = "nvd"

    def __init__(self, feed: FeedClient | None = None, api_key: str | None = None) -> None:
        headers: dict[str, str] = {}
        if api_key:
            headers["apiKey"] = api_key
        self.feed = feed or FeedClient(headers=headers)

    async def fetch(self, component: Component) -> list[Vulnerability]:
        if component.kind.value not in ("plugin", "theme"):
            return []
        params = {
            "keywordSearch": component.slug,
            "resultsPerPage": "50",
        }
        try:
            data = await self.feed.get_json(_NVD_URL, params=params)
        except Exception as exc:  # noqa: BLE001
            _log.debug("nvd query failed for %s: %s", component.slug, exc)
            return []
        entries = data.get("vulnerabilities") if isinstance(data, dict) else None
        if not isinstance(entries, list):
            return []
        out: list[Vulnerability] = []
        slug_low = component.slug.lower().replace("-", " ")
        for entry in entries[:50]:
            if not isinstance(entry, dict):
                continue
            vuln = parse_nvd_entry(entry)
            if vuln is None:
                continue
            text = (vuln.title + " " + vuln.description).lower()
            if "wordpress" not in text:
                continue
            if slug_low not in text and component.slug.lower() not in text:
                continue
            vuln.kind = component.kind.value
            vuln.slug = component.slug
            out.append(vuln)
        return out

    async def close(self) -> None:
        await self.feed.close()
