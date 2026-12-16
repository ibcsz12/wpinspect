"""Seebug (Knownsec) public anonymous search API provider.

Contract: ``GET https://www.seebug.org/api/search?keywords=...`` returns a DRF
page envelope ``{"count", "next", "previous", "results": [...]}`` with 13 public
row fields (``ssvid``, ``name``, ``summary``, ``cve_id``, ``level`` 1..10,
``has_poc``, ...).  No authentication, 30 requests/min/IP; cached hits on the
server side do not consume quota.

The public search surface does *not* expose affected/fixed version ranges, so
results from this provider are advisory candidates: they carry a SeeBug link
and severity but never produce an "affected" verdict on their own.  They also
serve as enrichment for CVE findings produced by local templates or other
providers.
"""

from __future__ import annotations

import re
from typing import Any

from ...logging_setup import get_logger
from ...models.common import ComponentKind, Severity
from ...models.component import Component
from ...models.vulnerability import Vulnerability
from ..feeds import FeedClient

_log = get_logger("vuln.seebug")

SEEBUG_SEARCH_URL = "https://www.seebug.org/api/search"
SEEBUG_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)
SEEBUG_MAX_PAGES = 2
SEEBUG_PAGE_SIZE = 20


def _severity_from_level(level: int) -> Severity:
    """Seebug raw level is 1..10; low=1-4, middle=5-7, high=8-10."""
    if level >= 10:
        return Severity.critical
    if level >= 8:
        return Severity.high
    if level >= 5:
        return Severity.medium
    if level >= 1:
        return Severity.low
    return Severity.info


def _ssv_url(ssvid: str, row_id: Any) -> str:
    key = ssvid or (f"SSV-{row_id}" if row_id is not None else "")
    return f"https://www.seebug.org/vuldb/ssvid-{key.removeprefix('SSV-')}"


def _is_relevant(slug: str, text: str) -> bool:
    text_l = text.lower()
    slug_l = slug.lower().replace("_", "-")
    variants = {slug_l, slug_l.replace("-", " ")}
    if any(v and v in text_l for v in variants):
        return True
    tokens = [t for t in re.split(r"[-_\s]+", slug_l) if len(t) >= 3]
    return bool(tokens) and all(t in text_l for t in tokens)


def parse_seebug_row(row: dict[str, Any], component: Component) -> Vulnerability | None:
    if not isinstance(row, dict):
        return None
    ssvid = str(row.get("ssvid") or "")
    row_id = row.get("id")
    if not ssvid and row_id is None:
        return None
    name = str(row.get("name") or "").strip()
    summary = str(row.get("summary") or "").strip()
    cve = str(row.get("cve_id") or "").strip()
    if cve and not cve.upper().startswith("CVE-"):
        cve = ""
    cve = cve.upper()
    level_raw = row.get("level")
    level = int(level_raw) if isinstance(level_raw, (int, float)) else 0
    severity = _severity_from_level(level)
    has_poc = bool(row.get("has_poc"))
    url = _ssv_url(ssvid, row_id)
    description = summary or name
    if has_poc:
        description = f"{description} [SeeBug {ssvid}, PoC available]".strip()
    else:
        description = f"{description} [SeeBug {ssvid}]".strip()
    category = str(row.get("category") or "").strip()
    if category:
        description = f"{description} category={category}"
    return Vulnerability(
        id=cve or ssvid or f"SEEBUG-{row_id}",
        title=name[:200] or (summary[:200] if summary else ssvid),
        severity=severity,
        cvss=None,
        fixed_in=None,
        introduced_in=None,
        references=[url],
        source="seebug",
        kind=component.kind.value,
        slug=component.slug,
        description=description[:2000],
    )


class SeebugProvider:
    """Anonymous SeeBug search; returns advisory candidates (no version range)."""

    name = "seebug"
    candidate_only = True

    def __init__(self, feed: FeedClient | None = None) -> None:
        self.feed = feed or FeedClient(headers={"User-Agent": SEEBUG_UA})

    @staticmethod
    def _keywords(component: Component) -> str:
        if component.kind.value == "core":
            if component.version is not None and not component.version.unknown:
                return f"wordpress {component.version.raw}"
            return "wordpress core"
        return f"wordpress {component.slug}"

    async def _search(self, keywords: str) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        page = 1
        while page <= SEEBUG_MAX_PAGES:
            params = {"keywords": keywords}
            if page > 1:
                params["page"] = str(page)
            try:
                data = await self.feed.get_json(
                    SEEBUG_SEARCH_URL, params=params, headers={"User-Agent": SEEBUG_UA}
                )
            except Exception as exc:  # noqa: BLE001 - provider failure is non-fatal
                _log.debug("seebug search failed for %r: %s", keywords, exc)
                break
            if not isinstance(data, dict):
                break
            results = data.get("results")
            if not isinstance(results, list) or not results:
                break
            rows.extend(r for r in results[:SEEBUG_PAGE_SIZE] if isinstance(r, dict))
            if not data.get("next") or len(results) < SEEBUG_PAGE_SIZE:
                break
            page += 1
        return rows

    async def fetch(self, component: Component) -> list[Vulnerability]:
        if component.kind.value not in ("plugin", "theme", "core"):
            return []
        rows = await self._search(self._keywords(component))
        out: list[Vulnerability] = []
        seen: set[str] = set()
        for row in rows:
            name = str(row.get("name") or "")
            summary = str(row.get("summary") or "")
            if not _is_relevant(component.slug, f"{name} {summary}"):
                continue
            parsed = parse_seebug_row(row, component)
            if parsed is None or parsed.id in seen:
                continue
            seen.add(parsed.id)
            out.append(parsed)
        return out

    async def lookup_cve(self, cve: str) -> list[Vulnerability]:
        """Direct CVE lookup; returned entries are keyed by the requested CVE."""
        if not cve.upper().startswith("CVE-"):
            return []
        rows = await self._search(cve.upper())
        out: list[Vulnerability] = []
        for row in rows[:5]:
            parsed = parse_seebug_row(
                row, Component(slug=cve.lower(), kind=ComponentKind.plugin)
            )
            if parsed is None:
                continue
            row_cve = str(row.get("cve_id") or "").strip().upper()
            if row_cve and row_cve != cve.upper():
                continue
            parsed.id = cve.upper()
            parsed.kind = None
            parsed.slug = None
            out.append(parsed)
        return out

    async def close(self) -> None:
        await self.feed.close()
